import type { Client as LibsqlClient } from '@libsql/client';

export const VERDICT_CACHE_TTL_MS = 12 * 60 * 60 * 1000;

export interface CachedVerdictEntry {
  payload: Record<string, unknown>;
  riskScore: number;
  scanCount: number;
  expiresAt: string;
}

export async function ensureThreatIntelAndCacheSchema(db: LibsqlClient): Promise<void> {
  await db.execute(`
    CREATE TABLE IF NOT EXISTS verdict_cache (
      cache_key TEXT PRIMARY KEY,
      sha256 TEXT NOT NULL,
      lang TEXT NOT NULL DEFAULT 'en',
      payload_json TEXT NOT NULL,
      verdict_json TEXT NOT NULL DEFAULT '',
      risk_score INTEGER NOT NULL DEFAULT 0,
      scan_count INTEGER NOT NULL DEFAULT 1,
      last_seen TEXT NOT NULL DEFAULT '',
      expires_at TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )
  `);

  const cacheTableInfo = await db.execute(`PRAGMA table_info(verdict_cache)`);
  const existingCacheCols = new Set(
    cacheTableInfo.rows.map((row) => String((row as Record<string, unknown>).name || ''))
  );
  const cacheMigrations: Array<[string, string]> = [
    ['verdict_json', `ALTER TABLE verdict_cache ADD COLUMN verdict_json TEXT NOT NULL DEFAULT ''`],
    ['risk_score', `ALTER TABLE verdict_cache ADD COLUMN risk_score INTEGER NOT NULL DEFAULT 0`],
    ['scan_count', `ALTER TABLE verdict_cache ADD COLUMN scan_count INTEGER NOT NULL DEFAULT 1`],
    ['last_seen', `ALTER TABLE verdict_cache ADD COLUMN last_seen TEXT NOT NULL DEFAULT ''`],
    ['expires_at', `ALTER TABLE verdict_cache ADD COLUMN expires_at TEXT NOT NULL DEFAULT ''`],
  ];
  for (const [col, ddl] of cacheMigrations) {
    if (!existingCacheCols.has(col)) {
      await db.execute(ddl);
    }
  }

  await db.execute(
    `CREATE INDEX IF NOT EXISTS idx_verdict_cache_sha ON verdict_cache(sha256)`
  );
  await db.execute(
    `CREATE INDEX IF NOT EXISTS idx_verdict_cache_expires ON verdict_cache(expires_at)`
  );

  await db.execute(`
    CREATE TABLE IF NOT EXISTS threat_intel_indicators (
      indicator_hash TEXT PRIMARY KEY,
      indicator_type TEXT NOT NULL,
      domain_or_url TEXT NOT NULL,
      source_feed TEXT NOT NULL,
      threat_tag TEXT NOT NULL,
      first_seen TEXT NOT NULL,
      hit_count INTEGER NOT NULL DEFAULT 1,
      last_seen TEXT NOT NULL DEFAULT ''
    )
  `);
  await db.execute(
    `CREATE INDEX IF NOT EXISTS idx_threat_intel_domain ON threat_intel_indicators(domain_or_url)`
  );
  await db.execute(
    `CREATE INDEX IF NOT EXISTS idx_threat_intel_feed ON threat_intel_indicators(source_feed)`
  );
  await db.execute(
    `CREATE INDEX IF NOT EXISTS idx_threat_intel_hits ON threat_intel_indicators(hit_count DESC)`
  );
}

export function computeServerEffectiveRiskScore(params: {
  deterministicScore: number;
  aiAssessment?: { verdict?: string; aiRiskScore?: number } | null;
  safeBrowsingFlagged?: boolean;
  virusTotalFlagged?: boolean;
  whoisIsFreshDomain?: boolean;
  hiveFlagged?: boolean;
  realityDefenderFlagged?: boolean;
  liveGlobalFeedMatched?: boolean;
  isCleanAllowlisted?: boolean;
}): number {
  if (params.isCleanAllowlisted) {
    return Math.min(8, Math.max(0, Math.round(params.deterministicScore || 0)));
  }

  let score = Math.max(0, Math.round(params.deterministicScore || 0));
  if (params.aiAssessment) {
    const aiScore =
      typeof params.aiAssessment.aiRiskScore === 'number'
        ? Math.max(0, Math.min(100, Math.round(params.aiAssessment.aiRiskScore)))
        : 0;
    score = Math.max(score, aiScore);
    if (params.aiAssessment.verdict === 'Potentially Fraudulent') {
      score = Math.max(score, 75);
    } else if (params.aiAssessment.verdict === 'Suspicious') {
      score = Math.max(score, 35);
    }
  }
  if (params.safeBrowsingFlagged) score = Math.max(score, 88);
  if (params.virusTotalFlagged) score = Math.max(score, 92);
  if (params.whoisIsFreshDomain) score = Math.max(score, 65);
  if (params.hiveFlagged) score = Math.max(score, 90);
  if (params.realityDefenderFlagged) score = Math.max(score, 90);
  if (params.liveGlobalFeedMatched) score = Math.max(score, 92);
  return Math.min(100, Math.max(0, score));
}

export async function lookupCachedVerdictInDb(
  db: LibsqlClient,
  cacheKey: string,
  nowMs = Date.now()
): Promise<CachedVerdictEntry | null> {
  const res = await db.execute({
    sql: `SELECT payload_json, risk_score, scan_count, expires_at, updated_at
          FROM verdict_cache
          WHERE cache_key = ?
          LIMIT 1`,
    args: [cacheKey],
  });
  const row = res.rows[0] as Record<string, unknown> | undefined;
  if (!row) return null;

  const expiresRaw = String(row.expires_at || '').trim();
  const updatedRaw = String(row.updated_at || '').trim();
  const expiresAtMs = expiresRaw
    ? Date.parse(expiresRaw)
    : updatedRaw
      ? Date.parse(updatedRaw) + VERDICT_CACHE_TTL_MS
      : 0;

  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= nowMs) {
    return null;
  }

  try {
    const parsedPayload = JSON.parse(String(row.payload_json || '{}')) as Record<string, unknown>;
    if (!parsedPayload || typeof parsedPayload !== 'object' || !('aiStatus' in parsedPayload)) {
      return null;
    }
    return {
      payload: parsedPayload,
      riskScore: Math.max(0, Math.min(100, Number(row.risk_score || 0))),
      scanCount: Math.max(1, Number(row.scan_count || 1)),
      expiresAt: expiresRaw || new Date(expiresAtMs).toISOString(),
    };
  } catch {
    return null;
  }
}

export async function incrementCachedVerdictScanCount(
  db: LibsqlClient,
  cacheKey: string,
  nowIso = new Date().toISOString()
): Promise<number> {
  const results = await db.batch(
    [
      {
        sql: `UPDATE verdict_cache
              SET scan_count = COALESCE(scan_count, 1) + 1,
                  last_seen = ?,
                  updated_at = ?
              WHERE cache_key = ?`,
        args: [nowIso, nowIso, cacheKey],
      },
      {
        sql: `SELECT scan_count FROM verdict_cache WHERE cache_key = ? LIMIT 1`,
        args: [cacheKey],
      },
    ],
    'write'
  );
  const selectRow = results[1]?.rows[0] as Record<string, unknown> | undefined;
  return Math.max(1, Number(selectRow?.scan_count ?? 1));
}

export async function storeCachedVerdictInDb(
  db: LibsqlClient,
  params: {
    cacheKey: string;
    sha256: string;
    lang: string;
    payload: Record<string, unknown>;
    verdictSummary: {
      verdict: string;
      scamId: string;
      riskScore: number;
      channel: string;
    };
    nowMs?: number;
  }
): Promise<void> {
  const nowMs = params.nowMs ?? Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const expiresIso = new Date(nowMs + VERDICT_CACHE_TTL_MS).toISOString();

  await db.execute({
    sql: `INSERT INTO verdict_cache (
            cache_key, sha256, lang, payload_json, verdict_json, risk_score, scan_count, last_seen, expires_at, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
          ON CONFLICT(cache_key) DO UPDATE SET
            sha256 = excluded.sha256,
            lang = excluded.lang,
            payload_json = excluded.payload_json,
            verdict_json = excluded.verdict_json,
            risk_score = excluded.risk_score,
            scan_count = 1,
            last_seen = excluded.last_seen,
            expires_at = excluded.expires_at,
            updated_at = excluded.updated_at`,
    args: [
      params.cacheKey,
      params.sha256,
      params.lang,
      JSON.stringify(params.payload),
      JSON.stringify(params.verdictSummary),
      Math.max(0, Math.min(100, Math.round(params.verdictSummary.riskScore))),
      nowIso,
      expiresIso,
      nowIso,
      nowIso,
    ],
  });
}
