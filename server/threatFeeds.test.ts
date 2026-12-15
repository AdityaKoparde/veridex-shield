import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createClient } from '@libsql/client';
import {
  canonicalizeThreatUrl,
  extractAnonymizedThreatArtifacts,
  getThreatPulseSnapshot,
  hashThreatIndicator,
  maskIndicatorForPulse,
  matchThreatFeedIndicators,
  parseFeedLines,
  recordAnonymizedThreatArtifacts,
} from './threatFeeds';
import {
  VERDICT_CACHE_TTL_MS,
  computeServerEffectiveRiskScore,
  ensureThreatIntelAndCacheSchema,
  incrementCachedVerdictScanCount,
  lookupCachedVerdictInDb,
  storeCachedVerdictInDb,
} from './verdictCache';

test('parseFeedLines deduplicates indicators and strictly protects allowlisted official domains & multi-tenant hosts', () => {
  const openPhishSample = [
    '# OpenPhish sample',
    'https://evil-kyc-sbi.xyz/login?utm_source=sms&phone=9876543210',
    'https://evil-kyc-sbi.xyz/login?fbclid=12345',
    'https://onlinesbi.sbi/personal',
    'https://uidai.gov.in/en/my-aadhaar',
    'https://sites.google.com/view/fake-kyc-page',
    'https://hdfcbank.com/home',
  ].join('\n');

  const parsed = parseFeedLines(openPhishSample, 'OpenPhish', 'phishing', 100);
  const urls = parsed.map((p) => p.domainOrUrl);

  // Deduplicated tracking params & stripped phone number query param
  assert.equal(urls.filter((u) => u.includes('evil-kyc-sbi.xyz')).length, 1);
  assert.ok(!urls.some((u) => u.includes('9876543210')));
  assert.ok(!urls.some((u) => u.includes('onlinesbi.sbi')));
  assert.ok(!urls.some((u) => u.includes('uidai.gov.in')));
  assert.ok(!urls.some((u) => u.includes('hdfcbank.com')));
  // Multi-tenant URL kept as specific URL (not domain-wide block)
  assert.ok(urls.includes('https://sites.google.com/view/fake-kyc-page'));

  const domainFeedSample = [
    'bad-kyc-portal.top',
    'sites.google.com',
    'github.io',
    'sbi.co.in',
    'verdixshield.in',
  ].join('\n');
  const parsedDomains = parseFeedLines(domainFeedSample, 'PhishingDatabase', 'phishing_domain', 100);
  assert.deepEqual(
    parsedDomains.map((d) => d.domainOrUrl),
    ['bad-kyc-portal.top']
  );
});

test('extractAnonymizedThreatArtifacts only triggers at riskScore >= 65 and strips all PII', () => {
  const benignArtifacts = extractAnonymizedThreatArtifacts({
    riskScore: 40,
    scamId: 'upi_phishing_bank_fraud',
    text: 'Pay via https://evil-pay.top to fraudster@okaxis',
    urls: ['https://evil-pay.top'],
  });
  assert.equal(benignArtifacts.length, 0);

  const highRiskText =
    'Dear Ramesh +91 9876543210 Aadhaar 1234 5678 9012 PAN ABCDE1234F email victim@gmail.com, install com.instant.loanapk or pay scammer.alert@okaxis via https://fake-loan-kyc.xyz/apply?mobile=9876543210';

  const artifacts = extractAnonymizedThreatArtifacts({
    riskScore: 88,
    scamId: 'fake_loan_apk',
    text: highRiskText,
    urls: ['https://fake-loan-kyc.xyz/apply?mobile=9876543210'],
    fileName: 'instant-cash.apk',
    fileSha256: 'a'.repeat(64),
    apkPackageName: 'com.instant.loanapk',
  });

  const values = artifacts.map((a) => `${a.indicatorType}:${a.domainOrUrl}`);
  assert.ok(values.some((v) => v === 'url:https://fake-loan-kyc.xyz/apply'));
  assert.ok(values.some((v) => v === 'domain:fake-loan-kyc.xyz'));
  assert.ok(values.some((v) => v === 'upi_vpa:scammer.alert@okaxis'));
  assert.ok(values.some((v) => v === 'apk_package:com.instant.loanapk'));
  assert.ok(values.some((v) => v === `file_sha256:${'a'.repeat(64)}`));

  // Strictly NO PII leaked
  const serialized = JSON.stringify(artifacts);
  assert.ok(!serialized.includes('9876543210'));
  assert.ok(!serialized.includes('1234 5678 9012'));
  assert.ok(!serialized.includes('ABCDE1234F'));
  assert.ok(!serialized.includes('victim@gmail.com'));
  assert.ok(!serialized.includes('Ramesh'));
});

test('maskIndicatorForPulse masks UPI VPAs and binary hashes cleanly', () => {
  assert.equal(maskIndicatorForPulse('upi_vpa', 'fraudster@okaxis'), 'fr***@okaxis');
  assert.equal(maskIndicatorForPulse('file_sha256', '0123456789abcdef'.repeat(4)), 'sha256:0123456789ab…abcdef');
});

test('libSQL verdict_cache enforces 12-hour TTL, increments scan_count, and matches threat_intel_indicators', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veridex-cache-test-'));
  const dbPath = path.join(tmpDir, 'test.db');
  const db = createClient({ url: `file:${dbPath}` });

  try {
    await ensureThreatIntelAndCacheSchema(db);
    await db.execute(`
      CREATE TABLE IF NOT EXISTS scam_dna_stats (
        scam_id TEXT PRIMARY KEY,
        hit_count INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL
      )
    `);

    const t0 = Date.UTC(2026, 5, 1, 10, 0, 0);
    const cacheKey = `${'b'.repeat(64)}:en`;
    const samplePayload = {
      aiStatus: 'active',
      aiStatusNote: 'Verified by Neural Semantic Triage',
      aiAssessment: {
        verdict: 'Potentially Fraudulent',
        scamId: 'upi_phishing_bank_fraud',
        aiRiskScore: 86,
      },
    };

    await storeCachedVerdictInDb(db, {
      cacheKey,
      sha256: 'b'.repeat(64),
      lang: 'en',
      payload: samplePayload,
      verdictSummary: {
        verdict: 'Potentially Fraudulent',
        scamId: 'upi_phishing_bank_fraud',
        riskScore: 86,
        channel: 'SMS',
      },
      nowMs: t0,
    });

    // Hit 1 within 12h TTL
    const hit1 = await lookupCachedVerdictInDb(db, cacheKey, t0 + 60_000);
    assert.ok(hit1);
    assert.equal(hit1.scanCount, 1);
    assert.equal(hit1.riskScore, 86);

    const nextCount = await incrementCachedVerdictScanCount(db, cacheKey, new Date(t0 + 60_000).toISOString());
    assert.equal(nextCount, 2);

    const hit2 = await lookupCachedVerdictInDb(db, cacheKey, t0 + 120_000);
    assert.ok(hit2);
    assert.equal(hit2.scanCount, 2);

    // Expired after 12 hours + 1 second
    const expiredHit = await lookupCachedVerdictInDb(db, cacheKey, t0 + VERDICT_CACHE_TTL_MS + 1000);
    assert.equal(expiredHit, null);

    // Record anonymized threat artifacts & verify Hard Veto + Threat Pulse snapshot
    const recorded = await recordAnonymizedThreatArtifacts(async () => db, {
      riskScore: 91,
      scamId: 'upi_phishing_bank_fraud',
      text: 'Update KYC immediately at https://evil-sbi-verify.top/kyc',
      urls: ['https://evil-sbi-verify.top/kyc'],
    });
    assert.ok(recorded >= 2);

    // Seed a live OpenPhish indicator directly into DB and confirm live match + Hard Veto score
    const liveUrl = canonicalizeThreatUrl('https://openphish-trap.xyz/login')!;
    const liveHash = hashThreatIndicator('url', liveUrl.canonicalUrl);
    await db.execute({
      sql: `INSERT INTO threat_intel_indicators (
              indicator_hash, indicator_type, domain_or_url, source_feed, threat_tag, first_seen, hit_count, last_seen
            ) VALUES (?, 'url', ?, 'OpenPhish', 'phishing', ?, 1, ?)`,
      args: [liveHash, liveUrl.canonicalUrl, new Date(t0).toISOString(), new Date(t0).toISOString()],
    });

    const matches = await matchThreatFeedIndicators(async () => db, {
      urls: ['https://openphish-trap.xyz/login'],
      text: 'Check https://openphish-trap.xyz/login',
    });
    assert.ok(matches.some((m) => m.sourceFeed === 'OpenPhish' && m.isLiveGlobalFeed));

    const vetoScore = computeServerEffectiveRiskScore({
      deterministicScore: 10,
      liveGlobalFeedMatched: true,
      isCleanAllowlisted: false,
    });
    assert.ok(vetoScore >= 92);

    const safeAllowlistScore = computeServerEffectiveRiskScore({
      deterministicScore: 5,
      liveGlobalFeedMatched: false,
      isCleanAllowlisted: true,
    });
    assert.ok(safeAllowlistScore <= 8);

    const pulse = await getThreatPulseSnapshot(async () => db);
    assert.ok(pulse.totalActiveIndicators >= 3);
    assert.ok(pulse.liveFeedIndicators >= 1);
    assert.ok(pulse.communityIndicators >= 2);
  } finally {
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
