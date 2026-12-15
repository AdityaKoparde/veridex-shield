import type { SupportedLanguage } from '../data/veridexData';
import type { ThreatVerdict } from '../utils/scamEngine';
import type { AnalyzedScanEntry } from './AnalyzerWorkbench';

export type CaseFileStatusKey = 'safe' | 'suspicious' | 'fraudulent' | 'critical';
export type CaseFileIconKind = 'check' | 'question' | 'warning' | 'octagon';

export interface CaseFilePresentation {
  statusKey: CaseFileStatusKey;
  displayVerdict: string;
  inkColor: string;
  softBg: string;
  borderTint: string;
  iconKind: CaseFileIconKind;
  headlineNote: string;
}

export function resolveCaseFilePresentation(
  verdict: ThreatVerdict,
  urgencyLevel: 'LOW' | 'MODERATE' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | undefined,
  localizedVerdictLabel: string,
  language: SupportedLanguage
): CaseFilePresentation {
  if (verdict === 'Safe') {
    return {
      statusKey: 'safe',
      displayVerdict: language === 'en' ? 'No threat found' : localizedVerdictLabel,
      inkColor: '#0F6B45',
      softBg: 'rgba(15, 107, 69, 0.08)',
      borderTint: 'rgba(15, 107, 69, 0.28)',
      iconKind: 'check',
      headlineNote: 'Verified clean against active scam patterns and allowlists.',
    };
  }

  if (verdict === 'Suspicious') {
    return {
      statusKey: 'suspicious',
      displayVerdict: localizedVerdictLabel,
      inkColor: '#8A5A00',
      softBg: 'rgba(138, 90, 0, 0.08)',
      borderTint: 'rgba(138, 90, 0, 0.28)',
      iconKind: 'question',
      headlineNote: 'Pause and verify independently before tapping or replying.',
    };
  }

  if (urgencyLevel === 'CRITICAL') {
    return {
      statusKey: 'critical',
      displayVerdict: localizedVerdictLabel,
      inkColor: '#B3122F',
      softBg: 'rgba(179, 18, 47, 0.08)',
      borderTint: 'rgba(179, 18, 47, 0.28)',
      iconKind: 'octagon',
      headlineNote: 'Critical threat indicators — do not share OTPs, money, or remote access.',
    };
  }

  return {
    statusKey: 'fraudulent',
    displayVerdict: localizedVerdictLabel,
    inkColor: '#A8440A',
    softBg: 'rgba(168, 68, 10, 0.08)',
    borderTint: 'rgba(168, 68, 10, 0.28)',
    iconKind: 'warning',
    headlineNote: 'High-confidence fraud signals detected.',
  };
}

export function selectTopPlainReasons(reasons: string[], maxCount = 4): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of reasons) {
    const cleaned = raw.trim();
    if (!cleaned || seen.has(cleaned)) continue;
    seen.add(cleaned);
    out.push(cleaned);
    if (out.length >= maxCount) break;
  }
  return out;
}

export function formatUtcSealTimestamp(isoTimestamp: string): string {
  if (!isoTimestamp) return '';
  return `${isoTimestamp.slice(0, 19).replace('T', ' ')} UTC`;
}

export function buildWhatsAppShareHref(
  entry: Pick<AnalyzedScanEntry, 'ledgerId' | 'riskScore' | 'verifyUrl' | 'analysis'>,
  displayVerdict: string,
  localizedSummary: string
): string {
  const lines = [
    `VERIDEX SHIELD CASE FILE (${entry.ledgerId}): "${displayVerdict}" — ${entry.analysis.scamLabel} (Risk ${entry.riskScore}/100).`,
    '',
    localizedSummary,
    '',
    'Do NOT click the link, share any OTP, or send money.',
  ];
  if (entry.verifyUrl) {
    lines.push(`Verify report: ${entry.verifyUrl}`);
  }
  return `https://wa.me/?text=${encodeURIComponent(lines.join('\n'))}`;
}
