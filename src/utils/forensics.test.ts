import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildSubsystemConfidenceMatrix,
  formatCaseLedgerId,
  formatIstTimestamp,
  sanitizeSubsystemText,
} from './forensics';
import { getSampleAuditCase } from '../data/sampleAuditData';
import { analyzeThreatDeterministic } from './scamEngine';
import { TRANSLATIONS } from '../i18n/translations';
import { LANGUAGE_LABELS, type SupportedLanguage } from '../data/veridexData';
import { getGovernanceTopicContent, type GovernanceTopicId } from '../data/governanceContent';

const SUPPORTED_LANGS = Object.keys(LANGUAGE_LABELS) as SupportedLanguage[];

const FORBIDDEN_VENDORS_RE =
  /\b(Hive\s*AI|Reality Defender|Google Safe Browsing|VirusTotal|WHOISXML|IP2WHOIS|Google Gemini|Gemini)\b/i;

describe('Forensic Dossier & Subsystem Abstraction Utilities', () => {
  it('formats Case Ledger ID strictly as VRX-YYYY-XXXXXX from SHA-256', () => {
    const ledgerId = formatCaseLedgerId(
      'scan_abc',
      '9f84c2e17b09d4a6532c81f0e6b44a9c3d1e720f4b8c1d6a90e23f7b14c8e502',
      '2026-04-12T08:42:18.000Z'
    );
    assert.equal(ledgerId, 'VRX-2026-9F84C2');
  });

  it('formats valid IST timestamp containing IST marker', () => {
    const ist = formatIstTimestamp('2026-04-12T08:42:18.000Z');
    assert.match(ist, /IST$/);
    assert.match(ist, /2026/);
  });

  it('abstracts any accidental third-party vendor strings into Veridex subsystem names', () => {
    const dirty =
      'Hive AI and Reality Defender plus VirusTotal, Google Safe Browsing, WHOISXML, IP2WHOIS and Gemini checked this.';
    const cleaned = sanitizeSubsystemText(dirty);
    assert.equal(FORBIDDEN_VENDORS_RE.test(cleaned), false);
    assert.match(cleaned, /Visual Artifact Core/);
    assert.match(cleaned, /Acoustic Frequency Guard/);
    assert.match(cleaned, /Web & Sandbox Telemetry/);
    assert.match(cleaned, /Domain Intelligence Radar/);
    assert.match(cleaned, /DNS & Registrar Fallback Core/);
    assert.match(cleaned, /Neural Semantic Triage/);
  });

  it('builds the 4 proprietary Veridex subsystems confidence matrix cleanly', () => {
    const analysis = analyzeThreatDeterministic(
      'URGENT: Dear SBI customer update KYC at http://sbi-kyc.xyz or account blocked tonight.',
      'SMS'
    );
    const matrix = buildSubsystemConfidenceMatrix({ analysis });
    assert.equal(matrix.length, 4);
    assert.deepEqual(
      matrix.map((m) => m.name),
      [
        'Visual Artifact Core',
        'Acoustic Frequency Guard',
        'Neural Semantic Triage',
        'Web & Sandbox Telemetry',
      ]
    );
    for (const item of matrix) {
      assert.ok(item.confidence >= 0 && item.confidence <= 100);
      assert.equal(FORBIDDEN_VENDORS_RE.test(item.summary), false);
    }
  });

  it('provides a complete clean interactive sample audit case with zero vendor names', () => {
    const sample = getSampleAuditCase();
    assert.equal(sample.ledgerId, 'VRX-2026-9F84C2');
    assert.equal(sample.analysis.verdict, 'Potentially Fraudulent');
    assert.equal(sample.subsystems.length, 4);
    const serialized = JSON.stringify(sample);
    assert.equal(FORBIDDEN_VENDORS_RE.test(serialized), false);
  });

  it('keeps all 7 languages populated for enterprise dossier, stepper, and footer keys', () => {
    const keys = [
      'header.systemStateOnline',
      'scanner.stage1Title',
      'scanner.stage4Title',
      'scanner.warnWhatsapp',
      'dossier.heading',
      'dossier.matrixTitle',
      'sample.badge',
      'protects.heading',
      'footer.brandBanner',
      'footer.linkTerms',
    ] as const;

    for (const lang of SUPPORTED_LANGS) {
      for (const k of keys) {
        const val = TRANSLATIONS[lang]?.[k];
        assert.ok(val && val.trim().length > 0, `Missing translation key ${k} for ${lang}`);
      }
    }
  });

  it('provides non-empty localized governance modal content without third-party API names', () => {
    const topics: GovernanceTopicId[] = [
      'methodology',
      'limitations',
      'zeroRetention',
      'about',
      'fieldGuide',
      'helpline1930',
      'terms',
    ];
    for (const lang of SUPPORTED_LANGS) {
      for (const topic of topics) {
        const content = getGovernanceTopicContent(topic, lang);
        assert.ok(content.title.trim().length > 0);
        assert.ok(content.sections.length > 0);
        assert.equal(FORBIDDEN_VENDORS_RE.test(JSON.stringify(content)), false);
      }
    }
  });
});
