import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildWhatsAppShareHref,
  formatUtcSealTimestamp,
  resolveCaseFilePresentation,
  selectTopPlainReasons,
} from './verdictCaseFileModel';

test('resolveCaseFilePresentation maps Safe to "No threat found" in English with #0F6B45 check semantics', () => {
  const res = resolveCaseFilePresentation('Safe', 'LOW', 'Safe', 'en');
  assert.equal(res.statusKey, 'safe');
  assert.equal(res.displayVerdict, 'No threat found');
  assert.equal(res.inkColor, '#0F6B45');
  assert.equal(res.iconKind, 'check');

  const kn = resolveCaseFilePresentation('Safe', 'LOW', 'ಸುರಕ್ಷಿತ', 'kn');
  assert.equal(kn.displayVerdict, 'ಸುರಕ್ಷಿತ');
  assert.equal(kn.inkColor, '#0F6B45');
});

test('resolveCaseFilePresentation assigns distinct colors and icons across Suspicious, Fraudulent, and Critical', () => {
  const suspicious = resolveCaseFilePresentation('Suspicious', 'MODERATE', 'Suspicious', 'en');
  assert.equal(suspicious.statusKey, 'suspicious');
  assert.equal(suspicious.inkColor, '#8A5A00');
  assert.equal(suspicious.iconKind, 'question');

  const fraud = resolveCaseFilePresentation('Potentially Fraudulent', 'HIGH', 'Potentially Fraudulent', 'en');
  assert.equal(fraud.statusKey, 'fraudulent');
  assert.equal(fraud.inkColor, '#A8440A');
  assert.equal(fraud.iconKind, 'warning');

  const critical = resolveCaseFilePresentation('Potentially Fraudulent', 'CRITICAL', 'Potentially Fraudulent', 'en');
  assert.equal(critical.statusKey, 'critical');
  assert.equal(critical.inkColor, '#B3122F');
  assert.equal(critical.iconKind, 'octagon');
});

test('selectTopPlainReasons deduplicates, trims, and caps reasons cleanly', () => {
  const list = selectTopPlainReasons([
    '  Fake urgency cue  ',
    '',
    'Fake urgency cue',
    'Spoofed banking link',
    'Freshly registered domain',
    'Impersonates RBI / CBI',
    'Extra trailing item',
  ]);
  assert.deepEqual(list, [
    'Fake urgency cue',
    'Spoofed banking link',
    'Freshly registered domain',
    'Impersonates RBI / CBI',
  ]);
});

test('formatUtcSealTimestamp and buildWhatsAppShareHref format clean case-file metadata', () => {
  assert.equal(formatUtcSealTimestamp('2026-12-14T23:15:32.123Z'), '2026-12-14 23:15:32 UTC');
  const href = buildWhatsAppShareHref(
    {
      ledgerId: 'VRX-2026-ABC123',
      riskScore: 95,
      verifyUrl: 'https://veridex.example/verify/VRX-2026-ABC123',
      analysis: { scamLabel: 'Voice-Clone & "Digital Arrest" Impersonation Call' } as never,
    },
    'Potentially Fraudulent',
    'Digital arrest impersonation detected.'
  );
  assert.match(href, /^https:\/\/wa\.me\/\?text=/);
  assert.match(decodeURIComponent(href), /VRX-2026-ABC123/);
  assert.match(decodeURIComponent(href), /Risk 95\/100/);
});
