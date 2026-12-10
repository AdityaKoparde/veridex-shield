import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  buildCanonicalAttestationPayload,
  extractVerifyLedgerFromPath,
  generateQrDataUrl,
  isValidLedgerId,
  isVerifyRoutePath,
} from './verdictVerification';
import { parseUrlIndicator } from './scamEngine';
import { EN_TRANSLATIONS, TRANSLATIONS, type TranslationKey } from '../i18n/translations';
import { LANGUAGE_LABELS, type SupportedLanguage } from '../data/veridexData';

test('Ledger ID validator accepts VRX-YYYY-XXXXXX and rejects malformed IDs', () => {
  assert.equal(isValidLedgerId('VRX-2026-A9K4T2'), true);
  assert.equal(isValidLedgerId('vrx-2026-abc123'), true);
  assert.equal(isValidLedgerId('VRX-2026-INVALID!!'), false);
  assert.equal(isValidLedgerId('../etc/passwd'), false);
  assert.equal(extractVerifyLedgerFromPath('/verify/VRX-2026-99AB12'), 'VRX-2026-99AB12');
  assert.equal(extractVerifyLedgerFromPath('/verify/bad-id'), null);
  assert.equal(isVerifyRoutePath('/verify/VRX-2026-99AB12'), true);
  assert.equal(isVerifyRoutePath('/privacy'), false);
});

test('Ed25519 signature verifies intact canonical payload and rejects any tampering', () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const payload = buildCanonicalAttestationPayload({
    ledgerId: 'vrx-2026-1a2b3c',
    sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    verdict: 'Potentially Fraudulent',
    riskScore: 88,
    scamCategory: 'upi_phishing_bank_fraud',
    scamLabel: 'Banking & UPI Phishing',
    channel: 'SMS',
    issuedAtIso: '2026-12-09T12:00:00.000Z',
  });

  const sig = crypto.sign(null, Buffer.from(payload, 'utf8'), privateKey);
  assert.equal(crypto.verify(null, Buffer.from(payload, 'utf8'), publicKey, sig), true);

  // Tampering riskScore from 88 -> 5 must invalidate Ed25519 signature
  const tampered = payload.replace('"riskScore":88', '"riskScore":5');
  assert.equal(crypto.verify(null, Buffer.from(tampered, 'utf8'), publicKey, sig), false);
});

test('QR generator emits local PNG data URL without network dependencies', async () => {
  const dataUrl = await generateQrDataUrl('https://verdixshield.in/verify/VRX-2026-A9K4T2');
  assert.ok(dataUrl.startsWith('data:image/png;base64,'));
  assert.ok(dataUrl.length > 200);
});

test('Link X-Ray structured parser extracts credential userInfo hints and open-redirect targets', () => {
  const credSpoof = parseUrlIndicator('https://sbi.co.in@evil-phish.example/login');
  assert.equal(credSpoof.indicator.hasCredentialSpoofing, true);
  assert.equal(credSpoof.indicator.credentialUserHint, 'sbi.co.in');
  assert.equal(credSpoof.indicator.domain, 'evil-phish.example');

  const openRedir = parseUrlIndicator('https://sbi.co.in/auth?redirect=https://steal-otp.top/verify');
  assert.equal(openRedir.indicator.hasOpenRedirect, true);
  assert.equal(openRedir.indicator.redirectTargetHost, 'steal-otp.top');
});

test('All 7 Indian languages provide complete Link X-Ray, Scam Rewind, Speak Mode, Scam DNA, and Verifier keys', () => {
  const requiredNewKeys: TranslationKey[] = [
    'xray.title',
    'xray.youSee',
    'xray.youGoTo',
    'rewind.title',
    'rewind.play',
    'speak.tapToListen',
    'speak.stopSpeaking',
    'dna.label',
    'dna.matchesCampaign',
    'verify.badge',
    'verify.openVerifier',
    'verify.pageTitle',
    'verify.validTitle',
    'scanner.downloadWarningCard',
  ];

  const langs = Object.keys(LANGUAGE_LABELS) as SupportedLanguage[];
  for (const lang of langs) {
    const pack = TRANSLATIONS[lang];
    for (const k of requiredNewKeys) {
      const val = pack[k] || EN_TRANSLATIONS[k];
      assert.ok(typeof val === 'string' && val.trim().length > 0, `Missing ${k} for ${lang}`);
      if (lang !== 'en') {
        assert.ok(pack[k], `Expected explicit localized string for ${lang}.${k}`);
      }
    }
  }
});
