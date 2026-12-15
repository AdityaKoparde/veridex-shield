import test from 'node:test';
import assert from 'node:assert/strict';
import { getSampleAuditCase } from '../data/sampleAuditData';
import type { AnalyzedScanEntry } from './AnalyzerWorkbench';
import {
  buildCaseFilePdfPayload,
  extractDomainIntelContext,
  hasBinaryUpiMediaEvidence,
} from './forensicEvidenceModel';

test('hasBinaryUpiMediaEvidence gates Binary, UPI & Media section strictly to contextual presence', () => {
  assert.equal(hasBinaryUpiMediaEvidence({ apkInspection: null, upiParsed: null, mediaMetadata: null }), false);
  assert.equal(
    hasBinaryUpiMediaEvidence({
      apkInspection: {
        isValidZip: false,
        hasAndroidManifest: false,
        hasClassesDex: false,
        dangerousPermissions: [],
        allPermissions: [],
        riskBoost: 0,
        summary: '',
      },
      upiParsed: null,
      mediaMetadata: null,
    }),
    false
  );
  assert.equal(
    hasBinaryUpiMediaEvidence({
      apkInspection: {
        isValidZip: true,
        hasAndroidManifest: true,
        hasClassesDex: true,
        dangerousPermissions: ['android.permission.READ_SMS'],
        allPermissions: ['android.permission.READ_SMS'],
        riskBoost: 30,
        summary: 'Flagged READ_SMS',
      },
      upiParsed: null,
      mediaMetadata: null,
    }),
    true
  );
  assert.equal(
    hasBinaryUpiMediaEvidence({
      apkInspection: null,
      upiParsed: {
        rawUri: 'upi://pay?pa=scam@okaxis',
        actionType: 'pay',
        payeeVpa: 'scam@okaxis',
        payeeName: 'Verify KYC',
        amountInr: '1999',
        currency: 'INR',
        merchantCode: null,
        transactionNote: null,
        transactionRef: null,
        mode: null,
        suspiciousFlags: [],
        riskBoost: 25,
      },
      mediaMetadata: null,
    }),
    true
  );
});

test('extractDomainIntelContext validates .gov.in official domains without generating abuse notice', () => {
  const ctx = extractDomainIntelContext({
    upiParsed: null,
    diagnostics: {
      scamRadarCacheHit: false,
      scamRadarMatches: [],
      safeBrowsingStatus: 'Verified clean',
      virusTotalStatus: 'Clean',
      whoisStatus: 'Official domain',
      whoisDomain: 'cybercrime.gov.in',
      whoisDomainAgeDays: 2400,
      whoisRegistrarName: 'National Informatics Centre',
      whoisAbuseEmail: 'abuse@nic.in',
      hiveAiStatus: 'N/A',
      realityDefenderStatus: 'N/A',
    },
    analysis: {
      urlIndicators: [
        {
          url: 'https://cybercrime.gov.in/',
          domain: 'cybercrime.gov.in',
          registrableDomain: 'cybercrime.gov.in',
          subdomain: '',
          publicSuffix: 'gov.in',
          tld: 'in',
          isShortener: false,
          suspiciousTld: false,
          isIpHost: false,
          hasPunycodeOrHomoglyph: false,
          hasCredentialSpoofing: false,
          hasOpenRedirect: false,
          isHyphenatedOfficialTldSpoof: false,
          isEmbeddedOfficialSubdomainSpoof: false,
          isCriticalSpoof: false,
          flags: ['Official Indian Government / Banking Allowlist'],
        },
      ],
    } as never,
  });

  assert.equal(ctx.hasDomainSection, true);
  assert.equal(ctx.officialValidationState, 'verified_official');
  assert.equal(ctx.registrarAbuseDraft, null);
});

test('extractDomainIntelContext prepares WHOIS-enriched Registrar Abuse Email draft for spoofed domains', () => {
  const sample = getSampleAuditCase();
  const ctx = extractDomainIntelContext({
    upiParsed: null,
    diagnostics: {
      scamRadarCacheHit: false,
      scamRadarMatches: [],
      safeBrowsingStatus: 'Flagged',
      virusTotalStatus: 'Flagged APK',
      whoisStatus: 'Fresh domain',
      whoisDomain: 'sbi-kyc-verify-now.xyz',
      whoisDomainAgeDays: 4,
      whoisRegistrarName: 'NameCheap, Inc.',
      whoisAbuseEmail: 'abuse@namecheap.com',
      hiveAiStatus: 'N/A',
      realityDefenderStatus: 'N/A',
    },
    analysis: sample.analysis,
  });

  assert.equal(ctx.hasDomainSection, true);
  assert.equal(ctx.officialValidationState, 'spoofed_official');
  assert.ok(ctx.registrarAbuseDraft);
  assert.equal(ctx.registrarAbuseDraft?.toEmail, 'abuse@namecheap.com');
  assert.match(ctx.registrarAbuseDraft?.subject || '', /sbi-kyc-verify-now\.xyz/);
  assert.match(ctx.registrarAbuseDraft?.body || '', /4 day\(s\) old/);
  assert.match(ctx.registrarAbuseDraft?.mailtoHref || '', /^mailto:abuse%40namecheap\.com/);
});

test('buildCaseFilePdfPayload maintains 1:1 field parity between Case File UI telemetry and PDF generator payload', () => {
  const sample = getSampleAuditCase();
  const entry: AnalyzedScanEntry = {
    id: sample.reportId,
    ledgerId: sample.ledgerId,
    channel: 'Media / APK',
    inputPreview: sample.sampleInputText,
    verdict: sample.analysis.verdict,
    riskScore: sample.analysis.breakdown.totalScore,
    scamCategory: sample.analysis.scamId,
    sha256: sample.sha256,
    rawFileSha256: 'abc123rawfilehash',
    reasons: sample.analysis.reasonsDetected,
    feedbackStatus: 'unreviewed',
    groundTruth: '',
    adminNote: '',
    devicePlatform: 'web',
    createdAt: sample.timestampIso,
    istTimestamp: sample.istTimestamp,
    fileName: sample.fileName,
    fileSizeBytes: 512000,
    analysis: sample.analysis,
    aiStatusNote: 'Confirmed',
    safeBrowsingStatus: 'Flagged',
    subsystems: sample.subsystems,
    diagnostics: {
      scamRadarCacheHit: false,
      scamRadarMatches: [],
      safeBrowsingStatus: 'Flagged',
      virusTotalStatus: 'Flagged APK',
      whoisStatus: 'Fresh host',
      whoisDomain: 'sbi-kyc-verify-now.xyz',
      whoisDomainAgeDays: 4,
      whoisCreatedDate: '2026-04-08T00:00:00Z',
      whoisRegistrarName: 'NameCheap, Inc.',
      whoisAbuseEmail: 'abuse@namecheap.com',
      hiveAiStatus: 'N/A',
      realityDefenderStatus: 'N/A',
    },
    signatureB64u: 'ed25519SigBase64Url',
    keyFingerprint: 'VRX-2026-KEY',
    verifyUrl: 'https://veridex.example/verify/VRX-2026-9F84C2',
    qrDataUrl: 'data:image/png;base64,AAA',
  };

  const payload = buildCaseFilePdfPayload(entry, sample.plainLanguageSummary);
  assert.equal(payload.ledgerId, entry.ledgerId);
  assert.equal(payload.sha256, entry.sha256);
  assert.equal(payload.rawFileSha256, entry.rawFileSha256);
  assert.equal(payload.signatureB64u, entry.signatureB64u);
  assert.equal(payload.keyFingerprint, entry.keyFingerprint);
  assert.equal(payload.verifyUrl, entry.verifyUrl);
  assert.equal(payload.qrDataUrl, entry.qrDataUrl);
  assert.equal(payload.diagnostics?.whoisRegistrarName, 'NameCheap, Inc.');
  assert.equal(payload.diagnostics?.whoisAbuseEmail, 'abuse@namecheap.com');
  assert.equal(payload.subsystems?.length, entry.subsystems.length);
});
