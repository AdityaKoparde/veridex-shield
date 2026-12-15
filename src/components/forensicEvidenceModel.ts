import {
  buildRegistrarAbuseEmail,
  type ForensicPdfPayload,
} from '../utils/forensics';
import { isAllowlistedHost, type ParsedUrlIndicator } from '../utils/scamEngine';
import type { AnalyzedScanEntry } from './AnalyzerWorkbench';

export type OfficialDomainValidationState = 'verified_official' | 'spoofed_official' | 'unverified';

export interface DomainIntelContext {
  hasDomainSection: boolean;
  primaryUrlIndicator: ParsedUrlIndicator | null;
  registrableDomain: string;
  targetUrl: string;
  officialValidationState: OfficialDomainValidationState;
  officialValidationLabel: string;
  hasPunycodeOrTyposquat: boolean;
  registrarAbuseDraft: {
    toEmail: string;
    subject: string;
    body: string;
    mailtoHref: string;
  } | null;
}

export function hasBinaryUpiMediaEvidence(
  entry: Pick<AnalyzedScanEntry, 'upiParsed' | 'apkInspection' | 'mediaMetadata'>
): boolean {
  return Boolean(
    entry.upiParsed ||
      entry.apkInspection?.isValidZip ||
      entry.mediaMetadata
  );
}

function isOfficialIndianDomain(domain: string): boolean {
  const lower = domain.toLowerCase();
  return (
    lower === 'gov.in' ||
    lower.endsWith('.gov.in') ||
    lower === 'nic.in' ||
    lower.endsWith('.nic.in') ||
    lower === 'bank.sbi' ||
    lower.endsWith('.sbi') ||
    isAllowlistedHost(lower)
  );
}

export function extractDomainIntelContext(
  entry: Pick<AnalyzedScanEntry, 'analysis' | 'diagnostics' | 'upiParsed'>
): DomainIntelContext {
  const indicators = entry.analysis.urlIndicators;
  const primary = indicators[0] ?? null;
  const registrableDomain =
    entry.diagnostics?.whoisDomain ||
    primary?.registrableDomain ||
    primary?.domain ||
    '';
  const targetUrl =
    primary?.url || (registrableDomain ? `https://${registrableDomain}` : '');

  const hasSpoof = indicators.some(
    (ind) =>
      ind.isCriticalSpoof ||
      ind.isHyphenatedOfficialTldSpoof ||
      ind.isEmbeddedOfficialSubdomainSpoof ||
      ind.hasCredentialSpoofing ||
      Boolean(ind.brandImpersonation)
  );

  const hasOfficial = indicators.some(
    (ind) =>
      !ind.isCriticalSpoof &&
      !ind.hasPunycodeOrHomoglyph &&
      isOfficialIndianDomain(ind.domain)
  );

  let officialValidationState: OfficialDomainValidationState = 'unverified';
  let officialValidationLabel = 'Unverified / Third-Party Domain';

  if (hasSpoof) {
    officialValidationState = 'spoofed_official';
    officialValidationLabel = 'Flagged Lookalike / Spoofed Brand Pattern';
  } else if (hasOfficial) {
    officialValidationState = 'verified_official';
    officialValidationLabel = 'Verified Official / .gov.in / .nic.in / .sbi Allowlist';
  }

  const hasPunycodeOrTyposquat = indicators.some(
    (ind) =>
      ind.hasPunycodeOrHomoglyph ||
      Boolean(ind.brandSimilarityMatch) ||
      Boolean(ind.brandImpersonation) ||
      ind.isCriticalSpoof
  );

  const hasWhoisDetails = Boolean(
    entry.diagnostics?.whoisDomain ||
      typeof entry.diagnostics?.whoisDomainAgeDays === 'number' ||
      entry.diagnostics?.whoisRegistrarName ||
      entry.diagnostics?.whoisAbuseEmail
  );

  const hasDomainSection =
    indicators.length > 0 || Boolean(entry.upiParsed) || hasWhoisDetails;

  const registrarAbuseDraft =
    registrableDomain && officialValidationState !== 'verified_official'
      ? buildRegistrarAbuseEmail(targetUrl || `https://${registrableDomain}`, registrableDomain, {
          registrarName: entry.diagnostics?.whoisRegistrarName,
          abuseEmail: entry.diagnostics?.whoisAbuseEmail,
          domainAgeDays: entry.diagnostics?.whoisDomainAgeDays,
        })
      : null;

  return {
    hasDomainSection,
    primaryUrlIndicator: primary,
    registrableDomain,
    targetUrl,
    officialValidationState,
    officialValidationLabel,
    hasPunycodeOrTyposquat,
    registrarAbuseDraft,
  };
}

export function buildCaseFilePdfPayload(
  entry: AnalyzedScanEntry,
  localizedSummary?: string,
  fallbackFileName?: string
): ForensicPdfPayload {
  return {
    reportId: entry.id,
    ledgerId: entry.ledgerId,
    timestampIso: entry.createdAt,
    istTimestamp: entry.istTimestamp,
    inputPreview: entry.inputPreview,
    sha256: entry.sha256,
    rawFileSha256: entry.rawFileSha256,
    fileName: entry.fileName || fallbackFileName || undefined,
    fileSizeBytes: entry.fileSizeBytes,
    analysis: entry.analysis,
    aiSummary: localizedSummary || entry.aiSummary,
    subsystems: entry.subsystems,
    diagnostics: entry.diagnostics
      ? {
          whoisDomain: entry.diagnostics.whoisDomain,
          whoisDomainAgeDays: entry.diagnostics.whoisDomainAgeDays,
          whoisCreatedDate: entry.diagnostics.whoisCreatedDate,
          whoisRegistrarName: entry.diagnostics.whoisRegistrarName,
          whoisAbuseEmail: entry.diagnostics.whoisAbuseEmail,
          safeBrowsingStatus: entry.diagnostics.safeBrowsingStatus,
          virusTotalStatus: entry.diagnostics.virusTotalStatus,
        }
      : undefined,
    apkInspection: entry.apkInspection,
    upiParsed: entry.upiParsed,
    mediaMetadata: entry.mediaMetadata,
    signatureB64u: entry.signatureB64u,
    keyFingerprint: entry.keyFingerprint,
    verifyUrl: entry.verifyUrl,
    qrDataUrl: entry.qrDataUrl,
  };
}
