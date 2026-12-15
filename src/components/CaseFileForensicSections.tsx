import React, { useMemo, useState } from 'react';
import {
  Binary,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Dna,
  ExternalLink,
  FileCode2,
  Globe,
  KeyRound,
  Mail,
  Printer,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { SupportedLanguage } from '../data/veridexData';
import type { DeterministicAnalysisResult } from '../utils/scamEngine';
import { sanitizeSubsystemText } from '../utils/forensics';
import { sanitizeSafeHref } from '../utils/urlSanitizer';
import { useLanguage } from '../contexts/LanguageContext';
import type { AnalyzedScanEntry } from './AnalyzerWorkbench';
import { LinkXRayCard } from './LinkXRayCard';
import { ScamRewindPlayer } from './ScamRewindPlayer';
import {
  extractDomainIntelContext,
  hasBinaryUpiMediaEvidence,
} from './forensicEvidenceModel';
import { formatUtcSealTimestamp } from './verdictCaseFileModel';

interface CaseFileForensicSectionsProps {
  entry: AnalyzedScanEntry;
  language: SupportedLanguage;
  dnaLabel: string;
  dnaMatchLabel: string;
  dnaReportsLabel?: string;
  onDownloadPdf: () => void;
  onOpenPrintModal: () => void;
  onOpenVerifyLedger?: (ledgerId: string) => void;
}

function HighlightedCaseFileText({
  text,
  spans,
}: {
  text: string;
  spans: DeterministicAnalysisResult['highlightedPhrases'];
}) {
  if (!spans.length) {
    return (
      <p className="text-xs sm:text-sm text-[#101828] leading-relaxed whitespace-pre-wrap break-words">
        {text}
      </p>
    );
  }

  const nodes: React.ReactNode[] = [];
  let cursor = 0;
  spans.forEach((span, idx) => {
    if (span.start < cursor) return;
    if (span.start > cursor) {
      nodes.push(<span key={`t-${idx}`}>{text.slice(cursor, span.start)}</span>);
    }
    nodes.push(
      <mark
        key={`m-${idx}`}
        title={`${span.category} (+${span.weight})`}
        className="rounded-sm bg-[rgba(179,18,47,0.12)] px-1 py-0.5 font-semibold text-[#B3122F] border-b border-[#B3122F]"
      >
        {text.slice(span.start, span.end)}
      </mark>
    );
    cursor = span.end;
  });
  if (cursor < text.length) {
    nodes.push(<span key="tail">{text.slice(cursor)}</span>);
  }

  return (
    <p className="text-xs sm:text-sm text-[#101828] leading-relaxed whitespace-pre-wrap break-words">
      {nodes}
    </p>
  );
}

export const CaseFileForensicSections: React.FC<CaseFileForensicSectionsProps> = ({
  entry,
  language,
  dnaLabel,
  dnaMatchLabel,
  dnaReportsLabel,
  onDownloadPdf,
  onOpenPrintModal,
  onOpenVerifyLedger,
}) => {
  const { t } = useLanguage();
  const domainIntel = useMemo(() => extractDomainIntelContext(entry), [entry]);
  const showBinarySection = useMemo(() => hasBinaryUpiMediaEvidence(entry), [entry]);
  const showDnaRewindSection =
    entry.verdict !== 'Safe' ||
    (typeof entry.scamDnaCount === 'number' && entry.scamDnaCount > 0) ||
    entry.analysis.highlightedPhrases.length > 0;

  const [openDomain, setOpenDomain] = useState(domainIntel.hasDomainSection);
  const [openBinary, setOpenBinary] = useState(showBinarySection);
  const [openDna, setOpenDna] = useState(entry.verdict !== 'Safe');
  const [openCrypto, setOpenCrypto] = useState(false);

  const [showAbuseDraft, setShowAbuseDraft] = useState(false);
  const [copiedAbuseEmail, setCopiedAbuseEmail] = useState(false);
  const [copiedSha, setCopiedSha] = useState(false);
  const [showJsonSchema, setShowJsonSchema] = useState(false);
  const [copiedJson, setCopiedJson] = useState(false);

  const verifyPath = entry.verifyUrl || `/verify/${entry.ledgerId}`;

  return (
    <div
      data-testid="casefile-progressive-forensics"
      className="border-t border-[rgba(16,24,40,0.16)] pt-4 space-y-2.5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-[#475467]">
          Forensic Evidence &amp; Investigator Artifacts
        </span>
        <span className="font-mono text-[11px] text-[#475467] tabular-nums">
          Match 1:1 with Official PDF Dossier
        </span>
      </div>

      {/* 1. Domain & URL Intelligence + WHOIS/RDAP + Registrar Abuse Generator */}
      {domainIntel.hasDomainSection && (
        <div className="rounded-sm border border-[rgba(16,24,40,0.16)] bg-white/80 overflow-hidden">
          <button
            type="button"
            data-testid="forensic-accordion-domain"
            aria-expanded={openDomain}
            onClick={() => setOpenDomain((v) => !v)}
            className="w-full px-3.5 py-3 flex items-center justify-between gap-3 text-left hover:bg-white transition-colors"
          >
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <Globe className="w-4 h-4 text-[#1D5FBF] shrink-0" aria-hidden="true" />
              <span className="text-xs sm:text-sm font-bold text-[#101828]">
                Domain &amp; URL Intelligence
              </span>
              {domainIntel.registrableDomain && (
                <span className="font-mono text-[11px] text-[#344054] break-all">
                  {domainIntel.registrableDomain}
                </span>
              )}
              <span
                className={`rounded-sm border px-2 py-0.5 font-mono text-[10px] font-bold uppercase tracking-wider ${
                  domainIntel.officialValidationState === 'verified_official'
                    ? 'border-[rgba(15,107,69,0.3)] bg-[rgba(15,107,69,0.08)] text-[#0F6B45]'
                    : domainIntel.officialValidationState === 'spoofed_official'
                      ? 'border-[rgba(179,18,47,0.3)] bg-[rgba(179,18,47,0.08)] text-[#B3122F]'
                      : 'border-[rgba(16,24,40,0.16)] bg-[#F8FAFC] text-[#475467]'
                }`}
              >
                {domainIntel.officialValidationState === 'verified_official'
                  ? 'Official .gov.in / .nic.in / .sbi Verified'
                  : domainIntel.officialValidationState === 'spoofed_official'
                    ? 'Spoof / Typosquat Flagged'
                    : `${entry.analysis.urlIndicators.length || 1} URL Signal`}
              </span>
            </div>
            <span className="inline-flex items-center gap-1 text-xs font-semibold text-[#1D5FBF] shrink-0">
              <span>{openDomain ? 'Hide' : 'Inspect'}</span>
              {openDomain ? (
                <ChevronUp className="w-4 h-4" aria-hidden="true" />
              ) : (
                <ChevronDown className="w-4 h-4" aria-hidden="true" />
              )}
            </span>
          </button>

          {openDomain && (
            <div className="border-t border-[rgba(16,24,40,0.12)] bg-[#F8FAFC]/80 p-3.5 sm:p-4 space-y-3.5">
              <LinkXRayCard
                urlIndicators={entry.analysis.urlIndicators}
                upiParsed={entry.upiParsed}
                tone="casefile"
              />

              {/* WHOIS/RDAP & Official TLD Validation Strip */}
              <div className="rounded-sm border border-[rgba(16,24,40,0.14)] bg-white p-3 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#344054]">
                    WHOIS / RDAP &amp; Official Root Validation
                  </span>
                  <span
                    className={`inline-flex items-center gap-1 rounded-sm border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                      domainIntel.officialValidationState === 'verified_official'
                        ? 'border-[rgba(15,107,69,0.3)] bg-[rgba(15,107,69,0.08)] text-[#0F6B45]'
                        : domainIntel.officialValidationState === 'spoofed_official'
                          ? 'border-[rgba(179,18,47,0.3)] bg-[rgba(179,18,47,0.08)] text-[#B3122F]'
                          : 'border-[rgba(16,24,40,0.16)] bg-[#F8FAFC] text-[#475467]'
                    }`}
                  >
                    {domainIntel.officialValidationState === 'verified_official' ? (
                      <ShieldCheck className="w-3 h-3 shrink-0" aria-hidden="true" />
                    ) : (
                      <ShieldAlert className="w-3 h-3 shrink-0" aria-hidden="true" />
                    )}
                    <span>{domainIntel.officialValidationLabel}</span>
                  </span>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 text-xs font-mono">
                  <div className="rounded-sm border border-[rgba(16,24,40,0.1)] bg-[#F8FAFC] px-2.5 py-2 min-w-0">
                    <div className="text-[10px] uppercase text-[#475467]">Registrable Root</div>
                    <div className="font-semibold text-[#101828] break-all mt-0.5">
                      {domainIntel.registrableDomain || 'N/A'}
                    </div>
                  </div>
                  <div className="rounded-sm border border-[rgba(16,24,40,0.1)] bg-[#F8FAFC] px-2.5 py-2">
                    <div className="text-[10px] uppercase text-[#475467]">Domain Age</div>
                    <div
                      className={`font-semibold tabular-nums mt-0.5 ${
                        typeof entry.diagnostics?.whoisDomainAgeDays === 'number' &&
                        entry.diagnostics.whoisDomainAgeDays < 30
                          ? 'text-[#B3122F]'
                          : 'text-[#101828]'
                      }`}
                    >
                      {typeof entry.diagnostics?.whoisDomainAgeDays === 'number'
                        ? `${entry.diagnostics.whoisDomainAgeDays} day(s)`
                        : 'Pending / Unavailable'}
                    </div>
                  </div>
                  <div className="rounded-sm border border-[rgba(16,24,40,0.1)] bg-[#F8FAFC] px-2.5 py-2 min-w-0">
                    <div className="text-[10px] uppercase text-[#475467]">Registrar</div>
                    <div className="font-semibold text-[#101828] break-words mt-0.5">
                      {entry.diagnostics?.whoisRegistrarName || 'Unavailable'}
                    </div>
                  </div>
                  <div className="rounded-sm border border-[rgba(16,24,40,0.1)] bg-[#F8FAFC] px-2.5 py-2 min-w-0">
                    <div className="text-[10px] uppercase text-[#475467]">Abuse Contact</div>
                    <div className="font-semibold text-[#101828] break-all mt-0.5">
                      {entry.diagnostics?.whoisAbuseEmail || 'Unavailable'}
                    </div>
                  </div>
                </div>
              </div>

              {/* Parsed URL Indicators Table */}
              {entry.analysis.urlIndicators.length > 0 && (
                <div className="overflow-x-auto rounded-sm border border-[rgba(16,24,40,0.14)] bg-white">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-[#F8FAFC] text-[#475467] font-mono text-[11px] uppercase border-b border-[rgba(16,24,40,0.12)]">
                      <tr>
                        <th className="px-3 py-2 font-semibold">{t('scanner.domainCol')} / Root</th>
                        <th className="px-3 py-2 font-semibold">Suffix</th>
                        <th className="px-3 py-2 font-semibold">{t('scanner.flagsCol')}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[rgba(16,24,40,0.1)]">
                      {entry.analysis.urlIndicators.map((u, idx) => (
                        <tr key={idx}>
                          <td className="px-3 py-2 font-mono text-[#101828] align-top">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-semibold break-all">
                                {u.registrableDomain || u.domain}
                              </span>
                              {u.isCriticalSpoof && (
                                <span className="rounded-sm border border-[rgba(179,18,47,0.3)] bg-[rgba(179,18,47,0.08)] px-1.5 py-0.5 text-[10px] font-bold text-[#B3122F]">
                                  CRITICAL SPOOF
                                </span>
                              )}
                            </div>
                            {u.subdomain && (
                              <div className="text-[11px] text-[#475467] break-all">
                                Full Host: {u.domain}
                              </div>
                            )}
                            {u.decodedDomain && u.decodedDomain !== u.domain && (
                              <div className="text-[11px] text-[#8A5A00] break-all">
                                Decoded IDN: {u.decodedDomain}
                              </div>
                            )}
                          </td>
                          <td className="px-3 py-2 font-mono text-[#475467] align-top whitespace-nowrap">
                            {u.publicSuffix ? `.${u.publicSuffix}` : u.tld ? `.${u.tld}` : '—'}
                          </td>
                          <td className="px-3 py-2 text-[#344054] align-top">
                            {u.flags.length ? u.flags.join(' · ') : t('scanner.noAnomalies')}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {/* One-Click Registrar Abuse Email Generator */}
              {domainIntel.registrarAbuseDraft && (
                <div className="rounded-sm border border-[rgba(29,95,191,0.25)] bg-white p-3 space-y-2.5">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
                    <div className="space-y-0.5">
                      <div className="text-xs font-bold text-[#101828] flex items-center gap-1.5">
                        <Mail className="w-3.5 h-3.5 text-[#1D5FBF] shrink-0" aria-hidden="true" />
                        <span>One-Click Registrar Abuse Email Generator</span>
                      </div>
                      <p className="text-[11px] text-[#475467]">
                        Pre-filled DNS takedown notice targeting{' '}
                        <span className="font-mono text-[#101828]">
                          {domainIntel.registrableDomain}
                        </span>
                        .
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <button
                        type="button"
                        data-testid="registrar-abuse-toggle-btn"
                        aria-expanded={showAbuseDraft}
                        onClick={() => setShowAbuseDraft((v) => !v)}
                        className="inline-flex min-h-[36px] items-center gap-1.5 rounded-sm border border-[rgba(16,24,40,0.2)] bg-[#F8FAFC] px-3 py-1.5 text-xs font-semibold text-[#101828] hover:border-[#1D5FBF] hover:text-[#1D5FBF]"
                      >
                        <span>{showAbuseDraft ? 'Hide Draft' : 'Preview Abuse Notice'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          navigator.clipboard.writeText(
                            `To: ${domainIntel.registrarAbuseDraft?.toEmail}\nSubject: ${domainIntel.registrarAbuseDraft?.subject}\n\n${domainIntel.registrarAbuseDraft?.body}`
                          );
                          setCopiedAbuseEmail(true);
                          setTimeout(() => setCopiedAbuseEmail(false), 1800);
                        }}
                        className="inline-flex min-h-[36px] items-center gap-1.5 rounded-sm border border-[rgba(16,24,40,0.2)] bg-[#F8FAFC] px-3 py-1.5 text-xs font-semibold text-[#101828] hover:border-[#1D5FBF]"
                      >
                        {copiedAbuseEmail ? (
                          <Check className="w-3.5 h-3.5 text-[#0F6B45]" aria-hidden="true" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                        )}
                        <span>{copiedAbuseEmail ? t('scanner.copied') : 'Copy Abuse Email'}</span>
                      </button>
                      <a
                        href={sanitizeSafeHref(domainIntel.registrarAbuseDraft.mailtoHref)}
                        className="inline-flex min-h-[36px] items-center gap-1.5 rounded-sm bg-[#1D5FBF] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#174E9E]"
                      >
                        <span>Send Takedown Email</span>
                        <ExternalLink className="w-3 h-3" aria-hidden="true" />
                      </a>
                    </div>
                  </div>

                  {showAbuseDraft && (
                    <div
                      data-testid="registrar-abuse-preview"
                      className="rounded-sm border border-[rgba(16,24,40,0.14)] bg-[#F8FAFC] p-3 font-mono text-[11px] text-[#101828] space-y-1.5 whitespace-pre-wrap break-words"
                    >
                      <div>
                        <span className="text-[#475467]">To:</span> {domainIntel.registrarAbuseDraft.toEmail}
                      </div>
                      <div>
                        <span className="text-[#475467]">Subject:</span> {domainIntel.registrarAbuseDraft.subject}
                      </div>
                      <div className="border-t border-[rgba(16,24,40,0.1)] pt-2 text-[#344054]">
                        {domainIntel.registrarAbuseDraft.body}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* 2. Binary, UPI & Media Forensics (Contextual: only shown when .APK, UPI URI, or EXIF/C2PA is present) */}
      {showBinarySection && (
        <div className="rounded-sm border border-[rgba(16,24,40,0.16)] bg-white/80 overflow-hidden">
          <button
            type="button"
            data-testid="forensic-accordion-binary"
            aria-expanded={openBinary}
            onClick={() => setOpenBinary((v) => !v)}
            className="w-full px-3.5 py-3 flex items-center justify-between gap-3 text-left hover:bg-white transition-colors"
          >
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <Binary className="w-4 h-4 text-[#1D5FBF] shrink-0" aria-hidden="true" />
              <span className="text-xs sm:text-sm font-bold text-[#101828]">
                Binary, UPI &amp; Media Forensics
              </span>
              {entry.apkInspection?.isValidZip && (
                <span className="rounded-sm border border-[rgba(179,18,47,0.3)] bg-[rgba(179,18,47,0.08)] px-2 py-0.5 font-mono text-[10px] font-bold text-[#B3122F]">
                  .APK Manifest ({entry.apkInspection.dangerousPermissions.length} risky perms)
                </span>
              )}
              {entry.upiParsed && (
                <span className="rounded-sm border border-[rgba(138,90,0,0.3)] bg-[rgba(138,90,0,0.08)] px-2 py-0.5 font-mono text-[10px] font-bold text-[#8A5A00]">
                  UPI {entry.upiParsed.actionType.toUpperCase()}
                </span>
              )}
              {entry.mediaMetadata && (
                <span className="rounded-sm border border-[rgba(29,95,191,0.28)] bg-[rgba(29,95,191,0.08)] px-2 py-0.5 font-mono text-[10px] font-bold text-[#1D5FBF]">
                  EXIF / C2PA ({entry.mediaMetadata.format})
                </span>
              )}
            </div>
            <span className="inline-flex items-center gap-1 text-xs font-semibold text-[#1D5FBF] shrink-0">
              <span>{openBinary ? 'Hide' : 'Inspect'}</span>
              {openBinary ? (
                <ChevronUp className="w-4 h-4" aria-hidden="true" />
              ) : (
                <ChevronDown className="w-4 h-4" aria-hidden="true" />
              )}
            </span>
          </button>

          {openBinary && (
            <div className="border-t border-[rgba(16,24,40,0.12)] bg-[#F8FAFC]/80 p-3.5 sm:p-4 space-y-3.5 text-xs">
              {entry.apkInspection?.isValidZip && (
                <div className="rounded-sm border border-[rgba(16,24,40,0.14)] bg-white p-3 space-y-2">
                  <div className="font-bold text-[#101828]">
                    .APK Archive Manifest &amp; Permission Audit (
                    {entry.apkInspection.hasAndroidManifest ? 'Binary AXML Decoded' : 'Archive Inspected'})
                  </div>
                  <p className="font-mono text-[11px] text-[#344054]">
                    {entry.apkInspection.summary}
                  </p>
                  {entry.apkInspection.dangerousPermissions.length > 0 ? (
                    <div className="flex flex-wrap gap-1.5">
                      {entry.apkInspection.dangerousPermissions.map((perm) => (
                        <span
                          key={perm}
                          className="rounded-sm border border-[rgba(179,18,47,0.3)] bg-[rgba(179,18,47,0.08)] px-2 py-0.5 font-mono text-[10px] font-bold text-[#B3122F]"
                        >
                          {perm}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <div className="text-[11px] text-[#475467]">
                      No high-risk SMS, Accessibility, or Overlay permissions matched locally.
                    </div>
                  )}
                </div>
              )}

              {entry.upiParsed && (
                <div className="rounded-sm border border-[rgba(16,24,40,0.14)] bg-white p-3 space-y-2">
                  <div className="font-bold text-[#101828]">
                    Decoded UPI Deep-Link (`upi://{entry.upiParsed.actionType}`)
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 text-[11px] font-mono">
                    <div className="rounded-sm border border-[rgba(16,24,40,0.1)] bg-[#F8FAFC] px-2.5 py-2 break-all">
                      <span className="text-[#475467]">VPA (pa):</span>{' '}
                      <span className="font-semibold text-[#101828]">{entry.upiParsed.payeeVpa || '—'}</span>
                    </div>
                    <div className="rounded-sm border border-[rgba(16,24,40,0.1)] bg-[#F8FAFC] px-2.5 py-2">
                      <span className="text-[#475467]">Payee (pn):</span>{' '}
                      <span className="font-semibold text-[#101828]">{entry.upiParsed.payeeName || '—'}</span>
                    </div>
                    <div className="rounded-sm border border-[rgba(16,24,40,0.1)] bg-[#F8FAFC] px-2.5 py-2">
                      <span className="text-[#475467]">Amount:</span>{' '}
                      <span className="font-semibold text-[#101828] tabular-nums">
                        {entry.upiParsed.amountInr
                          ? `${entry.upiParsed.currency || 'INR'} ${entry.upiParsed.amountInr}`
                          : 'Dynamic / Open'}
                      </span>
                    </div>
                    <div className="rounded-sm border border-[rgba(16,24,40,0.1)] bg-[#F8FAFC] px-2.5 py-2">
                      <span className="text-[#475467]">Intent:</span>{' '}
                      <span
                        className={
                          entry.upiParsed.actionType !== 'pay'
                            ? 'text-[#B3122F] font-bold'
                            : 'text-[#101828] font-semibold'
                        }
                      >
                        {entry.upiParsed.actionType.toUpperCase()}
                      </span>
                    </div>
                  </div>
                  {entry.upiParsed.transactionNote && (
                    <div className="font-mono text-[11px] text-[#344054]">
                      Transaction Note (tn): {entry.upiParsed.transactionNote}
                    </div>
                  )}
                </div>
              )}

              {entry.mediaMetadata && (
                <div className="rounded-sm border border-[rgba(16,24,40,0.14)] bg-white p-3 space-y-2">
                  <div className="font-bold text-[#101828]">
                    EXIF &amp; C2PA Media Provenance ({entry.mediaMetadata.format})
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 text-[11px] font-mono">
                    <div className="rounded-sm border border-[rgba(16,24,40,0.1)] bg-[#F8FAFC] px-2.5 py-2">
                      <span className="text-[#475467]">Dimensions:</span>{' '}
                      <span className="font-semibold text-[#101828]">
                        {entry.mediaMetadata.width && entry.mediaMetadata.height
                          ? `${entry.mediaMetadata.width}×${entry.mediaMetadata.height}`
                          : '—'}
                      </span>
                    </div>
                    <div className="rounded-sm border border-[rgba(16,24,40,0.1)] bg-[#F8FAFC] px-2.5 py-2">
                      <span className="text-[#475467]">Camera/Make:</span>{' '}
                      <span className="font-semibold text-[#101828]">
                        {[entry.mediaMetadata.make, entry.mediaMetadata.model].filter(Boolean).join(' ') || 'Stripped / None'}
                      </span>
                    </div>
                    <div className="rounded-sm border border-[rgba(16,24,40,0.1)] bg-[#F8FAFC] px-2.5 py-2">
                      <span className="text-[#475467]">Software / AI:</span>{' '}
                      <span
                        className={
                          entry.mediaMetadata.aiToolMarkers.length > 0
                            ? 'text-[#B3122F] font-bold'
                            : 'text-[#101828] font-semibold'
                        }
                      >
                        {entry.mediaMetadata.software ||
                          (entry.mediaMetadata.aiToolMarkers.length > 0
                            ? entry.mediaMetadata.aiToolMarkers.join(', ')
                            : 'None')}
                      </span>
                    </div>
                    <div className="rounded-sm border border-[rgba(16,24,40,0.1)] bg-[#F8FAFC] px-2.5 py-2">
                      <span className="text-[#475467]">C2PA / GPS:</span>{' '}
                      <span className="font-semibold text-[#101828]">
                        {entry.mediaMetadata.c2paDetected ? 'C2PA Present' : 'No C2PA'} ·{' '}
                        {entry.mediaMetadata.hasGpsTag ? 'GPS EXIF' : 'No GPS'}
                      </span>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* 3. Scam DNA, Highlighted Clues & 3-Stage Scam Rewind */}
      {showDnaRewindSection && (
        <div className="rounded-sm border border-[rgba(16,24,40,0.16)] bg-white/80 overflow-hidden">
          <button
            type="button"
            data-testid="forensic-accordion-dna"
            aria-expanded={openDna}
            onClick={() => setOpenDna((v) => !v)}
            className="w-full px-3.5 py-3 flex items-center justify-between gap-3 text-left hover:bg-white transition-colors"
          >
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <Dna className="w-4 h-4 text-[#1D5FBF] shrink-0" aria-hidden="true" />
              <span className="text-xs sm:text-sm font-bold text-[#101828]">
                Scam DNA &amp; 3-Stage Attack Rewind
              </span>
              <span className="rounded-sm border border-[rgba(29,95,191,0.25)] bg-[rgba(29,95,191,0.08)] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#1D5FBF]">
                {entry.analysis.scamLabel}
              </span>
              {dnaReportsLabel && (
                <span className="font-mono text-[11px] text-[#475467] tabular-nums">
                  {dnaReportsLabel}
                </span>
              )}
            </div>
            <span className="inline-flex items-center gap-1 text-xs font-semibold text-[#1D5FBF] shrink-0">
              <span>{openDna ? 'Hide' : 'Inspect'}</span>
              {openDna ? (
                <ChevronUp className="w-4 h-4" aria-hidden="true" />
              ) : (
                <ChevronDown className="w-4 h-4" aria-hidden="true" />
              )}
            </span>
          </button>

          {openDna && (
            <div className="border-t border-[rgba(16,24,40,0.12)] bg-[#F8FAFC]/80 p-3.5 sm:p-4 space-y-3.5">
              <div className="rounded-sm border border-[rgba(16,24,40,0.14)] bg-white p-3 space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#1D5FBF]">
                    {dnaLabel}: {dnaMatchLabel}
                  </span>
                  <span className="font-mono text-[11px] text-[#475467]">
                    Taxonomy ID: {entry.analysis.scamId}
                  </span>
                </div>
                <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#475467] pt-1">
                  {t('scanner.redFlagsHeading')}
                </div>
                <HighlightedCaseFileText
                  text={entry.inputPreview}
                  spans={entry.analysis.highlightedPhrases}
                />
              </div>

              {entry.verdict !== 'Safe' && (
                <ScamRewindPlayer
                  scamId={entry.analysis.scamId}
                  language={language}
                  tone="casefile"
                />
              )}
            </div>
          )}
        </div>
      )}

      {/* 4. Cryptographic Proof, 8-Subsystem Matrix & Raw JSON */}
      <div className="rounded-sm border border-[rgba(16,24,40,0.16)] bg-white/80 overflow-hidden">
        <button
          type="button"
          data-testid="forensic-accordion-crypto"
          aria-expanded={openCrypto}
          onClick={() => setOpenCrypto((v) => !v)}
          className="w-full px-3.5 py-3 flex items-center justify-between gap-3 text-left hover:bg-white transition-colors"
        >
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <KeyRound className="w-4 h-4 text-[#1D5FBF] shrink-0" aria-hidden="true" />
            <span className="text-xs sm:text-sm font-bold text-[#101828]">
              Cryptographic Proof, Confidence Matrix &amp; Raw JSON
            </span>
            <span className="font-mono text-[11px] text-[#475467] tabular-nums">
              SHA-256 · {entry.sha256.slice(0, 12)}…
            </span>
          </div>
          <span className="inline-flex items-center gap-1 text-xs font-semibold text-[#1D5FBF] shrink-0">
            <span>{openCrypto ? 'Hide' : 'Inspect'}</span>
            {openCrypto ? (
              <ChevronUp className="w-4 h-4" aria-hidden="true" />
            ) : (
              <ChevronDown className="w-4 h-4" aria-hidden="true" />
            )}
          </span>
        </button>

        {openCrypto && (
          <div className="border-t border-[rgba(16,24,40,0.12)] bg-[#F8FAFC]/80 p-3.5 sm:p-4 space-y-4 text-xs">
            {/* Case Ledger Timestamps */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <div className="rounded-sm border border-[rgba(16,24,40,0.12)] bg-white p-3">
                <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#475467]">
                  {t('dossier.ledgerId')}
                </div>
                <div className="font-mono text-xs font-bold text-[#1D5FBF] mt-1">
                  {entry.ledgerId}
                </div>
              </div>
              <div className="rounded-sm border border-[rgba(16,24,40,0.12)] bg-white p-3">
                <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#475467]">
                  {t('dossier.timestampIst')}
                </div>
                <div className="font-mono text-xs font-semibold text-[#101828] mt-1 tabular-nums">
                  {entry.istTimestamp}
                </div>
              </div>
              <div className="rounded-sm border border-[rgba(16,24,40,0.12)] bg-white p-3">
                <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#475467]">
                  {t('dossier.timestampIso')}
                </div>
                <div className="font-mono text-xs text-[#344054] mt-1 tabular-nums">
                  {formatUtcSealTimestamp(entry.createdAt)}
                </div>
              </div>
            </div>

            {/* Canonical & Raw File SHA-256 + Print / Official Dossier Modal */}
            <div className="rounded-sm border border-[rgba(16,24,40,0.14)] bg-white p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="min-w-0 space-y-1">
                <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#475467]">
                  {t('dossier.sha256')}
                </div>
                <div className="font-mono text-xs text-[#101828] break-all">
                  {entry.sha256}
                </div>
                {entry.rawFileSha256 && entry.rawFileSha256 !== entry.sha256 && (
                  <div className="font-mono text-[11px] text-[#475467] break-all">
                    Raw Binary File SHA-256: {entry.rawFileSha256}
                  </div>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard.writeText(entry.sha256);
                    setCopiedSha(true);
                    setTimeout(() => setCopiedSha(false), 1600);
                  }}
                  className="inline-flex min-h-[40px] items-center gap-1.5 rounded-sm border border-[rgba(16,24,40,0.2)] bg-[#F8FAFC] px-3 py-1.5 text-xs font-semibold text-[#101828] hover:border-[#1D5FBF]"
                >
                  {copiedSha ? (
                    <Check className="w-3.5 h-3.5 text-[#0F6B45]" aria-hidden="true" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  )}
                  <span>{copiedSha ? t('scanner.copied') : 'Copy SHA-256'}</span>
                </button>
                <button
                  type="button"
                  data-testid="casefile-open-print-modal"
                  onClick={onOpenPrintModal}
                  className="inline-flex min-h-[40px] items-center gap-1.5 rounded-sm bg-[#1D5FBF] px-3.5 py-1.5 text-xs font-bold text-white hover:bg-[#174E9E]"
                >
                  <Printer className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{t('dossier.downloadReport')}</span>
                </button>
              </div>
            </div>

            {/* Ed25519 Signed Verdict Attestation + /verify/... Link + QR */}
            {(entry.signatureB64u || entry.qrDataUrl || verifyPath) && (
              <div className="rounded-sm border border-[rgba(15,107,69,0.28)] bg-white p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div className="min-w-0 space-y-1.5">
                  <div className="inline-flex flex-wrap items-center gap-1.5 text-xs font-bold text-[#0F6B45]">
                    <KeyRound className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                    <span>{t('verify.badge')}</span>
                    {entry.keyFingerprint && (
                      <span className="font-mono text-[10px] text-[#344054]">
                        · Key Fingerprint: {entry.keyFingerprint}
                      </span>
                    )}
                  </div>
                  <div className="font-mono text-[11px] text-[#101828] break-all">
                    Verify Route: {verifyPath}
                  </div>
                  {entry.signatureB64u && (
                    <div className="font-mono text-[10px] text-[#475467] break-all">
                      Ed25519 Signature: {entry.signatureB64u}
                    </div>
                  )}
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    {onOpenVerifyLedger && (
                      <button
                        type="button"
                        onClick={() => onOpenVerifyLedger(entry.ledgerId)}
                        className="inline-flex min-h-[36px] items-center gap-1.5 rounded-sm border border-[rgba(15,107,69,0.35)] bg-[rgba(15,107,69,0.08)] px-3 py-1 text-xs font-bold text-[#0F6B45] hover:bg-[rgba(15,107,69,0.14)]"
                      >
                        <span>{t('verify.openVerifier')}</span>
                        <ExternalLink className="w-3 h-3" aria-hidden="true" />
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={onDownloadPdf}
                      className="inline-flex min-h-[36px] items-center gap-1.5 rounded-sm border border-[rgba(16,24,40,0.2)] bg-[#F8FAFC] px-3 py-1 text-xs font-semibold text-[#101828] hover:border-[#1D5FBF]"
                    >
                      <span>{t('scanner.savePdf')}</span>
                    </button>
                  </div>
                </div>

                {entry.qrDataUrl && (
                  <div className="rounded-sm border border-[rgba(16,24,40,0.16)] bg-white p-1.5 shrink-0 self-start sm:self-center">
                    <img
                      src={entry.qrDataUrl}
                      alt={`Verification QR code for ${entry.ledgerId}`}
                      className="w-20 h-20 block"
                    />
                  </div>
                )}
              </div>
            )}

            {/* 3-Channel Score Breakdown */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <div className="rounded-sm border border-[rgba(16,24,40,0.12)] bg-white p-3">
                <div className="text-[11px] font-medium text-[#475467]">{t('scanner.scoreText')}</div>
                <div className="font-mono text-base font-bold text-[#101828] tabular-nums mt-0.5">
                  {entry.analysis.breakdown.textScore} / 60
                </div>
              </div>
              <div className="rounded-sm border border-[rgba(16,24,40,0.12)] bg-white p-3">
                <div className="text-[11px] font-medium text-[#475467]">{t('scanner.scoreUrl')}</div>
                <div className="font-mono text-base font-bold text-[#101828] tabular-nums mt-0.5">
                  {entry.analysis.breakdown.urlScore} / 35
                </div>
              </div>
              <div className="rounded-sm border border-[rgba(16,24,40,0.12)] bg-white p-3">
                <div className="text-[11px] font-medium text-[#475467]">{t('scanner.scoreBehavior')}</div>
                <div className="font-mono text-base font-bold text-[#101828] tabular-nums mt-0.5">
                  {entry.analysis.breakdown.behaviorScore} / 25
                </div>
              </div>
            </div>

            {/* 8-Subsystem Confidence Matrix */}
            <div className="space-y-2">
              <div className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#344054]">
                {t('dossier.matrixTitle')}
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {entry.subsystems.map((sub) => (
                  <div
                    key={sub.id}
                    className="rounded-sm border border-[rgba(16,24,40,0.12)] bg-white p-3 space-y-1.5"
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-bold text-[#101828]">{sub.name}</span>
                      <span
                        className={`font-mono font-bold tabular-nums ${
                          sub.confidence >= 70
                            ? 'text-[#B3122F]'
                            : sub.confidence >= 35
                              ? 'text-[#8A5A00]'
                              : 'text-[#0F6B45]'
                        }`}
                      >
                        {sub.confidence}% · {sub.state}
                      </span>
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-[rgba(16,24,40,0.1)] overflow-hidden">
                      <div
                        className={`h-full rounded-full ${
                          sub.confidence >= 70
                            ? 'bg-[#B3122F]'
                            : sub.confidence >= 35
                              ? 'bg-[#8A5A00]'
                              : 'bg-[#0F6B45]'
                        }`}
                        style={{ width: `${sub.confidence}%` }}
                      />
                    </div>
                    <p className="text-[11px] text-[#344054] leading-snug">
                      {sanitizeSubsystemText(sub.summary)}
                    </p>
                  </div>
                ))}
              </div>
            </div>

            {/* Collapsible Raw JSON Resolution Payload */}
            <div className="border-t border-[rgba(16,24,40,0.12)] pt-3 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <button
                  type="button"
                  data-testid="raw-json-toggle-btn"
                  aria-expanded={showJsonSchema}
                  onClick={() => setShowJsonSchema((v) => !v)}
                  className="inline-flex items-center gap-1.5 font-mono text-xs font-bold text-[#1D5FBF] hover:underline"
                >
                  <FileCode2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  <span>{showJsonSchema ? t('scanner.hideJson') : t('scanner.inspectJson')}</span>
                </button>
                {showJsonSchema && (
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard.writeText(
                        JSON.stringify(entry.analysis.resolutionBlueprint, null, 2)
                      );
                      setCopiedJson(true);
                      setTimeout(() => setCopiedJson(false), 1800);
                    }}
                    className="inline-flex items-center gap-1 rounded-sm border border-[rgba(16,24,40,0.2)] bg-white px-2.5 py-1 text-xs font-semibold text-[#101828] hover:border-[#1D5FBF]"
                  >
                    <Copy className="w-3 h-3" aria-hidden="true" />
                    <span>{copiedJson ? t('scanner.copied') : t('scanner.copyJson')}</span>
                  </button>
                )}
              </div>

              {showJsonSchema && (
                <pre
                  data-testid="raw-json-pre"
                  className="overflow-x-auto rounded-sm border border-[rgba(16,24,40,0.18)] bg-[#F8FAFC] p-3.5 font-mono text-[11px] text-[#101828] max-h-80"
                >
                  {JSON.stringify(entry.analysis.resolutionBlueprint, null, 2)}
                </pre>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
