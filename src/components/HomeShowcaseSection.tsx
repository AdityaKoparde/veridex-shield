import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Award,
  Briefcase,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  FileCheck2,
  Lock,
  Newspaper,
  Play,
  Printer,
  ShieldCheck,
  SlidersHorizontal,
  Users,
  X,
} from 'lucide-react';
import { getSampleAuditCase } from '../data/sampleAuditData';
import { useLanguage } from '../contexts/LanguageContext';
import { ForensicPrintModal, type ForensicDossierPrintData } from './ForensicPrintModal';
import { LinkXRayCard } from './LinkXRayCard';
import { formatUtcSealTimestamp } from './verdictCaseFileModel';

export interface HomeShowcaseSectionProps {
  onRunLiveSample: (payload: string, fileName: string) => void;
  sampleOpen?: boolean;
  onToggleSample?: (next: boolean) => void;
  sampleSectionRef?: React.RefObject<HTMLElement | null>;
}

const DATA_PROTECTION_PILLARS = [
  {
    step: '01',
    title: 'On-Device PII Redaction',
    tag: 'LOCAL BROWSER MEMORY',
    description:
      'Aadhaar numbers, PAN IDs, OTP codes, and bank account digits are masked locally in your browser before any text leaves your device.',
    icon: Lock,
  },
  {
    step: '02',
    title: 'Deterministic Layer-1 Local Engine',
    tag: 'SUB-100MS OFFLINE TRIAGE',
    description:
      'URL homoglyphs, UPI payment URI dissection, APK permission manifests, and Indian scam blueprints run deterministically on-device.',
    icon: SlidersHorizontal,
  },
  {
    step: '03',
    title: 'Ephemeral Zero-Retention Processing',
    tag: 'VOLATILE RAM · ED25519 SEAL',
    description:
      'Uploaded screenshots, audio, and binaries stay in volatile RAM only—never written to disk—with canonical SHA-256 hashes and Ed25519 signatures.',
    icon: Cpu,
  },
] as const;

export const HomeShowcaseSection: React.FC<HomeShowcaseSectionProps> = ({
  onRunLiveSample,
  sampleOpen,
  onToggleSample,
  sampleSectionRef,
}) => {
  const { t, tVerdict } = useLanguage();
  const [internalOpen, setInternalOpen] = useState(false);
  const [copiedSha, setCopiedSha] = useState(false);
  const [printOpen, setPrintOpen] = useState(false);

  const inspectTriggerRef = useRef<HTMLButtonElement | null>(null);
  const closeButtonRef = useRef<HTMLButtonElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const wasOpenRef = useRef(false);

  const isOpen = sampleOpen !== undefined ? sampleOpen : internalOpen;

  const setOpen = useCallback(
    (next: boolean) => {
      if (onToggleSample) onToggleSample(next);
      setInternalOpen(next);
    },
    [onToggleSample]
  );

  const handleOpenModal = () => {
    previousFocusRef.current =
      (document.activeElement as HTMLElement | null) || inspectTriggerRef.current;
    setOpen(true);
  };

  const handleCloseModal = useCallback(() => {
    setOpen(false);
  }, [setOpen]);

  // Manage body scroll lock, Escape key handling, and accessible focus return to trigger button
  useEffect(() => {
    if (isOpen) {
      if (!previousFocusRef.current) {
        previousFocusRef.current = inspectTriggerRef.current;
      }
      wasOpenRef.current = true;
      const prevOverflow = document.body.style.overflow;
      document.body.style.overflow = 'hidden';

      const focusTimer = window.setTimeout(() => {
        closeButtonRef.current?.focus();
      }, 15);

      const onKeyDown = (e: KeyboardEvent) => {
        if (e.key === 'Escape' && !printOpen) {
          e.preventDefault();
          handleCloseModal();
        }
      };
      window.addEventListener('keydown', onKeyDown);

      return () => {
        window.clearTimeout(focusTimer);
        window.removeEventListener('keydown', onKeyDown);
        document.body.style.overflow = prevOverflow;
      };
    }

    if (wasOpenRef.current) {
      wasOpenRef.current = false;
      const returnTarget = inspectTriggerRef.current || previousFocusRef.current;
      previousFocusRef.current = null;
      window.requestAnimationFrame(() => {
        returnTarget?.focus();
      });
    }
    return undefined;
  }, [isOpen, printOpen, handleCloseModal]);

  const sampleCase = useMemo(() => getSampleAuditCase(), []);

  const printPayload: ForensicDossierPrintData = useMemo(
    () => ({
      reportId: sampleCase.reportId,
      ledgerId: sampleCase.ledgerId,
      timestampIso: sampleCase.timestampIso,
      istTimestamp: sampleCase.istTimestamp,
      sha256: sampleCase.sha256,
      inputPreview: sampleCase.sampleInputText,
      fileName: sampleCase.fileName,
      channel: sampleCase.channelLabel,
      analysis: sampleCase.analysis,
      aiSummary: sampleCase.plainLanguageSummary,
      subsystems: sampleCase.subsystems,
      reasons: sampleCase.analysis.reasonsDetected,
    }),
    [sampleCase]
  );

  return (
    <div className="max-w-6xl mx-auto space-y-6 pt-2">
      {/* Interactive Sample Case Dossier Trigger Card (VRX-2026-9F84C2) */}
      <section
        ref={sampleSectionRef}
        id="sample-audit-showcase"
        aria-label={`Interactive Sample Case ${sampleCase.ledgerId}`}
        className="vx-bench-panel rounded-2xl overflow-hidden scroll-mt-24"
      >
        <div className="p-5 sm:p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-5">
          <div className="space-y-2 min-w-0">
            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] font-bold tracking-wider">
              <span className="inline-flex items-center gap-1.5 rounded-md border border-[rgba(125,178,255,0.35)] bg-[rgba(125,178,255,0.12)] px-2.5 py-0.5 text-[#7DB2FF]">
                <FileCheck2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span>INTERACTIVE SAMPLE CASE</span>
              </span>
              <span className="text-[#E8EEF7] tabular-nums">{sampleCase.ledgerId}</span>
              <span className="text-[#8A94A6]" aria-hidden="true">
                ·
              </span>
              <span className="text-[#8A94A6]">Reference Demo Only (Not a Live Scan)</span>
            </div>

            <h2 className="text-base sm:text-lg font-bold text-[#F1F5F9]">{t('sample.title')}</h2>
            <p className="text-xs sm:text-sm text-[#8A94A6] leading-relaxed max-w-2xl">
              {t('sample.subtitle')}
            </p>

            <div className="flex flex-wrap items-center gap-2 pt-1 font-mono text-[11px] text-[#8A94A6]">
              <span className="rounded-md border border-[rgba(148,163,184,0.18)] bg-[#05080F] px-2.5 py-1 text-[#F1F5F9] tabular-nums">
                Score {sampleCase.analysis.breakdown.totalScore}/100
              </span>
              <span className="rounded-md border border-[rgba(148,163,184,0.18)] bg-[#05080F] px-2.5 py-1">
                {sampleCase.fileName}
              </span>
              <span className="rounded-md border border-[rgba(148,163,184,0.18)] bg-[#05080F] px-2.5 py-1">
                {sampleCase.channelLabel}
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              ref={inspectTriggerRef}
              type="button"
              data-testid="sample-inspect-btn"
              onClick={handleOpenModal}
              aria-haspopup="dialog"
              aria-expanded={isOpen}
              className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl bg-[#7DB2FF] px-4 py-2.5 text-xs font-bold text-[#05080F] hover:bg-[#9AC4FF] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#7DB2FF] focus-visible:ring-offset-2 focus-visible:ring-offset-[#0B1120] transition-colors"
            >
              <FileCheck2 className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Inspect Interactive Sample Dossier</span>
            </button>

            <button
              type="button"
              data-testid="sample-run-live-btn"
              onClick={() => onRunLiveSample(sampleCase.sampleInputText, sampleCase.fileName)}
              className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl border border-[rgba(148,163,184,0.24)] bg-[#05080F] px-4 py-2.5 text-xs font-semibold text-[#F1F5F9] hover:border-[#7DB2FF] hover:text-[#7DB2FF] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#7DB2FF] transition-colors"
            >
              <Play className="w-3.5 h-3.5 text-[#7DB2FF]" aria-hidden="true" />
              <span>{t('sample.runLiveCta')}</span>
            </button>
          </div>
        </div>
      </section>

      {/* Responsive Interactive Sample Case Dossier Sheet / Modal */}
      {isOpen && (
        <div
          data-testid="sample-dossier-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) handleCloseModal();
          }}
          className={`fixed inset-0 ${printOpen ? 'z-40' : 'z-[60]'} flex items-stretch md:items-center justify-center md:p-6 bg-[#05080F]/85 backdrop-blur-xs`}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="sample-dossier-modal-title"
            data-testid="sample-dossier-dialog"
            className="w-screen h-[100dvh] md:w-full md:h-auto md:max-w-3xl md:max-h-[88vh] flex flex-col bg-[#0B1120] border-0 md:border md:border-[rgba(148,163,184,0.28)] md:rounded-sm shadow-2xl overflow-hidden"
          >
            {/* Sticky Modal Header */}
            <div className="flex items-center justify-between gap-3 border-b border-[rgba(148,163,184,0.18)] bg-[#05080F] px-4 sm:px-5 py-3 shrink-0">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] sm:text-[11px] font-bold tracking-wider">
                  <span className="rounded-sm bg-[#7DB2FF]/15 border border-[#7DB2FF]/40 px-2 py-0.5 text-[#7DB2FF] whitespace-nowrap">
                    SAMPLE DOSSIER · NOT A LIVE SCAN
                  </span>
                  <span className="text-[#8A94A6] tabular-nums">{sampleCase.ledgerId}</span>
                </div>
                <h2
                  id="sample-dossier-modal-title"
                  className="text-sm sm:text-base font-bold text-[#F1F5F9] truncate mt-1"
                >
                  {t('sample.title')}
                </h2>
              </div>

              <button
                ref={closeButtonRef}
                type="button"
                data-testid="sample-dossier-close-btn"
                onClick={handleCloseModal}
                aria-label="Close Interactive Sample Dossier"
                className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-sm border border-[rgba(148,163,184,0.26)] bg-[#0B1120] text-[#E2E8F0] hover:border-[#7DB2FF] hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#7DB2FF] shrink-0"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>

            {/* Scrollable Light Case File Body */}
            <div className="flex-1 overflow-y-auto p-3.5 sm:p-5 bg-[#05080F]">
              <article className="vx-casefile-sheet p-4 sm:p-6 space-y-5">
                <header className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-[rgba(16,24,40,0.14)] pb-3.5">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[11px]">
                    <span className="rounded-sm border border-[rgba(29,95,191,0.3)] bg-[rgba(29,95,191,0.08)] px-2 py-0.5 font-bold text-[#1D5FBF]">
                      INTERACTIVE SAMPLE CASE
                    </span>
                    <span className="font-bold text-[#101828] tabular-nums">{sampleCase.ledgerId}</span>
                    <span className="text-[#98A2B3]" aria-hidden="true">
                      ·
                    </span>
                    <span className="text-[#344054] tabular-nums">{sampleCase.istTimestamp}</span>
                    <span className="text-[#475467] tabular-nums">
                      ({formatUtcSealTimestamp(sampleCase.timestampIso)})
                    </span>
                  </div>
                </header>

                <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex items-center gap-2 text-[#B3122F]">
                      <AlertTriangle className="w-5 h-5 shrink-0" aria-hidden="true" />
                      <h3 className="text-lg sm:text-xl font-bold tracking-tight">
                        {tVerdict(sampleCase.analysis.verdict)} — {sampleCase.analysis.scamLabel}
                      </h3>
                    </div>
                    <p className="text-sm text-[#101828] leading-relaxed">
                      {sampleCase.plainLanguageSummary}
                    </p>
                  </div>

                  <div className="rounded-sm border border-[rgba(179,18,47,0.3)] bg-[rgba(179,18,47,0.06)] px-3.5 py-2.5 text-left sm:text-right shrink-0">
                    <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#B3122F]">
                      Sample Risk Score
                    </div>
                    <div className="font-mono text-2xl font-bold text-[#101828] tabular-nums">
                      {sampleCase.analysis.breakdown.totalScore}
                      <span className="text-xs font-normal text-[#475467]"> / 100</span>
                    </div>
                  </div>
                </div>

                <div className="space-y-3">
                  <div className="rounded-sm border border-[rgba(16,24,40,0.14)] bg-white p-3 space-y-1">
                    <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#475467]">
                      Sample Threat Payload ({sampleCase.fileName})
                    </div>
                    <p className="font-mono text-xs text-[#101828] leading-relaxed break-words">
                      {sampleCase.sampleInputText}
                    </p>
                  </div>

                  <LinkXRayCard urlIndicators={sampleCase.analysis.urlIndicators} tone="casefile" />
                </div>

                <div className="rounded-sm border border-[rgba(16,24,40,0.14)] bg-white p-3.5 flex flex-wrap items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#475467]">
                      {t('dossier.sha256')}
                    </div>
                    <div className="font-mono text-xs text-[#101828] break-all mt-0.5">
                      {sampleCase.sha256}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard.writeText(sampleCase.sha256);
                      setCopiedSha(true);
                      setTimeout(() => setCopiedSha(false), 1600);
                    }}
                    className="inline-flex min-h-[44px] items-center gap-1.5 rounded-sm border border-[rgba(16,24,40,0.2)] bg-[#F8FAFC] px-3 py-2 text-xs font-semibold text-[#101828] hover:border-[#1D5FBF]"
                  >
                    {copiedSha ? (
                      <Check className="w-3.5 h-3.5 text-[#0F6B45]" aria-hidden="true" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                    <span>{copiedSha ? t('scanner.copied') : 'Copy Hash'}</span>
                  </button>
                </div>

                <div className="space-y-2">
                  <div className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#344054]">
                    {t('dossier.matrixTitle')}
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    {sampleCase.subsystems.map((sub) => (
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
                        <p className="text-[11px] text-[#344054] leading-snug">{sub.summary}</p>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
                  {sampleCase.actionSteps.map((st, idx) => (
                    <div
                      key={idx}
                      className="rounded-sm border border-[rgba(16,24,40,0.12)] bg-white p-3 space-y-1"
                    >
                      <div className="flex items-center gap-1.5 text-xs font-bold text-[#101828]">
                        <CheckCircle2 className="w-3.5 h-3.5 text-[#0F6B45] shrink-0" aria-hidden="true" />
                        <span>{st.title}</span>
                      </div>
                      <p className="text-[11px] text-[#344054] leading-relaxed">{st.detail}</p>
                    </div>
                  ))}
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2.5 border-t border-[rgba(16,24,40,0.14)] pt-3.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setPrintOpen(true)}
                      className="inline-flex min-h-[44px] items-center gap-1.5 rounded-sm bg-[#1D5FBF] px-3.5 py-2 text-xs font-bold text-white hover:bg-[#174E9E]"
                    >
                      <Printer className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>{t('dossier.downloadReport')}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        handleCloseModal();
                        onRunLiveSample(sampleCase.sampleInputText, sampleCase.fileName);
                      }}
                      className="inline-flex min-h-[44px] items-center gap-1.5 rounded-sm border border-[rgba(16,24,40,0.22)] bg-white px-3.5 py-2 text-xs font-bold text-[#101828] hover:border-[#1D5FBF] hover:text-[#1D5FBF]"
                    >
                      <Play className="w-3.5 h-3.5 text-[#1D5FBF]" aria-hidden="true" />
                      <span>{t('sample.runLiveCta')}</span>
                    </button>
                  </div>

                  <button
                    type="button"
                    onClick={handleCloseModal}
                    className="inline-flex min-h-[44px] items-center gap-1.5 rounded-sm border border-[rgba(16,24,40,0.2)] bg-transparent px-3.5 py-2 text-xs font-semibold text-[#344054] hover:border-[#101828] hover:text-[#101828]"
                  >
                    <span>Close Sample Dossier</span>
                  </button>
                </div>
              </article>
            </div>
          </div>
        </div>
      )}

      {/* How Veridex Protects Your Data — 3-Point Architecture Strip */}
      <section aria-label="How Veridex Protects Your Data" className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 px-1">
          <h2 className="text-sm font-bold uppercase tracking-wider text-[#8A94A6] flex items-center gap-2">
            <Lock className="w-4 h-4 text-[#7DB2FF]" aria-hidden="true" />
            <span>How Veridex Protects Your Data</span>
          </h2>
          <span className="font-mono text-[11px] text-[#7DB2FF]">
            ZERO-LEAK PRIVACY ARCHITECTURE
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {DATA_PROTECTION_PILLARS.map((pillar) => {
            const Icon = pillar.icon;
            return (
              <article
                key={pillar.step}
                className="vx-bench-panel rounded-2xl p-5 space-y-2.5 flex flex-col justify-between"
              >
                <div className="space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="w-9 h-9 rounded-lg bg-[#7DB2FF]/12 border border-[#7DB2FF]/30 flex items-center justify-center">
                      <Icon className="w-4 h-4 text-[#7DB2FF]" aria-hidden="true" />
                    </div>
                    <span className="font-mono text-[11px] font-bold tracking-wider text-[#7DB2FF]">
                      {pillar.step} · {pillar.tag}
                    </span>
                  </div>
                  <h3 className="text-sm font-bold text-[#F1F5F9]">{pillar.title}</h3>
                  <p className="text-xs text-[#8A94A6] leading-relaxed">{pillar.description}</p>
                </div>
              </article>
            );
          })}
        </div>
      </section>

      {/* 3-Column "Who Veridex Protects" Strip */}
      <section aria-label={t('protects.heading')} className="space-y-3">
        <div className="flex items-center justify-between gap-2 px-1">
          <h2 className="text-sm font-bold uppercase tracking-wider text-[#8A94A6] flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[#7DB2FF]" aria-hidden="true" />
            <span>{t('protects.heading')}</span>
          </h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <article className="vx-bench-panel rounded-2xl p-5 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="w-9 h-9 rounded-lg bg-[#7DB2FF]/12 border border-[#7DB2FF]/30 flex items-center justify-center">
                <Users className="w-4 h-4 text-[#7DB2FF]" aria-hidden="true" />
              </div>
              <span className="font-mono text-[10px] font-semibold tracking-wider text-[#8A94A6]">
                1930 HELPLINE · CHAKSHU
              </span>
            </div>
            <h3 className="text-sm font-bold text-[#F1F5F9]">{t('protects.citizensTitle')}</h3>
            <p className="text-xs text-[#8A94A6] leading-relaxed">{t('protects.citizensDesc')}</p>
          </article>

          <article className="vx-bench-panel rounded-2xl p-5 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="w-9 h-9 rounded-lg bg-[#7DB2FF]/12 border border-[#7DB2FF]/30 flex items-center justify-center">
                <Newspaper className="w-4 h-4 text-[#7DB2FF]" aria-hidden="true" />
              </div>
              <span className="font-mono text-[10px] font-semibold tracking-wider text-[#8A94A6]">
                EXIF / C2PA · SHA-256
              </span>
            </div>
            <h3 className="text-sm font-bold text-[#F1F5F9]">{t('protects.journalistsTitle')}</h3>
            <p className="text-xs text-[#8A94A6] leading-relaxed">{t('protects.journalistsDesc')}</p>
          </article>

          <article className="vx-bench-panel rounded-2xl p-5 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="w-9 h-9 rounded-lg bg-[#7DB2FF]/12 border border-[#7DB2FF]/30 flex items-center justify-center">
                <Briefcase className="w-4 h-4 text-[#7DB2FF]" aria-hidden="true" />
              </div>
              <span className="font-mono text-[10px] font-semibold tracking-wider text-[#8A94A6]">
                BSA SEC. 63 · ED25519
              </span>
            </div>
            <h3 className="text-sm font-bold text-[#F1F5F9]">{t('protects.legalTitle')}</h3>
            <p className="text-xs text-[#8A94A6] leading-relaxed">{t('protects.legalDesc')}</p>
          </article>
        </div>
      </section>

      {/* Official Entity Trust & Governance Credentials Strip (MSME / BHASKAR) */}
      <section
        aria-label="Entity Trust Credentials"
        className="vx-bench-panel rounded-2xl p-4 sm:p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
      >
        <div className="flex items-start gap-3 min-w-0">
          <div className="w-9 h-9 rounded-lg bg-[#7DB2FF]/12 border border-[#7DB2FF]/30 flex items-center justify-center shrink-0 mt-0.5">
            <Award className="w-4 h-4 text-[#7DB2FF]" aria-hidden="true" />
          </div>
          <div className="space-y-1 min-w-0">
            <div className="font-mono text-[11px] font-bold uppercase tracking-[0.14em] text-[#7DB2FF]">
              VERIDEX SHIELD · INDIAN CYBER DEFENSE ENTITY
            </div>
            <p className="text-xs text-[#8A94A6] leading-relaxed">
              Built in India under MSME Udyam &amp; BHASKAR (Startup India) digital public-safety standards, engineered for DPDP-aligned zero-retention forensic triage and Bharatiya Sakshya Adhiniyam (BSA) Section 63 evidence preservation.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0 font-mono text-[11px]">
          <span className="rounded-md border border-[rgba(125,178,255,0.3)] bg-[#05080F] px-2.5 py-1.5 text-[#E8EEF7]">
            MSME UDYAM ENTITY
          </span>
          <span className="rounded-md border border-[rgba(125,178,255,0.3)] bg-[#05080F] px-2.5 py-1.5 text-[#E8EEF7]">
            BHASKAR ECOSYSTEM
          </span>
          <span className="rounded-md border border-[rgba(148,163,184,0.22)] bg-[#05080F] px-2.5 py-1.5 text-[#8A94A6]">
            DPDP ZERO-RETENTION
          </span>
        </div>
      </section>

      <ForensicPrintModal open={printOpen} data={printPayload} onClose={() => setPrintOpen(false)} />
    </div>
  );
};
