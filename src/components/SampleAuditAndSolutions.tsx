import React, { useMemo, useState } from 'react';
import {
  Briefcase,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  FileCheck2,
  Newspaper,
  Play,
  Printer,
  ShieldCheck,
  Users,
} from 'lucide-react';
import { getSampleAuditCase } from '../data/sampleAuditData';
import { ForensicPrintModal, type ForensicDossierPrintData } from './ForensicPrintModal';
import { useLanguage } from '../contexts/LanguageContext';

interface SampleAuditAndSolutionsProps {
  onRunLiveSample: (payload: string, fileName: string) => void;
  sampleOpen?: boolean;
  onToggleSample?: (next: boolean) => void;
  sampleSectionRef?: React.RefObject<HTMLElement | null>;
}

export const SampleAuditAndSolutions: React.FC<SampleAuditAndSolutionsProps> = ({
  onRunLiveSample,
  sampleOpen,
  onToggleSample,
  sampleSectionRef,
}) => {
  const { t, tVerdict } = useLanguage();
  const [internalOpen, setInternalOpen] = useState(false);
  const [copiedSha, setCopiedSha] = useState(false);
  const [printOpen, setPrintOpen] = useState(false);

  const isOpen = sampleOpen !== undefined ? sampleOpen : internalOpen;
  const setOpen = (next: boolean) => {
    if (onToggleSample) onToggleSample(next);
    setInternalOpen(next);
  };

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
    <div className="max-w-5xl mx-auto space-y-6 pt-2">
      {/* Interactive Sample Audit Card */}
      <section
        ref={sampleSectionRef}
        id="sample-audit-showcase"
        aria-label={t('sample.badge')}
        className="hud-card rounded-2xl overflow-hidden scroll-mt-24"
      >
        <div className="p-5 sm:p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1.5 min-w-0">
            <div className="inline-flex items-center gap-2 font-mono text-[11px] font-bold tracking-wider text-[#00F0FF]">
              <FileCheck2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>{t('sample.badge')}</span>
              <span className="text-slate-500">·</span>
              <span className="text-slate-300">{sampleCase.ledgerId}</span>
            </div>
            <h2 className="text-base sm:text-lg font-bold text-white">{t('sample.title')}</h2>
            <p className="text-xs sm:text-sm text-slate-400 leading-relaxed max-w-2xl">
              {t('sample.subtitle')}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setOpen(!isOpen)}
              aria-expanded={isOpen}
              className="inline-flex items-center gap-2 rounded-xl border border-[#00F0FF]/40 bg-[#00F0FF]/12 px-4 py-2.5 text-xs font-bold text-[#00F0FF] hover:bg-[#00F0FF]/20 transition-colors"
            >
              <span>{isOpen ? t('sample.hideCta') : t('sample.inspectCta')}</span>
              {isOpen ? (
                <ChevronUp className="w-4 h-4" aria-hidden="true" />
              ) : (
                <ChevronDown className="w-4 h-4" aria-hidden="true" />
              )}
            </button>

            <button
              type="button"
              onClick={() => onRunLiveSample(sampleCase.sampleInputText, sampleCase.fileName)}
              className="inline-flex items-center gap-2 rounded-xl border border-white/15 bg-white/5 px-4 py-2.5 text-xs font-semibold text-white hover:border-[#00F0FF]/50 hover:text-[#00F0FF] transition-colors"
            >
              <Play className="w-3.5 h-3.5 text-[#00F0FF]" aria-hidden="true" />
              <span>{t('sample.runLiveCta')}</span>
            </button>
          </div>
        </div>

        {isOpen && (
          <div className="border-t border-white/10 bg-[#060B19]/65 p-5 sm:p-6 space-y-5">
            {/* Layer 1 Summary Row */}
            <div className="rounded-xl border border-[#FF2E63]/35 bg-[#1B0B1A]/65 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-bold uppercase tracking-wider text-[#FF2E63]">
                    {tVerdict(sampleCase.analysis.verdict)}
                  </span>
                  <span className="text-slate-500">·</span>
                  <span className="font-mono font-bold text-white tabular-nums">
                    {sampleCase.analysis.breakdown.totalScore} / 100
                  </span>
                  <span className="text-slate-500">·</span>
                  <span className="text-slate-300">{sampleCase.channelLabel}</span>
                </div>
                <p className="text-xs sm:text-sm text-slate-200 leading-relaxed">
                  {sampleCase.plainLanguageSummary}
                </p>
              </div>

              <button
                type="button"
                onClick={() => setPrintOpen(true)}
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-white/10 border border-white/15 px-4 py-2.5 text-xs font-bold text-white hover:border-[#00F0FF]/60 hover:text-[#00F0FF] transition-colors whitespace-nowrap shrink-0"
              >
                <Printer className="w-4 h-4 text-[#00F0FF]" aria-hidden="true" />
                <span>{t('dossier.downloadReport')}</span>
              </button>
            </div>

            {/* Layer 2 Telemetry Grid */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
              <div className="rounded-xl border border-white/10 bg-[#0B132B]/70 p-3.5">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  {t('dossier.ledgerId')}
                </div>
                <div className="font-mono font-bold text-[#00F0FF] mt-1">{sampleCase.ledgerId}</div>
              </div>
              <div className="rounded-xl border border-white/10 bg-[#0B132B]/70 p-3.5">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  {t('dossier.timestampIst')}
                </div>
                <div className="font-mono text-white mt-1">{sampleCase.istTimestamp}</div>
              </div>
              <div className="rounded-xl border border-white/10 bg-[#0B132B]/70 p-3.5">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  {t('dossier.timestampIso')}
                </div>
                <div className="font-mono text-slate-300 mt-1">{sampleCase.timestampIso}</div>
              </div>
            </div>

            <div className="rounded-xl border border-white/10 bg-[#0B132B]/70 p-3.5 flex flex-wrap items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  {t('dossier.sha256')}
                </div>
                <div className="font-mono text-xs text-slate-200 break-all mt-0.5">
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
                className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-white/5 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-[#00F0FF]/50"
              >
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{copiedSha ? t('scanner.copied') : 'Copy Hash'}</span>
              </button>
            </div>

            {/* Subsystem Confidence Matrix */}
            <div className="space-y-2.5">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                {t('dossier.matrixTitle')}
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {sampleCase.subsystems.map((sub) => (
                  <div
                    key={sub.id}
                    className="rounded-xl border border-white/10 bg-[#0B132B]/70 p-3.5 space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-bold text-white">{sub.name}</span>
                      <span
                        className={`font-mono font-bold tabular-nums ${
                          sub.confidence >= 70
                            ? 'text-[#FF8AA8]'
                            : sub.confidence >= 35
                              ? 'text-amber-300'
                              : 'text-[#00F0FF]'
                        }`}
                      >
                        {sub.confidence}% · {sub.state}
                      </span>
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-white/10 overflow-hidden">
                      <div
                        className={`h-full rounded-full ${
                          sub.confidence >= 70
                            ? 'bg-[#FF2E63]'
                            : sub.confidence >= 35
                              ? 'bg-amber-400'
                              : 'bg-[#00F0FF]'
                        }`}
                        style={{ width: `${sub.confidence}%` }}
                      />
                    </div>
                    <p className="text-[11px] text-slate-400 leading-relaxed">{sub.summary}</p>
                  </div>
                ))}
              </div>
            </div>

            {/* Action Steps Preview */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {sampleCase.actionSteps.map((st, idx) => (
                <div key={idx} className="rounded-xl border border-white/10 bg-[#0B132B]/55 p-3.5 space-y-1">
                  <div className="flex items-center gap-1.5 text-xs font-bold text-white">
                    <CheckCircle2 className="w-3.5 h-3.5 text-[#00F0FF] shrink-0" aria-hidden="true" />
                    <span>{st.title}</span>
                  </div>
                  <p className="text-[11px] text-slate-400 leading-relaxed">{st.detail}</p>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* Clean 3-Column "Who Veridex Protects" Strip */}
      <section aria-label={t('protects.heading')} className="space-y-3">
        <div className="flex items-center justify-between gap-2 px-1">
          <h2 className="text-sm font-bold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[#00F0FF]" aria-hidden="true" />
            <span>{t('protects.heading')}</span>
          </h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <article className="hud-card rounded-2xl p-5 space-y-2.5">
            <div className="w-9 h-9 rounded-xl bg-[#00F0FF]/10 border border-[#00F0FF]/30 flex items-center justify-center">
              <Users className="w-4 h-4 text-[#00F0FF]" aria-hidden="true" />
            </div>
            <h3 className="text-sm font-bold text-white">{t('protects.citizensTitle')}</h3>
            <p className="text-xs text-slate-400 leading-relaxed">{t('protects.citizensDesc')}</p>
          </article>

          <article className="hud-card rounded-2xl p-5 space-y-2.5">
            <div className="w-9 h-9 rounded-xl bg-[#00F0FF]/10 border border-[#00F0FF]/30 flex items-center justify-center">
              <Newspaper className="w-4 h-4 text-[#00F0FF]" aria-hidden="true" />
            </div>
            <h3 className="text-sm font-bold text-white">{t('protects.journalistsTitle')}</h3>
            <p className="text-xs text-slate-400 leading-relaxed">{t('protects.journalistsDesc')}</p>
          </article>

          <article className="hud-card rounded-2xl p-5 space-y-2.5">
            <div className="w-9 h-9 rounded-xl bg-[#00F0FF]/10 border border-[#00F0FF]/30 flex items-center justify-center">
              <Briefcase className="w-4 h-4 text-[#00F0FF]" aria-hidden="true" />
            </div>
            <h3 className="text-sm font-bold text-white">{t('protects.legalTitle')}</h3>
            <p className="text-xs text-slate-400 leading-relaxed">{t('protects.legalDesc')}</p>
          </article>
        </div>
      </section>

      <ForensicPrintModal open={printOpen} data={printPayload} onClose={() => setPrintOpen(false)} />
    </div>
  );
};
