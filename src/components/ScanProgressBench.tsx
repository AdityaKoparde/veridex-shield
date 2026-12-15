import React from 'react';
import { CheckCircle2, Loader2 } from 'lucide-react';
import type { SupportedLanguage } from '../data/veridexData';
import type { ThreatVerdict } from '../utils/scamEngine';
import { useLanguage } from '../contexts/LanguageContext';

interface ScanProgressBenchProps {
  language: SupportedLanguage;
  isAnalyzing: boolean;
  scanPhase: 'idle' | 'hashing' | 'triage' | 'complete';
  scanStage: 1 | 2 | 3 | 4;
  scanElapsedMs: number;
  scanDurationMs: number | null;
  activeVerdict?: ThreatVerdict | null;
  activeLedgerId?: string | null;
}

const ENGLISH_STAGE_LABELS: Record<1 | 2 | 3 | 4, string> = {
  1: 'Hashing & Local Triage',
  2: 'Threat Feeds & Cache',
  3: '8-Engine Parallel Analysis',
  4: 'Ed25519 Seal',
};

export const ScanProgressBench: React.FC<ScanProgressBenchProps> = ({
  language,
  isAnalyzing,
  scanPhase,
  scanStage,
  scanElapsedMs,
  scanDurationMs,
  activeVerdict,
  activeLedgerId,
}) => {
  const { t, tVerdict } = useLanguage();

  const stageLabel = (stage: 1 | 2 | 3 | 4): string => {
    if (language === 'en') {
      return ENGLISH_STAGE_LABELS[stage];
    }
    if (stage === 1) return t('scanner.stage1Title');
    if (stage === 2) return t('scanner.stage2Title');
    if (stage === 3) return t('scanner.stage3Title');
    return t('scanner.stage4Title');
  };

  if (isAnalyzing) {
    return (
      <div
        role="status"
        aria-live="polite"
        aria-label="Real-Time Examination Bench Progress"
        className="rounded-xl border border-[rgba(125,178,255,0.35)] bg-[#05080F]/90 p-3.5 space-y-3"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="inline-flex items-center gap-2 font-medium text-[#E8EEF7]">
            <Loader2 className="w-3.5 h-3.5 animate-spin text-[#7DB2FF] shrink-0" aria-hidden="true" />
            <span>{stageLabel(scanStage)}</span>
          </span>
          <span className="font-mono text-[11px] font-medium text-[#7DB2FF] tabular-nums shrink-0">
            Stage {scanStage}/4 · {(scanElapsedMs / 1000).toFixed(1)}s
          </span>
        </div>

        <div className="h-1.5 w-full rounded-full bg-[#111A2E] overflow-hidden">
          <div
            className="h-full rounded-full bg-[#7DB2FF] transition-all duration-200"
            style={{ width: `${scanStage * 25}%` }}
          />
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 text-[11px]">
          {([1, 2, 3, 4] as const).map((stepStage) => {
            const done = scanStage > stepStage;
            const active = scanStage === stepStage;
            return (
              <div
                key={stepStage}
                className={`flex items-center gap-2 rounded-lg border px-2.5 py-2 font-medium transition-colors duration-150 ${
                  done
                    ? 'border-[#34D399]/35 bg-[#34D399]/10 text-[#E8EEF7]'
                    : active
                      ? 'border-[rgba(125,178,255,0.45)] bg-[#111A2E] text-[#E8EEF7]'
                      : 'border-[rgba(148,163,184,0.14)] bg-[#0B1120] text-[#8A94A6]'
                }`}
              >
                {done ? (
                  <CheckCircle2 className="w-3.5 h-3.5 shrink-0 text-[#34D399]" aria-hidden="true" />
                ) : active ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0 text-[#7DB2FF]" aria-hidden="true" />
                ) : (
                  <span
                    className="w-3.5 h-3.5 rounded-full border border-[rgba(148,163,184,0.35)] shrink-0"
                    aria-hidden="true"
                  />
                )}
                <span className="truncate">{stageLabel(stepStage)}</span>
              </div>
            );
          })}
        </div>
      </div>
    );
  }

  if (scanPhase === 'complete' && activeVerdict && activeLedgerId) {
    return (
      <div
        role="status"
        aria-live="polite"
        className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#34D399]/35 bg-[#34D399]/10 px-3.5 py-2 text-xs"
      >
        <span className="inline-flex items-center gap-1.5 font-semibold text-[#34D399]">
          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>
            {t('scanner.checkFinished')}
            {scanDurationMs ? ` ${t('scanner.inSeconds', { sec: (scanDurationMs / 1000).toFixed(1) })}` : ''}
          </span>
        </span>
        <span className="font-mono text-[11px] font-medium text-[#E8EEF7] tabular-nums">
          {activeLedgerId} · {tVerdict(activeVerdict).toUpperCase()}
        </span>
      </div>
    );
  }

  return null;
};
