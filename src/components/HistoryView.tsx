import React, { useMemo, useState } from 'react';
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Cloud,
  Copy,
  Database,
  Download,
  ExternalLink,
  FileText,
  HelpCircle,
  Lock,
  LogIn,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Trash2,
  X,
  XCircle,
} from 'lucide-react';
import {
  QA_DIRECTORY,
  RESEARCH_DATASETS,
  type ResearchDatasetItem,
} from '../data/veridexData';
import {
  analyzeThreatDeterministic,
  computeEvaluationMetrics,
  type ThreatVerdict,
} from '../utils/scamEngine';
import {
  formatCaseLedgerId,
  formatIstTimestamp,
  generateForensicPdf,
} from '../utils/forensics';
import { AndroidCompanionView } from './AndroidCompanionView';
import { AdminPortalPanel } from './AdminPortalPanel';
import { sanitizePlainInput, sanitizeSafeHref } from '../utils/urlSanitizer';
import { useLanguage } from '../contexts/LanguageContext';

export interface HistoryRecordItem {
  id: string;
  channel: string;
  inputPreview: string;
  verdict: ThreatVerdict;
  riskScore: number;
  scamCategory: string;
  sha256: string;
  feedbackStatus: 'unreviewed' | 'correct' | 'incorrect';
  groundTruth: ThreatVerdict | '';
  adminNote: string;
  devicePlatform: 'web' | 'android';
  createdAt: string;
  source?: 'firestore' | 'server_admin' | 'turso_user' | 'session';
}

export interface RadarIndicatorItem {
  id: string;
  indicator: string;
  indicatorType: 'url' | 'upi' | 'phone' | 'apk_hash';
  threatLevel: ThreatVerdict;
  category: string;
  reportCount: number;
  verified: boolean;
  createdAt: string;
}

export interface ServerAdminStatus {
  configured: boolean;
  needsBootstrap: boolean;
  envOverrideActive: boolean;
  authenticated: boolean;
  adminUserId: string | null;
}

export interface HistoryEvaluationResearchViewProps {
  records: HistoryRecordItem[];
  radarItems: RadarIndicatorItem[];
  isGoogleSignedIn: boolean;
  isGoogleAdmin: boolean;
  googleEmail: string | null;
  pairedDevices: Array<{ id: string; platform: string; deviceName: string; appVersion: string }>;
  onGoogleSignIn: () => void;
  onGoogleSignOut: () => void;
  onUpdateFeedback: (params: {
    record: HistoryRecordItem;
    feedbackStatus: 'correct' | 'incorrect';
    groundTruth: ThreatVerdict;
    adminNote: string;
  }) => Promise<void>;
  onDeleteRecord: (record: HistoryRecordItem) => Promise<void>;
  onAddRadarIndicator: (params: {
    indicator: string;
    indicatorType: 'url' | 'upi' | 'phone' | 'apk_hash';
    threatLevel: ThreatVerdict;
    category: string;
  }) => Promise<void>;
  onDeleteRadarIndicator: (id: string) => Promise<void>;
  onRequestDeleteAccount: () => void;
  onOpenPrivacyPolicy: () => void;
  serverAdminToken: string | null;
  serverAdminStatus: ServerAdminStatus;
  onAdminBootstrap: (
    userId: string,
    password: string
  ) => Promise<{ ok: boolean; error?: string }>;
  onAdminLogin: (
    userId: string,
    password: string
  ) => Promise<{ ok: boolean; error?: string }>;
  onAdminGoogleLogin?: () => Promise<{ ok: boolean; error?: string }>;
  onAdminLogout: () => void;
}

type VerdictFilter = 'All' | ThreatVerdict;

const VERDICTS: ThreatVerdict[] = ['Safe', 'Suspicious', 'Potentially Fraudulent'];
const DATASET_FILTERS: Array<'All' | ResearchDatasetItem['category']> = [
  'All',
  'Phishing URLs',
  'SMS Spam',
  'Labeled Examples',
];

function getVerdictBadgeClasses(verdict: ThreatVerdict): string {
  if (verdict === 'Potentially Fraudulent') {
    return 'border-[#B3122F]/55 bg-[#B3122F]/18 text-[#F8A5B3]';
  }
  if (verdict === 'Suspicious') {
    return 'border-amber-500/45 bg-amber-500/12 text-amber-200';
  }
  return 'border-emerald-500/40 bg-emerald-500/12 text-emerald-200';
}

function getCaseFileVerdictClasses(verdict: ThreatVerdict): string {
  if (verdict === 'Potentially Fraudulent') {
    return 'border-[#B3122F]/35 bg-[#B3122F]/10 text-[#991B1B]';
  }
  if (verdict === 'Suspicious') {
    return 'border-amber-700/30 bg-amber-600/12 text-[#92400E]';
  }
  return 'border-emerald-800/30 bg-emerald-700/12 text-[#065F46]';
}

function truncateHash(sha256: string): string {
  if (!sha256) return '—';
  if (sha256.length <= 24) return sha256;
  return `${sha256.slice(0, 16)}…${sha256.slice(-8)}`;
}

function formatScamCategoryLabel(raw: string): string {
  if (!raw) return 'General Triage';
  if (raw.includes('_') && !raw.includes(' ')) {
    return raw
      .split('_')
      .filter(Boolean)
      .map((part) => (part.toLowerCase() === 'upi' || part.toLowerCase() === 'apk' ? part.toUpperCase() : part[0].toUpperCase() + part.slice(1)))
      .join(' ');
  }
  return raw;
}

export const HistoryView: React.FC<HistoryEvaluationResearchViewProps> = ({
  records,
  radarItems,
  isGoogleSignedIn,
  isGoogleAdmin,
  googleEmail,
  pairedDevices,
  onGoogleSignIn,
  onGoogleSignOut,
  onUpdateFeedback,
  onDeleteRecord,
  onAddRadarIndicator,
  onDeleteRadarIndicator,
  onRequestDeleteAccount,
  onOpenPrivacyPolicy,
  serverAdminToken,
  serverAdminStatus,
  onAdminBootstrap,
  onAdminLogin,
  onAdminGoogleLogin,
  onAdminLogout,
}) => {
  const { t, tVerdict } = useLanguage();
  const isAnySignedIn = isGoogleSignedIn;
  const activeIdentityLabel = googleEmail || 'Signed-In Account';
  const [subTab, setSubTab] = useState<'history' | 'evaluation' | 'datasets' | 'qa' | 'sync' | 'admin'>('history');

  const [historySearch, setHistorySearch] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<VerdictFilter>('All');
  const [editingRecordId, setEditingRecordId] = useState<string | null>(null);
  const [overrideVerdict, setOverrideVerdict] = useState<ThreatVerdict>('Potentially Fraudulent');
  const [overrideNote, setOverrideNote] = useState('');
  const [actionBusyId, setActionBusyId] = useState<string | null>(null);
  const [copiedHashId, setCopiedHashId] = useState<string | null>(null);
  const [activeDossierRecord, setActiveDossierRecord] = useState<HistoryRecordItem | null>(null);
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);
  const [clearingAll, setClearingAll] = useState(false);

  const [newIndicator, setNewIndicator] = useState('');
  const [newIndicatorType, setNewIndicatorType] = useState<'url' | 'upi' | 'phone' | 'apk_hash'>('url');
  const [newThreatLevel, setNewThreatLevel] = useState<ThreatVerdict>('Potentially Fraudulent');
  const [newCategory, setNewCategory] = useState('Viral WhatsApp Referral');

  const [datasetFilter, setDatasetFilter] = useState<'All' | ResearchDatasetItem['category']>('All');
  const [datasetQuery, setDatasetQuery] = useState('');
  const [qaQuery, setQaQuery] = useState('');

  const hasAdminAccess = isGoogleAdmin;

  const canDeleteRecord = (rec: HistoryRecordItem) =>
    rec.source === 'session' ||
    rec.source === 'firestore' ||
    rec.source === 'turso_user' ||
    hasAdminAccess;

  const removableRecords = useMemo(
    () => records.filter((rec) => canDeleteRecord(rec)),
    [records, hasAdminAccess]
  );

  const verdictCounts = useMemo(() => {
    let critical = 0;
    let suspicious = 0;
    let safe = 0;
    for (const r of records) {
      if (r.verdict === 'Potentially Fraudulent') critical += 1;
      else if (r.verdict === 'Suspicious') suspicious += 1;
      else safe += 1;
    }
    return {
      All: records.length,
      'Potentially Fraudulent': critical,
      Suspicious: suspicious,
      Safe: safe,
    } as Record<VerdictFilter, number>;
  }, [records]);

  const filteredRecords = useMemo(() => {
    const q = historySearch.trim().toLowerCase();
    return records.filter((r) => {
      if (verdictFilter !== 'All' && r.verdict !== verdictFilter) return false;
      if (!q) return true;
      const caseId = formatCaseLedgerId(r.id, r.sha256, r.createdAt).toLowerCase();
      return (
        caseId.includes(q) ||
        r.inputPreview.toLowerCase().includes(q) ||
        r.scamCategory.toLowerCase().includes(q) ||
        r.verdict.toLowerCase().includes(q) ||
        r.channel.toLowerCase().includes(q) ||
        r.sha256.toLowerCase().includes(q)
      );
    });
  }, [records, historySearch, verdictFilter]);

  const activeDossierAnalysis = useMemo(() => {
    if (!activeDossierRecord) return null;
    const base = analyzeThreatDeterministic(activeDossierRecord.inputPreview);
    return {
      ...base,
      verdict: activeDossierRecord.verdict,
      scamLabel: activeDossierRecord.scamCategory || base.scamLabel,
      breakdown: {
        ...base.breakdown,
        totalScore: activeDossierRecord.riskScore,
      },
    };
  }, [activeDossierRecord]);

  const evalSummary = useMemo(() => {
    return computeEvaluationMetrics(
      records.map((r) => ({
        id: r.id,
        predicted: r.verdict,
        groundTruth: r.groundTruth,
        feedbackStatus: r.feedbackStatus,
      }))
    );
  }, [records]);

  const fpRecords = useMemo(
    () => records.filter((r) => evalSummary.falsePositives.includes(r.id)),
    [records, evalSummary.falsePositives]
  );

  const fnRecords = useMemo(
    () => records.filter((r) => evalSummary.falseNegatives.includes(r.id)),
    [records, evalSummary.falseNegatives]
  );

  const filteredDatasets = useMemo(() => {
    const q = datasetQuery.trim().toLowerCase();
    return RESEARCH_DATASETS.filter((ds) => {
      const catOk = datasetFilter === 'All' || ds.category === datasetFilter;
      const textOk =
        !q ||
        ds.name.toLowerCase().includes(q) ||
        ds.focus.toLowerCase().includes(q) ||
        ds.samplePattern.toLowerCase().includes(q);
      return catOk && textOk;
    });
  }, [datasetFilter, datasetQuery]);

  const filteredQa = useMemo(() => {
    const q = qaQuery.trim().toLowerCase();
    if (!q) return QA_DIRECTORY;
    return QA_DIRECTORY.filter(
      (item) =>
        item.title.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q) ||
        item.whatHappened.toLowerCase().includes(q) ||
        item.immediateSolution.toLowerCase().includes(q)
    );
  }, [qaQuery]);

  const handleCopySha256 = async (rec: HistoryRecordItem) => {
    if (!rec.sha256) return;
    try {
      await navigator.clipboard.writeText(rec.sha256);
    } catch {
      const textarea = document.createElement('textarea');
      textarea.value = rec.sha256;
      textarea.style.position = 'fixed';
      textarea.style.opacity = '0';
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand('copy');
      document.body.removeChild(textarea);
    }
    setCopiedHashId(rec.id);
    window.setTimeout(() => {
      setCopiedHashId((curr) => (curr === rec.id ? null : curr));
    }, 1800);
  };

  const handleExportRecordPdf = (rec: HistoryRecordItem) => {
    const base = analyzeThreatDeterministic(rec.inputPreview);
    const ledgerId = formatCaseLedgerId(rec.id, rec.sha256, rec.createdAt);
    generateForensicPdf({
      reportId: rec.id,
      ledgerId,
      timestampIso: rec.createdAt,
      istTimestamp: formatIstTimestamp(rec.createdAt),
      inputPreview: rec.inputPreview,
      sha256: rec.sha256 || ledgerId,
      analysis: {
        ...base,
        verdict: rec.verdict,
        scamLabel: rec.scamCategory || base.scamLabel,
        breakdown: {
          ...base.breakdown,
          totalScore: rec.riskScore,
        },
      },
      aiSummary: rec.adminNote || undefined,
    });
  };

  const handleClearRemovableHistory = async () => {
    if (removableRecords.length === 0) {
      setConfirmClearOpen(false);
      return;
    }
    setClearingAll(true);
    try {
      for (const rec of removableRecords) {
        await onDeleteRecord(rec);
      }
      setConfirmClearOpen(false);
    } finally {
      setClearingAll(false);
    }
  };

  const handleExportJson = () => {
    const blob = new Blob([JSON.stringify({ exportedAt: new Date().toISOString(), records, radarItems }, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `veridex-audit-export-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleExportCsv = () => {
    const header = ['caseId', 'id', 'channel', 'verdict', 'riskScore', 'scamCategory', 'feedbackStatus', 'groundTruth', 'devicePlatform', 'sha256', 'createdAt'];
    const rows = records.map((r) =>
      [
        formatCaseLedgerId(r.id, r.sha256, r.createdAt),
        r.id,
        r.channel,
        r.verdict,
        String(r.riskScore),
        r.scamCategory,
        r.feedbackStatus,
        r.groundTruth,
        r.devicePlatform,
        r.sha256,
        r.createdAt,
      ]
        .map((cell) => `"${String(cell || '').replace(/"/g, '""')}"`)
        .join(',')
    );
    const csv = [header.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `veridex-scans-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const insetFieldClass =
    'rounded-xl border border-slate-400/20 bg-[#05080F] text-[#F8FAFC] placeholder:text-[#8A94A6] focus:outline-none focus:border-[#7DB2FF] focus:ring-1 focus:ring-[#7DB2FF]/40 transition-colors';

  return (
    <div className="max-w-6xl mx-auto space-y-6">
      {/* Header & Sub-Navigation */}
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-slate-400/15 pb-5">
        <div className="space-y-1">
          <div className="font-mono text-[11px] uppercase tracking-[0.16em] text-[#7DB2FF]">
            VERIDEX EVIDENCE LEDGER
          </div>
          <h1 className="text-xl sm:text-2xl font-bold tracking-tight text-[#F8FAFC]">
            {t('hist.title')}
          </h1>
          <p className="text-xs sm:text-sm text-[#8A94A6] max-w-2xl">
            {t('hist.subtitle')}
          </p>
        </div>

        <div
          role="tablist"
          aria-label="History and forensic ledger sections"
          className="flex items-center gap-1 rounded-xl border border-slate-400/15 bg-[#0B1120] p-1 w-full lg:w-auto overflow-x-auto whitespace-nowrap no-scrollbar"
        >
          {(
            [
              ['history', t('hist.tabHistory')],
              ['evaluation', t('hist.tabEval')],
              ['qa', t('hist.tabQa')],
              ['datasets', t('hist.tabDatasets')],
              ['sync', t('hist.tabSync')],
              ['admin', t('hist.tabAdmin')],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={subTab === key}
              onClick={() => setSubTab(key)}
              className={`px-3.5 py-2 min-h-[44px] rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                subTab === key
                  ? 'bg-[#7DB2FF] text-[#05080F]'
                  : 'text-[#8A94A6] hover:text-[#F8FAFC] hover:bg-slate-400/10'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* Sub-Tab 1: Private Personal History & Case Ledger */}
      {subTab === 'history' && (
        <div className="space-y-6">
          {/* Session / Cloud Sync Status Strip */}
          {isAnySignedIn ? (
            <div className="vx-bench-panel px-4 py-3.5 flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-[#8A94A6]">
                <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-emerald-300">
                  <Cloud className="w-3.5 h-3.5" aria-hidden="true" />
                  Synced
                </span>
                <span>
                  {t('hist.syncBanner')}{' '}
                  <strong className="text-[#F8FAFC] break-all">{activeIdentityLabel}</strong>
                </span>
                <button
                  type="button"
                  onClick={onOpenPrivacyPolicy}
                  className="inline-flex items-center min-h-[44px] px-1 text-[#7DB2FF] underline underline-offset-4 hover:text-[#a8cbff]"
                >
                  {t('footer.privacyPolicy')}
                </button>
              </div>
              <button
                type="button"
                onClick={onRequestDeleteAccount}
                className="inline-flex items-center gap-1.5 min-h-[44px] rounded-xl border border-[#B3122F]/55 bg-[#B3122F]/15 px-3.5 py-2 text-xs font-semibold text-[#F8A5B3] hover:bg-[#B3122F] hover:text-[#F8FAFC] transition-colors"
              >
                <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{t('hist.deleteAccount')}</span>
              </button>
            </div>
          ) : (
            <div className="vx-bench-panel px-4 py-3.5 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-start gap-2.5 text-xs text-[#8A94A6] leading-relaxed max-w-2xl">
                <Lock className="w-4 h-4 text-[#7DB2FF] shrink-0 mt-0.5" aria-hidden="true" />
                <span>{t('hist.guestBanner')}</span>
              </div>
              <button
                type="button"
                onClick={onGoogleSignIn}
                className="inline-flex items-center gap-1.5 min-h-[44px] rounded-xl bg-[#7DB2FF] px-4 py-2 text-xs font-bold text-[#05080F] hover:bg-[#99c4ff] transition-colors shrink-0"
              >
                <LogIn className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{t('prof.signInGoogle')}</span>
              </button>
            </div>
          )}

          {/* Case Ledger Main Panel */}
          <section className="vx-bench-panel p-4 sm:p-5 space-y-4">
            {/* Title + Exports + Clear History */}
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1">
                <h2 className="text-sm sm:text-base font-bold text-[#F8FAFC]">
                  {t('hist.pastChecks', { count: filteredRecords.length })}
                </h2>
                <p className="text-xs text-[#8A94A6]">
                  {t('hist.pastChecksNote')}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {hasAdminAccess && (
                  <>
                    <button
                      type="button"
                      onClick={handleExportJson}
                      className="inline-flex items-center gap-1.5 min-h-[44px] rounded-xl border border-slate-400/20 bg-[#05080F] px-3.5 py-2 text-xs font-medium text-[#F8FAFC] hover:border-[#7DB2FF]/60 transition-colors"
                    >
                      <Download className="w-3.5 h-3.5 text-[#7DB2FF]" aria-hidden="true" />
                      <span>Export JSON</span>
                    </button>
                    <button
                      type="button"
                      onClick={handleExportCsv}
                      className="inline-flex items-center gap-1.5 min-h-[44px] rounded-xl border border-slate-400/20 bg-[#05080F] px-3.5 py-2 text-xs font-medium text-[#F8FAFC] hover:border-[#7DB2FF]/60 transition-colors"
                    >
                      <Download className="w-3.5 h-3.5 text-[#7DB2FF]" aria-hidden="true" />
                      <span>Export CSV</span>
                    </button>
                  </>
                )}

                {removableRecords.length > 0 && (
                  <button
                    type="button"
                    onClick={() => setConfirmClearOpen((open) => !open)}
                    className="inline-flex items-center gap-1.5 min-h-[44px] rounded-xl border border-[#B3122F]/45 bg-[#B3122F]/12 px-3.5 py-2 text-xs font-semibold text-[#F8A5B3] hover:bg-[#B3122F] hover:text-[#F8FAFC] transition-colors"
                  >
                    <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Clear History</span>
                  </button>
                )}
              </div>
            </div>

            {/* Inline Clear History Confirmation */}
            {confirmClearOpen && (
              <div
                role="alertdialog"
                aria-label="Confirm clearing saved scan history"
                className="rounded-xl border border-[#B3122F]/50 bg-[#05080F] p-4 flex flex-wrap items-center justify-between gap-3"
              >
                <div className="space-y-0.5 max-w-xl">
                  <p className="text-xs font-bold text-[#F8FAFC]">
                    Remove {removableRecords.length} saved ledger{' '}
                    {removableRecords.length === 1 ? 'record' : 'records'}?
                  </p>
                  <p className="text-xs text-[#8A94A6]">
                    This permanently clears your removable session or synced scan history. Built-in reference samples remain read-only.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={clearingAll}
                    onClick={() => setConfirmClearOpen(false)}
                    className="min-h-[44px] rounded-xl border border-slate-400/20 bg-[#0B1120] px-4 py-2 text-xs font-semibold text-[#F8FAFC] hover:border-slate-400/40"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    disabled={clearingAll}
                    onClick={handleClearRemovableHistory}
                    className="min-h-[44px] rounded-xl bg-[#B3122F] px-4 py-2 text-xs font-bold text-[#F8FAFC] hover:bg-[#961028] disabled:opacity-60"
                  >
                    {clearingAll ? 'Clearing...' : 'Confirm Clear'}
                  </button>
                </div>
              </div>
            )}

            {/* Verdict Filter Strip + Search Input */}
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pt-1">
              <div
                role="group"
                aria-label="Filter ledger by verdict"
                className="flex flex-wrap items-center gap-2"
              >
                {(
                  [
                    ['All', 'All'],
                    ['Potentially Fraudulent', tVerdict('Potentially Fraudulent')],
                    ['Suspicious', tVerdict('Suspicious')],
                    ['Safe', tVerdict('Safe')],
                  ] as Array<[VerdictFilter, string]>
                ).map(([filterKey, label]) => {
                  const active = verdictFilter === filterKey;
                  return (
                    <button
                      key={filterKey}
                      type="button"
                      aria-pressed={active}
                      onClick={() => setVerdictFilter(filterKey)}
                      className={`inline-flex items-center gap-2 min-h-[44px] rounded-xl border px-3 py-2 text-xs font-semibold transition-colors ${
                        active
                          ? 'border-[#7DB2FF] bg-[#7DB2FF]/15 text-[#F8FAFC]'
                          : 'border-slate-400/15 bg-[#05080F] text-[#8A94A6] hover:text-[#F8FAFC] hover:border-slate-400/35'
                      }`}
                    >
                      <span>{label}</span>
                      <span
                        className={`font-mono text-[11px] tabular-nums ${
                          active ? 'text-[#7DB2FF]' : 'text-[#8A94A6]'
                        }`}
                      >
                        {verdictCounts[filterKey]}
                      </span>
                    </button>
                  );
                })}
              </div>

              <div className="relative w-full lg:w-80">
                <Search
                  className="w-4 h-4 text-[#8A94A6] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  value={historySearch}
                  onChange={(e) => setHistorySearch(e.target.value)}
                  placeholder={t('hist.filterPlaceholder')}
                  className={`w-full min-h-[44px] pl-10 pr-3.5 py-2 text-xs ${insetFieldClass}`}
                />
              </div>
            </div>

            {/* Structured Forensic Ledger List */}
            {filteredRecords.length === 0 ? (
              <div className="rounded-xl border border-slate-400/15 bg-[#05080F] p-8 text-center space-y-2">
                <p className="text-sm font-semibold text-[#F8FAFC]">{t('hist.emptyTitle')}</p>
                <p className="text-xs text-[#8A94A6]">{t('hist.emptyDesc')}</p>
                {verdictFilter !== 'All' && (
                  <button
                    type="button"
                    onClick={() => {
                      setVerdictFilter('All');
                      setHistorySearch('');
                    }}
                    className="mt-2 inline-flex items-center justify-center min-h-[44px] rounded-xl border border-[#7DB2FF]/45 bg-[#7DB2FF]/12 px-4 py-2 text-xs font-semibold text-[#7DB2FF] hover:bg-[#7DB2FF]/20"
                  >
                    Reset Filters
                  </button>
                )}
              </div>
            ) : (
              <div className="space-y-3">
                {filteredRecords.map((rec) => {
                  const ledgerId = formatCaseLedgerId(rec.id, rec.sha256, rec.createdAt);
                  const istTimestamp = formatIstTimestamp(rec.createdAt);
                  const isCopied = copiedHashId === rec.id;

                  return (
                    <article
                      key={rec.id}
                      className="rounded-xl border border-slate-400/16 bg-[#05080F]/85 p-4 space-y-3.5 transition-colors hover:border-slate-400/30"
                    >
                      {/* Row Top: Case Ledger ID, Verdict Pill, Risk Score, Timestamp */}
                      <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2.5">
                        <div className="min-w-0 space-y-1.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-xs font-bold tracking-wide text-[#7DB2FF] tabular-nums">
                              {ledgerId}
                            </span>
                            <span
                              className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold ${getVerdictBadgeClasses(
                                rec.verdict
                              )}`}
                            >
                              {tVerdict(rec.verdict)}
                            </span>
                            <span className="font-mono text-xs font-bold text-[#F8FAFC] tabular-nums">
                              {rec.riskScore}/100
                            </span>
                          </div>

                          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11px] text-[#8A94A6]">
                            <span>{formatScamCategoryLabel(rec.scamCategory)}</span>
                            <span aria-hidden="true">·</span>
                            <span>
                              {rec.channel} ({rec.devicePlatform === 'android' ? 'Android' : 'Web'})
                            </span>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono tabular-nums">{istTimestamp}</span>
                          </div>
                        </div>

                        {/* Review Status */}
                        <div className="text-xs shrink-0">
                          {rec.feedbackStatus === 'correct' ? (
                            <span className="inline-flex items-center gap-1.5 font-medium text-emerald-300">
                              <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>
                                {t('hist.correct')} ({tVerdict(rec.groundTruth || rec.verdict)})
                              </span>
                            </span>
                          ) : rec.feedbackStatus === 'incorrect' ? (
                            <span className="inline-flex items-center gap-1.5 font-medium text-amber-300">
                              <AlertCircle className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>
                                {t('hist.override')}: {tVerdict(rec.groundTruth)}
                              </span>
                            </span>
                          ) : (
                            <span className="font-mono text-[11px] text-[#8A94A6]">
                              {t('hist.unreviewed')}
                            </span>
                          )}
                        </div>
                      </div>

                      {/* Evidence Preview + Truncated SHA-256 */}
                      <div className="space-y-2 border-t border-slate-400/12 pt-3">
                        <p className="text-xs sm:text-sm text-[#F8FAFC] leading-relaxed line-clamp-2 break-words">
                          {rec.inputPreview}
                        </p>
                        {rec.adminNote && (
                          <p className="text-xs text-[#8A94A6] italic break-words">
                            Note: {rec.adminNote}
                          </p>
                        )}
                        {rec.sha256 && (
                          <div
                            title={rec.sha256}
                            className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#8A94A6] break-all"
                          >
                            <span className="uppercase tracking-wider text-[10px] text-[#8A94A6]">
                              SHA-256
                            </span>
                            <span className="text-slate-300">{truncateHash(rec.sha256)}</span>
                          </div>
                        )}
                      </div>

                      {/* Row Actions (>= 44px touch targets) */}
                      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-400/12 pt-3">
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            onClick={() => setActiveDossierRecord(rec)}
                            className="inline-flex items-center gap-1.5 min-h-[44px] rounded-xl border border-[#7DB2FF]/45 bg-[#7DB2FF]/12 px-3.5 py-2 text-xs font-semibold text-[#F8FAFC] hover:bg-[#7DB2FF]/22 transition-colors"
                          >
                            <FileText className="w-3.5 h-3.5 text-[#7DB2FF]" aria-hidden="true" />
                            <span>Reopen Dossier</span>
                          </button>

                          {rec.sha256 && (
                            <button
                              type="button"
                              onClick={() => handleCopySha256(rec)}
                              className="inline-flex items-center gap-1.5 min-h-[44px] rounded-xl border border-slate-400/20 bg-[#0B1120] px-3 py-2 text-xs font-medium text-[#F8FAFC] hover:border-[#7DB2FF]/50 transition-colors"
                            >
                              {isCopied ? (
                                <Check className="w-3.5 h-3.5 text-emerald-300" aria-hidden="true" />
                              ) : (
                                <Copy className="w-3.5 h-3.5 text-[#8A94A6]" aria-hidden="true" />
                              )}
                              <span>{isCopied ? 'SHA-256 Copied' : 'Copy SHA-256'}</span>
                            </button>
                          )}

                          <button
                            type="button"
                            onClick={() => handleExportRecordPdf(rec)}
                            className="inline-flex items-center gap-1.5 min-h-[44px] rounded-xl border border-slate-400/20 bg-[#0B1120] px-3 py-2 text-xs font-medium text-[#F8FAFC] hover:border-[#7DB2FF]/50 transition-colors"
                          >
                            <Download className="w-3.5 h-3.5 text-[#8A94A6]" aria-hidden="true" />
                            <span>Export PDF</span>
                          </button>
                        </div>

                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            disabled={actionBusyId === rec.id}
                            onClick={async () => {
                              setActionBusyId(rec.id);
                              try {
                                await onUpdateFeedback({
                                  record: rec,
                                  feedbackStatus: 'correct',
                                  groundTruth: rec.verdict,
                                  adminNote: rec.adminNote || 'Confirmed accurate triage.',
                                });
                              } finally {
                                setActionBusyId(null);
                              }
                            }}
                            className="inline-flex items-center justify-center min-h-[44px] rounded-xl border border-slate-400/20 bg-[#0B1120] px-3 py-2 text-xs font-medium text-[#F8FAFC] hover:border-emerald-400/50 hover:text-emerald-200 transition-colors"
                          >
                            {t('hist.correct')}
                          </button>

                          <button
                            type="button"
                            onClick={() => {
                              setEditingRecordId(editingRecordId === rec.id ? null : rec.id);
                              setOverrideVerdict(
                                rec.verdict === 'Safe' ? 'Potentially Fraudulent' : 'Safe'
                              );
                              setOverrideNote(rec.adminNote || '');
                            }}
                            className="inline-flex items-center justify-center min-h-[44px] rounded-xl border border-slate-400/20 bg-[#0B1120] px-3 py-2 text-xs font-medium text-[#F8FAFC] hover:border-amber-400/50 hover:text-amber-200 transition-colors"
                          >
                            {t('hist.override')}
                          </button>

                          {canDeleteRecord(rec) && (
                            <button
                              type="button"
                              aria-label={`Delete record ${ledgerId}`}
                              disabled={actionBusyId === rec.id}
                              onClick={async () => {
                                setActionBusyId(rec.id);
                                try {
                                  await onDeleteRecord(rec);
                                } finally {
                                  setActionBusyId(null);
                                }
                              }}
                              className="inline-flex items-center justify-center min-h-[44px] min-w-[44px] rounded-xl border border-slate-400/20 bg-[#0B1120] p-2.5 text-[#8A94A6] hover:border-[#B3122F]/60 hover:text-[#F8A5B3] transition-colors"
                            >
                              <Trash2 className="w-4 h-4" aria-hidden="true" />
                            </button>
                          )}
                        </div>
                      </div>

                      {/* Inline Override Editor */}
                      {editingRecordId === rec.id && (
                        <div className="rounded-xl border border-slate-400/20 bg-[#0B1120] p-3.5 space-y-3">
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                            <select
                              value={overrideVerdict}
                              onChange={(e) => setOverrideVerdict(e.target.value as ThreatVerdict)}
                              className={`w-full min-h-[44px] px-3 py-2 text-xs ${insetFieldClass}`}
                            >
                              {VERDICTS.map((v) => (
                                <option key={v} value={v}>
                                  {v}
                                </option>
                              ))}
                            </select>
                            <input
                              type="text"
                              value={overrideNote}
                              onChange={(e) => setOverrideNote(sanitizePlainInput(e.target.value, 400))}
                              placeholder="Admin review note..."
                              className={`w-full min-h-[44px] px-3 py-2 text-xs ${insetFieldClass}`}
                            />
                          </div>
                          <div className="flex justify-end gap-2">
                            <button
                              type="button"
                              onClick={() => setEditingRecordId(null)}
                              className="min-h-[44px] rounded-xl border border-slate-400/20 bg-[#05080F] px-3.5 py-2 text-xs font-medium text-[#8A94A6] hover:text-[#F8FAFC]"
                            >
                              Cancel
                            </button>
                            <button
                              type="button"
                              onClick={async () => {
                                setActionBusyId(rec.id);
                                try {
                                  await onUpdateFeedback({
                                    record: rec,
                                    feedbackStatus: 'incorrect',
                                    groundTruth: overrideVerdict,
                                    adminNote: overrideNote,
                                  });
                                  setEditingRecordId(null);
                                } finally {
                                  setActionBusyId(null);
                                }
                              }}
                              className="min-h-[44px] rounded-xl bg-[#7DB2FF] px-4 py-2 text-xs font-bold text-[#05080F] hover:bg-[#99c4ff]"
                            >
                              Save Override
                            </button>
                          </div>
                        </div>
                      )}
                    </article>
                  );
                })}
              </div>
            )}
          </section>

          {/* Scam Radar Watchlist */}
          <section className="vx-bench-panel p-4 sm:p-5 space-y-4">
            <div className="space-y-1">
              <h2 className="text-sm sm:text-base font-bold text-[#F8FAFC]">
                {t('hist.watchlistTitle', { count: radarItems.length })}
              </h2>
              <p className="text-xs text-[#8A94A6]">
                {t('hist.watchlistSubtitle')}
              </p>
            </div>

            {hasAdminAccess && (
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (!newIndicator.trim()) return;
                  await onAddRadarIndicator({
                    indicator: newIndicator.trim(),
                    indicatorType: newIndicatorType,
                    threatLevel: newThreatLevel,
                    category: newCategory.trim() || 'Verified Threat',
                  });
                  setNewIndicator('');
                }}
                className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end rounded-xl border border-slate-400/15 bg-[#05080F] p-3.5"
              >
                <div className="md:col-span-4">
                  <label className="block text-xs text-[#8A94A6] mb-1">URL / UPI / Phone / Hash</label>
                  <input
                    type="text"
                    required
                    value={newIndicator}
                    onChange={(e) => setNewIndicator(sanitizePlainInput(e.target.value, 300))}
                    placeholder="claim-diwali.buzz or fraud@okaxis"
                    className={`w-full min-h-[44px] px-3 py-2 font-mono text-xs ${insetFieldClass}`}
                  />
                </div>
                <div className="md:col-span-2">
                  <label className="block text-xs text-[#8A94A6] mb-1">Type</label>
                  <select
                    value={newIndicatorType}
                    onChange={(e) =>
                      setNewIndicatorType(e.target.value as 'url' | 'upi' | 'phone' | 'apk_hash')
                    }
                    className={`w-full min-h-[44px] px-2.5 py-2 text-xs ${insetFieldClass}`}
                  >
                    <option value="url">URL</option>
                    <option value="upi">UPI ID</option>
                    <option value="phone">Phone</option>
                    <option value="apk_hash">APK Hash</option>
                  </select>
                </div>
                <div className="md:col-span-2">
                  <label className="block text-xs text-[#8A94A6] mb-1">Threat</label>
                  <select
                    value={newThreatLevel}
                    onChange={(e) => setNewThreatLevel(e.target.value as ThreatVerdict)}
                    className={`w-full min-h-[44px] px-2.5 py-2 text-xs ${insetFieldClass}`}
                  >
                    <option value="Potentially Fraudulent">Potentially Fraudulent</option>
                    <option value="Suspicious">Suspicious</option>
                  </select>
                </div>
                <div className="md:col-span-2">
                  <label className="block text-xs text-[#8A94A6] mb-1">Category</label>
                  <input
                    type="text"
                    value={newCategory}
                    onChange={(e) => setNewCategory(sanitizePlainInput(e.target.value, 120))}
                    className={`w-full min-h-[44px] px-3 py-2 text-xs ${insetFieldClass}`}
                  />
                </div>
                <div className="md:col-span-2">
                  <button
                    type="submit"
                    className="w-full min-h-[44px] inline-flex items-center justify-center gap-1 rounded-xl bg-[#7DB2FF] px-3 py-2 text-xs font-bold text-[#05080F] hover:bg-[#99c4ff]"
                  >
                    <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Add</span>
                  </button>
                </div>
              </form>
            )}

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {radarItems.map((item) => (
                <div
                  key={item.id}
                  className="rounded-xl border border-slate-400/15 bg-[#05080F]/85 p-3.5 flex items-start justify-between gap-3"
                >
                  <div className="space-y-1 min-w-0">
                    <div className="font-mono text-xs font-bold text-[#7DB2FF] break-all">
                      {item.indicator}
                    </div>
                    <div className="text-xs text-[#8A94A6]">
                      {item.indicatorType.toUpperCase()} · {item.category} ·{' '}
                      <span className="font-mono tabular-nums">{item.reportCount} reports</span>
                    </div>
                  </div>
                  {hasAdminAccess && (
                    <button
                      type="button"
                      aria-label={`Remove radar indicator ${item.indicator}`}
                      onClick={() => onDeleteRadarIndicator(item.id)}
                      className="inline-flex items-center justify-center min-h-[44px] min-w-[44px] rounded-xl text-[#8A94A6] hover:text-[#F8A5B3] shrink-0"
                    >
                      <Trash2 className="w-4 h-4" aria-hidden="true" />
                    </button>
                  )}
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {/* Sub-Tab 2: Model Evaluation */}
      {subTab === 'evaluation' && (
        <div className="space-y-6">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="vx-bench-panel p-4">
              <div className="text-xs text-[#8A94A6]">Macro Precision</div>
              <div className="font-mono text-2xl font-bold text-[#7DB2FF] tabular-nums mt-1">
                {(evalSummary.macroPrecision * 100).toFixed(1)}%
              </div>
              <div className="text-xs text-[#8A94A6] mt-1">Labeled: {evalSummary.totalLabeled}</div>
            </div>
            <div className="vx-bench-panel p-4">
              <div className="text-xs text-[#8A94A6]">Macro Recall</div>
              <div className="font-mono text-2xl font-bold text-[#F8FAFC] tabular-nums mt-1">
                {(evalSummary.macroRecall * 100).toFixed(1)}%
              </div>
              <div className="text-xs text-[#8A94A6] mt-1">Capture rate</div>
            </div>
            <div className="vx-bench-panel p-4">
              <div className="text-xs text-[#8A94A6]">Macro F1-Score</div>
              <div className="font-mono text-2xl font-bold text-emerald-300 tabular-nums mt-1">
                {(evalSummary.macroF1 * 100).toFixed(1)}%
              </div>
              <div className="text-xs text-[#8A94A6] mt-1">Harmonic balance</div>
            </div>
            <div className="vx-bench-panel p-4">
              <div className="text-xs text-[#8A94A6]">Overall Accuracy</div>
              <div className="font-mono text-2xl font-bold text-[#F8FAFC] tabular-nums mt-1">
                {(evalSummary.accuracy * 100).toFixed(1)}%
              </div>
              <div className="text-xs text-[#8A94A6] mt-1">
                FP: {evalSummary.falsePositives.length} · FN: {evalSummary.falseNegatives.length}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            <div className="lg:col-span-7 vx-bench-panel p-5 space-y-4">
              <h2 className="text-sm font-bold text-[#F8FAFC]">3×3 Confusion Matrix</h2>
              <div className="overflow-x-auto rounded-xl border border-slate-400/15 bg-[#05080F]">
                <table className="w-full text-xs">
                  <thead className="bg-[#0B1120] text-[#8A94A6]">
                    <tr>
                      <th className="px-3 py-2.5 text-left font-medium">Actual \ Predicted</th>
                      {VERDICTS.map((v) => (
                        <th key={v} className="px-3 py-2.5 text-right font-medium">
                          {v}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-400/12">
                    {VERDICTS.map((actual) => (
                      <tr key={actual}>
                        <td className="px-3 py-2.5 font-semibold text-[#F8FAFC]">{actual}</td>
                        {VERDICTS.map((pred) => {
                          const count = evalSummary.confusionMatrix[actual][pred];
                          const isDiag = actual === pred;
                          return (
                            <td
                              key={pred}
                              className={`px-3 py-2.5 text-right font-mono tabular-nums ${
                                isDiag ? 'bg-[#7DB2FF]/12 font-bold text-[#7DB2FF]' : 'text-slate-300'
                              }`}
                            >
                              {count}
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="overflow-x-auto rounded-xl border border-slate-400/15 bg-[#05080F]">
                <table className="w-full text-xs">
                  <thead className="bg-[#0B1120] text-[#8A94A6]">
                    <tr>
                      <th className="px-3 py-2.5 text-left font-medium">Class</th>
                      <th className="px-3 py-2.5 text-right font-medium">Precision</th>
                      <th className="px-3 py-2.5 text-right font-medium">Recall</th>
                      <th className="px-3 py-2.5 text-right font-medium">F1</th>
                      <th className="px-3 py-2.5 text-right font-medium">Support</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-400/12">
                    {evalSummary.perClass.map((cls) => (
                      <tr key={cls.label}>
                        <td className="px-3 py-2.5 font-medium text-[#F8FAFC]">{cls.label}</td>
                        <td className="px-3 py-2.5 text-right font-mono tabular-nums text-slate-200">
                          {(cls.precision * 100).toFixed(1)}%
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono tabular-nums text-slate-200">
                          {(cls.recall * 100).toFixed(1)}%
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono tabular-nums text-[#7DB2FF]">
                          {(cls.f1Score * 100).toFixed(1)}%
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono tabular-nums text-[#8A94A6]">
                          {cls.support}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="lg:col-span-5 vx-bench-panel p-5 space-y-4">
              <h2 className="text-sm font-bold text-[#F8FAFC]">False Positive / Negative Review</h2>
              <div className="space-y-3">
                <div className="rounded-xl border border-amber-500/35 bg-[#05080F] p-3.5 space-y-2">
                  <div className="flex items-center gap-1.5 text-xs font-bold text-amber-200">
                    <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>False Positives: {fpRecords.length}</span>
                  </div>
                  {fpRecords.length === 0 ? (
                    <p className="text-xs text-[#8A94A6]">Zero false positives among labeled evaluations.</p>
                  ) : (
                    fpRecords.map((r) => (
                      <div key={r.id} className="text-xs text-slate-300 border-t border-slate-400/12 pt-2">
                        <div className="font-medium text-[#F8FAFC] break-words">
                          {r.inputPreview.slice(0, 100)}
                        </div>
                      </div>
                    ))
                  )}
                </div>

                <div className="rounded-xl border border-[#B3122F]/45 bg-[#05080F] p-3.5 space-y-2">
                  <div className="flex items-center gap-1.5 text-xs font-bold text-[#F8A5B3]">
                    <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>False Negatives: {fnRecords.length}</span>
                  </div>
                  {fnRecords.length === 0 ? (
                    <p className="text-xs text-[#8A94A6]">Zero false negatives among labeled evaluations.</p>
                  ) : (
                    fnRecords.map((r) => (
                      <div key={r.id} className="text-xs text-slate-300 border-t border-slate-400/12 pt-2">
                        <div className="font-medium text-[#F8FAFC] break-words">
                          {r.inputPreview.slice(0, 100)}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Sub-Tab 3: Datasets */}
      {subTab === 'datasets' && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap gap-1.5 rounded-xl border border-slate-400/15 bg-[#0B1120] p-1">
              {DATASET_FILTERS.map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setDatasetFilter(f)}
                  className={`min-h-[44px] px-3 py-2 rounded-lg text-xs font-semibold whitespace-nowrap transition-colors ${
                    datasetFilter === f
                      ? 'bg-[#7DB2FF] text-[#05080F]'
                      : 'text-[#8A94A6] hover:text-[#F8FAFC]'
                  }`}
                >
                  {f}
                </button>
              ))}
            </div>
            <div className="relative w-full sm:w-72">
              <Search
                className="w-4 h-4 text-[#8A94A6] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                type="text"
                value={datasetQuery}
                onChange={(e) => setDatasetQuery(e.target.value)}
                placeholder="Search datasets..."
                className={`w-full min-h-[44px] pl-10 pr-3 py-2 text-xs ${insetFieldClass}`}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {filteredDatasets.map((ds) => (
              <article key={ds.id} className="vx-bench-panel p-5 space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Database className="w-4 h-4 text-[#7DB2FF] shrink-0" aria-hidden="true" />
                    <h3 className="text-sm font-bold text-[#F8FAFC]">{ds.name}</h3>
                  </div>
                  <span className="text-xs font-mono text-[#8A94A6] whitespace-nowrap">
                    {ds.recordsCount}
                  </span>
                </div>
                <div className="text-xs text-[#8A94A6]">
                  {ds.category} · {ds.source}
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">{ds.focus}</p>
                <div className="rounded-xl border border-slate-400/15 bg-[#05080F] p-3 font-mono text-xs text-[#7DB2FF] break-all">
                  {ds.samplePattern}
                </div>
              </article>
            ))}
          </div>
        </div>
      )}

      {/* Sub-Tab 4: Self-Help Q&A + Credit Freeze & Legal Aid */}
      {subTab === 'qa' && (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="relative w-full sm:w-96">
              <Search
                className="w-4 h-4 text-[#8A94A6] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                type="text"
                value={qaQuery}
                onChange={(e) => setQaQuery(e.target.value)}
                placeholder="Search Q&A (UPI, Digital Arrest, Sextortion, CIBIL)..."
                className={`w-full min-h-[44px] pl-10 pr-3 py-2 text-xs ${insetFieldClass}`}
              />
            </div>
            <div className="flex flex-wrap items-center gap-3 text-xs text-[#8A94A6]">
              <span className="inline-flex items-center gap-1.5 font-mono font-bold text-[#7DB2FF]">
                <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                <span>Cyber Helpline: 1930</span>
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-mono">Tele-MANAS: 14416</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono">Legal Aid: 15100</span>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <section className="vx-bench-panel p-5 space-y-3">
              <h2 className="text-sm font-bold text-[#F8FAFC]">
                Identity Theft, Credit Lock &amp; Aadhaar Safety
              </h2>
              <p className="text-xs text-[#8A94A6] leading-relaxed">
                Lock your Aadhaar biometrics and set up credit alerts if your PAN or Aadhaar details were shared.
              </p>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
                {[
                  { label: 'CIBIL Credit Dispute', url: 'https://www.cibil.com/dispute' },
                  { label: 'Experian Fraud Support', url: 'https://www.experian.in/' },
                  { label: 'myAadhaar Biometric Lock', url: 'https://myaadhaar.uidai.gov.in/' },
                  { label: 'Sanchar Saathi TAFCOP', url: 'https://tafcop.sancharsaathi.gov.in/' },
                ].map((item) => (
                  <a
                    key={item.label}
                    href={sanitizeSafeHref(item.url)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center justify-between gap-1.5 min-h-[44px] rounded-xl border border-slate-400/18 bg-[#05080F] px-3 py-2 font-medium text-[#F8FAFC] hover:border-[#7DB2FF]/60 hover:text-[#7DB2FF] transition-colors"
                  >
                    <span>{item.label}</span>
                    <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  </a>
                ))}
              </div>
            </section>

            <section className="vx-bench-panel p-5 space-y-3">
              <h2 className="text-sm font-bold text-[#F8FAFC]">
                Free Legal Aid &amp; Crisis Support
              </h2>
              <p className="text-xs text-[#8A94A6] leading-relaxed">
                Reach out for free legal help via NALSA (15100), check e-Courts cases, or talk calmly anytime via Tele-MANAS.
              </p>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
                <a
                  href="https://nalsa.gov.in/"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center justify-between gap-1.5 min-h-[44px] rounded-xl border border-slate-400/18 bg-[#05080F] px-3 py-2 font-medium text-[#F8FAFC] hover:border-[#7DB2FF]/60 transition-colors"
                >
                  <span>NALSA Legal Aid (15100)</span>
                  <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                </a>
                <a
                  href="https://services.ecourts.gov.in/"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center justify-between gap-1.5 min-h-[44px] rounded-xl border border-slate-400/18 bg-[#05080F] px-3 py-2 font-medium text-[#F8FAFC] hover:border-[#7DB2FF]/60 transition-colors"
                >
                  <span>e-Courts Case Status</span>
                  <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                </a>
                <a
                  href="https://telemanas.mohfw.gov.in/"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center justify-between gap-1.5 min-h-[44px] rounded-xl border border-slate-400/18 bg-[#05080F] px-3 py-2 font-medium text-[#F8FAFC] hover:border-[#7DB2FF]/60 transition-colors"
                >
                  <span>Tele-MANAS Portal</span>
                  <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                </a>
                <a
                  href="tel:14416"
                  className="inline-flex items-center justify-between gap-1.5 min-h-[44px] rounded-xl bg-[#7DB2FF]/15 border border-[#7DB2FF]/45 px-3 py-2 font-bold text-[#7DB2FF] hover:bg-[#7DB2FF]/25 transition-colors"
                >
                  <span>Call Tele-MANAS</span>
                  <span className="font-mono">14416</span>
                </a>
              </div>
            </section>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {filteredQa.map((item) => (
              <article key={item.id} className="vx-bench-panel p-5 space-y-3">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-mono font-bold text-[#7DB2FF]">{item.category}</span>
                  <HelpCircle className="w-4 h-4 text-[#8A94A6]" aria-hidden="true" />
                </div>
                <h3 className="text-sm font-bold text-[#F8FAFC]">{item.title}</h3>
                <div className="space-y-2 text-xs text-slate-300 leading-relaxed">
                  <p>
                    <strong className="text-[#F8FAFC]">What happened:</strong> {item.whatHappened}
                  </p>
                  <p>
                    <strong className="text-[#F8FAFC]">Action:</strong> {item.immediateSolution}
                  </p>
                </div>
                <div className="flex flex-wrap gap-2 pt-2 border-t border-slate-400/15">
                  {item.portals.map((p) => (
                    <a
                      key={p.label}
                      href={sanitizeSafeHref(p.url)}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 min-h-[44px] rounded-xl border border-slate-400/18 bg-[#05080F] px-3 py-2 text-xs font-medium text-[#F8FAFC] hover:border-[#7DB2FF]/60 hover:text-[#7DB2FF] transition-colors"
                    >
                      <span>{p.label}</span>
                      <ExternalLink className="w-3 h-3" aria-hidden="true" />
                    </a>
                  ))}
                </div>
              </article>
            ))}
          </div>
        </div>
      )}

      {/* Sub-Tab 5: Cloud Sync & Android Companion */}
      {subTab === 'sync' && (
        <div className="space-y-5">
          <div className="vx-bench-panel p-5 flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-[#7DB2FF]/12 border border-[#7DB2FF]/35 flex items-center justify-center shrink-0">
                <Smartphone className="w-5 h-5 text-[#7DB2FF]" aria-hidden="true" />
              </div>
              <div>
                <h2 className="text-sm font-bold text-[#F8FAFC]">Sync Across Your Devices</h2>
                <p className="text-xs text-[#8A94A6]">
                  {isAnySignedIn
                    ? `Signed in as ${activeIdentityLabel} · Syncing across Web & Android`
                    : 'Sign in with Google to keep your scan history and devices synced.'}
                </p>
              </div>
            </div>

            {isAnySignedIn ? (
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={onGoogleSignOut}
                  className="inline-flex items-center gap-2 min-h-[44px] rounded-xl border border-slate-400/20 bg-[#05080F] px-4 py-2 text-xs font-semibold text-[#F8FAFC] hover:border-[#7DB2FF]/60 transition-colors"
                >
                  <Cloud className="w-4 h-4 text-emerald-300" aria-hidden="true" />
                  <span>Sign Out ({activeIdentityLabel})</span>
                </button>
                <button
                  type="button"
                  onClick={onRequestDeleteAccount}
                  className="inline-flex items-center gap-1.5 min-h-[44px] rounded-xl border border-[#B3122F]/55 bg-[#B3122F]/15 px-3.5 py-2 text-xs font-bold text-[#F8A5B3] hover:bg-[#B3122F] hover:text-[#F8FAFC] transition-colors"
                >
                  <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Delete Account &amp; Data</span>
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={onGoogleSignIn}
                className="inline-flex items-center gap-2 min-h-[44px] rounded-xl bg-[#7DB2FF] px-4 py-2 text-xs font-bold text-[#05080F] hover:bg-[#99c4ff] transition-colors"
              >
                <LogIn className="w-4 h-4" aria-hidden="true" />
                <span>Sign In with Google</span>
              </button>
            )}
          </div>

          <AndroidCompanionView
            isFirebaseSignedIn={isGoogleSignedIn}
            userEmail={googleEmail}
            syncedScansCount={records.length}
            pairedDevices={pairedDevices}
          />
        </div>
      )}

      {/* Sub-Tab 6: Admin Portal Control */}
      {subTab === 'admin' && (
        <AdminPortalPanel
          serverAdminToken={serverAdminToken}
          serverAdminStatus={serverAdminStatus}
          isGoogleAdmin={isGoogleAdmin}
          googleEmail={googleEmail}
          onAdminGoogleLogin={onAdminGoogleLogin}
          onAdminBootstrap={onAdminBootstrap}
          onAdminLogin={onAdminLogin}
          onAdminLogout={onAdminLogout}
        />
      )}

      {/* Reopened Light Case-File Forensic Dossier Sheet (#E9EDF3) */}
      {activeDossierRecord && activeDossierAnalysis && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="vx-ledger-dossier-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#05080F]/85 p-3 sm:p-6 overflow-y-auto"
          onClick={(e) => {
            if (e.target === e.currentTarget) setActiveDossierRecord(null);
          }}
        >
          <div className="vx-casefile-sheet w-full max-w-2xl my-auto p-5 sm:p-6 space-y-5 max-h-[90vh] overflow-y-auto">
            {/* Case-File Document Header */}
            <div className="flex items-start justify-between gap-3 border-b border-[#101828]/15 pb-4">
              <div className="space-y-1 min-w-0">
                <div className="font-mono text-[11px] font-semibold uppercase tracking-[0.16em] text-[#475467]">
                  VERIDEX FORENSIC CASE RECORD
                </div>
                <h2
                  id="vx-ledger-dossier-title"
                  className="font-mono text-lg sm:text-xl font-bold text-[#101828] break-all"
                >
                  {formatCaseLedgerId(
                    activeDossierRecord.id,
                    activeDossierRecord.sha256,
                    activeDossierRecord.createdAt
                  )}
                </h2>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-[#475467]">
                  <span>IST: {formatIstTimestamp(activeDossierRecord.createdAt)}</span>
                  <span>UTC: {activeDossierRecord.createdAt}</span>
                </div>
              </div>

              <button
                type="button"
                aria-label="Close forensic dossier"
                onClick={() => setActiveDossierRecord(null)}
                className="inline-flex items-center justify-center min-h-[44px] min-w-[44px] rounded-[4px] border border-[#101828]/20 bg-white/70 text-[#101828] hover:bg-white transition-colors shrink-0"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>

            {/* Verdict Summary Banner */}
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-[4px] border border-[#101828]/15 bg-white/75 p-4">
              <div className="space-y-1">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-[#475467]">
                  Recorded Verdict
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`inline-flex items-center rounded-[4px] border px-2.5 py-1 text-xs font-bold ${getCaseFileVerdictClasses(
                      activeDossierRecord.verdict
                    )}`}
                  >
                    {tVerdict(activeDossierRecord.verdict)}
                  </span>
                  <span className="text-sm font-semibold text-[#101828]">
                    {formatScamCategoryLabel(activeDossierRecord.scamCategory)}
                  </span>
                </div>
              </div>
              <div className="text-left sm:text-right">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-[#475467]">
                  Risk Score
                </div>
                <div className="font-mono text-2xl font-extrabold text-[#101828] tabular-nums">
                  {activeDossierRecord.riskScore}/100
                </div>
              </div>
            </div>

            {/* Evidence Excerpt */}
            <div className="space-y-1.5">
              <div className="text-[11px] font-bold uppercase tracking-wider text-[#475467]">
                Submitted Evidence Excerpt
              </div>
              <div className="rounded-[4px] border border-[#101828]/14 bg-white/80 p-3.5 text-xs sm:text-sm text-[#101828] leading-relaxed break-words">
                {activeDossierRecord.inputPreview}
              </div>
            </div>

            {/* Cryptographic Integrity & Metadata Grid */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div className="rounded-[4px] border border-[#101828]/14 bg-white/70 p-3 space-y-1">
                <div className="text-[10px] font-bold uppercase tracking-wider text-[#475467]">
                  Channel &amp; Origin
                </div>
                <div className="font-semibold text-[#101828]">
                  {activeDossierRecord.channel} ·{' '}
                  {activeDossierRecord.devicePlatform === 'android' ? 'Android' : 'Web'}
                </div>
              </div>
              <div className="rounded-[4px] border border-[#101828]/14 bg-white/70 p-3 space-y-1">
                <div className="text-[10px] font-bold uppercase tracking-wider text-[#475467]">
                  Analyst Review Status
                </div>
                <div className="font-semibold text-[#101828]">
                  {activeDossierRecord.feedbackStatus === 'correct'
                    ? `Confirmed (${activeDossierRecord.groundTruth || activeDossierRecord.verdict})`
                    : activeDossierRecord.feedbackStatus === 'incorrect'
                      ? `Overridden to ${activeDossierRecord.groundTruth}`
                      : 'Unreviewed'}
                </div>
              </div>
              <div className="sm:col-span-2 rounded-[4px] border border-[#101828]/14 bg-white/70 p-3 space-y-1">
                <div className="text-[10px] font-bold uppercase tracking-wider text-[#475467]">
                  Canonical SHA-256 Digest (Zero-Retention Local Hash)
                </div>
                <div className="font-mono text-[11px] text-[#101828] break-all">
                  {activeDossierRecord.sha256 || 'Not recorded'}
                </div>
              </div>
              {activeDossierRecord.adminNote && (
                <div className="sm:col-span-2 rounded-[4px] border border-[#101828]/14 bg-white/70 p-3 space-y-1">
                  <div className="text-[10px] font-bold uppercase tracking-wider text-[#475467]">
                    Review Note
                  </div>
                  <div className="text-[#101828] break-words">{activeDossierRecord.adminNote}</div>
                </div>
              )}
            </div>

            {/* Deterministic Guidance Snapshot */}
            <div className="rounded-[4px] border border-[#101828]/14 bg-white/70 p-3.5 space-y-2 text-xs">
              <div className="text-[10px] font-bold uppercase tracking-wider text-[#475467]">
                Official Escalation Reference
              </div>
              <p className="text-[#101828] leading-relaxed">
                {activeDossierAnalysis.resolutionBlueprint.title} — Helpline{' '}
                <strong className="font-mono">
                  {activeDossierAnalysis.resolutionBlueprint.govt_escalation.helpline}
                </strong>{' '}
                · Portal:{' '}
                <strong>{activeDossierAnalysis.resolutionBlueprint.govt_escalation.portal_name}</strong>
              </p>
              {activeDossierAnalysis.urlIndicators.length > 0 && (
                <div className="pt-1 border-t border-[#101828]/10 font-mono text-[11px] text-[#344054] break-all">
                  Extracted Host:{' '}
                  {activeDossierAnalysis.urlIndicators.map((u) => u.domain).join(', ')}
                </div>
              )}
            </div>

            {/* Document Actions */}
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#101828]/15 pt-4">
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => handleExportRecordPdf(activeDossierRecord)}
                  className="inline-flex items-center gap-1.5 min-h-[44px] rounded-[4px] bg-[#101828] px-4 py-2 text-xs font-semibold text-[#F8FAFC] hover:bg-[#1d2939] transition-colors"
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Export Case PDF</span>
                </button>
                {activeDossierRecord.sha256 && (
                  <button
                    type="button"
                    onClick={() => handleCopySha256(activeDossierRecord)}
                    className="inline-flex items-center gap-1.5 min-h-[44px] rounded-[4px] border border-[#101828]/25 bg-white px-3.5 py-2 text-xs font-semibold text-[#101828] hover:bg-[#F8FAFC] transition-colors"
                  >
                    {copiedHashId === activeDossierRecord.id ? (
                      <Check className="w-3.5 h-3.5 text-emerald-700" aria-hidden="true" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                    <span>
                      {copiedHashId === activeDossierRecord.id ? 'SHA-256 Copied' : 'Copy SHA-256'}
                    </span>
                  </button>
                )}
              </div>

              <button
                type="button"
                onClick={() => setActiveDossierRecord(null)}
                className="inline-flex items-center justify-center min-h-[44px] rounded-[4px] border border-[#101828]/25 bg-white/80 px-4 py-2 text-xs font-semibold text-[#101828] hover:bg-white transition-colors"
              >
                Close Dossier
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
