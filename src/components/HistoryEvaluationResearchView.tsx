import React, { useMemo, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Cloud,
  Database,
  Download,
  ExternalLink,
  HelpCircle,
  LogIn,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Trash2,
  XCircle,
} from 'lucide-react';
import {
  QA_DIRECTORY,
  RESEARCH_DATASETS,
  type ResearchDatasetItem,
} from '../data/veridexData';
import {
  computeEvaluationMetrics,
  type ThreatVerdict,
} from '../utils/scamEngine';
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

interface HistoryEvaluationResearchViewProps {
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

const VERDICTS: ThreatVerdict[] = ['Safe', 'Suspicious', 'Potentially Fraudulent'];
const DATASET_FILTERS: Array<'All' | ResearchDatasetItem['category']> = [
  'All',
  'Phishing URLs',
  'SMS Spam',
  'Labeled Examples',
];

export const HistoryEvaluationResearchView: React.FC<HistoryEvaluationResearchViewProps> = ({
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
  const [editingRecordId, setEditingRecordId] = useState<string | null>(null);
  const [overrideVerdict, setOverrideVerdict] = useState<ThreatVerdict>('Potentially Fraudulent');
  const [overrideNote, setOverrideNote] = useState('');
  const [actionBusyId, setActionBusyId] = useState<string | null>(null);

  const [newIndicator, setNewIndicator] = useState('');
  const [newIndicatorType, setNewIndicatorType] = useState<'url' | 'upi' | 'phone' | 'apk_hash'>('url');
  const [newThreatLevel, setNewThreatLevel] = useState<ThreatVerdict>('Potentially Fraudulent');
  const [newCategory, setNewCategory] = useState('Viral WhatsApp Referral');

  const [datasetFilter, setDatasetFilter] = useState<'All' | ResearchDatasetItem['category']>('All');
  const [datasetQuery, setDatasetQuery] = useState('');
  const [qaQuery, setQaQuery] = useState('');

  const hasAdminAccess = isGoogleAdmin;

  const filteredRecords = useMemo(() => {
    const q = historySearch.trim().toLowerCase();
    if (!q) return records;
    return records.filter(
      (r) =>
        r.inputPreview.toLowerCase().includes(q) ||
        r.scamCategory.toLowerCase().includes(q) ||
        r.verdict.toLowerCase().includes(q) ||
        r.sha256.toLowerCase().includes(q)
    );
  }, [records, historySearch]);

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
    const header = ['id', 'channel', 'verdict', 'riskScore', 'scamCategory', 'feedbackStatus', 'groundTruth', 'devicePlatform', 'sha256', 'createdAt'];
    const rows = records.map((r) =>
      [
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

  return (
    <div className="max-w-6xl mx-auto space-y-6">
      {/* Header & Sub-Navigation */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/10 pb-4">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-white">
            {t('hist.title')}
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            {t('hist.subtitle')}
          </p>
        </div>

        <div className="flex items-center gap-1 rounded-xl border border-white/10 bg-[#0B132B] p-1 w-full sm:w-auto overflow-x-auto whitespace-nowrap no-scrollbar">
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
              onClick={() => setSubTab(key)}
              className={`px-3 py-1.5 min-h-[44px] sm:min-h-0 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                subTab === key
                  ? 'bg-[#00F0FF] text-[#060B19]'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* Sub-Tab 1: Private Personal History & Scam Radar */}
      {subTab === 'history' && (
        <div className="space-y-6">
          {isAnySignedIn ? (
            <div className="hud-card rounded-2xl px-4 py-3 flex flex-wrap items-center justify-between gap-3">
              <div className="text-xs text-slate-300">
                {t('hist.syncBanner')} <strong className="text-white">{activeIdentityLabel}</strong> ·{' '}
                <button
                  type="button"
                  onClick={onOpenPrivacyPolicy}
                  className="text-[#00F0FF] underline underline-offset-2 hover:text-[#47f4ff]"
                >
                  {t('footer.privacyPolicy')}
                </button>
              </div>
              <button
                type="button"
                onClick={onRequestDeleteAccount}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#FF2E63]/45 bg-[#FF2E63]/12 px-3 py-1.5 text-xs font-bold text-[#FF8AA8] hover:bg-[#FF2E63] hover:text-white transition-colors"
              >
                <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{t('hist.deleteAccount')}</span>
              </button>
            </div>
          ) : (
            <div className="hud-card rounded-2xl px-4 py-3 flex flex-wrap items-center justify-between gap-3">
              <div className="text-xs text-slate-300 leading-relaxed">
                {t('hist.guestBanner')}
              </div>
              <button
                type="button"
                onClick={onGoogleSignIn}
                className="inline-flex items-center gap-1.5 rounded-xl bg-[#00F0FF] px-3 py-1.5 text-xs font-bold text-[#060B19] hover:bg-[#47f4ff] shrink-0"
              >
                <LogIn className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{t('prof.signInGoogle')}</span>
              </button>
            </div>
          )}

          {/* Analysis History Table */}
          <section className="hud-card rounded-2xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-bold text-white">
                  {t('hist.pastChecks', { count: filteredRecords.length })}
                </h2>
                <p className="text-xs text-slate-400">
                  {t('hist.pastChecksNote')}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto justify-end">
                {hasAdminAccess && (
                  <>
                    <button
                      type="button"
                      onClick={handleExportJson}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-white/5 px-3 py-1.5 text-xs font-medium text-white hover:border-[#00F0FF]/50"
                    >
                      <Download className="w-3.5 h-3.5" aria-hidden="true" />
                      Export JSON
                    </button>
                    <button
                      type="button"
                      onClick={handleExportCsv}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-white/5 px-3 py-1.5 text-xs font-medium text-white hover:border-[#00F0FF]/50"
                    >
                      <Download className="w-3.5 h-3.5" aria-hidden="true" />
                      Export CSV
                    </button>
                  </>
                )}
                  <div className="relative w-full sm:w-72">
                    <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" aria-hidden="true" />
                    <input
                      type="text"
                      value={historySearch}
                      onChange={(e) => setHistorySearch(e.target.value)}
                      placeholder={t('hist.filterPlaceholder')}
                      className="w-full rounded-xl hud-input pl-8 pr-3 py-1.5 text-xs"
                    />
                  </div>
                </div>
              </div>

              {filteredRecords.length === 0 ? (
                <div className="rounded-xl border border-white/10 bg-[#060B19]/60 p-8 text-center space-y-1.5">
                  <p className="text-sm font-semibold text-white">{t('hist.emptyTitle')}</p>
                  <p className="text-xs text-slate-400">{t('hist.emptyDesc')}</p>
                </div>
              ) : (
              <div className="overflow-x-auto rounded-xl border border-white/10">
                <table className="w-full text-left text-xs">
                  <thead className="bg-white/5 text-slate-400">
                    <tr>
                      <th className="px-3 py-2.5 font-medium">{t('hist.colSource')}</th>
                      <th className="px-3 py-2.5 font-medium">{t('hist.colVerdict')}</th>
                      <th className="px-3 py-2.5 font-medium text-right">{t('hist.colScore')}</th>
                      <th className="px-3 py-2.5 font-medium">{t('hist.colFeedback')}</th>
                      <th className="px-3 py-2.5 font-medium text-right">{t('hist.colActions')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/10">
                    {filteredRecords.map((rec) => (
                      <tr key={rec.id} className="align-top hover:bg-white/[0.02]">
                        <td className="px-3 py-3 max-w-md space-y-1">
                          <div className="text-slate-400 font-medium">
                            {rec.channel} · {rec.devicePlatform === 'android' ? 'Android' : 'Web'}
                          </div>
                          {rec.sha256 && (
                            <div className="font-mono text-[10px] text-slate-500 break-all">
                              SHA-256: {rec.sha256}
                            </div>
                          )}
                          <p className="text-slate-100 line-clamp-2">{rec.inputPreview}</p>
                          {rec.adminNote && (
                            <div className="text-slate-400 italic">Note: {rec.adminNote}</div>
                          )}
                        </td>
                        <td className="px-3 py-3 whitespace-nowrap">
                          <span
                            className={`font-bold ${
                              rec.verdict === 'Potentially Fraudulent'
                                ? 'text-[#FF2E63]'
                                : rec.verdict === 'Suspicious'
                                  ? 'text-amber-400'
                                  : 'text-[#00F0FF]'
                            }`}
                          >
                            {tVerdict(rec.verdict)}
                          </span>
                          <div className="text-slate-400 mt-0.5">{rec.scamCategory}</div>
                        </td>
                        <td className="px-3 py-3 text-right font-mono font-bold text-white tabular-nums whitespace-nowrap">
                          {rec.riskScore}/100
                        </td>
                        <td className="px-3 py-3 whitespace-nowrap">
                          {rec.feedbackStatus === 'correct' ? (
                            <span className="inline-flex items-center gap-1 font-medium text-emerald-400">
                              <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                              {t('hist.correct')} ({tVerdict(rec.groundTruth || rec.verdict)})
                            </span>
                          ) : rec.feedbackStatus === 'incorrect' ? (
                            <span className="inline-flex items-center gap-1 font-medium text-amber-400">
                              <AlertCircle className="w-3.5 h-3.5" aria-hidden="true" />
                              {t('hist.override')}: {tVerdict(rec.groundTruth)}
                            </span>
                          ) : (
                            <span className="text-slate-500">{t('hist.unreviewed')}</span>
                          )}
                        </td>
                        <td className="px-3 py-3 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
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
                              className="rounded-lg border border-white/15 bg-white/5 px-2.5 py-1.5 min-h-[44px] sm:min-h-0 text-xs font-medium text-slate-200 hover:border-emerald-400/50 hover:text-emerald-300"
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
                              className="rounded-lg border border-white/15 bg-white/5 px-2.5 py-1.5 min-h-[44px] sm:min-h-0 text-xs font-medium text-slate-200 hover:border-amber-400/50 hover:text-amber-300"
                            >
                              {t('hist.override')}
                            </button>
                            {(rec.source === 'session' ||
                              rec.source === 'firestore' ||
                              rec.source === 'turso_user' ||
                              hasAdminAccess) && (
                              <button
                                type="button"
                                aria-label={`Delete record ${rec.id}`}
                                disabled={actionBusyId === rec.id}
                                onClick={async () => {
                                  setActionBusyId(rec.id);
                                  try {
                                    await onDeleteRecord(rec);
                                  } finally {
                                    setActionBusyId(null);
                                  }
                                }}
                                className="inline-flex items-center justify-center rounded-lg border border-white/10 min-h-[44px] min-w-[44px] sm:min-h-0 sm:min-w-0 p-1.5 text-slate-400 hover:text-[#FF2E63] hover:border-[#FF2E63]/40"
                              >
                                <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                              </button>
                            )}
                          </div>
                        {editingRecordId === rec.id && (
                          <div className="mt-2 p-2.5 rounded-xl border border-white/15 bg-[#060B19] text-left space-y-2 max-w-xs ml-auto whitespace-normal">
                            <select
                              value={overrideVerdict}
                              onChange={(e) => setOverrideVerdict(e.target.value as ThreatVerdict)}
                              className="w-full rounded-lg hud-input px-2 py-1 text-xs"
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
                              className="w-full rounded-lg hud-input px-2 py-1 text-xs"
                            />
                            <div className="flex justify-end gap-1.5">
                              <button
                                type="button"
                                onClick={() => setEditingRecordId(null)}
                                className="px-2 py-1 text-xs text-slate-400"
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
                                className="rounded-lg bg-[#00F0FF] px-2.5 py-1 text-xs font-bold text-[#060B19]"
                              >
                                Save
                              </button>
                            </div>
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
              )}
          </section>

          {/* Scam Radar */}
          <section className="hud-card rounded-2xl p-5 space-y-4">
            <div>
              <h2 className="text-sm font-bold text-white">
                {t('hist.watchlistTitle', { count: radarItems.length })}
              </h2>
              <p className="text-xs text-slate-400">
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
                className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end rounded-xl border border-white/10 bg-[#060B19]/70 p-3.5"
              >
                <div className="md:col-span-4">
                  <label className="block text-xs text-slate-300 mb-1">URL / UPI / Phone / Hash</label>
                  <input
                    type="text"
                    required
                    value={newIndicator}
                    onChange={(e) => setNewIndicator(sanitizePlainInput(e.target.value, 300))}
                    placeholder="claim-diwali.buzz or fraud@okaxis"
                    className="w-full rounded-lg hud-input px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
                <div className="md:col-span-2">
                  <label className="block text-xs text-slate-300 mb-1">Type</label>
                  <select
                    value={newIndicatorType}
                    onChange={(e) =>
                      setNewIndicatorType(e.target.value as 'url' | 'upi' | 'phone' | 'apk_hash')
                    }
                    className="w-full rounded-lg hud-input px-2 py-1.5 text-xs"
                  >
                    <option value="url">URL</option>
                    <option value="upi">UPI ID</option>
                    <option value="phone">Phone</option>
                    <option value="apk_hash">APK Hash</option>
                  </select>
                </div>
                <div className="md:col-span-2">
                  <label className="block text-xs text-slate-300 mb-1">Threat</label>
                  <select
                    value={newThreatLevel}
                    onChange={(e) => setNewThreatLevel(e.target.value as ThreatVerdict)}
                    className="w-full rounded-lg hud-input px-2 py-1.5 text-xs"
                  >
                    <option value="Potentially Fraudulent">Potentially Fraudulent</option>
                    <option value="Suspicious">Suspicious</option>
                  </select>
                </div>
                <div className="md:col-span-2">
                  <label className="block text-xs text-slate-300 mb-1">Category</label>
                  <input
                    type="text"
                    value={newCategory}
                    onChange={(e) => setNewCategory(sanitizePlainInput(e.target.value, 120))}
                    className="w-full rounded-lg hud-input px-2.5 py-1.5 text-xs"
                  />
                </div>
                <div className="md:col-span-2">
                  <button
                    type="submit"
                    className="w-full inline-flex items-center justify-center gap-1 rounded-lg bg-[#00F0FF] px-3 py-1.5 text-xs font-bold text-[#060B19]"
                  >
                    <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                    Add
                  </button>
                </div>
              </form>
            )}

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {radarItems.map((item) => (
                <div
                  key={item.id}
                  className="rounded-xl border border-white/10 bg-[#060B19]/65 p-3.5 flex items-start justify-between gap-3"
                >
                  <div className="space-y-1 min-w-0">
                    <div className="font-mono text-xs font-bold text-[#00F0FF] truncate">
                      {item.indicator}
                    </div>
                    <div className="text-xs text-slate-400">
                      {item.indicatorType.toUpperCase()} · {item.category} ·{' '}
                      <span className="tabular-nums">{item.reportCount} reports</span>
                    </div>
                  </div>
                  {hasAdminAccess && (
                    <button
                      type="button"
                      aria-label={`Remove radar indicator ${item.indicator}`}
                      onClick={() => onDeleteRadarIndicator(item.id)}
                      className="text-slate-400 hover:text-[#FF2E63] shrink-0"
                    >
                      <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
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
            <div className="hud-card rounded-2xl p-4">
              <div className="text-xs text-slate-400">Macro Precision</div>
              <div className="font-mono text-2xl font-bold text-[#00F0FF] tabular-nums mt-1">
                {(evalSummary.macroPrecision * 100).toFixed(1)}%
              </div>
              <div className="text-xs text-slate-500 mt-1">Labeled: {evalSummary.totalLabeled}</div>
            </div>
            <div className="hud-card rounded-2xl p-4">
              <div className="text-xs text-slate-400">Macro Recall</div>
              <div className="font-mono text-2xl font-bold text-white tabular-nums mt-1">
                {(evalSummary.macroRecall * 100).toFixed(1)}%
              </div>
              <div className="text-xs text-slate-500 mt-1">Capture rate</div>
            </div>
            <div className="hud-card rounded-2xl p-4">
              <div className="text-xs text-slate-400">Macro F1-Score</div>
              <div className="font-mono text-2xl font-bold text-emerald-400 tabular-nums mt-1">
                {(evalSummary.macroF1 * 100).toFixed(1)}%
              </div>
              <div className="text-xs text-slate-500 mt-1">Harmonic balance</div>
            </div>
            <div className="hud-card rounded-2xl p-4">
              <div className="text-xs text-slate-400">Overall Accuracy</div>
              <div className="font-mono text-2xl font-bold text-white tabular-nums mt-1">
                {(evalSummary.accuracy * 100).toFixed(1)}%
              </div>
              <div className="text-xs text-slate-500 mt-1">
                FP: {evalSummary.falsePositives.length} · FN: {evalSummary.falseNegatives.length}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            <div className="lg:col-span-7 hud-card rounded-2xl p-5 space-y-4">
              <h2 className="text-sm font-bold text-white">3×3 Confusion Matrix</h2>
              <div className="overflow-x-auto rounded-xl border border-white/10">
                <table className="w-full text-xs">
                  <thead className="bg-white/5 text-slate-400">
                    <tr>
                      <th className="px-3 py-2 text-left font-medium">Actual \ Predicted</th>
                      {VERDICTS.map((v) => (
                        <th key={v} className="px-3 py-2 text-right font-medium">
                          {v}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/10">
                    {VERDICTS.map((actual) => (
                      <tr key={actual}>
                        <td className="px-3 py-2.5 font-semibold text-white">{actual}</td>
                        {VERDICTS.map((pred) => {
                          const count = evalSummary.confusionMatrix[actual][pred];
                          const isDiag = actual === pred;
                          return (
                            <td
                              key={pred}
                              className={`px-3 py-2.5 text-right font-mono tabular-nums ${
                                isDiag ? 'bg-[#00F0FF]/10 font-bold text-[#00F0FF]' : 'text-slate-300'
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

              <div className="overflow-x-auto rounded-xl border border-white/10">
                <table className="w-full text-xs">
                  <thead className="bg-white/5 text-slate-400">
                    <tr>
                      <th className="px-3 py-2 text-left font-medium">Class</th>
                      <th className="px-3 py-2 text-right font-medium">Precision</th>
                      <th className="px-3 py-2 text-right font-medium">Recall</th>
                      <th className="px-3 py-2 text-right font-medium">F1</th>
                      <th className="px-3 py-2 text-right font-medium">Support</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/10">
                    {evalSummary.perClass.map((cls) => (
                      <tr key={cls.label}>
                        <td className="px-3 py-2 font-medium text-white">{cls.label}</td>
                        <td className="px-3 py-2 text-right font-mono tabular-nums text-slate-200">
                          {(cls.precision * 100).toFixed(1)}%
                        </td>
                        <td className="px-3 py-2 text-right font-mono tabular-nums text-slate-200">
                          {(cls.recall * 100).toFixed(1)}%
                        </td>
                        <td className="px-3 py-2 text-right font-mono tabular-nums text-[#00F0FF]">
                          {(cls.f1Score * 100).toFixed(1)}%
                        </td>
                        <td className="px-3 py-2 text-right font-mono tabular-nums text-slate-400">
                          {cls.support}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="lg:col-span-5 hud-card rounded-2xl p-5 space-y-4">
              <h2 className="text-sm font-bold text-white">False Positive / Negative Review</h2>
              <div className="space-y-3">
                <div className="rounded-xl border border-amber-400/30 bg-amber-950/20 p-3.5 space-y-2">
                  <div className="flex items-center gap-1.5 text-xs font-bold text-amber-300">
                    <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                    False Positives: {fpRecords.length}
                  </div>
                  {fpRecords.length === 0 ? (
                    <p className="text-xs text-slate-400">Zero false positives among labeled evaluations.</p>
                  ) : (
                    fpRecords.map((r) => (
                      <div key={r.id} className="text-xs text-slate-300 border-t border-white/10 pt-2">
                        <div className="font-medium text-white">{r.inputPreview.slice(0, 100)}</div>
                      </div>
                    ))
                  )}
                </div>

                <div className="rounded-xl border border-[#FF2E63]/35 bg-[#FF2E63]/10 p-3.5 space-y-2">
                  <div className="flex items-center gap-1.5 text-xs font-bold text-[#FF8AA8]">
                    <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
                    False Negatives: {fnRecords.length}
                  </div>
                  {fnRecords.length === 0 ? (
                    <p className="text-xs text-slate-400">Zero false negatives among labeled evaluations.</p>
                  ) : (
                    fnRecords.map((r) => (
                      <div key={r.id} className="text-xs text-slate-300 border-t border-white/10 pt-2">
                        <div className="font-medium text-white">{r.inputPreview.slice(0, 100)}</div>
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
            <div className="flex flex-wrap gap-1.5 rounded-xl border border-white/10 bg-[#0B132B] p-1">
              {DATASET_FILTERS.map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setDatasetFilter(f)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap ${
                    datasetFilter === f ? 'bg-[#00F0FF] text-[#060B19] font-bold' : 'text-slate-300'
                  }`}
                >
                  {f}
                </button>
              ))}
            </div>
            <div className="relative w-full sm:w-72">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" aria-hidden="true" />
              <input
                type="text"
                value={datasetQuery}
                onChange={(e) => setDatasetQuery(e.target.value)}
                placeholder="Search datasets..."
                className="w-full rounded-xl hud-input pl-8 pr-3 py-1.5 text-xs"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {filteredDatasets.map((ds) => (
              <article key={ds.id} className="hud-card rounded-2xl p-5 space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Database className="w-4 h-4 text-[#00F0FF] shrink-0" aria-hidden="true" />
                    <h3 className="text-sm font-bold text-white">{ds.name}</h3>
                  </div>
                  <span className="text-xs font-mono text-slate-400 whitespace-nowrap">{ds.recordsCount}</span>
                </div>
                <div className="text-xs text-slate-400">
                  {ds.category} · {ds.source}
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">{ds.focus}</p>
                <div className="rounded-xl border border-white/10 bg-[#060B19]/75 p-2.5 font-mono text-xs text-[#00F0FF] break-all">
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
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" aria-hidden="true" />
              <input
                type="text"
                value={qaQuery}
                onChange={(e) => setQaQuery(e.target.value)}
                placeholder="Search Q&A (UPI, Digital Arrest, Sextortion, CIBIL)..."
                className="w-full rounded-xl hud-input pl-8 pr-3 py-2 text-xs"
              />
            </div>
            <div className="flex flex-wrap items-center gap-3 text-xs text-slate-300">
              <span className="inline-flex items-center gap-1 font-bold text-[#00F0FF]">
                <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                Cyber Helpline: 1930
              </span>
              <span>·</span>
              <span>Tele-MANAS: 14416</span>
              <span>·</span>
              <span>Legal Aid: 15100</span>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <section className="hud-card rounded-2xl p-5 space-y-3">
              <h2 className="text-sm font-bold text-white">
                Identity Theft, Credit Lock &amp; Aadhaar Safety
              </h2>
              <p className="text-xs text-slate-400 leading-relaxed">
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
                    className="inline-flex items-center justify-between gap-1.5 rounded-xl border border-white/12 bg-[#060B19]/65 px-3 py-2 font-medium text-slate-200 hover:border-[#00F0FF]/50 hover:text-[#00F0FF]"
                  >
                    <span>{item.label}</span>
                    <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  </a>
                ))}
              </div>
            </section>

            <section className="hud-card rounded-2xl p-5 space-y-3">
              <h2 className="text-sm font-bold text-white">
                Free Legal Aid &amp; Crisis Support
              </h2>
              <p className="text-xs text-slate-400 leading-relaxed">
                Reach out for free legal help via NALSA (15100), check e-Courts cases, or talk calmly anytime via Tele-MANAS.
              </p>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
                <a
                  href="https://nalsa.gov.in/"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center justify-between gap-1.5 rounded-xl border border-white/12 bg-[#060B19]/65 px-3 py-2 font-medium text-slate-200 hover:border-[#00F0FF]/50"
                >
                  <span>NALSA Legal Aid (15100)</span>
                  <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                </a>
                <a
                  href="https://services.ecourts.gov.in/"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center justify-between gap-1.5 rounded-xl border border-white/12 bg-[#060B19]/65 px-3 py-2 font-medium text-slate-200 hover:border-[#00F0FF]/50"
                >
                  <span>e-Courts Case Status</span>
                  <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                </a>
                <a
                  href="https://telemanas.mohfw.gov.in/"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center justify-between gap-1.5 rounded-xl border border-white/12 bg-[#060B19]/65 px-3 py-2 font-medium text-slate-200 hover:border-[#00F0FF]/50"
                >
                  <span>Tele-MANAS Portal</span>
                  <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                </a>
                <a
                  href="tel:14416"
                  className="inline-flex items-center justify-between gap-1.5 rounded-xl bg-[#00F0FF]/15 border border-[#00F0FF]/40 px-3 py-2 font-bold text-[#00F0FF]"
                >
                  <span>Call Tele-MANAS</span>
                  <span className="font-mono">14416</span>
                </a>
              </div>
            </section>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {filteredQa.map((item) => (
              <article key={item.id} className="hud-card rounded-2xl p-5 space-y-3">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-bold text-[#00F0FF]">{item.category}</span>
                  <HelpCircle className="w-4 h-4 text-slate-500" aria-hidden="true" />
                </div>
                <h3 className="text-sm font-bold text-white">{item.title}</h3>
                <div className="space-y-2 text-xs text-slate-300 leading-relaxed">
                  <p>
                    <strong className="text-white">What happened:</strong> {item.whatHappened}
                  </p>
                  <p>
                    <strong className="text-white">Action:</strong> {item.immediateSolution}
                  </p>
                </div>
                <div className="flex flex-wrap gap-2 pt-2 border-t border-white/10">
                  {item.portals.map((p) => (
                    <a
                      key={p.label}
                      href={sanitizeSafeHref(p.url)}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 rounded-lg border border-white/12 bg-[#060B19]/65 px-2.5 py-1 text-xs font-medium text-slate-200 hover:border-[#00F0FF]/50 hover:text-[#00F0FF]"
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
          <div className="hud-card rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-[#00F0FF]/15 border border-[#00F0FF]/35 flex items-center justify-center">
                <Smartphone className="w-5 h-5 text-[#00F0FF]" aria-hidden="true" />
              </div>
              <div>
                <h2 className="text-sm font-bold text-white">Sync Across Your Devices</h2>
                <p className="text-xs text-slate-400">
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
                  className="inline-flex items-center gap-2 rounded-xl border border-white/15 bg-white/5 px-4 py-2 text-xs font-semibold text-white hover:border-[#00F0FF]/50"
                >
                  <Cloud className="w-4 h-4 text-emerald-400" aria-hidden="true" />
                  <span>Sign Out ({activeIdentityLabel})</span>
                </button>
                <button
                  type="button"
                  onClick={onRequestDeleteAccount}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-[#FF2E63]/45 bg-[#FF2E63]/12 px-3.5 py-2 text-xs font-bold text-[#FF8AA8] hover:bg-[#FF2E63] hover:text-white transition-colors"
                >
                  <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Delete Account &amp; Data</span>
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={onGoogleSignIn}
                className="inline-flex items-center gap-2 rounded-xl bg-[#00F0FF] px-4 py-2 text-xs font-bold text-[#060B19] hover:bg-[#47f4ff]"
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
    </div>
  );
};
