import React, { useMemo, useState } from 'react';
import {
  ArrowLeft,
  Clock,
  Cloud,
  Laptop,
  LogIn,
  LogOut,
  Search,
  ShieldCheck,
  Smartphone,
  Trash2,
  User as UserIcon,
} from 'lucide-react';
import type { HistoryRecordItem } from './HistoryEvaluationResearchView';
import { sanitizeSafeHref } from '../utils/urlSanitizer';

interface ProfileViewProps {
  isGoogleSignedIn: boolean;
  isGoogleAdmin: boolean;
  displayName: string | null;
  googleEmail: string | null;
  photoUrl: string | null;
  pairedDevices: Array<{ id: string; platform: string; deviceName: string; appVersion: string }>;
  userRecords: HistoryRecordItem[];
  onGoogleSignIn: () => void;
  onGoogleSignOut: () => void;
  onDeleteRecord: (record: HistoryRecordItem) => Promise<void>;
  onBackToScanner: () => void;
}

export const ProfileView: React.FC<ProfileViewProps> = ({
  isGoogleSignedIn,
  isGoogleAdmin,
  displayName,
  googleEmail,
  photoUrl,
  pairedDevices,
  userRecords,
  onGoogleSignIn,
  onGoogleSignOut,
  onDeleteRecord,
  onBackToScanner,
}) => {
  const [search, setSearch] = useState('');
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const personalHistory = useMemo(() => {
    const q = search.trim().toLowerCase();
    const uniqueMap = new Map<string, HistoryRecordItem>();
    for (const r of userRecords) {
      if (!uniqueMap.has(r.id)) uniqueMap.set(r.id, r);
    }
    const deduped = Array.from(uniqueMap.values()).sort(
      (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
    );
    const nonSeed = deduped.filter((r) => !r.id.startsWith('seed_'));
    const sourceList = nonSeed.length > 0 || isGoogleSignedIn ? nonSeed : deduped;
    if (!q) return sourceList;
    return sourceList.filter(
      (r) =>
        r.inputPreview.toLowerCase().includes(q) ||
        r.scamCategory.toLowerCase().includes(q) ||
        r.verdict.toLowerCase().includes(q) ||
        r.sha256.toLowerCase().includes(q)
    );
  }, [userRecords, search, isGoogleSignedIn]);

  const highRiskCount = useMemo(
    () => personalHistory.filter((r) => r.verdict === 'Potentially Fraudulent').length,
    [personalHistory]
  );

  const initials = (displayName || googleEmail || 'VS')
    .split(/[\s@]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() || '')
    .join('');

  return (
    <div className="max-w-4xl mx-auto space-y-6">
      {/* Top Back Action */}
      <div className="flex items-center justify-between gap-3">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-white">Your Profile</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Your account, synced devices, and the checks you&apos;ve run.
          </p>
        </div>
        <button
          type="button"
          onClick={onBackToScanner}
          className="inline-flex items-center gap-1.5 rounded-xl border border-white/15 bg-white/5 px-3.5 py-2 text-xs font-semibold text-slate-200 hover:border-[#00F0FF]/50 hover:text-white transition-colors"
        >
          <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Back to Scanner</span>
        </button>
      </div>

      {/* Main Profile Identity & Sign-Out Card */}
      <section className="hud-card-elevated rounded-2xl p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-5">
        <div className="flex items-center gap-4 min-w-0">
          {photoUrl && sanitizeSafeHref(photoUrl) !== '#' ? (
            <img
              src={sanitizeSafeHref(photoUrl)}
              alt={displayName || 'Profile avatar'}
              className="w-14 h-14 rounded-2xl border border-[#00F0FF]/40 object-cover shrink-0"
              referrerPolicy="no-referrer"
            />
          ) : (
            <div className="w-14 h-14 rounded-2xl bg-[#00F0FF]/12 border border-[#00F0FF]/40 flex items-center justify-center text-base font-bold text-[#00F0FF] shrink-0">
              {isGoogleSignedIn ? initials || <UserIcon className="w-6 h-6" /> : <UserIcon className="w-6 h-6" />}
            </div>
          )}

          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-base font-bold text-white truncate">
                {isGoogleSignedIn
                  ? displayName || googleEmail || 'Signed-In User'
                  : 'Guest Session (This Browser Only)'}
              </h2>
              {isGoogleAdmin && (
                <span className="inline-flex items-center gap-1 rounded-md border border-[#00F0FF]/40 bg-[#00F0FF]/10 px-2 py-0.5 text-[11px] font-semibold text-[#00F0FF]">
                  <ShieldCheck className="w-3 h-3" aria-hidden="true" />
                  Verified Admin
                </span>
              )}
              {isGoogleSignedIn && !isGoogleAdmin && (
                <span className="inline-flex items-center gap-1 rounded-md border border-emerald-400/40 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-semibold text-emerald-300">
                  <Cloud className="w-3 h-3" aria-hidden="true" />
                  Cloud Sync Active
                </span>
              )}
            </div>
            <p className="text-xs text-slate-400 truncate">
              {isGoogleSignedIn
                ? googleEmail
                : 'Sign in with Google to sync your personal history and devices securely.'}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {isGoogleSignedIn ? (
            <button
              type="button"
              onClick={onGoogleSignOut}
              className="inline-flex items-center gap-2 rounded-xl bg-[#FF2E63] px-4 py-2 text-xs font-bold text-white hover:bg-[#e11d52] shadow-[0_0_16px_rgba(255,46,99,0.28)] transition-colors"
            >
              <LogOut className="w-4 h-4" aria-hidden="true" />
              <span>Log Out</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={onGoogleSignIn}
              className="inline-flex items-center gap-2 rounded-xl bg-[#00F0FF] px-4 py-2 text-xs font-bold text-[#060B19] hover:bg-[#47f4ff] transition-colors"
            >
              <LogIn className="w-4 h-4" aria-hidden="true" />
              <span>Sign In with Google</span>
            </button>
          )}
        </div>
      </section>

      {/* Personal Stats + Paired Devices */}
      <section className="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <div className="hud-card rounded-2xl p-4 space-y-1">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">My Scans</div>
          <div className="text-2xl font-extrabold font-mono text-white">
            {personalHistory.length}
          </div>
        </div>
        <div className="hud-card rounded-2xl p-4 space-y-1">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">Threats Flagged</div>
          <div className="text-2xl font-extrabold font-mono text-[#FF2E63]">
            {highRiskCount}
          </div>
        </div>
        <div className="hud-card rounded-2xl p-4 space-y-1">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">Synced Devices</div>
          <div className="text-2xl font-extrabold font-mono text-[#00F0FF]">
            {isGoogleSignedIn ? Math.max(pairedDevices.length, 1) : 1}
          </div>
        </div>
      </section>

      {isGoogleSignedIn && pairedDevices.length > 0 && (
        <section className="hud-card rounded-2xl p-5 space-y-3">
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-300">
            Connected Devices
          </h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            {pairedDevices.map((d) => (
              <div
                key={d.id}
                className="flex items-center justify-between gap-2 rounded-xl border border-white/10 bg-[#060B19]/70 px-3.5 py-2.5 text-xs"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  {d.platform === 'android' ? (
                    <Smartphone className="w-4 h-4 text-[#00F0FF] shrink-0" aria-hidden="true" />
                  ) : (
                    <Laptop className="w-4 h-4 text-[#00F0FF] shrink-0" aria-hidden="true" />
                  )}
                  <span className="font-semibold text-white truncate">{d.deviceName}</span>
                </div>
                <span className="text-[11px] font-mono text-slate-400 shrink-0">
                  {d.platform.toUpperCase()} · v{d.appVersion}
                </span>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Self User Scan History */}
      <section className="hud-card rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-bold text-white">
              My Scan History ({personalHistory.length})
            </h3>
            <p className="text-xs text-slate-400">
              {isGoogleSignedIn
                ? 'Saved privately to your account so you can revisit them anytime.'
                : 'Showing checks from this browser session only (not saved permanently).'}
            </p>
          </div>

          <div className="relative w-full sm:w-64">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" aria-hidden="true" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search your scans..."
              className="w-full rounded-xl hud-input pl-8 pr-3 py-1.5 text-xs"
            />
          </div>
        </div>

        {personalHistory.length === 0 ? (
          <div className="rounded-xl border border-white/10 bg-[#060B19]/60 p-8 text-center space-y-2">
            <p className="text-xs text-slate-300">No personal scans recorded yet.</p>
            <button
              type="button"
              onClick={onBackToScanner}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#00F0FF] px-3.5 py-1.5 text-xs font-bold text-[#060B19]"
            >
              Run Your First Scan
            </button>
          </div>
        ) : (
          <div className="space-y-2.5">
            {personalHistory.map((rec) => {
              const verdictColor =
                rec.verdict === 'Potentially Fraudulent'
                  ? 'border-[#FF2E63]/40 bg-[#FF2E63]/10 text-[#FF8AA8]'
                  : rec.verdict === 'Suspicious'
                    ? 'border-amber-400/40 bg-amber-500/10 text-amber-300'
                    : 'border-emerald-400/40 bg-emerald-500/10 text-emerald-300';

              return (
                <article
                  key={rec.id}
                  className="rounded-xl border border-white/10 bg-[#060B19]/65 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                >
                  <div className="min-w-0 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2 text-[11px]">
                      <span className={`rounded-md border px-2 py-0.5 font-semibold ${verdictColor}`}>
                        {rec.verdict} · {rec.riskScore}/100
                      </span>
                      <span className="font-mono text-slate-400">{rec.channel}</span>
                      <span className="inline-flex items-center gap-1 text-slate-500">
                        <Clock className="w-3 h-3" aria-hidden="true" />
                        {new Date(rec.createdAt).toLocaleString()}
                      </span>
                    </div>
                    <p className="text-xs text-slate-200 line-clamp-2 break-words">
                      {rec.inputPreview}
                    </p>
                    <div className="text-[10px] font-mono text-slate-500 truncate">
                      SHA-256: {rec.sha256}
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    {(rec.source === 'session' || isGoogleAdmin) && (
                      <button
                        type="button"
                        aria-label={`Delete scan ${rec.id}`}
                        disabled={deletingId === rec.id}
                        onClick={async () => {
                          setDeletingId(rec.id);
                          try {
                            await onDeleteRecord(rec);
                          } finally {
                            setDeletingId(null);
                          }
                        }}
                        className="rounded-lg border border-white/10 p-2 text-slate-400 hover:border-[#FF2E63]/50 hover:text-[#FF2E63] transition-colors"
                      >
                        <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                    )}
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
};
