import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  Shield,
  ShieldAlert,
  ShieldCheck,
  WifiOff,
} from 'lucide-react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import { collection, onSnapshot, orderBy, query, where } from 'firebase/firestore';
import {
  auth,
  BOOTSTRAP_ADMIN_EMAIL,
  db,
  deleteScanFirestore,
  reportScamRadarFirestore,
  signInWithGoogleOAuth,
  signOutFirebase,
  syncScanToFirestore,
  testConnection,
  updateScanFeedbackFirestore,
  upsertUserProfileAndDevice,
} from './firebase';
import { type SupportedLanguage } from './data/veridexData';
import type { ThreatVerdict } from './utils/scamEngine';
import type { LatestScanContext } from './utils/chatSupport';
import {
  AnalyzerWorkbench,
  type AnalyzedScanEntry,
  type ThreatEngineStatusItem,
} from './components/AnalyzerWorkbench';
import { SocialShieldView } from './components/SocialShieldView';
import { LinkKillerAndMatrixView } from './components/LinkKillerAndMatrixView';
import { ThreeShieldScene } from './components/ThreeShieldScene';
import { PanicModeModal } from './components/PanicModeModal';
import { SupportChatDrawer } from './components/SupportChatDrawer';
import {
  HistoryEvaluationResearchView,
  type HistoryRecordItem,
  type RadarIndicatorItem,
  type ServerAdminStatus,
} from './components/HistoryEvaluationResearchView';
import { ProfileView } from './components/ProfileView';

type PrimaryTab = 'analyzer' | 'social' | 'matrix' | 'pipeline3d' | 'history' | 'profile';

const COMPACT_LANG_OPTIONS: Array<{ code: SupportedLanguage; label: string }> = [
  { code: 'en', label: 'EN' },
  { code: 'kn', label: 'ಕನ್ನಡ' },
  { code: 'hi', label: 'हिन्दी' },
  { code: 'ta', label: 'தமிழ்' },
  { code: 'te', label: 'తెలుగు' },
  { code: 'mr', label: 'मराठी' },
  { code: 'bn', label: 'বাংলা' },
];

const INITIAL_DEMO_RECORDS: HistoryRecordItem[] = [
  {
    id: 'seed_kanglish_airtel',
    channel: 'SMS',
    inputPreview:
      'Naanu fake ankonde bro, nijavaglu ₹2,000 banthu! Airtel Diwali gift claim maadi, forward to 10+ groups: https://bviac.buzz/LCZvU/in-en?11122797&s=wa',
    verdict: 'Potentially Fraudulent',
    riskScore: 80,
    scamCategory: 'viral_whatsapp_referral',
    sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    feedbackStatus: 'correct',
    groundTruth: 'Potentially Fraudulent',
    adminNote: 'Verified Phase 2 Kanglish WhatsApp referral lure.',
    devicePlatform: 'android',
    createdAt: '2026-11-28T07:30:00.000Z',
    source: 'session',
  },
  {
    id: 'seed_digital_arrest',
    channel: 'SMS',
    inputPreview:
      'URGENT: This is CBI Officer Sharma. Your Aadhaar linked to crime narcotics parcel. Join Skype interrogation immediately.',
    verdict: 'Potentially Fraudulent',
    riskScore: 88,
    scamCategory: 'voice_clone_digital_arrest',
    sha256: '8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4',
    feedbackStatus: 'correct',
    groundTruth: 'Potentially Fraudulent',
    adminNote: 'Verified Digital Arrest video-call extortion script.',
    devicePlatform: 'web',
    createdAt: '2026-11-28T07:15:00.000Z',
    source: 'session',
  },
  {
    id: 'seed_social_clone',
    channel: 'SMS',
    inputPreview:
      'Hey friend this is my new account follow me, my old Instagram got hacked. Need urgent ₹8,500 on UPI.',
    verdict: 'Suspicious',
    riskScore: 54,
    scamCategory: 'social_impersonation_clone',
    sha256: '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a',
    feedbackStatus: 'correct',
    groundTruth: 'Suspicious',
    adminNote: 'Verified cloned-profile solicitation.',
    devicePlatform: 'web',
    createdAt: '2026-11-28T06:50:00.000Z',
    source: 'session',
  },
  {
    id: 'seed_hdfc_safe',
    channel: 'Email',
    inputPreview:
      'Subject: Your HDFC Bank Monthly e-Statement for account ending 4821 on https://hdfcbank.com. Do not share PIN or CVV.',
    verdict: 'Safe',
    riskScore: 0,
    scamCategory: 'benign_communication',
    sha256: '2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae',
    feedbackStatus: 'correct',
    groundTruth: 'Safe',
    adminNote: 'Verified benign official bank notice.',
    devicePlatform: 'web',
    createdAt: '2026-11-28T06:20:00.000Z',
    source: 'session',
  },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<PrimaryTab>('analyzer');
  const [linkKillerStep, setLinkKillerStep] = useState<1 | 2 | 3>(1);
  const [panicOpen, setPanicOpen] = useState(false);
  const [language, setLanguage] = useState<SupportedLanguage>('en');
  const [isOnline, setIsOnline] = useState<boolean>(
    typeof navigator !== 'undefined' ? navigator.onLine : true
  );

  // Header Engines Popover State
  const [enginesOpen, setEnginesOpen] = useState(false);
  const [threatEngines, setThreatEngines] = useState<ThreatEngineStatusItem[]>([]);
  const enginesPopoverRef = useRef<HTMLDivElement | null>(null);

  // Firebase Auth & Sync State
  const [firebaseUser, setFirebaseUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [firestoreScans, setFirestoreScans] = useState<HistoryRecordItem[]>([]);
  const [firestoreRadar, setFirestoreRadar] = useState<RadarIndicatorItem[]>([]);
  const [pairedDevices, setPairedDevices] = useState<
    Array<{ id: string; platform: string; deviceName: string; appVersion: string }>
  >([]);

  // Server Admin Auth (Bearer token kept in React memory only) & Local Session History
  const [serverAdminToken, setServerAdminToken] = useState<string | null>(null);
  const [serverAdminStatus, setServerAdminStatus] = useState<ServerAdminStatus>({
    configured: false,
    needsBootstrap: true,
    envOverrideActive: false,
    authenticated: false,
    adminUserId: null,
  });
  const [serverAdminRecords, setServerAdminRecords] = useState<HistoryRecordItem[]>([]);
  const [publicRadar, setPublicRadar] = useState<RadarIndicatorItem[]>([]);
  const [sessionScans, setSessionScans] = useState<HistoryRecordItem[]>(INITIAL_DEMO_RECORDS);

  // 3D Pipeline & Chat Context State
  const [latestPosture, setLatestPosture] = useState<ThreatVerdict>('Potentially Fraudulent');
  const [pipelineStage, setPipelineStage] = useState<number>(0);
  const [latestScanContext, setLatestScanContext] = useState<LatestScanContext | null>(null);

  const isGoogleAdmin = Boolean(
    firebaseUser?.emailVerified && firebaseUser.email === BOOTSTRAP_ADMIN_EMAIL
  );

  useEffect(() => {
    const onOnline = () => setIsOnline(true);
    const onOffline = () => setIsOnline(false);
    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);
    return () => {
      window.removeEventListener('online', onOnline);
      window.removeEventListener('offline', onOffline);
    };
  }, []);

  useEffect(() => {
    const handleOutsideClick = (e: MouseEvent) => {
      if (enginesPopoverRef.current && !enginesPopoverRef.current.contains(e.target as Node)) {
        setEnginesOpen(false);
      }
    };
    document.addEventListener('mousedown', handleOutsideClick);
    return () => document.removeEventListener('mousedown', handleOutsideClick);
  }, []);

  useEffect(() => {
    let active = true;
    fetch('/api/threat-status')
      .then((res) => (res.ok ? res.json() : null))
      .then((data: { engines?: ThreatEngineStatusItem[] } | null) => {
        if (active && data?.engines) {
          setThreatEngines(data.engines);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const refreshServerPublicAndStatus = useCallback(
    async (tokenOverride?: string | null) => {
      const activeToken = tokenOverride !== undefined ? tokenOverride : serverAdminToken;
      try {
        const [radarRes, statusRes] = await Promise.all([
          fetch('/api/radar'),
          fetch('/api/admin/status', {
            headers: activeToken ? { Authorization: `Bearer ${activeToken}` } : {},
          }),
        ]);
        if (radarRes.ok) {
          const data = (await radarRes.json()) as { items?: RadarIndicatorItem[] };
          setPublicRadar(data.items || []);
        }
        if (statusRes.ok) {
          const statusData = (await statusRes.json()) as ServerAdminStatus;
          setServerAdminStatus(statusData);
        }
        if (activeToken) {
          const storeRes = await fetch('/api/admin/store', {
            headers: { Authorization: `Bearer ${activeToken}` },
          });
          if (storeRes.ok) {
            const store = (await storeRes.json()) as {
              records?: HistoryRecordItem[];
              radar?: RadarIndicatorItem[];
            };
            setServerAdminRecords(
              (store.records || []).map((r) => ({
                ...r,
                groundTruth: (r.groundTruth || '') as ThreatVerdict | '',
                source: 'server_admin',
              }))
            );
            if (store.radar) setPublicRadar(store.radar);
          }
        }
      } catch {
        // Offline fallback gracefully keeps session data active
      }
    },
    [serverAdminToken]
  );

  useEffect(() => {
    testConnection();
    refreshServerPublicAndStatus(null);
  }, [refreshServerPublicAndStatus]);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, async (user) => {
      setFirebaseUser(user);
      setAuthReady(true);
      if (user && user.emailVerified) {
        try {
          await upsertUserProfileAndDevice(user, language);
        } catch (err) {
          console.error('Failed to sync profile:', err);
        }
      } else {
        setFirestoreScans([]);
        setFirestoreRadar([]);
        setPairedDevices([]);
      }
    });
    return () => unsub();
  }, [language]);

  useEffect(() => {
    if (!authReady || !firebaseUser || !firebaseUser.emailVerified) return;

    const scansQuery = isGoogleAdmin
      ? query(collection(db, 'scans'), orderBy('createdAt', 'desc'))
      : query(
          collection(db, 'scans'),
          where('ownerId', '==', firebaseUser.uid),
          orderBy('createdAt', 'desc')
        );

    const unsubScans = onSnapshot(
      scansQuery,
      (snap) => {
        const list: HistoryRecordItem[] = snap.docs.map((d) => {
          const data = d.data() as Record<string, unknown>;
          return {
            id: String(data.id || d.id),
            channel: String(data.channel || 'Auto'),
            inputPreview: String(data.inputPreview || ''),
            verdict: (data.verdict as ThreatVerdict) || 'Suspicious',
            riskScore: Number(data.riskScore || 0),
            scamCategory: String(data.scamCategory || 'benign_communication'),
            sha256: String(data.sha256 || ''),
            feedbackStatus: (data.feedbackStatus as HistoryRecordItem['feedbackStatus']) || 'unreviewed',
            groundTruth: (data.groundTruth as ThreatVerdict | '') || '',
            adminNote: String(data.adminNote || ''),
            devicePlatform: data.devicePlatform === 'android' ? 'android' : 'web',
            createdAt:
              typeof data.createdAt === 'object' &&
              data.createdAt !== null &&
              'toDate' in data.createdAt &&
              typeof (data.createdAt as { toDate: () => Date }).toDate === 'function'
                ? (data.createdAt as { toDate: () => Date }).toDate().toISOString()
                : new Date().toISOString(),
            source: 'firestore',
          };
        });
        setFirestoreScans(list);
      },
      (err) => {
        console.error('Firestore scans listener warning:', err.message);
      }
    );

    const radarQuery = isGoogleAdmin
      ? query(collection(db, 'scam_radar'))
      : query(collection(db, 'scam_radar'), where('verified', '==', true));

    const unsubRadar = onSnapshot(
      radarQuery,
      (snap) => {
        const items: RadarIndicatorItem[] = snap.docs.map((d) => {
          const data = d.data() as Record<string, unknown>;
          return {
            id: String(data.id || d.id),
            indicator: String(data.indicator || ''),
            indicatorType: (data.indicatorType as RadarIndicatorItem['indicatorType']) || 'url',
            threatLevel: (data.threatLevel as ThreatVerdict) || 'Potentially Fraudulent',
            category: String(data.category || 'Threat Indicator'),
            reportCount: Number(data.reportCount || 1),
            verified: Boolean(data.verified),
            createdAt: new Date().toISOString(),
          };
        });
        setFirestoreRadar(items);
      },
      (err) => {
        console.error('Firestore radar listener warning:', err.message);
      }
    );

    const devicesQuery = query(collection(db, 'users', firebaseUser.uid, 'devices'));
    const unsubDevices = onSnapshot(
      devicesQuery,
      (snap) => {
        setPairedDevices(
          snap.docs.map((d) => {
            const data = d.data() as Record<string, unknown>;
            return {
              id: d.id,
              platform: String(data.platform || 'web'),
              deviceName: String(data.deviceName || 'Device'),
              appVersion: String(data.appVersion || '2.0.0'),
            };
          })
        );
      },
      (err) => {
        console.error('Firestore devices listener warning:', err.message);
      }
    );

    return () => {
      unsubScans();
      unsubRadar();
      unsubDevices();
    };
  }, [authReady, firebaseUser, isGoogleAdmin]);

  const mergedRecords = useMemo(() => {
    const map = new Map<string, HistoryRecordItem>();
    for (const r of sessionScans) map.set(r.id, r);
    for (const r of serverAdminRecords) map.set(r.id, r);
    for (const r of firestoreScans) map.set(r.id, r);
    return Array.from(map.values()).sort(
      (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
    );
  }, [sessionScans, serverAdminRecords, firestoreScans]);

  const mergedRadar = useMemo(() => {
    const map = new Map<string, RadarIndicatorItem>();
    for (const r of publicRadar) map.set(r.indicator.toLowerCase(), r);
    for (const r of firestoreRadar) map.set(r.indicator.toLowerCase(), r);
    return Array.from(map.values());
  }, [publicRadar, firestoreRadar]);

  const radarStrings = useMemo(() => mergedRadar.map((r) => r.indicator), [mergedRadar]);

  const handleScanComplete = async (entry: AnalyzedScanEntry) => {
    setLatestPosture(entry.verdict);
    setPipelineStage(entry.verdict === 'Safe' ? 1 : 3);
    setLatestScanContext({
      verdict: entry.verdict,
      riskScore: entry.riskScore,
      scamCategory: entry.scamCategory,
      scamLabel: entry.analysis.scamLabel,
      reasons: entry.reasons.slice(0, 4),
      inputPreview: entry.inputPreview.slice(0, 220),
    });

    const item: HistoryRecordItem = {
      id: entry.id,
      channel: entry.channel,
      inputPreview: entry.inputPreview,
      verdict: entry.verdict,
      riskScore: entry.riskScore,
      scamCategory: entry.scamCategory,
      sha256: entry.sha256,
      feedbackStatus: 'unreviewed',
      groundTruth: '',
      adminNote: '',
      devicePlatform: 'web',
      createdAt: entry.createdAt,
      source: 'session',
    };
    setSessionScans((prev) => [item, ...prev]);

    if (firebaseUser && firebaseUser.emailVerified) {
      try {
        await syncScanToFirestore({
          id: entry.id,
          ownerId: firebaseUser.uid,
          channel: entry.channel,
          inputPreview: entry.inputPreview,
          verdict: entry.verdict,
          riskScore: entry.riskScore,
          scamCategory: entry.scamCategory,
          sha256: entry.sha256,
          reasons: entry.reasons,
        });
      } catch (err) {
        console.error('Firestore scan sync skipped:', err);
      }
    }

    if (serverAdminToken) {
      fetch('/api/admin/records', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${serverAdminToken}`,
        },
        body: JSON.stringify(item),
      }).catch(() => {});
    }
  };

  const handleGoogleSignIn = async () => {
    try {
      await signInWithGoogleOAuth();
    } catch {
      // Cancelled or blocked popup handled silently
    }
  };

  const handleAdminBootstrap = async (userId: string, password: string) => {
    try {
      const resp = await fetch('/api/admin/bootstrap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId, password }),
      });
      const data = (await resp.json()) as { token?: string; error?: string };
      if (!resp.ok || !data.token) {
        return { ok: false, error: data.error || 'Could not claim admin access.' };
      }
      setServerAdminToken(data.token);
      await refreshServerPublicAndStatus(data.token);
      return { ok: true };
    } catch {
      return { ok: false, error: 'Network error contacting admin authentication service.' };
    }
  };

  const handleAdminLogin = async (userId: string, password: string) => {
    try {
      const resp = await fetch('/api/admin/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId, password }),
      });
      const data = (await resp.json()) as { token?: string; error?: string };
      if (!resp.ok || !data.token) {
        return { ok: false, error: data.error || 'Invalid Admin User ID or password.' };
      }
      setServerAdminToken(data.token);
      await refreshServerPublicAndStatus(data.token);
      return { ok: true };
    } catch {
      return { ok: false, error: 'Network error contacting admin authentication service.' };
    }
  };

  const handleAdminLogout = () => {
    setServerAdminToken(null);
    setServerAdminRecords([]);
    setServerAdminStatus((prev) => ({ ...prev, authenticated: false, adminUserId: null }));
  };

  const handleUpdateFeedback = async ({
    record,
    feedbackStatus,
    groundTruth,
    adminNote,
  }: {
    record: HistoryRecordItem;
    feedbackStatus: 'correct' | 'incorrect';
    groundTruth: ThreatVerdict;
    adminNote: string;
  }) => {
    setSessionScans((prev) =>
      prev.map((r) =>
        r.id === record.id ? { ...r, feedbackStatus, groundTruth, adminNote } : r
      )
    );
    setServerAdminRecords((prev) =>
      prev.map((r) =>
        r.id === record.id ? { ...r, feedbackStatus, groundTruth, adminNote } : r
      )
    );

    if (record.source === 'firestore' && firebaseUser?.emailVerified) {
      await updateScanFeedbackFirestore({
        scanId: record.id,
        feedbackStatus,
        groundTruth,
        adminNote,
      }).catch(() => {});
    }

    if (serverAdminToken) {
      await fetch(`/api/admin/records/${encodeURIComponent(record.id)}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${serverAdminToken}`,
        },
        body: JSON.stringify({ feedbackStatus, groundTruth, adminNote }),
      }).catch(() => {});
    }
  };

  const handleDeleteRecord = async (record: HistoryRecordItem) => {
    setSessionScans((prev) => prev.filter((r) => r.id !== record.id));
    setServerAdminRecords((prev) => prev.filter((r) => r.id !== record.id));

    if (record.source === 'firestore' && isGoogleAdmin) {
      await deleteScanFirestore(record.id).catch(() => {});
    }
    if (serverAdminToken) {
      await fetch(`/api/admin/records/${encodeURIComponent(record.id)}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${serverAdminToken}` },
      }).catch(() => {});
    }
  };

  const handleAddRadarIndicator = async (params: {
    indicator: string;
    indicatorType: 'url' | 'upi' | 'phone' | 'apk_hash';
    threatLevel: ThreatVerdict;
    category: string;
  }) => {
    if (serverAdminToken) {
      await fetch('/api/admin/radar', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${serverAdminToken}`,
        },
        body: JSON.stringify({ ...params, verified: true }),
      }).catch(() => {});
      await refreshServerPublicAndStatus();
    }

    if (firebaseUser?.emailVerified) {
      await reportScamRadarFirestore({
        id: `radar_${Date.now().toString(36)}`,
        indicator: params.indicator,
        indicatorType: params.indicatorType,
        threatLevel: params.threatLevel,
        category: params.category,
        reportedByUid: firebaseUser.uid,
        verified: isGoogleAdmin,
      }).catch(() => {});
    }
  };

  const handleDeleteRadarIndicator = async (id: string) => {
    if (serverAdminToken) {
      await fetch(`/api/admin/radar/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${serverAdminToken}` },
      }).catch(() => {});
      await refreshServerPublicAndStatus();
    }
  };

  const totalEnginesCount = threatEngines.length || 8;
  const activeLiveCount = threatEngines.filter((e) => e.configured).length;

  return (
    <div className="min-h-screen bg-[#060B19] text-slate-100 flex flex-col">
      {/* Minimal Single-Bar Cyber-Command HUD Header */}
      <header className="sticky top-0 z-40 border-b border-white/10 bg-[#060B19]/90 backdrop-blur-xl">
        <div className="mx-auto flex flex-wrap lg:flex-nowrap min-h-16 max-w-7xl items-center justify-between gap-x-4 gap-y-2 px-4 sm:px-6 py-2 lg:py-0">
          {/* Brand Logo -> Opens Dedicated Profile & Self-History Page */}
          <button
            type="button"
            title="Open User Profile & Log Out"
            onClick={() => setActiveTab('profile')}
            className={`flex items-center gap-2.5 text-white font-display font-bold text-base tracking-tight whitespace-nowrap shrink-0 order-1 rounded-xl px-2 py-1 -ml-2 transition-colors ${
              activeTab === 'profile'
                ? 'bg-[#00F0FF]/12 ring-1 ring-[#00F0FF]/40'
                : 'hover:bg-white/5'
            }`}
          >
            <div className="w-8 h-8 rounded-lg bg-[#00F0FF]/12 border border-[#00F0FF]/40 flex items-center justify-center">
              <Shield className="w-4 h-4 text-[#00F0FF]" aria-hidden="true" />
            </div>
            <span>Veridex Shield</span>
          </button>

          {/* 5 Clean Navigation Tabs */}
          <nav
            aria-label="Primary Modules"
            className="order-3 lg:order-2 w-full lg:w-auto flex flex-wrap lg:flex-nowrap items-center gap-1 pb-1 lg:pb-0"
          >
            {(
              [
                ['analyzer', 'Scanner'],
                ['social', 'Social Shield'],
                ['matrix', 'Link Killer'],
                ['pipeline3d', '3D Pipeline'],
                ['history', 'History'],
              ] as const
            ).map(([tabId, label]) => (
              <button
                key={tabId}
                type="button"
                onClick={() => {
                  if (tabId === 'matrix') setLinkKillerStep(1);
                  setActiveTab(tabId);
                }}
                className={`px-2.5 sm:px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                  activeTab === tabId
                    ? 'bg-[#00F0FF]/15 text-[#00F0FF] border border-[#00F0FF]/40'
                    : 'text-slate-300 hover:bg-white/5 hover:text-white border border-transparent'
                }`}
              >
                {label}
              </button>
            ))}
          </nav>

          {/* Right Utilities: Language Switcher + Engines Popover Pill + Panic Mode */}
          <div className="order-2 lg:order-3 flex items-center gap-2 shrink-0">
            {!isOnline && (
              <span
                title="Offline Deterministic Mode Active"
                className="inline-flex items-center gap-1 rounded-full border border-amber-400/40 bg-amber-950/30 px-2.5 py-1 text-[11px] font-semibold text-amber-300"
              >
                <WifiOff className="w-3 h-3" aria-hidden="true" />
                <span className="hidden sm:inline">Offline</span>
              </span>
            )}

            <select
              aria-label="Interface Language"
              value={language}
              onChange={(e) => setLanguage(e.target.value as SupportedLanguage)}
              className="rounded-lg border border-white/15 bg-[#0B132B] px-2.5 py-1.5 text-xs font-medium text-slate-200 focus:border-[#00F0FF] focus:outline-none"
            >
              {COMPACT_LANG_OPTIONS.map((opt) => (
                <option key={opt.code} value={opt.code}>
                  {opt.label}
                </option>
              ))}
            </select>

            {/* Compact Green Status Pill Popover */}
            <div ref={enginesPopoverRef} className="relative">
              <button
                type="button"
                onClick={() => setEnginesOpen((v) => !v)}
                aria-expanded={enginesOpen}
                className="inline-flex items-center gap-1.5 rounded-full border border-emerald-400/35 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20 transition-colors whitespace-nowrap shrink-0"
              >
                <span className="w-2 h-2 rounded-full bg-emerald-400 shrink-0" aria-hidden="true" />
                <span className="hidden sm:inline">
                  {activeLiveCount > 0
                    ? `${activeLiveCount}/${totalEnginesCount} Live · ${totalEnginesCount}/${totalEnginesCount} Ready`
                    : `${totalEnginesCount}/${totalEnginesCount} Engines Ready`}
                </span>
                <span className="sm:hidden">{totalEnginesCount}/{totalEnginesCount}</span>
                <ChevronDown className="w-3.5 h-3.5 opacity-80" aria-hidden="true" />
              </button>

              {enginesOpen && (
                <div className="absolute right-0 mt-2 w-[min(21rem,calc(100vw-2rem))] rounded-2xl border border-white/15 bg-[#080F24]/95 backdrop-blur-xl p-3.5 shadow-2xl shadow-black/80 z-50 space-y-2">
                  <div className="flex items-center justify-between border-b border-white/10 pb-2">
                    <span className="text-xs font-bold text-white">Threat Intelligence Engines</span>
                    <span className="text-[11px] font-mono text-[#00F0FF]">
                      {activeLiveCount}/{totalEnginesCount} Live Keys
                    </span>
                  </div>
                  <ul className="space-y-1.5 max-h-[75vh] overflow-y-auto">
                    {(threatEngines.length > 0
                      ? threatEngines
                      : [
                          { id: 'hive_ai', name: 'Hive AI', role: 'Deepfake & Synthetic Media', configured: false },
                          { id: 'reality_defender', name: 'Reality Defender', role: 'Voice Clone & Media Forensics', configured: false },
                          { id: 'safe_browsing', name: 'Google Safe Browsing', role: 'Phishing & Malware URLs', configured: false },
                          { id: 'virustotal', name: 'VirusTotal v3', role: '.APK & Multi-Engine URL Scan', configured: false },
                          { id: 'whois_xml', name: 'WhoisXML', role: 'Domain Age & Abuse Email', configured: false },
                          { id: 'ip2whois', name: 'IP2WHOIS', role: 'WHOIS Automatic Fallback', configured: false },
                          { id: 'gemini_ai', name: 'Gemini AI', role: 'Multilingual Semantic Triage', configured: false },
                          { id: 'deterministic_nlp', name: 'Multilingual NLP', role: 'Offline Rules & Scam Radar', configured: true },
                        ]
                    ).map((eng) => (
                      <li
                        key={eng.id}
                        className="flex items-center justify-between gap-2 text-xs rounded-lg bg-white/[0.03] px-2.5 py-1.5"
                      >
                        <div className="min-w-0">
                          <div className="font-semibold text-white truncate">{eng.name}</div>
                          <div className="text-[11px] text-slate-400 truncate">{eng.role}</div>
                        </div>
                        <span
                          className={`inline-flex items-center gap-1 text-[11px] font-semibold shrink-0 ${
                            eng.configured ? 'text-emerald-400' : 'text-[#00F0FF]'
                          }`}
                        >
                          {eng.configured ? (
                            <>
                              <CheckCircle2 className="w-3 h-3" aria-hidden="true" />
                              Active
                            </>
                          ) : (
                            <>
                              <ShieldCheck className="w-3 h-3" aria-hidden="true" />
                              Fallback Ready
                            </>
                          )}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>

            {/* Prominent Neon Crimson Panic Mode CTA */}
            <button
              type="button"
              onClick={() => setPanicOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#FF2E63] px-3.5 py-2 text-xs font-bold text-white hover:bg-[#e11d52] transition-colors shadow-[0_0_16px_rgba(255,46,99,0.28)] whitespace-nowrap shrink-0"
            >
              <ShieldAlert className="w-4 h-4" aria-hidden="true" />
              <span>Panic Mode</span>
            </button>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto w-full max-w-7xl flex-1 px-4 sm:px-6 py-6 sm:py-8 pb-24">
        {activeTab === 'analyzer' && (
          <AnalyzerWorkbench
            radarIndicators={radarStrings}
            language={language}
            onScanComplete={handleScanComplete}
            onJumpToSocialShield={() => setActiveTab('social')}
            onJumpToLinkKiller={() => {
              setLinkKillerStep(2);
              setActiveTab('matrix');
            }}
            onOpenPanicMode={() => setPanicOpen(true)}
          />
        )}

        {activeTab === 'social' && (
          <SocialShieldView
            onGoToAnalyzer={() => setActiveTab('analyzer')}
            onGoToBankFreeze={() => {
              setLinkKillerStep(2);
              setActiveTab('matrix');
            }}
          />
        )}

        {activeTab === 'matrix' && <LinkKillerAndMatrixView initialStep={linkKillerStep} />}

        {activeTab === 'pipeline3d' && (
          <div className="max-w-6xl mx-auto space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h1 className="text-xl sm:text-2xl font-bold text-white">
                  3D Cyber-Defense Pipeline
                </h1>
                <p className="text-xs text-slate-400 mt-0.5">
                  Detect → Certify → Contain (Self-Solve) → Escalate (Govt)
                </p>
              </div>
              <div className="flex items-center gap-2 text-xs">
                <span className="text-slate-400">Posture:</span>
                {(['Safe', 'Suspicious', 'Potentially Fraudulent'] as ThreatVerdict[]).map((p) => (
                  <button
                    key={p}
                    type="button"
                    onClick={() => setLatestPosture(p)}
                    className={`rounded-lg border px-2.5 py-1.5 font-semibold whitespace-nowrap ${
                      latestPosture === p
                        ? 'border-[#00F0FF] bg-[#00F0FF] text-[#060B19]'
                        : 'border-white/15 bg-white/5 text-slate-300 hover:border-white/30'
                    }`}
                  >
                    {p}
                  </button>
                ))}
              </div>
            </div>

            <ThreeShieldScene
              posture={latestPosture}
              activeStage={pipelineStage}
              onSelectStage={setPipelineStage}
            />

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              {[
                {
                  stage: 1,
                  title: '01. Detect',
                  desc: 'Multilingual NLP, URL parser, Threat APIs, and Gemini multimodal inspection.',
                  action: 'Open Scanner',
                  target: 'analyzer' as PrimaryTab,
                },
                {
                  stage: 2,
                  title: '02. Certify',
                  desc: 'Client-side SHA-256 hash + Section 65B / BSA compliant Forensic PDF.',
                  action: 'Certify Proof',
                  target: 'analyzer' as PrimaryTab,
                },
                {
                  stage: 3,
                  title: '03. Contain',
                  desc: 'StopNCII, Bank Freeze mailto, GhostPairing logout, Chain-Breaker cards.',
                  action: 'Open Link Killer',
                  target: 'matrix' as PrimaryTab,
                },
                {
                  stage: 4,
                  title: '04. Escalate',
                  desc: 'Golden Hour 1930 helpline, cybercrime.gov.in, Chakshu & Tele-MANAS 14416.',
                  action: 'Open Directory',
                  target: 'history' as PrimaryTab,
                },
              ].map((card) => (
                <div
                  key={card.stage}
                  className={`hud-card rounded-2xl p-4 space-y-2 transition-colors ${
                    pipelineStage === card.stage ? 'border-[#00F0FF]' : ''
                  }`}
                >
                  <div className="text-xs font-bold text-white">{card.title}</div>
                  <p className="text-xs text-slate-400 leading-relaxed">{card.desc}</p>
                  <button
                    type="button"
                    onClick={() => setActiveTab(card.target)}
                    className="text-xs font-semibold text-[#00F0FF] hover:underline"
                  >
                    {card.action} →
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}

        {activeTab === 'history' && (
          <HistoryEvaluationResearchView
            records={mergedRecords}
            radarItems={mergedRadar}
            isGoogleSignedIn={Boolean(firebaseUser)}
            isGoogleAdmin={isGoogleAdmin}
            googleEmail={firebaseUser?.email || null}
            pairedDevices={pairedDevices}
            onGoogleSignIn={handleGoogleSignIn}
            onGoogleSignOut={() => signOutFirebase()}
            onUpdateFeedback={handleUpdateFeedback}
            onDeleteRecord={handleDeleteRecord}
            onAddRadarIndicator={handleAddRadarIndicator}
            onDeleteRadarIndicator={handleDeleteRadarIndicator}
          />
        )}

        {activeTab === 'profile' && (
          <ProfileView
            isGoogleSignedIn={Boolean(firebaseUser)}
            isGoogleAdmin={isGoogleAdmin}
            displayName={firebaseUser?.displayName || null}
            googleEmail={firebaseUser?.email || null}
            photoUrl={firebaseUser?.photoURL || null}
            pairedDevices={pairedDevices}
            userRecords={[...firestoreScans, ...sessionScans]}
            onGoogleSignIn={handleGoogleSignIn}
            onGoogleSignOut={() => signOutFirebase()}
            onDeleteRecord={handleDeleteRecord}
            onBackToScanner={() => setActiveTab('analyzer')}
          />
        )}
      </main>

      {/* Clean Minimal Footer */}
      <footer className="border-t border-white/10 bg-[#050914]">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 pt-4 pb-16 sm:py-4 sm:pr-44 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
          <div>
            Veridex Shield · Zero-Storage Volatile RAM · Cyber Helpline:{' '}
            <strong className="text-white">1930</strong> · Tele-MANAS:{' '}
            <strong className="text-white">14416</strong>
          </div>
          <div>
            Preserve unedited original files alongside SHA-256 digests for Section 65B / BSA submissions.
          </div>
        </div>
      </footer>

      <PanicModeModal
        open={panicOpen}
        onClose={() => setPanicOpen(false)}
        language={language}
        onChangeLanguage={setLanguage}
      />

      <SupportChatDrawer
        uiLanguage={language}
        onChangeLanguage={setLanguage}
        activeTab={activeTab}
        latestScan={latestScanContext}
        onNavigateTab={(tab) => {
          if (tab === 'matrix') setLinkKillerStep(2);
          setActiveTab(tab);
        }}
      />
    </div>
  );
}
