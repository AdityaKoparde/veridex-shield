import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { X } from 'lucide-react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import { collection, onSnapshot, query, where } from 'firebase/firestore';
import {
  auth,
  BOOTSTRAP_ADMIN_EMAIL,
  db,
  deleteScanFirestore,
  deleteUserAccountAndData,
  reportScamRadarFirestore,
  signInWithGoogleOAuth,
  signOutFirebase,
  syncScanToFirestore,
  testConnection,
  updateScanFeedbackFirestore,
  upsertUserProfileAndDevice,
} from './firebase';
import { useLanguage } from './contexts/LanguageContext';
import type { UserScanSummaryRow } from './utils/reviews';
import type { ThreatVerdict } from './utils/scamEngine';
import type { LatestScanContext } from './utils/chatSupport';
import { initTrafficAnalytics, trackPageView } from './utils/analytics';
import { isPrivacyPath, PRIVACY_ROUTE_PATH } from './utils/privacy';
import {
  extractVerifyLedgerFromPath,
  isVerifyRoutePath,
  normalizeLedgerId,
} from './utils/verdictVerification';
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
import { ReviewsSection } from './components/ReviewsSection';
import { GlobalHeader, type PrimaryTab } from './components/GlobalHeader';
import { MobileNavBar } from './components/MobileNavBar';
import { PrivacyPolicyView } from './components/PrivacyPolicyView';
import { DeleteAccountModal } from './components/DeleteAccountModal';
import { GovernanceModalView } from './components/GovernanceModalView';
import { EnterpriseFooter } from './components/EnterpriseFooter';
import { VerifiableLedgerView } from './components/VerifiableLedgerView';
import type { GovernanceTopicId } from './data/governanceContent';

export default function App() {
  const { language, setLanguage, t, tVerdict } = useLanguage();
  const [activeTab, setActiveTab] = useState<PrimaryTab>(() => {
    if (typeof window === 'undefined') return 'analyzer';
    if (isPrivacyPath(window.location.pathname)) return 'privacy';
    if (isVerifyRoutePath(window.location.pathname)) return 'verify';
    return 'analyzer';
  });
  const [verifyLedgerId, setVerifyLedgerId] = useState<string | null>(() =>
    typeof window !== 'undefined' ? extractVerifyLedgerFromPath(window.location.pathname) : null
  );
  const [sharedInitialInput, setSharedInitialInput] = useState<string>(() => {
    if (typeof window === 'undefined') return '';
    const sp = new URLSearchParams(window.location.search);
    const parts = [
      sp.get('share_title') || sp.get('title'),
      sp.get('share_text') || sp.get('text'),
      sp.get('share_url') || sp.get('url'),
    ]
      .map((s) => (s ? s.trim() : ''))
      .filter(Boolean);
    return Array.from(new Set(parts)).join('\n');
  });
  const [linkKillerStep, setLinkKillerStep] = useState<1 | 2 | 3>(1);
  const [panicOpen, setPanicOpen] = useState(false);
  const [deleteAccountOpen, setDeleteAccountOpen] = useState(false);
  const [accountDeletedNotice, setAccountDeletedNotice] = useState(false);
  const [isOnline, setIsOnline] = useState<boolean>(
    typeof navigator !== 'undefined' ? navigator.onLine : true
  );

  // Header Engines Popover State
  const [enginesOpen, setEnginesOpen] = useState(false);
  const [threatEngines, setThreatEngines] = useState<ThreatEngineStatusItem[]>([]);
  const enginesPopoverRef = useRef<HTMLDivElement | null>(null);

  // Firebase Auth & Personal Sync State
  const [firebaseUser, setFirebaseUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [firestoreScans, setFirestoreScans] = useState<HistoryRecordItem[]>([]);
  const [tursoUserScans, setTursoUserScans] = useState<HistoryRecordItem[]>([]);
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
  const [publicRadar, setPublicRadar] = useState<RadarIndicatorItem[]>([]);
  const [sessionScans, setSessionScans] = useState<HistoryRecordItem[]>([]);

  // 3D Pipeline, Governance Modals & Chat Context State
  const [latestPosture, setLatestPosture] = useState<ThreatVerdict>('Potentially Fraudulent');
  const [pipelineStage, setPipelineStage] = useState<number>(0);
  const [latestScanContext, setLatestScanContext] = useState<LatestScanContext | null>(null);
  const [governanceTopic, setGovernanceTopic] = useState<GovernanceTopicId | null>(null);
  const [sampleAuditOpen, setSampleAuditOpen] = useState(false);
  const sampleSectionRef = useRef<HTMLElement | null>(null);

  const isGoogleAdmin = Boolean(
    firebaseUser?.emailVerified && firebaseUser.email === BOOTSTRAP_ADMIN_EMAIL
  );

  useEffect(() => {
    const onOnline = () => setIsOnline(true);
    const onOffline = () => setIsOnline(false);
    const onPopState = () => {
      if (isPrivacyPath(window.location.pathname)) {
        setActiveTab('privacy');
      } else if (isVerifyRoutePath(window.location.pathname)) {
        setVerifyLedgerId(extractVerifyLedgerFromPath(window.location.pathname));
        setActiveTab('verify');
      } else {
        setActiveTab((prev) => (prev === 'privacy' || prev === 'verify' ? 'analyzer' : prev));
      }
    };
    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);
    window.addEventListener('popstate', onPopState);
    return () => {
      window.removeEventListener('online', onOnline);
      window.removeEventListener('offline', onOffline);
      window.removeEventListener('popstate', onPopState);
    };
  }, []);

  useEffect(() => {
    if (sharedInitialInput && typeof window !== 'undefined' && window.location.search) {
      window.history.replaceState({}, '', window.location.pathname);
    }
  }, [sharedInitialInput]);

  useEffect(() => {
    initTrafficAnalytics();
    trackPageView(
      typeof window !== 'undefined' && isPrivacyPath(window.location.pathname)
        ? 'privacy'
        : typeof window !== 'undefined' && isVerifyRoutePath(window.location.pathname)
          ? 'verify'
          : 'analyzer'
    );
  }, []);

  const navigateTab = useCallback((tab: PrimaryTab, options?: { linkStep?: 1 | 2 | 3; ledgerId?: string }) => {
    if (options?.linkStep) {
      setLinkKillerStep(options.linkStep);
    } else if (tab === 'matrix') {
      setLinkKillerStep(1);
    }
    if (tab === 'verify' && options?.ledgerId) {
      setVerifyLedgerId(normalizeLedgerId(options.ledgerId));
    }
    setActiveTab(tab);
    trackPageView(tab);
    if (typeof window !== 'undefined') {
      if (tab === 'privacy') {
        if (!isPrivacyPath(window.location.pathname)) {
          window.history.pushState({ tab: 'privacy' }, '', PRIVACY_ROUTE_PATH);
        }
        window.scrollTo({ top: 0, behavior: 'smooth' });
      } else if (tab === 'verify') {
        const cleanId = options?.ledgerId ? normalizeLedgerId(options.ledgerId) : verifyLedgerId;
        const targetPath = cleanId ? `/verify/${cleanId}` : '/verify';
        if (window.location.pathname !== targetPath) {
          window.history.pushState({ tab: 'verify', ledgerId: cleanId }, '', targetPath);
        }
        window.scrollTo({ top: 0, behavior: 'smooth' });
      } else if (isPrivacyPath(window.location.pathname) || isVerifyRoutePath(window.location.pathname)) {
        window.history.pushState({ tab }, '', '/');
      }
    }
  }, [verifyLedgerId]);

  const handleOpenSampleAudit = useCallback(() => {
    navigateTab('analyzer');
    setSampleAuditOpen(true);
    setTimeout(() => {
      sampleSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 80);
  }, [navigateTab]);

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
              radar?: RadarIndicatorItem[];
            };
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

  const languageRef = useRef(language);
  useEffect(() => {
    languageRef.current = language;
  }, [language]);

  const loadTursoUserScans = useCallback(async (user: User) => {
    try {
      const idToken = await user.getIdToken();
      const resp = await fetch('/api/user-scans', {
        headers: { Authorization: `Bearer ${idToken}` },
      });
      if (!resp.ok) return;
      const data = (await resp.json()) as { scans?: UserScanSummaryRow[] };
      const mapped: HistoryRecordItem[] = (data.scans || []).map((row) => ({
        id: row.id,
        channel: row.scanType || 'Auto',
        inputPreview: row.querySummary || '',
        verdict: (row.verdict as ThreatVerdict) || 'Suspicious',
        riskScore: Number(row.riskScore || 0),
        scamCategory: 'user_scan_summary',
        sha256: '—',
        feedbackStatus: 'unreviewed',
        groundTruth: '',
        adminNote: '',
        devicePlatform: 'web',
        createdAt: row.createdAt || new Date().toISOString(),
        source: 'turso_user',
      }));
      setTursoUserScans(mapped);
    } catch {
      // Offline / transient network error safely ignored
    }
  }, []);

  useEffect(() => {
    let active = true;
    const unsub = onAuthStateChanged(auth, async (user) => {
      if (!active) return;
      setFirebaseUser(user);
      setAuthReady(true);
      if (user && user.emailVerified) {
        loadTursoUserScans(user);
        try {
          await upsertUserProfileAndDevice(user, languageRef.current);
        } catch (err) {
          console.warn('Profile sync skipped:', err instanceof Error ? err.message : err);
        }
      } else {
        setFirestoreScans([]);
        setTursoUserScans([]);
        setFirestoreRadar([]);
        setPairedDevices([]);
      }
    });
    return () => {
      active = false;
      unsub();
    };
  }, [loadTursoUserScans]);

  useEffect(() => {
    if (!authReady || !firebaseUser || !firebaseUser.emailVerified) return;

    const scansQuery = query(
      collection(db, 'scans'),
      where('ownerId', '==', firebaseUser.uid)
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

  const personalRecords = useMemo(() => {
    const map = new Map<string, HistoryRecordItem>();
    for (const r of tursoUserScans) map.set(r.id, r);
    for (const r of firestoreScans) map.set(r.id, r);
    for (const r of sessionScans) {
      if (!map.has(r.id)) map.set(r.id, r);
    }
    return Array.from(map.values()).sort(
      (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
    );
  }, [tursoUserScans, firestoreScans, sessionScans]);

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

      try {
        const idToken = await firebaseUser.getIdToken();
        const resp = await fetch('/api/user-scans', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${idToken}`,
          },
          body: JSON.stringify({
            id: entry.id,
            scanType: entry.channel,
            querySummary: entry.inputPreview,
            verdict: entry.verdict,
            riskScore: entry.riskScore,
            createdAt: entry.createdAt,
          }),
        });
        if (resp.ok) {
          const data = (await resp.json()) as { scan?: UserScanSummaryRow };
          if (data.scan) {
            const savedRow = data.scan;
            setTursoUserScans((prev) => [
              {
                id: savedRow.id,
                channel: savedRow.scanType,
                inputPreview: savedRow.querySummary,
                verdict: (savedRow.verdict as ThreatVerdict) || entry.verdict,
                riskScore: Number(savedRow.riskScore || entry.riskScore),
                scamCategory: entry.scamCategory,
                sha256: entry.sha256,
                feedbackStatus: 'unreviewed',
                groundTruth: '',
                adminNote: '',
                devicePlatform: 'web',
                createdAt: savedRow.createdAt,
                source: 'turso_user',
              },
              ...prev.filter((p) => p.id !== savedRow.id),
            ]);
          }
        }
      } catch {
        // Non-blocking fallback
      }
    }
  };

  const handleGoogleSignIn = async () => {
    try {
      await signInWithGoogleOAuth();
    } catch {
      // Popup closed or blocked by browser
    }
  };

  const handleGoogleSignOut = async () => {
    setSessionScans([]);
    setTursoUserScans([]);
    setFirestoreScans([]);
    setLatestScanContext(null);
    await signOutFirebase();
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

  const handleAdminGoogleLogin = async () => {
    if (!firebaseUser) {
      return { ok: false, error: 'Sign in with Google first.' };
    }
    try {
      const idToken = await firebaseUser.getIdToken(true);
      const resp = await fetch('/api/admin/google-login', {
        method: 'POST',
        headers: { Authorization: `Bearer ${idToken}` },
      });
      const data = (await resp.json()) as { token?: string; error?: string };
      if (!resp.ok || !data.token) {
        return { ok: false, error: data.error || 'Verified Google Admin unlock failed.' };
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
    setTursoUserScans((prev) =>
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
  };

  const handleDeleteRecord = async (record: HistoryRecordItem) => {
    setSessionScans((prev) => prev.filter((r) => r.id !== record.id));
    setTursoUserScans((prev) => prev.filter((r) => r.id !== record.id));

    if (firebaseUser?.emailVerified) {
      if (record.source === 'firestore' || firestoreScans.some((r) => r.id === record.id)) {
        await deleteScanFirestore(record.id).catch(() => {});
      }
      try {
        const idToken = await firebaseUser.getIdToken();
        await fetch(`/api/user-scans/${encodeURIComponent(record.id)}`, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${idToken}` },
        });
      } catch {
        // Non-blocking fallback
      }
    }
  };

  const handleConfirmDeleteAccountAndData = async () => {
    if (!firebaseUser) {
      setDeleteAccountOpen(false);
      return;
    }
    try {
      const idToken = await firebaseUser.getIdToken(true);
      const tursoResp = await fetch('/api/user/account', {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${idToken}` },
      });
      if (!tursoResp.ok) {
        const data = (await tursoResp.json().catch(() => ({}))) as { error?: string };
        throw new Error(data.error || 'Could not remove synced account records.');
      }
    } catch (err) {
      throw err instanceof Error
        ? err
        : new Error('Could not remove synced account records.');
    }

    await deleteUserAccountAndData(firebaseUser);
    setFirestoreScans([]);
    setTursoUserScans([]);
    setFirestoreRadar([]);
    setPairedDevices([]);
    setSessionScans([]);
    setLatestScanContext(null);
    setDeleteAccountOpen(false);
    setAccountDeletedNotice(true);
    navigateTab('analyzer');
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

  return (
    <div className="min-h-screen bg-[#05080F] text-[#E8EEF7] flex flex-col overflow-x-clip">
      <div className="hidden md:contents">
        <GlobalHeader
          activeTab={activeTab}
          navigateTab={navigateTab}
          isOnline={isOnline}
          threatEngines={threatEngines}
          enginesOpen={enginesOpen}
          setEnginesOpen={setEnginesOpen}
          enginesPopoverRef={enginesPopoverRef}
          firebaseUser={firebaseUser}
          onGoogleSignIn={handleGoogleSignIn}
          onOpenPanicMode={() => setPanicOpen(true)}
        />
      </div>

      <MobileNavBar
        activeTab={activeTab}
        navigateTab={navigateTab}
        isOnline={isOnline}
        threatEngines={threatEngines}
        firebaseUser={firebaseUser}
        onGoogleSignIn={handleGoogleSignIn}
        onOpenPanicMode={() => setPanicOpen(true)}
      />

      {/* Main Content */}
      <main className="mx-auto w-full max-w-7xl flex-1 px-4 sm:px-6 py-6 sm:py-8 pb-20 md:pb-24">
        {accountDeletedNotice && (
          <div
            role="status"
            className="mx-auto mb-5 max-w-4xl rounded-2xl border border-emerald-400/35 bg-emerald-500/10 px-4 py-3 flex items-center justify-between gap-3 text-xs text-emerald-200"
          >
            <span>{t('notice.accountDeleted')}</span>
            <button
              type="button"
              onClick={() => setAccountDeletedNotice(false)}
              aria-label="Dismiss deletion confirmation"
              className="rounded-lg p-1 text-emerald-300 hover:bg-emerald-500/20"
            >
              <X className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
        )}

        <div
          className={activeTab === 'analyzer' ? 'block' : 'hidden'}
          aria-hidden={activeTab !== 'analyzer'}
        >
          <AnalyzerWorkbench
            radarIndicators={radarStrings}
            language={language}
            threatEngines={threatEngines}
            onScanComplete={handleScanComplete}
            onJumpToSocialShield={() => navigateTab('social')}
            onJumpToLinkKiller={() => navigateTab('matrix', { linkStep: 2 })}
            onOpenPanicMode={() => setPanicOpen(true)}
            sampleOpen={sampleAuditOpen}
            onToggleSample={setSampleAuditOpen}
            sampleSectionRef={sampleSectionRef}
            sharedInitialInput={sharedInitialInput}
            onConsumeSharedInput={() => setSharedInitialInput('')}
            onOpenVerifyLedger={(id) => navigateTab('verify', { ledgerId: id })}
          />
        </div>

        {activeTab === 'social' && (
          <SocialShieldView
            onGoToAnalyzer={() => navigateTab('analyzer')}
            onGoToBankFreeze={() => navigateTab('matrix', { linkStep: 2 })}
          />
        )}

        {activeTab === 'matrix' && <LinkKillerAndMatrixView initialStep={linkKillerStep} />}

        {activeTab === 'pipeline3d' && (
          <div className="max-w-6xl mx-auto space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h1 className="text-xl sm:text-2xl font-bold text-white">{t('p3d.title')}</h1>
                <p className="text-xs text-slate-400 mt-0.5">{t('p3d.subtitle')}</p>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="text-slate-400">{t('p3d.previewLevel')}</span>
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
                    {tVerdict(p)}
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
                  title: t('p3d.card1Title'),
                  desc: t('p3d.card1Desc'),
                  action: t('p3d.card1Cta'),
                  target: 'analyzer' as PrimaryTab,
                },
                {
                  stage: 2,
                  title: t('p3d.card2Title'),
                  desc: t('p3d.card2Desc'),
                  action: t('p3d.card2Cta'),
                  target: 'analyzer' as PrimaryTab,
                },
                {
                  stage: 3,
                  title: t('p3d.card3Title'),
                  desc: t('p3d.card3Desc'),
                  action: t('p3d.card3Cta'),
                  target: 'matrix' as PrimaryTab,
                },
                {
                  stage: 4,
                  title: t('p3d.card4Title'),
                  desc: t('p3d.card4Desc'),
                  action: t('p3d.card4Cta'),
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
                    onClick={() => navigateTab(card.target)}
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
          <>
            <HistoryEvaluationResearchView
              records={personalRecords}
              radarItems={mergedRadar}
              isGoogleSignedIn={Boolean(firebaseUser)}
              isGoogleAdmin={isGoogleAdmin}
              googleEmail={firebaseUser?.email || null}
              pairedDevices={pairedDevices}
              onGoogleSignIn={handleGoogleSignIn}
              onGoogleSignOut={handleGoogleSignOut}
              onUpdateFeedback={handleUpdateFeedback}
              onDeleteRecord={handleDeleteRecord}
              onAddRadarIndicator={handleAddRadarIndicator}
              onDeleteRadarIndicator={handleDeleteRadarIndicator}
              onRequestDeleteAccount={() => setDeleteAccountOpen(true)}
              onOpenPrivacyPolicy={() => navigateTab('privacy')}
              serverAdminToken={serverAdminToken}
              serverAdminStatus={serverAdminStatus}
              onAdminBootstrap={handleAdminBootstrap}
              onAdminLogin={handleAdminLogin}
              onAdminGoogleLogin={handleAdminGoogleLogin}
              onAdminLogout={handleAdminLogout}
            />
            <ReviewsSection defaultAuthorName={firebaseUser?.displayName} />
          </>
        )}

        {activeTab === 'profile' && (
          <ProfileView
            isGoogleSignedIn={Boolean(firebaseUser)}
            isGoogleAdmin={isGoogleAdmin}
            displayName={firebaseUser?.displayName || null}
            googleEmail={firebaseUser?.email || null}
            photoUrl={firebaseUser?.photoURL || null}
            pairedDevices={pairedDevices}
            userRecords={personalRecords}
            onOpenSignIn={handleGoogleSignIn}
            onGoogleSignOut={handleGoogleSignOut}
            onDeleteRecord={handleDeleteRecord}
            onRequestDeleteAccount={() => setDeleteAccountOpen(true)}
            onOpenPrivacyPolicy={() => navigateTab('privacy')}
            onBackToScanner={() => navigateTab('analyzer')}
          />
        )}

        {activeTab === 'privacy' && (
          <PrivacyPolicyView
            isSignedIn={Boolean(firebaseUser)}
            userEmail={firebaseUser?.email || null}
            onBackToScanner={() => navigateTab('analyzer')}
            onOpenProfile={() => navigateTab('profile')}
            onRequestDeleteAccount={() => setDeleteAccountOpen(true)}
          />
        )}

        {activeTab === 'verify' && (
          <VerifiableLedgerView
            initialLedgerId={verifyLedgerId}
            onNavigateLedger={(id) => navigateTab('verify', { ledgerId: id })}
            onBackToScanner={() => navigateTab('analyzer')}
          />
        )}
      </main>

      <div className="pb-20 md:pb-0">
        <EnterpriseFooter
          enginesOnline={isOnline}
          onNavigateTab={(tab) => navigateTab(tab)}
          onOpenSampleAudit={handleOpenSampleAudit}
          onOpenGovernanceModal={(topic) => setGovernanceTopic(topic)}
        />
      </div>

      <GovernanceModalView topic={governanceTopic} onClose={() => setGovernanceTopic(null)} />

      <PanicModeModal
        open={panicOpen}
        onClose={() => setPanicOpen(false)}
        language={language}
        onChangeLanguage={setLanguage}
      />

      <DeleteAccountModal
        open={deleteAccountOpen}
        userEmail={firebaseUser?.email || null}
        syncedScansCount={Math.max(firestoreScans.length, tursoUserScans.length)}
        onClose={() => setDeleteAccountOpen(false)}
        onConfirmDelete={handleConfirmDeleteAccountAndData}
        onOpenPrivacyPolicy={() => navigateTab('privacy')}
      />

      <div className="max-md:[&>div]:!bottom-[72px]">
        <SupportChatDrawer
          uiLanguage={language}
          onChangeLanguage={setLanguage}
          activeTab={activeTab === 'privacy' || activeTab === 'verify' ? 'analyzer' : activeTab}
          latestScan={latestScanContext}
          onNavigateTab={(tab) => navigateTab(tab, tab === 'matrix' ? { linkStep: 2 } : undefined)}
        />
      </div>
    </div>
  );
}
