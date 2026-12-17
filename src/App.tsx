import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  ExternalLink,
  Landmark,
  MessageCircle,
  PhoneCall,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Volume2,
  VolumeX,
  X,
} from 'lucide-react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import { collection, limit, onSnapshot, query, where } from 'firebase/firestore';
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
import {
  buildDeterministicChatReply,
  extractChatActionPills,
  type ChatActionPill,
  type LatestScanContext,
} from './utils/chatSupport';
import { initTrafficAnalytics, trackPageView } from './utils/analytics';
import { isPrivacyPath, PRIVACY_ROUTE_PATH } from './utils/privacy';
import { sanitizePlainInput, sanitizeSafeHref } from './utils/urlSanitizer';
import {
  LANGUAGE_LABELS,
  PANIC_MODE_SCRIPTS,
  type SupportedLanguage,
} from './data/veridexData';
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
import { ForensicFooter } from './components/ForensicFooter';
import { VerifiableLedgerView } from './components/VerifiableLedgerView';
import { RecoveryV2 } from './v2/RecoveryV2';
import { getRecoveryLocalePack } from './v2/recoveryContent';
import type { GovernanceTopicId } from './data/governanceContent';

interface HelperChatMessage {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  actionPills?: ChatActionPill[];
}

const HELPER_INITIAL_GREETING: Record<SupportedLanguage, string> = {
  en: 'Hi — I am your Veridex Shield Cyber-Safety Guide. Ask how to use any tool here, or tell me what happened if you need urgent scam recovery steps.',
  kn: 'ನಮಸ್ಕಾರ — ನಾನು Veridex Shield ಸಹಾಯ ಮಾರ್ಗದರ್ಶಿ. ಆ್ಯಪ್ ಬಳಸುವ ವಿಧಾನ ಅಥವಾ ಸೈಬರ್ ವಂಚನೆಯಿಂದ ತಕ್ಷಣದ ರಕ್ಷಣಾ ಕ್ರಮಗಳ ಬಗ್ಗೆ ಕೇಳಿ.',
  hi: 'नमस्ते — मैं Veridex Shield सपोर्ट गाइड हूँ। ऐप का उपयोग कैसे करें या किसी साइबर ठगी से तुरंत बचाव के कदम पूछें।',
  ta: 'வணக்கம் — நான் Veridex Shield உதவி வழிகாட்டி. ஆப் பயன்பாடு அல்லது சைபர் மோசடி மீட்பு படிகளைக் கேளுங்கள்.',
  te: 'నమస్కారం — నేను Veridex Shield సపోర్ట్ గైడ్. యాప్ వాడకం లేదా సైబర్ మోసం రికవరీ దశల గురించి అడగండి.',
  mr: 'नमस्कार — मी Veridex Shield सपोर्ट गाईड आहे. अ‍ॅप कसे वापरावे किंवा सायबर फसवणुकीपासून बचावाचे टप्पे विचारा.',
  bn: 'নমস্কার — আমি Veridex Shield সাপোর্ট গাইড। অ্যাপ ব্যবহার বা সাইবার প্রতারণা থেকে উদ্ধারের ধাপ সম্পর্কে জিজ্ঞাসা করুন।',
};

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
    if (tab !== 'recovery') {
      trackPageView(tab);
    }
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
      } else if (tab === 'recovery') {
        if (isPrivacyPath(window.location.pathname) || isVerifyRoutePath(window.location.pathname)) {
          window.history.pushState({ tab }, '', '/');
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
    void testConnection();
  }, []);

  useEffect(() => {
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
      where('ownerId', '==', firebaseUser.uid),
      limit(100)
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
      ? query(collection(db, 'scam_radar'), limit(100))
      : query(collection(db, 'scam_radar'), where('verified', '==', true), limit(100));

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

    const devicesQuery = query(collection(db, 'users', firebaseUser.uid, 'devices'), limit(25));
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
            onOpenRecovery={() => navigateTab('recovery')}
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
                <h1 className="text-xl sm:text-2xl font-bold text-[#F8FAFC]">{t('p3d.title')}</h1>
                <p className="text-xs text-[#8A94A6] mt-0.5">{t('p3d.subtitle')}</p>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="text-[#8A94A6]">{t('p3d.previewLevel')}</span>
                {(['Safe', 'Suspicious', 'Potentially Fraudulent'] as ThreatVerdict[]).map((p) => (
                  <button
                    key={p}
                    type="button"
                    onClick={() => setLatestPosture(p)}
                    className={`min-h-[38px] rounded-[8px] border px-3 py-1.5 font-semibold whitespace-nowrap transition-colors ${
                      latestPosture === p
                        ? 'border-[#7DB2FF] bg-[#7DB2FF] text-[#05080F]'
                        : 'border-[rgba(148,163,184,0.16)] bg-[#0B1120] text-[#E8EEF7] hover:border-[rgba(125,178,255,0.45)]'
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
                  className={`rounded-[14px] border bg-[#0B1120] p-4 space-y-2 transition-colors ${
                    pipelineStage === card.stage
                      ? 'border-[#7DB2FF]'
                      : 'border-[rgba(148,163,184,0.16)]'
                  }`}
                >
                  <div className="text-xs font-bold text-[#F8FAFC]">{card.title}</div>
                  <p className="text-xs text-[#8A94A6] leading-relaxed">{card.desc}</p>
                  <button
                    type="button"
                    onClick={() => navigateTab(card.target)}
                    className="inline-flex items-center min-h-[36px] text-xs font-semibold text-[#7DB2FF] hover:underline"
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

        {activeTab === 'recovery' && (
          <RecoveryV2 onBackToScanner={() => navigateTab('analyzer')} />
        )}
      </main>

      <div className="pb-[calc(5rem+env(safe-area-inset-bottom,0px))] md:pb-[env(safe-area-inset-bottom,0px)]">
        <ForensicFooter
          enginesOnline={isOnline}
          externalTopic={governanceTopic}
          onCloseExternalTopic={() => setGovernanceTopic(null)}
          onNavigateTab={(tab) => navigateTab(tab)}
          onOpenSampleAudit={handleOpenSampleAudit}
        />
      </div>

      {/* Examination Bench Emergency Panic Mode Modal */}
      <BenchPanicModeModal
        open={panicOpen}
        onClose={() => setPanicOpen(false)}
        language={language}
        onChangeLanguage={setLanguage}
        onJumpToBankFreeze={() => {
          setPanicOpen(false);
          navigateTab('matrix', { linkStep: 2 });
        }}
        onOpenRecovery={() => {
          setPanicOpen(false);
          navigateTab('recovery');
        }}
      />

      <DeleteAccountModal
        open={deleteAccountOpen}
        userEmail={firebaseUser?.email || null}
        syncedScansCount={Math.max(firestoreScans.length, tursoUserScans.length)}
        onClose={() => setDeleteAccountOpen(false)}
        onConfirmDelete={handleConfirmDeleteAccountAndData}
        onOpenPrivacyPolicy={() => navigateTab('privacy')}
      />

      {/* Examination Bench Multilingual AI Helper Drawer */}
      <BenchAiHelperDrawer
        uiLanguage={language}
        onChangeLanguage={setLanguage}
        enginesOnline={isOnline}
        activeTab={
          activeTab === 'privacy' || activeTab === 'verify' || activeTab === 'recovery'
            ? 'analyzer'
            : activeTab
        }
        latestScan={latestScanContext}
        onNavigateTab={(tab) => navigateTab(tab, tab === 'matrix' ? { linkStep: 2 } : undefined)}
      />
    </div>
  );
}

interface BenchPanicModeModalProps {
  open: boolean;
  onClose: () => void;
  language: SupportedLanguage;
  onChangeLanguage: (lang: SupportedLanguage) => void;
  onJumpToBankFreeze: () => void;
  onOpenRecovery: () => void;
}

const BenchPanicModeModal: React.FC<BenchPanicModeModalProps> = ({
  open,
  onClose,
  language,
  onChangeLanguage,
  onJumpToBankFreeze,
  onOpenRecovery,
}) => {
  const { t } = useLanguage();
  const recoveryPack = getRecoveryLocalePack(language);
  const [speaking, setSpeaking] = useState(false);

  useEffect(() => {
    if (!open && typeof window !== 'undefined' && 'speechSynthesis' in window) {
      window.speechSynthesis.cancel();
      setSpeaking(false);
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const script = PANIC_MODE_SCRIPTS[language];

  const handleToggleSpeech = () => {
    if (typeof window === 'undefined' || !('speechSynthesis' in window)) return;
    if (speaking) {
      window.speechSynthesis.cancel();
      setSpeaking(false);
      return;
    }
    window.speechSynthesis.cancel();
    const utterance = new SpeechSynthesisUtterance(script.readAloudText);
    utterance.lang = LANGUAGE_LABELS[language].speechLang;
    utterance.rate = 0.92;
    utterance.onend = () => setSpeaking(false);
    utterance.onerror = () => setSpeaking(false);
    setSpeaking(true);
    window.speechSynthesis.speak(utterance);
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="panic-mode-heading"
      data-testid="panic-mode-modal"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-[70] flex items-start sm:items-center justify-center bg-[#05080F]/88 backdrop-blur-xs p-3 sm:p-4 overflow-y-auto"
    >
      <div className="w-full max-w-2xl rounded-2xl border border-[rgba(148,163,184,0.22)] bg-[#0B1120] p-5 sm:p-6 space-y-5 my-2 sm:my-6 max-h-[94vh] overflow-y-auto shadow-2xl">
        {/* Modal Header */}
        <div className="flex items-start justify-between gap-3 border-b border-[rgba(148,163,184,0.16)] pb-4">
          <div className="space-y-1 min-w-0">
            <div className="inline-flex items-center gap-2 font-mono text-[11px] font-bold uppercase tracking-[0.14em] text-[#F8A5B3]">
              <ShieldAlert className="w-4 h-4 text-[#B3122F] shrink-0" aria-hidden="true" />
              <span>{t('panic.badge')}</span>
            </div>
            <h2 id="panic-mode-heading" className="text-lg sm:text-xl font-bold text-[#F8FAFC]">
              {script.headline}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Panic Mode"
            data-testid="panic-mode-close"
            className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-xl border border-[rgba(148,163,184,0.22)] bg-[#05080F] text-[#E8EEF7] hover:border-[#7DB2FF] hover:text-white shrink-0 transition-colors"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        {/* Language & Speak Mode TTS Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[rgba(148,163,184,0.16)] bg-[#05080F] p-3">
          <label className="flex items-center gap-2 text-xs font-medium text-[#8A94A6]">
            <span>{t('panic.languageLabel')}</span>
            <select
              value={language}
              onChange={(e) => {
                if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
                  window.speechSynthesis.cancel();
                }
                setSpeaking(false);
                onChangeLanguage(e.target.value as SupportedLanguage);
              }}
              className="min-h-[44px] rounded-lg border border-[rgba(148,163,184,0.22)] bg-[#0B1120] px-3 py-1.5 text-xs text-[#F8FAFC] focus:border-[#7DB2FF] focus:outline-none"
            >
              {(Object.keys(LANGUAGE_LABELS) as SupportedLanguage[]).map((code) => (
                <option key={code} value={code}>
                  {LANGUAGE_LABELS[code].name}
                </option>
              ))}
            </select>
          </label>

          <button
            type="button"
            onClick={handleToggleSpeech}
            className="inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-[#7DB2FF] px-4 py-2 text-xs font-bold text-[#05080F] hover:bg-[#99c4ff] whitespace-nowrap transition-colors"
          >
            {speaking ? (
              <VolumeX className="w-4 h-4" aria-hidden="true" />
            ) : (
              <Volume2 className="w-4 h-4" aria-hidden="true" />
            )}
            <span>{speaking ? t('panic.stopVoice') : t('panic.readCalmly')}</span>
          </button>
        </div>

        {/* Calm Reassurance Notice */}
        <div className="rounded-xl border border-amber-500/35 bg-amber-950/25 p-3.5 text-xs sm:text-sm text-amber-100 leading-relaxed">
          {script.calmNote}
        </div>

        {/* Recovery Playbook Entry ("I already lost money") */}
        <div className="rounded-xl border border-[rgba(125,178,255,0.35)] bg-[#05080F] p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="space-y-0.5 min-w-0">
            <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#7DB2FF]">
              {recoveryPack.pageBadge}
            </div>
            <p className="text-xs text-[#E8EEF7] leading-relaxed">
              {recoveryPack.topBanner}
            </p>
          </div>
          <button
            type="button"
            data-testid="panic-recovery-entry"
            onClick={onOpenRecovery}
            className="inline-flex min-h-[48px] items-center justify-center gap-2 rounded-xl border border-[#7DB2FF] bg-[#111A2E] px-4 py-2.5 text-xs sm:text-sm font-bold text-[#E8EEF7] hover:bg-[#7DB2FF] hover:text-[#05080F] transition-colors shrink-0 whitespace-nowrap"
          >
            <span>{recoveryPack.entryLabel}</span>
            <ArrowRight className="w-4 h-4 shrink-0" aria-hidden="true" />
          </button>
        </div>

        {/* 3-Step Immediate Fraud Response Protocol (>= 48px Primary CTAs) */}
        <div className="space-y-2.5" aria-label="3-Step Immediate Fraud Response Protocol">
          <div className="font-mono text-[11px] font-bold uppercase tracking-[0.14em] text-[#7DB2FF]">
            3-STEP IMMEDIATE FRAUD RESPONSE PROTOCOL
          </div>

          <div className="grid grid-cols-1 gap-2.5">
            {/* Step 1: Call 1930 */}
            <div className="rounded-xl border border-[#B3122F]/45 bg-[#05080F] p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="space-y-0.5 min-w-0">
                <div className="font-mono text-[11px] font-bold text-[#F8A5B3]">
                  STEP 01 · GOLDEN HOUR FREEZE
                </div>
                <div className="text-sm font-bold text-[#F8FAFC]">
                  Call 1930 National Cybercrime Helpline
                </div>
                <p className="text-xs text-[#8A94A6]">
                  Report unauthorized UPI, IMPS, or card debits immediately to trigger inter-bank lien marking.
                </p>
              </div>
              <a
                href="tel:1930"
                data-testid="panic-cta-1930"
                className="inline-flex min-h-[48px] items-center justify-center gap-2 rounded-xl bg-[#B3122F] px-4 py-3 text-xs sm:text-sm font-bold text-[#F8FAFC] hover:bg-[#961028] transition-colors shrink-0"
              >
                <PhoneCall className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>{t('panic.call1930')}</span>
              </a>
            </div>

            {/* Step 2: Freeze Bank / UPI via Nodal Officer */}
            <div className="rounded-xl border border-[rgba(125,178,255,0.35)] bg-[#05080F] p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="space-y-0.5 min-w-0">
                <div className="font-mono text-[11px] font-bold text-[#7DB2FF]">
                  STEP 02 · RBI ZERO-LIABILITY NOTICE
                </div>
                <div className="text-sm font-bold text-[#F8FAFC]">
                  Freeze Bank / UPI via Nodal Officer
                </div>
                <p className="text-xs text-[#8A94A6]">
                  Generate an instant RBI Principal Nodal Officer freeze notice and revoke unknown UPI mandates.
                </p>
              </div>
              <button
                type="button"
                data-testid="panic-cta-bank-freeze"
                onClick={onJumpToBankFreeze}
                className="inline-flex min-h-[48px] items-center justify-center gap-2 rounded-xl bg-[#7DB2FF] px-4 py-3 text-xs sm:text-sm font-bold text-[#05080F] hover:bg-[#99c4ff] transition-colors shrink-0"
              >
                <Landmark className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>Open Bank Freeze</span>
              </button>
            </div>

            {/* Step 3: Preserve Evidence & File on cybercrime.gov.in */}
            <div className="rounded-xl border border-[rgba(148,163,184,0.2)] bg-[#05080F] p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="space-y-0.5 min-w-0">
                <div className="font-mono text-[11px] font-bold text-[#8A94A6]">
                  STEP 03 · OFFICIAL NCRP FILING
                </div>
                <div className="text-sm font-bold text-[#F8FAFC]">
                  Preserve Evidence &amp; File on cybercrime.gov.in
                </div>
                <p className="text-xs text-[#8A94A6]">
                  Keep unedited screenshots, call logs, and Veridex SHA-256 hashes intact for BSA Section 63 submission.
                </p>
              </div>
              <a
                href="https://cybercrime.gov.in/"
                target="_blank"
                rel="noopener noreferrer"
                data-testid="panic-cta-portal"
                className="inline-flex min-h-[48px] items-center justify-center gap-2 rounded-xl border border-[rgba(125,178,255,0.45)] bg-[#111A2E] px-4 py-3 text-xs sm:text-sm font-bold text-[#F8FAFC] hover:border-[#7DB2FF] hover:text-[#7DB2FF] transition-colors shrink-0"
              >
                <span>{t('panic.openPortal')}</span>
                <ExternalLink className="w-4 h-4 shrink-0" aria-hidden="true" />
              </a>
            </div>
          </div>
        </div>

        {/* Localized Calm Checklist */}
        <ol className="space-y-2">
          {script.checklist.map((step, idx) => (
            <li
              key={idx}
              className="flex items-start gap-3 rounded-xl border border-[rgba(148,163,184,0.14)] bg-[#05080F]/80 p-3 text-xs sm:text-sm text-[#E8EEF7]"
            >
              <span className="font-mono text-xs font-bold text-[#7DB2FF] pt-0.5 tabular-nums">
                0{idx + 1}
              </span>
              <span className="leading-relaxed">{step}</span>
            </li>
          ))}
        </ol>

        {/* Secondary Rapid Channels: Chakshu & Tele-MANAS */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 pt-2 border-t border-[rgba(148,163,184,0.16)]">
          <a
            href="https://sancharsaathi.gov.in/sfc/"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl border border-[rgba(148,163,184,0.2)] bg-[#05080F] px-4 py-2.5 text-xs font-semibold text-[#E8EEF7] hover:border-[#7DB2FF] hover:text-[#7DB2FF] transition-colors"
          >
            <span>{t('panic.reportChakshu')}</span>
            <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          </a>
          <a
            href="tel:14416"
            className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl border border-[rgba(148,163,184,0.2)] bg-[#05080F] px-4 py-2.5 text-xs font-semibold text-[#E8EEF7] hover:border-[#7DB2FF] hover:text-[#7DB2FF] transition-colors"
          >
            <PhoneCall className="w-3.5 h-3.5 text-[#7DB2FF] shrink-0" aria-hidden="true" />
            <span>{t('panic.teleManas')}</span>
          </a>
        </div>
      </div>
    </div>
  );
};

interface BenchAiHelperDrawerProps {
  uiLanguage: SupportedLanguage;
  onChangeLanguage: (lang: SupportedLanguage) => void;
  enginesOnline: boolean;
  activeTab: string;
  latestScan: LatestScanContext | null;
  onNavigateTab: (tab: 'social' | 'matrix') => void;
}

const BenchAiHelperDrawer: React.FC<BenchAiHelperDrawerProps> = ({
  uiLanguage,
  onChangeLanguage,
  enginesOnline,
  activeTab,
  latestScan,
  onNavigateTab,
}) => {
  const { t, tVerdict } = useLanguage();
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [messages, setMessages] = useState<HelperChatMessage[]>([
    {
      id: 'welcome',
      role: 'assistant',
      text: HELPER_INITIAL_GREETING[uiLanguage] || HELPER_INITIAL_GREETING.en,
    },
  ]);

  const scrollRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setMessages((prev) => {
      if (prev.length === 1 && prev[0].id === 'welcome') {
        return [
          {
            id: 'welcome',
            role: 'assistant',
            text: HELPER_INITIAL_GREETING[uiLanguage] || HELPER_INITIAL_GREETING.en,
          },
        ];
      }
      return prev;
    });
  }, [uiLanguage]);

  useEffect(() => {
    if (open && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, open, loading]);

  const sendMessage = async (rawText: string) => {
    const trimmed = rawText.trim();
    if (!trimmed || loading) return;

    const userMsg: HelperChatMessage = {
      id: `u_${Date.now()}`,
      role: 'user',
      text: trimmed,
    };

    const nextHistory = [...messages, userMsg];
    setMessages(nextHistory);
    setInput('');
    setLoading(true);

    try {
      const resp = await fetch('/api/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: trimmed,
          language: uiLanguage,
          uiLanguage,
          activeTab,
          latestScan,
          history: nextHistory.slice(-6).map((m) => ({ role: m.role, text: m.text })),
        }),
      });

      if (resp.ok) {
        const data = (await resp.json()) as {
          reply?: string;
          actionPills?: ChatActionPill[];
        };
        const replyText =
          data.reply?.trim() ||
          buildDeterministicChatReply({ message: trimmed, uiLanguage, latestScan });
        const pills = Array.isArray(data.actionPills)
          ? data.actionPills
          : extractChatActionPills(replyText);

        setMessages((prev) => [
          ...prev,
          {
            id: `a_${Date.now()}`,
            role: 'assistant',
            text: replyText,
            actionPills: pills,
          },
        ]);
      } else {
        throw new Error(`HTTP ${resp.status}`);
      }
    } catch {
      const fallbackText = buildDeterministicChatReply({
        message: trimmed,
        uiLanguage,
        latestScan,
      });
      setMessages((prev) => [
        ...prev,
        {
          id: `a_${Date.now()}`,
          role: 'assistant',
          text: fallbackText,
          actionPills: extractChatActionPills(fallbackText),
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  const renderPill = (pill: ChatActionPill) => {
    if (pill.kind === 'tel') {
      return (
        <a
          key={pill.id}
          href={sanitizeSafeHref(pill.target)}
          className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg border border-[#B3122F]/55 bg-[#B3122F]/18 px-3 py-1.5 text-[11px] font-semibold text-[#F8A5B3] hover:bg-[#B3122F] hover:text-[#F8FAFC] transition-colors"
        >
          <PhoneCall className="w-3 h-3 shrink-0" aria-hidden="true" />
          <span>{pill.label}</span>
        </a>
      );
    }
    if (pill.kind === 'tab') {
      return (
        <button
          key={pill.id}
          type="button"
          onClick={() => {
            onNavigateTab(pill.target as 'social' | 'matrix');
          }}
          className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg border border-[rgba(125,178,255,0.4)] bg-[#111A2E] px-3 py-1.5 text-[11px] font-semibold text-[#7DB2FF] hover:bg-[#7DB2FF]/20 transition-colors"
        >
          <span>{pill.label}</span>
          <ArrowRight className="w-3 h-3 shrink-0" aria-hidden="true" />
        </button>
      );
    }
    return (
      <a
        key={pill.id}
        href={sanitizeSafeHref(pill.target)}
        target="_blank"
        rel="noopener noreferrer"
        className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg border border-[rgba(148,163,184,0.2)] bg-[#05080F] px-3 py-1.5 text-[11px] font-medium text-[#E8EEF7] hover:border-[#7DB2FF] hover:text-[#7DB2FF] transition-colors"
      >
        <span>{pill.label}</span>
        <ExternalLink className="w-3 h-3 shrink-0" aria-hidden="true" />
      </a>
    );
  };

  return (
    <div className="fixed bottom-[calc(76px+env(safe-area-inset-bottom,0px))] md:bottom-[calc(1rem+env(safe-area-inset-bottom,0px))] right-3 sm:right-4 z-50 flex flex-col items-end">
      {open && (
        <section
          aria-label="Veridex Multilingual Cyber-Defense Assistant"
          data-testid="ai-helper-drawer"
          className="mb-3 w-[min(400px,calc(100vw-1.5rem))] h-[min(560px,74vh)] rounded-2xl border border-[rgba(148,163,184,0.22)] bg-[#0B1120] shadow-2xl flex flex-col overflow-hidden"
        >
          {/* Drawer Header */}
          <div className="flex items-center justify-between gap-2 px-3.5 py-3 border-b border-[rgba(148,163,184,0.16)] bg-[#05080F]">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="w-8 h-8 rounded-lg bg-[#0B1120] border border-[rgba(125,178,255,0.35)] flex items-center justify-center shrink-0">
                <ShieldCheck className="w-4 h-4 text-[#7DB2FF]" aria-hidden="true" />
              </div>
              <div className="min-w-0">
                <div className="text-xs font-bold text-[#F8FAFC] truncate">{t('chat.title')}</div>
                <div
                  data-testid="ai-helper-status"
                  className="font-mono text-[10px] tracking-wider text-[#7DB2FF] truncate"
                >
                  {enginesOnline ? 'ONLINE · 7-LANG CYBER GUIDE' : 'LOCAL MODE · 7-LANG GUIDE'}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              <select
                aria-label="Chat Language"
                value={uiLanguage}
                onChange={(e) => onChangeLanguage(e.target.value as SupportedLanguage)}
                className="min-h-[44px] rounded-lg border border-[rgba(148,163,184,0.22)] bg-[#0B1120] px-2 py-1 font-mono text-[11px] text-[#E8EEF7] focus:border-[#7DB2FF] focus:outline-none"
              >
                {(Object.keys(LANGUAGE_LABELS) as SupportedLanguage[]).map((code) => (
                  <option key={code} value={code}>
                    {code.toUpperCase()}
                  </option>
                ))}
              </select>
              <button
                type="button"
                data-testid="ai-helper-close"
                onClick={() => setOpen(false)}
                aria-label="Close AI Helper"
                className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-xl border border-[rgba(148,163,184,0.22)] bg-[#0B1120] text-[#E8EEF7] hover:border-[#7DB2FF] hover:text-white transition-colors"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>
          </div>

          {/* Scan-Aware Context Indicator */}
          {latestScan && (
            <div className="px-4 py-2 border-b border-[rgba(148,163,184,0.14)] bg-[#111A2E] flex items-center justify-between gap-2 text-[11px]">
              <span className="inline-flex items-center gap-1.5 font-mono text-[#7DB2FF] truncate">
                <Sparkles className="w-3 h-3 shrink-0" aria-hidden="true" />
                <span className="truncate">
                  {latestScan.scamLabel} ({latestScan.riskScore}/100)
                </span>
              </span>
              <span
                className={`font-semibold shrink-0 ${
                  latestScan.verdict === 'Potentially Fraudulent'
                    ? 'text-[#F8A5B3]'
                    : latestScan.verdict === 'Suspicious'
                      ? 'text-amber-300'
                      : 'text-emerald-300'
                }`}
              >
                {tVerdict(latestScan.verdict)}
              </span>
            </div>
          )}

          {/* Message Feed (#111A2E assistant bubbles on #0B1120 drawer) */}
          <div ref={scrollRef} className="flex-1 overflow-y-auto p-3.5 space-y-3 bg-[#0B1120]">
            {messages.map((msg) => (
              <div
                key={msg.id}
                className={`flex flex-col ${msg.role === 'user' ? 'items-end' : 'items-start'}`}
              >
                <div
                  className={`max-w-[88%] rounded-xl px-3.5 py-2.5 text-xs leading-relaxed whitespace-pre-line break-words ${
                    msg.role === 'user'
                      ? 'bg-[#7DB2FF]/15 border border-[rgba(125,178,255,0.38)] text-[#F8FAFC]'
                      : 'bg-[#111A2E] border border-[rgba(148,163,184,0.18)] text-[#E8EEF7]'
                  }`}
                >
                  {msg.text.split(/(\*\*[^*]+\*\*)/g).map((part, idx) =>
                    part.startsWith('**') && part.endsWith('**') && part.length > 4 ? (
                      <strong key={idx} className="font-semibold text-[#F8FAFC]">
                        {part.slice(2, -2)}
                      </strong>
                    ) : (
                      <React.Fragment key={idx}>{part}</React.Fragment>
                    )
                  )}
                </div>
                {msg.role === 'assistant' && msg.actionPills && msg.actionPills.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1.5 max-w-[92%]">
                    {msg.actionPills.map(renderPill)}
                  </div>
                )}
              </div>
            ))}

            {loading && (
              <div className="flex items-start">
                <div className="rounded-xl bg-[#111A2E] border border-[rgba(148,163,184,0.18)] px-3.5 py-2.5 font-mono text-[11px] text-[#8A94A6]">
                  {t('chat.thinking')}
                </div>
              </div>
            )}
          </div>

          {/* Localized Quick-Prompt Chips */}
          <div className="px-3 py-2 flex flex-wrap gap-1.5 border-t border-[rgba(148,163,184,0.14)] bg-[#05080F]">
            {[t('chat.starter1'), t('chat.starter2'), t('chat.starter3')].map((q) => (
              <button
                key={q}
                type="button"
                disabled={loading}
                onClick={() => sendMessage(q)}
                className="rounded-lg border border-[rgba(148,163,184,0.2)] bg-[#111A2E] px-2.5 py-1.5 text-[11px] text-[#E8EEF7] hover:border-[#7DB2FF] hover:text-[#7DB2FF] transition-colors text-left"
              >
                {q}
              </button>
            ))}
          </div>

          {/* Input Composer (>= 44px send button) */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              sendMessage(input);
            }}
            className="p-3 border-t border-[rgba(148,163,184,0.16)] bg-[#05080F] flex items-center gap-2"
          >
            <input
              type="text"
              data-testid="ai-helper-input"
              value={input}
              onChange={(e) => setInput(sanitizePlainInput(e.target.value, 600))}
              placeholder={t('chat.placeholder')}
              className="flex-1 min-w-0 min-h-[44px] rounded-xl border border-[rgba(148,163,184,0.22)] bg-[#0B1120] px-3 py-2 text-xs text-[#F8FAFC] placeholder:text-[#8A94A6] focus:border-[#7DB2FF] focus:outline-none"
            />
            <button
              type="submit"
              data-testid="ai-helper-send"
              disabled={loading || !input.trim()}
              aria-label="Send message"
              className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-xl bg-[#7DB2FF] text-[#05080F] hover:bg-[#99c4ff] disabled:opacity-40 transition-colors shrink-0"
            >
              <Send className="w-4 h-4" aria-hidden="true" />
            </button>
          </form>
        </section>
      )}

      {/* Examination Bench Floating Launcher Button */}
      <button
        type="button"
        data-testid="ai-helper-launcher"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-[rgba(125,178,255,0.45)] bg-[#0B1120] px-4 py-2.5 text-xs font-bold text-[#F8FAFC] shadow-lg shadow-black/60 hover:border-[#7DB2FF] hover:bg-[#111A2E] transition-colors"
      >
        <MessageCircle className="w-4 h-4 text-[#7DB2FF]" aria-hidden="true" />
        <span>{t('chat.launcher')}</span>
        {latestScan && latestScan.riskScore >= 75 && (
          <span className="w-2 h-2 rounded-full bg-[#B3122F]" aria-hidden="true" />
        )}
      </button>
    </div>
  );
};
