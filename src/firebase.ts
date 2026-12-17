import { initializeApp } from 'firebase/app';
import {
  deleteUser,
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signOut,
  type User,
} from 'firebase/auth';
import {
  collection,
  doc,
  getDoc,
  getDocFromServer,
  getDocs,
  getFirestore,
  initializeFirestore,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  deleteDoc,
  addDoc,
  where,
  writeBatch,
  type Firestore,
} from 'firebase/firestore';
import firebaseConfig from '../firebase-applet-config.json';
import type { AnalysisChannel, ThreatVerdict } from './utils/scamEngine';

const app = initializeApp(firebaseConfig);

function createFirestoreInstance(): Firestore {
  if (typeof window === 'undefined') {
    return getFirestore(app, firebaseConfig.firestoreDatabaseId);
  }
  try {
    return initializeFirestore(
      app,
      {
        experimentalForceLongPolling: true,
      },
      firebaseConfig.firestoreDatabaseId
    );
  } catch {
    return getFirestore(app, firebaseConfig.firestoreDatabaseId);
  }
}

export const db = createFirestoreInstance();
export const auth = getAuth(app);
export const googleProvider = new GoogleAuthProvider();

export const BOOTSTRAP_ADMIN_EMAIL = 'preetamsk17@gmail.com';

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

let connectionTestPromise: Promise<boolean> | null = null;

export function testConnection(): Promise<boolean> {
  if (connectionTestPromise) return connectionTestPromise;
  connectionTestPromise = (async () => {
    try {
      await getDocFromServer(doc(db, 'test', 'connection'));
      return true;
    } catch (error) {
      if (error instanceof Error && error.message.includes('the client is offline')) {
        console.error('Please check your Firebase configuration.');
        return false;
      }
      return true;
    }
  })();
  return connectionTestPromise;
}

export async function signInWithGoogleOAuth(): Promise<User> {
  const result = await signInWithPopup(auth, googleProvider);
  return result.user;
}

export async function signOutFirebase(): Promise<void> {
  await signOut(auth);
}

export async function upsertUserProfileAndDevice(user: User, preferredLanguage = 'en'): Promise<void> {
  await auth.authStateReady();
  const activeUser = auth.currentUser;
  if (!activeUser || activeUser.uid !== user.uid || !activeUser.emailVerified) return;

  const safeEmail = (activeUser.email || '').trim().slice(0, 200);
  if (safeEmail.length < 3) return;

  try {
    await activeUser.getIdToken();
  } catch {
    return;
  }

  if (!auth.currentUser || auth.currentUser.uid !== user.uid) return;

  const userPath = `users/${activeUser.uid}`;
  const isAdminEmail = safeEmail.toLowerCase() === BOOTSTRAP_ADMIN_EMAIL.toLowerCase();
  const userRef = doc(db, 'users', activeUser.uid);

  let snap;
  try {
    snap = await getDoc(userRef);
  } catch (error) {
    if (!auth.currentUser || auth.currentUser.uid !== activeUser.uid) return;
    handleFirestoreError(error, OperationType.GET, userPath);
  }

  if (!auth.currentUser || auth.currentUser.uid !== activeUser.uid) return;

  const existingData = snap.exists() ? snap.data() : null;
  const allowedKeys = new Set([
    'uid',
    'displayName',
    'email',
    'photoURL',
    'role',
    'preferredLanguage',
    'createdAt',
    'updatedAt',
  ]);
  const needsProfileRepair =
    !existingData ||
    typeof existingData.uid !== 'string' ||
    typeof existingData.email !== 'string' ||
    (existingData.role !== 'member' && existingData.role !== 'admin') ||
    !existingData.createdAt ||
    typeof existingData.createdAt?.toMillis !== 'function' ||
    Object.keys(existingData).some((k) => !allowedKeys.has(k));

  if (!snap.exists() || needsProfileRepair) {
    try {
      const preservedCreatedAt =
        existingData?.createdAt && typeof existingData.createdAt?.toMillis === 'function'
          ? existingData.createdAt
          : serverTimestamp();
      const targetRole = isAdminEmail
        ? 'admin'
        : existingData?.role === 'admin' || existingData?.role === 'member'
          ? existingData.role
          : 'member';
      await setDoc(userRef, {
        uid: activeUser.uid,
        displayName: (
          activeUser.displayName ||
          (typeof existingData?.displayName === 'string' ? existingData.displayName : '') ||
          safeEmail.split('@')[0] ||
          'Veridex User'
        ).slice(0, 120),
        email: safeEmail,
        photoURL: (activeUser.photoURL || '').slice(0, 500),
        role: targetRole,
        preferredLanguage,
        createdAt: preservedCreatedAt,
        updatedAt: serverTimestamp(),
      });
    } catch (error) {
      if (!auth.currentUser || auth.currentUser.uid !== activeUser.uid) return;
      handleFirestoreError(error, snap.exists() ? OperationType.UPDATE : OperationType.CREATE, userPath);
    }
  } else {
    try {
      await updateDoc(userRef, {
        displayName: (activeUser.displayName || existingData?.displayName || 'Veridex User').slice(0, 120),
        photoURL: (activeUser.photoURL || '').slice(0, 500),
        preferredLanguage,
        updatedAt: serverTimestamp(),
      });
    } catch (error) {
      if (!auth.currentUser || auth.currentUser.uid !== activeUser.uid) return;
      handleFirestoreError(error, OperationType.UPDATE, userPath);
    }
  }

  if (!auth.currentUser || auth.currentUser.uid !== activeUser.uid) return;

  const deviceId = 'web_browser_primary';
  const devicePath = `users/${activeUser.uid}/devices/${deviceId}`;
  const deviceRef = doc(db, 'users', activeUser.uid, 'devices', deviceId);
  const safeDeviceName =
    typeof navigator !== 'undefined' && navigator.userAgent?.trim()
      ? navigator.userAgent.trim().slice(0, 100)
      : 'Web Browser';

  let devSnap;
  try {
    devSnap = await getDoc(deviceRef);
  } catch (error) {
    if (!auth.currentUser || auth.currentUser.uid !== activeUser.uid) return;
    handleFirestoreError(error, OperationType.GET, devicePath);
  }

  if (!auth.currentUser || auth.currentUser.uid !== activeUser.uid) return;

  if (!devSnap.exists()) {
    try {
      await setDoc(deviceRef, {
        id: deviceId,
        ownerId: activeUser.uid,
        platform: 'web',
        deviceName: safeDeviceName,
        appVersion: '2.0.0-web',
        lastSyncAt: serverTimestamp(),
      });
    } catch (error) {
      if (!auth.currentUser || auth.currentUser.uid !== activeUser.uid) return;
      handleFirestoreError(error, OperationType.CREATE, devicePath);
    }
  } else {
    try {
      await updateDoc(deviceRef, {
        platform: 'web',
        deviceName: safeDeviceName,
        appVersion: '2.0.0-web',
        lastSyncAt: serverTimestamp(),
      });
    } catch (error) {
      if (!auth.currentUser || auth.currentUser.uid !== activeUser.uid) return;
      handleFirestoreError(error, OperationType.UPDATE, devicePath);
    }
  }
}

export async function syncScanToFirestore(params: {
  id: string;
  ownerId: string;
  channel: AnalysisChannel;
  inputPreview: string;
  verdict: ThreatVerdict;
  riskScore: number;
  scamCategory: string;
  sha256: string;
  reasons: string[];
}): Promise<void> {
  const path = `scans/${params.id}`;
  try {
    await setDoc(doc(db, 'scans', params.id), {
      id: params.id,
      ownerId: params.ownerId,
      channel: params.channel,
      inputPreview: params.inputPreview.slice(0, 1200),
      verdict: params.verdict,
      riskScore: Math.round(params.riskScore),
      scamCategory: params.scamCategory.slice(0, 80),
      sha256: params.sha256,
      reasons: params.reasons.slice(0, 12).map((r) => r.slice(0, 200)),
      feedbackStatus: 'unreviewed',
      groundTruth: '',
      adminNote: '',
      devicePlatform: 'web',
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function updateScanFeedbackFirestore(params: {
  scanId: string;
  feedbackStatus: 'correct' | 'incorrect';
  groundTruth: ThreatVerdict;
  adminNote?: string;
}): Promise<void> {
  const path = `scans/${params.scanId}`;
  try {
    await updateDoc(doc(db, 'scans', params.scanId), {
      feedbackStatus: params.feedbackStatus,
      groundTruth: params.groundTruth,
      adminNote: (params.adminNote || '').slice(0, 500),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteScanFirestore(scanId: string): Promise<void> {
  const path = `scans/${scanId}`;
  try {
    await deleteDoc(doc(db, 'scans', scanId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function reportScamRadarFirestore(params: {
  id: string;
  indicator: string;
  indicatorType: 'url' | 'upi' | 'phone' | 'apk_hash';
  threatLevel: ThreatVerdict;
  category: string;
  reportedByUid: string;
  verified: boolean;
}): Promise<void> {
  const path = `scam_radar/${params.id}`;
  try {
    await setDoc(doc(db, 'scam_radar', params.id), {
      id: params.id,
      indicator: params.indicator.slice(0, 300),
      indicatorType: params.indicatorType,
      threatLevel: params.threatLevel,
      category: params.category.slice(0, 80),
      reportCount: 1,
      reportedByUid: params.reportedByUid,
      verified: params.verified,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}
export async function deleteUserAccountAndData(user: User): Promise<void> {
  await auth.authStateReady();
  const activeUser = auth.currentUser;
  if (!activeUser || activeUser.uid !== user.uid) {
    throw new Error('Your sign-in session has expired. Please sign in again and retry.');
  }

  await activeUser.getIdToken();
  const uid = activeUser.uid;

  // 1. Delete all synced scans belonging to this user
  const scansCollectionPath = `scans (ownerId=${uid})`;
  let scanDocs;
  try {
    scanDocs = await getDocs(query(collection(db, 'scans'), where('ownerId', '==', uid)));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, scansCollectionPath);
  }

  const scanRefs = scanDocs.docs.map((d) => d.ref);
  for (let i = 0; i < scanRefs.length; i += 400) {
    const batch = writeBatch(db);
    for (const ref of scanRefs.slice(i, i + 400)) {
      batch.delete(ref);
    }
    try {
      await batch.commit();
    } catch (error) {
      handleFirestoreError(error, OperationType.DELETE, `scans/${uid}`);
    }
  }

  // 2. Delete all paired devices under users/{uid}/devices
  const devicesPath = `users/${uid}/devices`;
  let deviceDocs;
  try {
    deviceDocs = await getDocs(collection(db, 'users', uid, 'devices'));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, devicesPath);
  }

  const deviceRefs = deviceDocs.docs.map((d) => d.ref);
  for (let i = 0; i < deviceRefs.length; i += 400) {
    const batch = writeBatch(db);
    for (const ref of deviceRefs.slice(i, i + 400)) {
      batch.delete(ref);
    }
    try {
      await batch.commit();
    } catch (error) {
      handleFirestoreError(error, OperationType.DELETE, devicesPath);
    }
  }

  // 3. Delete the user's profile document
  const profilePath = `users/${uid}`;
  try {
    await deleteDoc(doc(db, 'users', uid));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, profilePath);
  }

  // 4. Delete the Firebase Auth user if recent login allows, then ensure signed out
  try {
    await deleteUser(activeUser);
  } catch {
    // If Firebase requires a recent login for auth account deletion, data is already wiped — sign out cleanly.
  } finally {
    if (auth.currentUser) {
      await signOut(auth).catch(() => {});
    }
  }
}

export interface VerdictCacheRecord {
  sha256: string;
  ledgerId: string;
  verdict: ThreatVerdict;
  riskScore: number;
  textScore: number;
  urlScore: number;
  behaviorScore: number;
  scamCategory: string;
  scamLabel: string;
  channelDetected: AnalysisChannel;
  reasons: string[];
  aiSummary?: string;
  aiStatusNote?: string;
  language: string;
}

const VALID_CACHE_LANGUAGES = new Set(['en', 'kn', 'hi', 'ta', 'te', 'mr', 'bn']);
const VALID_CACHE_CHANNELS = new Set<AnalysisChannel>([
  'Auto',
  'SMS',
  'Email',
  'URL',
  'Payment Request',
  'Media / APK',
]);
const VALID_CACHE_VERDICTS = new Set<ThreatVerdict>(['Safe', 'Suspicious', 'Potentially Fraudulent']);

export async function getCachedVerdictFirestore(sha256: string): Promise<VerdictCacheRecord | null> {
  const cleanSha = (sha256 || '').trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(cleanSha)) return null;
  try {
    const snap = await Promise.race([
      getDoc(doc(db, 'verdict_cache', cleanSha)),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), 1500)),
    ]);
    if (!snap || !snap.exists()) return null;
    const data = snap.data() as Record<string, unknown>;
    const verdict = data.verdict as ThreatVerdict;
    const channelDetected = data.channelDetected as AnalysisChannel;
    if (!VALID_CACHE_VERDICTS.has(verdict) || !VALID_CACHE_CHANNELS.has(channelDetected)) {
      return null;
    }
    return {
      sha256: cleanSha,
      ledgerId: String(data.ledgerId || '').slice(0, 32),
      verdict,
      riskScore: Math.max(0, Math.min(100, Math.round(Number(data.riskScore || 0)))),
      textScore: Math.max(0, Math.min(60, Math.round(Number(data.textScore || 0)))),
      urlScore: Math.max(0, Math.min(35, Math.round(Number(data.urlScore || 0)))),
      behaviorScore: Math.max(0, Math.min(25, Math.round(Number(data.behaviorScore || 0)))),
      scamCategory: String(data.scamCategory || 'benign_communication').slice(0, 80),
      scamLabel: String(data.scamLabel || 'Legitimate Communication').slice(0, 120),
      channelDetected,
      reasons: Array.isArray(data.reasons)
        ? data.reasons.filter((r): r is string => typeof r === 'string').slice(0, 12).map((r) => r.slice(0, 200))
        : [],
      aiSummary: typeof data.aiSummary === 'string' ? data.aiSummary.slice(0, 800) : undefined,
      aiStatusNote: typeof data.aiStatusNote === 'string' ? data.aiStatusNote.slice(0, 240) : undefined,
      language: VALID_CACHE_LANGUAGES.has(String(data.language)) ? String(data.language) : 'en',
    };
  } catch {
    return null;
  }
}

export async function saveCachedVerdictFirestore(entry: VerdictCacheRecord): Promise<void> {
  if (!auth.currentUser?.emailVerified) return;
  const cleanSha = (entry.sha256 || '').trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(cleanSha)) return;
  const cacheRef = doc(db, 'verdict_cache', cleanSha);
  try {
    const existing = await getDoc(cacheRef);
    if (existing.exists()) return;
    await setDoc(cacheRef, {
      sha256: cleanSha,
      ledgerId: entry.ledgerId.slice(0, 32),
      verdict: VALID_CACHE_VERDICTS.has(entry.verdict) ? entry.verdict : 'Safe',
      riskScore: Math.max(0, Math.min(100, Math.round(entry.riskScore))),
      textScore: Math.max(0, Math.min(60, Math.round(entry.textScore))),
      urlScore: Math.max(0, Math.min(35, Math.round(entry.urlScore))),
      behaviorScore: Math.max(0, Math.min(25, Math.round(entry.behaviorScore))),
      scamCategory: (entry.scamCategory || 'benign_communication').slice(0, 80),
      scamLabel: (entry.scamLabel || 'Legitimate Communication').slice(0, 120),
      channelDetected: VALID_CACHE_CHANNELS.has(entry.channelDetected) ? entry.channelDetected : 'Auto',
      reasons: entry.reasons.slice(0, 12).map((r) => r.slice(0, 200)),
      aiSummary: (entry.aiSummary || '').slice(0, 800),
      aiStatusNote: (entry.aiStatusNote || '').slice(0, 240),
      language: VALID_CACHE_LANGUAGES.has(entry.language) ? entry.language : 'en',
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
  } catch {
    // Non-blocking best-effort shared cache write
  }
}

export { collection, addDoc };
