import { initializeApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signOut,
  type User,
} from 'firebase/auth';
import {
  collection,
  doc,
  getDocFromServer,
  getFirestore,
  serverTimestamp,
  setDoc,
  updateDoc,
  deleteDoc,
  addDoc,
} from 'firebase/firestore';
import firebaseConfig from '../firebase-applet-config.json';
import type { AnalysisChannel, ThreatVerdict } from './utils/scamEngine';

const app = initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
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

export async function testConnection(): Promise<boolean> {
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
}

export async function signInWithGoogleOAuth(): Promise<User> {
  const result = await signInWithPopup(auth, googleProvider);
  return result.user;
}

export async function signOutFirebase(): Promise<void> {
  await signOut(auth);
}

export async function upsertUserProfileAndDevice(user: User, preferredLanguage = 'en'): Promise<void> {
  if (!user.emailVerified) return;
  const userPath = `users/${user.uid}`;
  const isAdminEmail = user.email === BOOTSTRAP_ADMIN_EMAIL;
  try {
    const userRef = doc(db, 'users', user.uid);
    const snap = await getDocFromServer(userRef);
    if (!snap.exists()) {
      await setDoc(userRef, {
        uid: user.uid,
        displayName: (user.displayName || user.email?.split('@')[0] || 'Veridex User').slice(0, 120),
        email: (user.email || '').slice(0, 200),
        photoURL: (user.photoURL || '').slice(0, 500),
        role: isAdminEmail ? 'admin' : 'member',
        preferredLanguage,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } else {
      await updateDoc(userRef, {
        displayName: (user.displayName || snap.data().displayName || 'Veridex User').slice(0, 120),
        photoURL: (user.photoURL || '').slice(0, 500),
        preferredLanguage,
        updatedAt: serverTimestamp(),
      });
    }

    const deviceId = 'web_browser_primary';
    const deviceRef = doc(db, 'users', user.uid, 'devices', deviceId);
    const devSnap = await getDocFromServer(deviceRef);
    if (!devSnap.exists()) {
      await setDoc(deviceRef, {
        id: deviceId,
        ownerId: user.uid,
        platform: 'web',
        deviceName: typeof navigator !== 'undefined' ? navigator.userAgent.slice(0, 100) : 'Web Browser',
        appVersion: '2.0.0-web',
        lastSyncAt: serverTimestamp(),
      });
    } else {
      await updateDoc(deviceRef, {
        platform: 'web',
        deviceName: typeof navigator !== 'undefined' ? navigator.userAgent.slice(0, 100) : 'Web Browser',
        appVersion: '2.0.0-web',
        lastSyncAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, userPath);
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
export { collection, addDoc };
