import { initializeApp, getApps } from 'firebase/app';
import {
  browserSessionPersistence,
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  setPersistence,
  signInWithPopup,
  type User,
} from 'firebase/auth';
import firebaseConfig from '../../firebase-applet-config.json';

export const SCOPES = ['https://www.googleapis.com/auth/spreadsheets'];

const app = getApps().length ? getApps()[0] : initializeApp(firebaseConfig);
const auth = getAuth(app);

// Keep login active for the entire open session; automatically ends when browser/program closes.
const persistenceReady = setPersistence(auth, browserSessionPersistence).catch(
  () => {}
);

let isSigningIn = false;
let cachedAccessToken: string | null = null;

function createProvider(loginHint?: string): GoogleAuthProvider {
  const provider = new GoogleAuthProvider();
  SCOPES.forEach((scope) => provider.addScope(scope));
  if (loginHint) {
    provider.setCustomParameters({ login_hint: loginHint });
  }
  return provider;
}

export function initAuth(
  onSessionActive?: (user: User, token: string | null) => void,
  onSessionEnded?: () => void
) {
  return onAuthStateChanged(auth, (user: User | null) => {
    if (user) {
      onSessionActive?.(user, cachedAccessToken);
    } else if (!isSigningIn) {
      cachedAccessToken = null;
      onSessionEnded?.();
    }
  });
}

export async function googleSignIn(
  loginHint?: string
): Promise<{ user: User; accessToken: string }> {
  try {
    isSigningIn = true;
    await persistenceReady;
    const provider = createProvider(loginHint);
    const result = await signInWithPopup(auth, provider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    if (!credential?.accessToken) {
      throw new Error(
        'ไม่สามารถรับสิทธิ์เข้าถึง Google Sheets ได้ กรุณาลองใหม่อีกครั้ง'
      );
    }
    cachedAccessToken = credential.accessToken;
    return { user: result.user, accessToken: cachedAccessToken };
  } finally {
    isSigningIn = false;
  }
}

export function getAccessToken(): string | null {
  return cachedAccessToken;
}

export function clearCachedToken(): void {
  cachedAccessToken = null;
}

export async function ensureValidToken(): Promise<string> {
  if (cachedAccessToken) return cachedAccessToken;
  const hint = auth.currentUser?.email || undefined;
  const res = await googleSignIn(hint);
  return res.accessToken;
}
