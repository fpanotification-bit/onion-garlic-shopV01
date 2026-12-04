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

export interface GoogleSessionUser {
  email?: string | null;
  displayName?: string | null;
}

interface GisTokenResponse {
  access_token?: string;
  error?: string;
  error_description?: string;
}

interface GisError {
  type?: string;
  message?: string;
}

interface GisWindow extends Window {
  google?: {
    accounts?: {
      oauth2?: {
        initTokenClient: (config: {
          client_id: string;
          scope: string;
          hint?: string;
          callback: (resp: GisTokenResponse) => void;
          error_callback?: (err: GisError) => void;
        }) => { requestAccessToken: (overrideConfig?: { prompt?: string }) => void };
      };
    };
  };
}

const GIS_SESSION_FLAG = 'onion_garlic_gis_session';

const app = getApps().length ? getApps()[0] : initializeApp(firebaseConfig);
const auth = getAuth(app);

// Keep login active for the entire open session; automatically ends when browser/program closes.
const persistenceReady = setPersistence(auth, browserSessionPersistence).catch(
  () => {}
);

let isSigningIn = false;
let cachedAccessToken: string | null = null;
let preferGisFallback = false;

try {
  if (typeof sessionStorage !== 'undefined' && sessionStorage.getItem(GIS_SESSION_FLAG) === '1') {
    preferGisFallback = true;
  }
} catch {
  // ignore
}

function createProvider(loginHint?: string): GoogleAuthProvider {
  const provider = new GoogleAuthProvider();
  SCOPES.forEach((scope) => provider.addScope(scope));
  if (loginHint) {
    provider.setCustomParameters({ login_hint: loginHint });
  }
  return provider;
}

function buildUnauthorizedDomainMessage(): string {
  const host =
    typeof window !== 'undefined' ? window.location.hostname : '(ไม่ทราบโดเมน)';
  const projectId = firebaseConfig.projectId || 'gen-lang-client-0992462895';
  return (
    `โดเมน "${host}" ยังไม่ได้รับอนุญาตใน Firebase Authentication (auth/unauthorized-domain)\n\n` +
    `วิธีแก้ไข (ทำครั้งเดียว):\n` +
    `1. เปิด Firebase Console โปรเจกต์ "${projectId}" → Authentication → Settings → Authorized domains\n` +
    `2. กด Add domain แล้วเพิ่ม:\n${host}\n` +
    `3. ถ้าใช้ Google Cloud Console (OAuth Client ID) ให้เพิ่ม https://${host} ใน Authorized JavaScript origins ด้วย แล้วลอง Sign in ใหม่อีกครั้ง`
  );
}

function loadGisScript(): Promise<void> {
  return new Promise((resolve, reject) => {
    const w = window as GisWindow;
    if (w.google?.accounts?.oauth2) {
      resolve();
      return;
    }
    const existing = document.querySelector<HTMLScriptElement>(
      'script[src="https://accounts.google.com/gsi/client"]'
    );
    if (existing) {
      const started = Date.now();
      const timer = setInterval(() => {
        if ((window as GisWindow).google?.accounts?.oauth2) {
          clearInterval(timer);
          resolve();
        } else if (Date.now() - started > 5000) {
          clearInterval(timer);
          reject(new Error('ไม่สามารถโหลด Google Identity Services ได้'));
        }
      }, 100);
      return;
    }
    const script = document.createElement('script');
    script.src = 'https://accounts.google.com/gsi/client';
    script.async = true;
    script.defer = true;
    script.onload = () => resolve();
    script.onerror = () =>
      reject(new Error('ไม่สามารถโหลด Google Identity Services ได้'));
    document.head.appendChild(script);
  });
}

async function gisSignIn(
  loginHint?: string
): Promise<{ user: GoogleSessionUser; accessToken: string }> {
  const clientId = (firebaseConfig as { oAuthClientId?: string }).oAuthClientId;
  if (!clientId) {
    throw new Error(buildUnauthorizedDomainMessage());
  }
  await loadGisScript();
  const oauth2 = (window as GisWindow).google?.accounts?.oauth2;
  if (!oauth2) {
    throw new Error(buildUnauthorizedDomainMessage());
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    const client = oauth2.initTokenClient({
      client_id: clientId,
      scope: SCOPES.join(' '),
      hint: loginHint || undefined,
      callback: (resp: GisTokenResponse) => {
        if (settled) return;
        settled = true;
        if (resp.access_token) {
          cachedAccessToken = resp.access_token;
          try {
            sessionStorage.setItem(GIS_SESSION_FLAG, '1');
          } catch {
            // ignore
          }
          resolve({
            user: {
              email: loginHint || 'Google Account (เชื่อมต่อ Sheets แล้ว)',
              displayName: 'Google Account',
            },
            accessToken: cachedAccessToken,
          });
        } else {
          reject(
            new Error(
              resp.error_description ||
                resp.error ||
                'ไม่ได้รับสิทธิ์เข้าถึง Google Sheets'
            )
          );
        }
      },
      error_callback: (err: GisError) => {
        if (settled) return;
        settled = true;
        if (err?.type === 'popup_failed_to_open') {
          reject(
            new Error(
              'เบราว์เซอร์บล็อกหน้าต่างป๊อปอัปชั่วคราว กรุณากดปุ่ม Sign in with Google อีกครั้ง (ระบบสลับไปใช้โหมดสำรองให้แล้ว)'
            )
          );
          return;
        }
        if (err?.type === 'popup_closed') {
          reject(new Error('ปิดหน้าต่างเข้าสู่ระบบก่อนยืนยันสิทธิ์เสร็จ'));
          return;
        }
        reject(new Error(err?.message || buildUnauthorizedDomainMessage()));
      },
    });
    client.requestAccessToken({ prompt: '' });
  });
}

export function initAuth(
  onSessionActive?: (user: GoogleSessionUser, token: string | null) => void,
  onSessionEnded?: () => void
) {
  return onAuthStateChanged(auth, (user: User | null) => {
    if (user) {
      onSessionActive?.(user, cachedAccessToken);
      return;
    }
    try {
      if (
        typeof sessionStorage !== 'undefined' &&
        sessionStorage.getItem(GIS_SESSION_FLAG) === '1'
      ) {
        onSessionActive?.(
          {
            email: 'Google Account (เชื่อมต่อ Sheets แล้ว)',
            displayName: 'Google Account',
          },
          cachedAccessToken
        );
        return;
      }
    } catch {
      // ignore
    }
    if (!isSigningIn) {
      cachedAccessToken = null;
      onSessionEnded?.();
    }
  });
}

export async function googleSignIn(
  loginHint?: string
): Promise<{ user: GoogleSessionUser; accessToken: string }> {
  try {
    isSigningIn = true;
    if (preferGisFallback) {
      return await gisSignIn(loginHint);
    }

    await persistenceReady;
    const provider = createProvider(loginHint);
    try {
      const result = await signInWithPopup(auth, provider);
      const credential = GoogleAuthProvider.credentialFromResult(result);
      if (!credential?.accessToken) {
        throw new Error(
          'ไม่สามารถรับสิทธิ์เข้าถึง Google Sheets ได้ กรุณาลองใหม่อีกครั้ง'
        );
      }
      cachedAccessToken = credential.accessToken;
      return { user: result.user, accessToken: cachedAccessToken };
    } catch (err: unknown) {
      const e = err as { code?: string; message?: string };
      const isUnauthorizedDomain =
        e?.code === 'auth/unauthorized-domain' ||
        String(e?.message || '').includes('auth/unauthorized-domain');
      if (!isUnauthorizedDomain) throw err;

      // Switch to Google Identity Services OAuth token client fallback
      preferGisFallback = true;
      try {
        return await gisSignIn(loginHint);
      } catch (gisErr: unknown) {
        const ge = gisErr as { message?: string };
        // If popup was blocked after async Firebase failure, tell user to click once more (next click hits GIS synchronously)
        if (String(ge?.message || '').includes('ป๊อปอัป')) {
          throw gisErr;
        }
        throw new Error(buildUnauthorizedDomainMessage());
      }
    }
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
