/**
 * lib/firebase-auth.js — the ONLY place the Firebase Admin **Auth** API is touched.
 *
 * It exists so that (a) no credential handling is duplicated, (b) tests can inject a double, and
 * (c) decision D-8 is enforced structurally: `setCustomUserClaims` throws unconditionally, because
 * custom claims are sticky, hard to revoke and cannot express the `adminUids` → `adminKey` mapping.
 * Authorization is re-derived from the database and env on every request instead.
 */
import { DbError } from './db.js';

let authRef = null;
let initError = null;

async function auth(config) {
  if (authRef) return authRef;
  if (initError) throw initError;
  try {
    const [{ getApps, initializeApp, cert }, { getAuth }] = await Promise.all([
      import('firebase-admin/app'),
      import('firebase-admin/auth')
    ]);
    const app = getApps().length
      ? getApps()[0]
      : initializeApp({
          credential: cert({
            projectId: config.firebase.projectId,
            clientEmail: config.firebase.clientEmail,
            privateKey: config.firebase.privateKey
          }),
          databaseURL: config.firebase.databaseUrl
        });
    authRef = getAuth(app);
    return authRef;
  } catch (err) {
    initError = new DbError('Firebase Admin Auth could not be initialised', { status: 503, code: 'backend-unavailable' });
    initError.cause = err && err.name;
    throw initError;
  }
}

export function createAuthAdapter(config, { fetchImpl = null } = {}) {
  const fetchFn = fetchImpl || globalThis.fetch;
  return {
    name: 'firebase-admin-auth',
    async verifyIdToken(token, checkRevoked = true) {
      return (await auth(config)).verifyIdToken(String(token), checkRevoked);
    },
    async getUser(uid) {
      return (await auth(config)).getUser(String(uid));
    },
    async getUserByEmail(email) {
      return (await auth(config)).getUserByEmail(String(email));
    },
    async createUser(properties) {
      return (await auth(config)).createUser(properties);
    },
    async updateUser(uid, properties) {
      return (await auth(config)).updateUser(String(uid), properties);
    },
    async deleteUser(uid) {
      return (await auth(config)).deleteUser(String(uid));
    },
    async revokeRefreshTokens(uid) {
      return (await auth(config)).revokeRefreshTokens(String(uid));
    },
    async generatePasswordResetLink(email) {
      return (await auth(config)).generatePasswordResetLink(String(email));
    },
    /**
     * Send a password-reset email SERVER-SIDE (migration fix #6, B8/G3e).
     *
     * The Admin SDK has NO send-email method: `generatePasswordResetLink`
     * only mints the link. The only server-side way to actually deliver the
     * email without the client SDK is the Identity Toolkit REST API
     * (`accounts:sendOobCode`, requestType `PASSWORD_RESET`), which needs the
     * Firebase WEB API key (`FIREBASE_WEB_API_KEY`, optional env var — a
     * public client identifier, not a service-account secret). Throws a
     * DbError with code `backend-unavailable` when the key is not configured
     * or the Identity Toolkit call fails, so callers fall back to the
     * documented client-SDK path instead of pretending the email was sent.
     * The reset link itself is never returned to any caller.
     */
    async sendPasswordResetEmail(email) {
      const apiKey = config && config.firebase && config.firebase.webApiKey;
      if (!apiKey) {
        throw new DbError('Password-reset email cannot be sent server-side: FIREBASE_WEB_API_KEY is not configured', { status: 503, code: 'backend-unavailable' });
      }
      if (typeof fetchFn !== 'function') {
        throw new DbError('Password-reset email cannot be sent server-side: no fetch implementation', { status: 503, code: 'backend-unavailable' });
      }
      let res;
      try {
        res = await fetchFn(`https://identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key=${encodeURIComponent(apiKey)}`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ requestType: 'PASSWORD_RESET', email: String(email) })
        });
      } catch {
        throw new DbError('Identity Toolkit did not answer the password-reset request', { status: 502, code: 'upstream-firebase-error' });
      }
      if (!res || !res.ok) {
        throw new DbError('Identity Toolkit refused the password-reset request', { status: 502, code: 'upstream-firebase-error' });
      }
      return { email: String(email), sent: true };
    },
    /**
     * STOREFRONT ONLY (Group B / decision D-2): migrating a legacy account into Firebase Auth mints a
     * custom token so the existing client session path keeps working.
     *
     * This has NOTHING to do with the admin surface. Decision D-20 resolved the ADMIN token type to
     * `backend-session` and rejected `firebase-custom` there; the admin path never calls this method
     * (see lib/services/admin-auth.js, which has no custom-token branch at all). The two `tokenType`
     * vocabularies are separate and must never be merged.
     */
    async createCustomToken(uid, claims) {
      if (claims && Object.keys(claims).length) {
        // D-8: custom claims are refused. A custom TOKEN is not a custom claim, but this guard keeps
        // nobody from smuggling claims in through the storefront path.
        throw new DbError('Custom claims are refused by decision D-8', { status: 501, code: 'not-supported' });
      }
      return (await auth(config)).createCustomToken(String(uid));
    },
    /**
     * Decision D-8: custom claims are REFUSED in v1. This method exists so that any future attempt to
     * use claims fails loudly in review and in tests instead of being silently introduced.
     */
    async setCustomUserClaims() {
      throw new DbError('Custom claims are refused by decision D-8; authorization is checked per request', {
        status: 501,
        code: 'not-supported'
      });
    }
  };
}

export function __resetAuth() {
  authRef = null;
  initError = null;
}
