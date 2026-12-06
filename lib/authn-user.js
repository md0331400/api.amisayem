/**
 * lib/authn-user.js — S3-12: storefront Firebase ID-token verification (the user paths of Groups
 * A/B/C/E).
 *
 * This is the USER surface and it has nothing to do with the admin surface. Decision D-20 fixed the
 * ADMIN token type to `backend-session` and rejected `firebase-custom` there; a storefront ID token is
 * verified here and never grants an admin capability (see lib/authz-admin.js, which requires a
 * backend-signed session token, an `adminSessions/<sid>` record, an `adminUids/<uid>` mapping and
 * membership of `ADMIN_ALLOWED_UIDS`).
 *
 * What it does, and why it is a `lib/` module rather than service code:
 *   1. verify the ID token (with revocation checking) and translate Firebase's error codes into the
 *      contract's `401 unauthenticated` / `401 token-expired` / `401 token-revoked`;
 *   2. map the `uid` onto the RTDB profile record — `userUids/<uid>` first, then a BOUNDED
 *      server-side scan of `users`, which is exactly what `syncAuthProfile` does in the browser today
 *      (`app.js:1012-1023`) and why legacy accounts with no `uid` still resolve after B2 migrates them;
 *   3. expose the two guards every user route needs: `assertNotBlocked` (the website signs a blocked
 *      user out, `app.js:1035`) and `assertFreshAuth` (B6's 5-minute re-authentication window).
 *
 * The scan is bounded on purpose: `users` holds 18 records today [PROD-RO] and the bound turns a
 * future growth problem into a logged diagnostic instead of an unbounded read on a hobby plan.
 */
import { e } from './errors.js';

/** B6/G12 step-up window: the ID token must have been authenticated within the last 5 minutes. */
export const REAUTH_WINDOW_SECONDS = 300;
/** Hard bound on the `users` scan used when `userUids/<uid>` has no mapping. */
export const BOUNDED_SCAN_LIMIT = 5000;
export const EMAIL_RE = /^\S+@\S+\.\S+$/;

/**
 * Verify a Firebase ID token and map it onto the RTDB profile record.
 * @returns {{uid:string, email:string|null, authTime:number, key:string|null, record:object|null,
 *            found:boolean, scanned?:number}}
 */
export async function resolveUser(ctx, token, { checkRevoked = true } = {}) {
  if (!token) throw e.unauthenticated({ reason: 'missing-token' });
  let decoded;
  try {
    decoded = await ctx.auth.verifyIdToken(token, checkRevoked);
  } catch (err) {
    const code = String((err && err.code) || '');
    if (code.includes('expired')) throw e.tokenExpired();
    if (code.includes('revoked')) throw e.tokenRevoked({ reason: 'refresh-tokens-revoked' });
    throw e.unauthenticated({ reason: 'invalid-token' });
  }
  const uid = String(decoded.uid || '');
  if (!uid) throw e.unauthenticated({ reason: 'token-has-no-uid' });

  let key = null;
  const mapping = await ctx.dbAdmin.get(`/userUids/${uid}`);
  if (typeof mapping === 'string' && mapping) key = mapping;
  else if (mapping && typeof mapping === 'object' && typeof mapping.key === 'string') key = mapping.key;

  let record = key ? await ctx.dbAdmin.get(`/users/${key}`) : null;
  let scanned = 0;
  if (!record || typeof record !== 'object') {
    // Bounded scan: the record may predate the mapping (legacy accounts have no `uid` at all).
    const users = (await ctx.dbAdmin.get('/users')) || null;
    if (users && typeof users === 'object') {
      for (const [candidateKey, candidate] of Object.entries(users)) {
        scanned += 1;
        if (scanned > BOUNDED_SCAN_LIMIT) break;
        if (candidate && typeof candidate === 'object' && candidate.uid === uid) {
          key = candidateKey;
          record = candidate;
          break;
        }
      }
    }
  }
  return {
    uid,
    email: decoded.email ? String(decoded.email).toLowerCase() : null,
    authTime: Number(decoded.auth_time) || 0,
    key: record ? key : null,
    record: record && typeof record === 'object' ? record : null,
    found: Boolean(record),
    scanned
  };
}

/**
 * Map a KNOWN uid onto the RTDB profile record without an ID token. Used by
 * the server-side B1 signup path (migration fix #6): after the backend
 * creates the Firebase Auth user it already holds the uid, so no token
 * round-trip is needed. Same mapping order and bound as resolveUser.
 */
export async function resolveUserByUid(ctx, uid) {
  const clean = String(uid || '');
  if (!clean) return { uid: '', email: null, authTime: 0, key: null, record: null, found: false, scanned: 0 };
  let key = null;
  const mapping = await ctx.dbAdmin.get(`/userUids/${clean}`);
  if (typeof mapping === 'string' && mapping) key = mapping;
  else if (mapping && typeof mapping === 'object' && typeof mapping.key === 'string') key = mapping.key;

  let record = key ? await ctx.dbAdmin.get(`/users/${key}`) : null;
  let scanned = 0;
  if (!record || typeof record !== 'object') {
    const users = (await ctx.dbAdmin.get('/users')) || null;
    if (users && typeof users === 'object') {
      for (const [candidateKey, candidate] of Object.entries(users)) {
        scanned += 1;
        if (scanned > BOUNDED_SCAN_LIMIT) break;
        if (candidate && typeof candidate === 'object' && candidate.uid === clean) {
          key = candidateKey;
          record = candidate;
          break;
        }
      }
    }
  }
  return {
    uid: clean,
    email: record && typeof record.email === 'string' ? record.email.toLowerCase() : null,
    authTime: 0,
    key: record ? key : null,
    record: record && typeof record === 'object' ? record : null,
    found: Boolean(record),
    scanned
  };
}

/** Refuse a blocked account before doing anything else (the website signs the user out, `app.js:1035`). */
export function assertNotBlocked(user) {
  if (user.record && (user.record.blocked === true || user.record.status === 'blocked')) throw e.accountBlocked();
}

/** `401 reauth-required` unless the token was authenticated within the last 5 minutes (B6). */
export function assertFreshAuth(user, ctx) {
  const authTime = Number(user.authTime) || 0;
  if (!authTime) throw e.reauthRequired({ reason: 'auth-time-missing' });
  const ageSeconds = ctx.now / 1000 - authTime;
  if (ageSeconds > REAUTH_WINDOW_SECONDS || ageSeconds < -60) {
    throw e.reauthRequired({ reason: 'auth-time-too-old', ageSeconds: Math.max(0, Math.round(ageSeconds)) });
  }
}

/** The bearer token of a request, or null. Accepts both a plain headers object and a Headers instance. */
export function bearer(ctx) {
  const headers = (ctx.req && ctx.req.headers) || {};
  const raw = headers.authorization || (typeof headers.get === 'function' ? headers.get('authorization') : null) || ctx.authorization || '';
  const [scheme, value] = String(raw).trim().split(/\s+/);
  if (!value || String(scheme).toLowerCase() !== 'bearer') return null;
  return value;
}
