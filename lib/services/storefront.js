/**
 * lib/services/storefront.js — Group B: B1-B10 (S3-17).
 *
 * The storefront keeps its existing client behaviour: the browser creates the Firebase Auth account
 * with `createUserWithEmailAndPassword` (`app.js:1316`) and the backend only OWNS the profile record,
 * the uniqueness checks and the analytics. Nothing here replaces Firebase Auth for users.
 *
 * B2 is the migration path for the 18 legacy accounts that still hold a plaintext `password`
 * ([PROD-RO] 18 users / 18 plaintext passwords / 0 `uid`). It returns `tokenType:"firebase-custom"` —
 * the STOREFRONT vocabulary. Decision D-20 governs the ADMIN surface only, and the admin path has no
 * custom-token branch anywhere; the two vocabularies are never merged.
 */
import crypto from 'node:crypto';
import { e } from '../errors.js';
import { pushKey, sha256 } from '../ids.js';
import { comparePlaintext, verifierRecord, passwordPolicyFailure } from '../password.js';
import { normalizePhone, phoneMatches, phoneIndexKey, findUsersByPhone } from './phone.js';
import { normalizeAcquisition, signupSourceKey, dayKey } from '../attribution.js';
import { projectUserProfile } from '../shapes.js';
import { AUDIT_ACTIONS, writeAudit } from '../audit.js';

// The storefront authentication primitives live in lib/authn-user.js (S3-12) so that Groups A, B, C
// and E all share ONE ID-token verification path. They are re-exported here because this module's
// callers (lib/router.js, lib/services/social.js) import them from the storefront surface.
export { resolveUser, resolveUserByUid, assertNotBlocked, assertFreshAuth, bearer, REAUTH_WINDOW_SECONDS, BOUNDED_SCAN_LIMIT } from '../authn-user.js';
import { resolveUser, resolveUserByUid, assertNotBlocked, assertFreshAuth, bearer, REAUTH_WINDOW_SECONDS, EMAIL_RE } from '../authn-user.js';

/** B6/G12 step-up window re-exported for callers that imported it from here. */
function audit(ctx, action, extra = {}) {
  return writeAudit(ctx.dbAdmin, {
    ts: ctx.now,
    action,
    actor: extra.uid ? { type: 'user', uid: extra.uid } : { type: 'anonymous' },
    target: extra.target === undefined ? null : extra.target,
    result: extra.result || 'ok',
    code: extra.code || null,
    requestId: ctx.requestId,
    ip: ctx.ip,
    userAgent: ctx.userAgent,
    meta: extra.meta || null
  });
}

/** The exact `users/<key>` field set the website writes today (`app.js:1328-1329`). */
function buildUserRecord({ name, email, number, uid, gender, createdAt, acquisition, signupSource, signupCampaign }) {
  const record = {
    name: String(name || ''),
    email: String(email || ''),
    number: number === undefined || number === null ? '' : String(number),
    uid: String(uid || ''),
    authProvider: 'password',
    gender: gender === undefined || gender === null ? '' : String(gender),
    status: 'active',
    blocked: false,
    createdAt: Number(createdAt)
  };
  if (acquisition) record.acquisition = acquisition;
  if (signupSource) record.signupSource = String(signupSource);
  if (signupCampaign) record.signupCampaign = String(signupCampaign);
  return record;
}

// ------------------------------------------------------------------ B1

/**
 * B1 `POST /v1/auth/signup` — server-side account creation (migration fix #6).
 *
 * PRIMARY path (no client SDK needed): the client sends `email` + `password`
 * and the backend creates the Firebase Auth user with the Admin SDK, then
 * creates the profile and returns a `firebase-custom` token the client
 * exchanges for an ID token with a plain `fetch` to the Identity Toolkit
 * REST API (`signInWithCustomToken`) — no Firebase Auth client SDK required.
 *
 * LEGACY path (back-compat during the frontend migration): when the client
 * presents a bearer ID token and no `password`, the account is taken from
 * the token exactly as before. When neither a password nor a token is
 * present the request is refused.
 * Idempotency is REQUIRED: a replay returns the original key and performs no second write and no
 * second analytics increment.
 */
export async function signup(ctx, body, options = {}) {
  const email = String(body.email || '').trim().toLowerCase();
  if (!EMAIL_RE.test(email)) throw e.validation([{ field: 'email', rule: 'pattern:email' }]);

  const displayName = body.displayName !== undefined ? body.displayName : body.name;
  if (displayName === undefined || displayName === null || String(displayName).trim().length === 0) {
    throw e.validation([{ field: 'displayName', rule: 'required' }]);
  }
  const name = String(displayName).trim();
  if (name.length > 100) throw e.validation([{ field: 'displayName', rule: 'maxLength:100' }]);

  const gender = body.gender === undefined || body.gender === null ? '' : String(body.gender);
  if (!['male', 'female', 'other', ''].includes(gender)) throw e.validation([{ field: 'gender', rule: 'enum:male|female|other|""' }]);

  const phoneRaw = body.phone !== undefined && body.phone !== null && body.phone !== '' ? body.phone : body.number;
  let number = '';
  if (phoneRaw !== undefined && phoneRaw !== null && String(phoneRaw).trim() !== '') {
    const normalized = normalizePhone(String(phoneRaw));
    if (normalized.reason === 'control-character' || normalized.reason === 'too-long') {
      throw e.validation([{ field: 'phone', rule: `invalid:${normalized.reason}` }]);
    }
    // A non-normalizable phone is still stored as submitted (today's behaviour); matching then falls
    // back to the cleaned-string rule of §6.
    number = String(phoneRaw).trim().slice(0, 30);
  }

  const acquisition = normalizeAcquisition(body.acquisition);
  if (body.acquisition && !acquisition) throw e.validation([{ field: 'acquisition', rule: 'shape:firstTouch|latestTouch|signup|userSelectedSource' }]);

  const bodyHash = sha256(JSON.stringify({ email, name, number }));

  // A completed idempotent signup may be replayed, but a replay must never
  // mint or re-disclose a custom token. The client can sign in normally with
  // the password it just set if the original response was lost.
  async function existingAccountResult(uid) {
    if (options.idempotencyKey && ctx.store && typeof ctx.store.find === 'function') {
      const found = await ctx.store.find({
        key: options.idempotencyKey,
        endpoint: 'B1',
        identity: `uid:${uid}`
      });
      const record = found && found.record;
      if (record) {
        if (record.status === 'pending') {
          const err = e.conflict('state-conflict', { reason: 'in-progress' });
          err.retryAfter = 2;
          throw err;
        }
        if (record.bodyHash && record.bodyHash !== bodyHash) {
          throw e.conflict('idempotency-conflict', { reason: 'body-mismatch' });
        }
        if (record.body) {
          const { customToken: _customToken, tokenType: _tokenType, expiresIn: _expiresIn, authCreated: _authCreated, ...safeBody } = record.body;
          return { status: record.status || 201, body: safeBody, headers: { 'Idempotency-Replayed': 'true' } };
        }
      }
    }
    // C-1: an existing Firebase Auth account is never proof that the caller
    // knows its password. Refuse instead of minting a custom token for it.
    throw e.conflict('duplicate-email', { reason: 'email-already-registered' });
  }

  const token = options.token || bearer(ctx);
  const suppliedPassword = body.password === undefined || body.password === null ? null : String(body.password);
  let user;
  let customToken = null;
  let authCreated = false;

  if (suppliedPassword !== null) {
    // ---- server-side creation (Admin SDK) ----
    const failure = passwordPolicyFailure(suppliedPassword);
    if (failure) throw e.validation([{ field: 'password', rule: failure }]);
    const displayNameForAuth = body.displayName !== undefined ? body.displayName : body.name;
    let authUser = null;
    try {
      authUser = await ctx.auth.getUserByEmail(email);
    } catch (err) {
      if (!String((err && err.code) || '').includes('user-not-found')) {
        throw e.backendUnavailable({ reason: 'auth-lookup-unavailable' });
      }
      authUser = null;
    }
    if (authUser && authUser.uid) {
      return existingAccountResult(String(authUser.uid));
    }
    let created;
    try {
      created = await ctx.auth.createUser({ email, password: suppliedPassword, displayName: displayNameForAuth ? String(displayNameForAuth).trim() : undefined });
    } catch (err) {
      if (err && String(err.code || '').includes('email-already-exists')) {
        // Lost race with a concurrent signup. Only an exact idempotent replay
        // may return the stored profile; otherwise this is a duplicate email.
        const retry = await ctx.auth.getUserByEmail(email).catch(() => null);
        if (retry && retry.uid) return existingAccountResult(String(retry.uid));
        throw e.conflict('duplicate-email', { reason: 'email-already-registered' });
      }
      if (err && String(err.code || '').includes('invalid-password')) {
        throw e.validation([{ field: 'password', rule: 'invalid' }]);
      }
      throw err;
    }
    const uid = String(created.uid);
    authCreated = true;
    // Mint the custom token BEFORE any profile write. If minting fails, roll
    // back the just-created Auth account so a retry is a clean signup rather
    // than a duplicate-email dead end with no profile.
    try {
      customToken = await ctx.auth.createCustomToken(uid);
    } catch {
      customToken = null;
    }
    if (!customToken) {
      await ctx.auth.deleteUser(uid).catch(() => null);
      throw e.backendUnavailable({ reason: 'custom-token-unavailable' });
    }
    user = await resolveUserByUid(ctx, uid);
    user.email = email;
  } else if (token) {
    // ---- legacy path: ID token of the account the client just created ----
    user = await resolveUser(ctx, token);
  } else {
    throw e.validation([{ field: 'password', rule: 'required' }]);
  }
  assertNotBlocked(user);

  if (user.email && email !== user.email) {
    // The record's email must equal the token's email: a caller cannot register somebody else's address.
    throw e.validation([{ field: 'email', rule: 'must-match-verified-token' }]);
  }
  // Uniqueness (replaces the client-side full `/users` scan at `app.js:1305-1313`).
  const users = (await ctx.dbAdmin.get('/users')) || null;
  if (users && typeof users === 'object') {
    for (const [key, record] of Object.entries(users)) {
      if (!record || typeof record !== 'object') continue;
      if (String(record.email || '').toLowerCase() === email && record.uid !== user.uid) {
        throw e.conflict('duplicate-email', { reason: 'email-already-registered' });
      }
    }
  }
  if (number) {
    const byPhone = await findUsersByPhone(ctx, number);
    if (byPhone.ambiguous) {
      await audit(ctx, AUDIT_ACTIONS.USER_SIGNUP, { uid: user.uid, result: 'denied', code: 'phone-ambiguous', meta: { reason: 'multiple-records-match', matches: byPhone.matches.map((m) => m.key) } });
      throw e.conflict('phone-ambiguous', { reason: 'multiple-records-match' });
    }
    if (byPhone.matches.length) throw e.conflict('duplicate-phone', { reason: 'phone-already-registered' });
  }

  // Idempotency: claim BEFORE any write so a concurrent duplicate cannot both write.
  const identity = `uid:${user.uid}`;
  const claim = options.idempotencyKey
    ? await ctx.store.claim({ key: options.idempotencyKey, endpoint: 'B1', identity, bodyHash })
    : null;
  if (claim && claim.replay) {
    const stored = claim.record || {};
    if (!stored.body) throw e.conflict('idempotency-conflict', { reason: 'stored-response-incomplete' });
    const { customToken: _customToken, tokenType: _tokenType, expiresIn: _expiresIn, authCreated: _authCreated, ...safeBody } = stored.body;
    return { status: stored.status || 201, body: safeBody, headers: { 'Idempotency-Replayed': 'true' } };
  }

  // An existing record for this uid is an update, not a duplicate signup.
  const key = user.found && user.key ? user.key : pushKey(ctx.now);
  const record = buildUserRecord({
    name,
    email,
    number,
    uid: user.uid,
    gender,
    createdAt: user.record && Number(user.record.createdAt) ? Number(user.record.createdAt) : ctx.now,
    acquisition,
    signupSource: body.signupSource || body.sourceAnswer || (acquisition && acquisition.signup && acquisition.signup.source) || null,
    signupCampaign: body.signupCampaign || (acquisition && acquisition.signup && acquisition.signup.campaign) || null
  });
  const migrated = Boolean(user.found && user.key);

  // The record is written whole (it is a new or fully-owned profile), then the mapping and the
  // `updatedAt` leaf are written as leaf updates — never a nested root update (it would REPLACE the
  // subtree, verified behaviour of this database).
  await ctx.dbAdmin.set(`/users/${key}`, record);
  await ctx.dbAdmin.update({
    [`/userUids/${user.uid}`]: key,
    [`/users/${key}/updatedAt`]: ctx.now
  });
  if (number) {
    const normalized = normalizePhone(number);
    if (normalized.valid) {
      await ctx.dbAdmin.set(`/userPhones/${phoneIndexKey(normalized.normalized, ctx.config)}`, {
        key,
        uid: user.uid,
        normalized: normalized.normalized,
        createdAt: ctx.now
      });
    }
  }
  const sKey = signupSourceKey({ sourceAnswer: body.sourceAnswer, signupSource: body.signupSource, acquisition });
  await ctx.dbAdmin.incrementAll({ [`/analytics/daily/${dayKey(ctx.now)}/sources/${sKey}/signups`]: 1 });

  const responseBody = {
    key,
    profile: projectUserProfile(key, record),
    migration: { performed: false, alreadyMigrated: migrated },
    ...(customToken ? { tokenType: 'firebase-custom', customToken, expiresIn: 3600, authCreated } : {})
  };
  await audit(ctx, AUDIT_ACTIONS.USER_SIGNUP, { uid: user.uid, target: { path: `/users/${key}` }, meta: { migrated, source: sKey } });
  if (claim && !claim.replay) {
    const { customToken: _customToken, tokenType: _tokenType, expiresIn: _expiresIn, authCreated: _authCreated, ...storedBody } = responseBody;
    await ctx.store.commit({ key: options.idempotencyKey, endpoint: 'B1', identity, bodyHash, status: 201, body: storedBody });
  }
  return { status: 201, body: responseBody };
}

// ------------------------------------------------------------------ B2

/**
 * B2 `POST /v1/auth/legacy/login` — the ONLY supported path for the legacy plaintext accounts,
 * including phone login. The stored password is never returned and the response never reveals which
 * factor failed.
 */
export async function legacyLogin(ctx, body) {
  const identifier = String(body.identifier || '').trim();
  const password = String(body.password ?? '');
  if (!identifier) throw e.validation([{ field: 'identifier', rule: 'required' }]);

  const isEmail = identifier.includes('@');
  let candidates = [];
  if (isEmail) {
    const needle = identifier.toLowerCase();
    const users = (await ctx.dbAdmin.get('/users')) || null;
    for (const [key, record] of Object.entries(users && typeof users === 'object' ? users : {})) {
      if (record && typeof record === 'object' && String(record.email || '').toLowerCase() === needle) candidates.push({ key, record });
    }
  } else {
    const found = await findUsersByPhone(ctx, identifier);
    if (found.ambiguous) {
      await audit(ctx, AUDIT_ACTIONS.USER_MIGRATION, { result: 'denied', code: 'phone-ambiguous', meta: { reason: 'multiple-records-match', matches: found.matches.map((m) => m.key) } });
      throw e.conflict('phone-ambiguous', { reason: 'multiple-records-match' });
    }
    candidates = found.matches;
  }
  if (!candidates.length) {
    await audit(ctx, AUDIT_ACTIONS.USER_MIGRATION, { result: 'denied', code: 'invalid-credentials', meta: { reason: 'unknown-identifier', kind: isEmail ? 'email' : 'phone' } });
    throw e.invalidCredentials();
  }

  const { key, record } = candidates[0];
  // A blocked account is refused BEFORE any password comparison result is revealed.
  if (record.blocked === true || record.status === 'blocked') throw e.accountBlocked();

  const stored = typeof record.password === 'string' ? record.password : null;
  if (!stored || !comparePlaintext(stored, password)) {
    await audit(ctx, AUDIT_ACTIONS.USER_MIGRATION, { uid: record.uid || null, result: 'denied', code: 'invalid-credentials', target: { path: `/users/${key}` } });
    throw e.invalidCredentials();
  }

  // Migration: create/find the Auth user, mint a custom token, write the backend-owned verifier.
  const email = String(record.email || '').trim().toLowerCase();
  const randomPassword = crypto.randomBytes(24).toString('base64url');
  let uid = typeof record.uid === 'string' && record.uid ? record.uid : null;
  let authCreated = false;
  let customToken = null;

  if (!uid) {
    if (!email || !EMAIL_RE.test(email)) {
      // Firebase Auth cannot represent a phone-only legacy account, and the
      // legacy-session token that used to be minted here was accepted by NO
      // endpoint (it was a dead end — migration fix #5, token minting
      // removed). The honest answer is that this account cannot self-migrate.
      // Manual remediation (owner/admin): ask the user for an email address,
      // create the Firebase Auth user for it (G3f, or Firebase Console),
      // then set `users/<key>.uid` + `userUids/<uid>` to link the profile,
      // and the user signs in with email from then on.
      await audit(ctx, AUDIT_ACTIONS.USER_MIGRATION, { result: 'denied', code: 'backend-unavailable', target: { path: `/users/${key}` }, meta: { reason: 'no-email-phone-only-account', remediation: 'admin-creates-auth-user-and-links-profile' } });
      throw e.backendUnavailable({ reason: 'account-not-representable-in-firebase-auth' });
    }
    let authUser = null;
    try {
      authUser = await ctx.auth.getUserByEmail(email);
    } catch {
      authUser = null;
    }
    if (authUser && authUser.uid) {
      uid = String(authUser.uid);
    } else {
      const created = await ctx.auth.createUser({ email, password: randomPassword, displayName: record.name || undefined });
      uid = String(created.uid);
      authCreated = true;
    }
  }

  try {
    customToken = await ctx.auth.createCustomToken(uid);
  } catch {
    customToken = null;
  }
  if (!customToken) {
    // Without a custom token the client cannot continue its existing session path; say so instead of
    // returning a token field that is null and pretending the login worked.
    await audit(ctx, AUDIT_ACTIONS.USER_MIGRATION, { uid, result: 'error', code: 'backend-unavailable', target: { path: `/users/${key}` } });
    throw e.backendUnavailable({ reason: 'custom-token-unavailable' });
  }

  const updates = {
    [`/users/${key}/uid`]: uid,
    [`/users/${key}/authProvider`]: 'password',
    [`/users/${key}/updatedAt`]: ctx.now,
    [`/userUids/${uid}`]: key
  };
  await ctx.dbAdmin.update(updates);
  await ctx.dbAdmin.set(`/credentials/${uid}`, { ...verifierRecord(password), email, username: null, status: 'active' });

  // Migration fix #4: the legacy plaintext password is cleared on a successful migration — only
  // AFTER the uid mapping and the scrypt verifier are written (and only after the Auth user and
  // custom token exist), so a failed migration leaves the account recoverable and the clear never
  // runs before the migration itself has succeeded. The clear is retried ONCE; if it still fails
  // the login still succeeds (the account is migrated and usable) instead of turning a completed
  // migration into a 5xx — but the response MUST say so (`plaintextPasswordRetained: true`) and a
  // dedicated audit entry is written, so the manual plaintext-purge step catches this record.
  // The plaintext value is never returned or logged anywhere in this flow.
  let passwordFieldCleared = false;
  for (let attempt = 0; attempt < 2 && !passwordFieldCleared; attempt += 1) {
    try {
      await ctx.dbAdmin.update({ [`/users/${key}/password`]: null });
      passwordFieldCleared = true;
    } catch {
      passwordFieldCleared = false;
    }
  }
  const plaintextPasswordRetained = !passwordFieldCleared;
  if (plaintextPasswordRetained) {
    await audit(ctx, AUDIT_ACTIONS.USER_MIGRATION, {
      uid, result: 'error', code: 'legacy-password-clear-failed', target: { path: `/users/${key}` },
      meta: { passwordFieldCleared: false, plaintextPasswordRetained: true, remediation: 'manual-plaintext-purge-required' }
    });
  }

  const migratedRecord = { ...record, uid, authProvider: 'password' };
  if (passwordFieldCleared) delete migratedRecord.password;
  const responseBody = {
    tokenType: 'firebase-custom',
    customToken,
    sessionToken: null,
    expiresIn: 3600,
    profile: projectUserProfile(key, migratedRecord),
    migration: { performed: true, authUid: uid, authCreated, passwordFieldCleared, plaintextPasswordRetained }
  };
  await audit(ctx, AUDIT_ACTIONS.USER_MIGRATION, { uid, target: { path: `/users/${key}` }, meta: { authCreated, passwordFieldCleared, plaintextPasswordRetained, mode: 'firebase-custom' } });
  return { status: 200, body: responseBody };
}

// ------------------------------------------------------------------ B3 / B4

/** B3 `POST /v1/auth/session` — session hydration without the client reading `/users`. */
export async function session(ctx) {
  const user = await resolveUser(ctx, bearer(ctx));
  if (!user.found) throw e.notFound('user-not-found', { reason: 'no-profile-record' });
  assertNotBlocked(user);
  return {
    status: 200,
    body: {
      profile: projectUserProfile(user.key, user.record),
      blocked: false,
      legacy: !user.record.uid || Boolean(user.record.password)
    }
  };
}

/** B4 `GET /v1/me` */
export async function me(ctx) {
  const user = await resolveUser(ctx, bearer(ctx));
  if (!user.found) throw e.notFound('user-not-found', { reason: 'no-profile-record' });
  assertNotBlocked(user);
  return { status: 200, body: { profile: projectUserProfile(user.key, user.record) } };
}

// ------------------------------------------------------------------ B5

/**
 * B5 `PATCH /v1/me` — only `name`, `gender`, `phone` may be written. Everything else is rejected by
 * the closed schema at the router (`422 unexpected-field`), and re-checked here so a user can never
 * elevate, unblock or rewrite their own identity/attribution record.
 */
export async function patchMe(ctx, body, options = {}) {
  const user = await resolveUser(ctx, options.token || bearer(ctx));
  if (!user.found) throw e.notFound('user-not-found');
  assertNotBlocked(user);

  const FORBIDDEN = ['uid', 'email', 'blocked', 'status', 'password', 'authProvider', 'key', 'createdAt', 'acquisition', 'signupSource', 'signupCampaign'];
  const attempted = FORBIDDEN.filter((field) => field in body);
  if (attempted.length) throw e.validation(attempted.map((field) => ({ field, rule: 'not-writable-by-owner' })));

  const updates = {};
  if (body.name !== undefined) {
    const name = String(body.name ?? '').trim();
    if (!name || name.length > 100) throw e.validation([{ field: 'name', rule: 'length:1..100' }]);
    updates[`/users/${user.key}/name`] = name;
  }
  if (body.gender !== undefined) {
    const gender = String(body.gender ?? '');
    if (!['male', 'female', 'other', ''].includes(gender)) throw e.validation([{ field: 'gender', rule: 'enum:male|female|other|""' }]);
    updates[`/users/${user.key}/gender`] = gender;
  }
  if (body.phone !== undefined || body.number !== undefined) {
    const phoneRaw = body.phone !== undefined ? body.phone : body.number;
    const value = phoneRaw === null ? '' : String(phoneRaw ?? '').trim();
    if (value.length > 30) throw e.validation([{ field: 'phone', rule: 'maxLength:30' }]);
    if (value) {
      const normalized = normalizePhone(value);
      if (normalized.reason === 'control-character' || normalized.reason === 'too-long') {
        throw e.validation([{ field: 'phone', rule: `invalid:${normalized.reason}` }]);
      }
      const byPhone = await findUsersByPhone(ctx, value);
      const others = byPhone.matches.filter((m) => m.key !== user.key);
      if (others.length > 1) throw e.conflict('phone-ambiguous', { reason: 'multiple-records-match' });
      if (others.length === 1) throw e.conflict('duplicate-phone', { reason: 'phone-already-registered' });
      updates[`/users/${user.key}/number`] = value;
      if (normalized.valid) {
        await ctx.dbAdmin.set(`/userPhones/${phoneIndexKey(normalized.normalized, ctx.config)}`, { key: user.key, uid: user.uid, normalized: normalized.normalized, createdAt: ctx.now });
      }
    } else {
      updates[`/users/${user.key}/number`] = '';
    }
  }
  if (!Object.keys(updates).length) throw e.validation([{ field: 'body', rule: 'no-writable-field-present' }]);

  updates[`/users/${user.key}/updatedAt`] = ctx.now;
  await ctx.dbAdmin.update(updates);
  const updated = await ctx.dbAdmin.get(`/users/${user.key}`);
  return { status: 200, body: { profile: projectUserProfile(user.key, updated) } };
}

// ------------------------------------------------------------------ B6

/**
 * B6 `POST /v1/me/password` — requires `auth_time` within the last 5 minutes, else `401
 * reauth-required`. Updates Firebase Auth AND `credentials/<uid>` when a verifier exists, so B2 keeps
 * working for a migrated account.
 */
export async function changePassword(ctx, body, options = {}) {
  const user = await resolveUser(ctx, options.token || bearer(ctx));
  if (!user.found) throw e.notFound('user-not-found');
  assertNotBlocked(user);
  assertFreshAuth(user, ctx);

  const failure = passwordPolicyFailure(String(body.newPassword ?? ''));
  if (failure) throw e.validation([{ field: 'newPassword', rule: failure }]);
  await ctx.auth.updateUser(user.uid, { password: String(body.newPassword) });

  const existing = await ctx.dbAdmin.get(`/credentials/${user.uid}`);
  if (existing && typeof existing === 'object') {
    await ctx.dbAdmin.set(`/credentials/${user.uid}`, { ...existing, ...verifierRecord(String(body.newPassword)), status: 'active' });
  }
  await audit(ctx, AUDIT_ACTIONS.USER_PASSWORD_CHANGE, { uid: user.uid, target: { path: `/credentials/${user.uid}` } });
  return { status: 200, body: { updated: true, uid: user.uid } };
}

// ------------------------------------------------------------------ B7

/** B7 `POST /v1/auth/logout` */
export async function logout(ctx, body, options = {}) {
  const user = await resolveUser(ctx, options.token || bearer(ctx));
  const revokeAll = body.revokeAllDevices === true;
  if (revokeAll) await ctx.auth.revokeRefreshTokens(user.uid);
  await audit(ctx, AUDIT_ACTIONS.USER_LOGOUT, { uid: user.uid, meta: { revokeAllDevices: revokeAll } });
  return { status: 200, body: { revokedAllDevices: revokeAll } };
}

// ------------------------------------------------------------------ B8

/**
 * B8 `POST /v1/auth/password-reset` — ALWAYS `202` for a syntactically valid email, whether or not
 * the account exists: no enumeration. The reset email is now sent SERVER-SIDE
 * (migration fix #6) when `FIREBASE_WEB_API_KEY` is configured, via the
 * Identity Toolkit REST API — the Admin SDK itself has no send-email method,
 * so `generatePasswordResetLink` alone could only mint a link, never deliver
 * it. When the key is NOT configured the backend generates nothing and the
 * client SDK still sends the email (`emailDeliveredBy: 'firebase-client'`);
 * that is the one remaining client-side step, and the reason is exactly
 * this: no Admin SDK send-email API exists. The reset link is never
 * returned to any caller.
 */
export async function passwordReset(ctx, body) {
  const email = String(body.email || '').trim().toLowerCase();
  if (!EMAIL_RE.test(email)) throw e.validation([{ field: 'email', rule: 'pattern:email' }]);
  let deliveredBy = 'firebase-client';
  // No enumeration: an unknown email takes the same path and the same time
  // profile as far as the response is concerned — existence is only probed
  // to decide whether there is anything to send. `deliveredBy` is therefore
  // a function of CONFIGURATION ONLY (key set → server, unset → client),
  // never of whether the account exists: returning 'firebase-server' for a
  // known address and 'firebase-client' for an unknown one would leak
  // existence through the response.
  let exists = false;
  try {
    const found = await ctx.auth.getUserByEmail(email);
    exists = Boolean(found && found.uid);
  } catch {
    exists = false;
  }
  if (ctx.config.firebase.webApiKey) deliveredBy = 'firebase-server';
  if (exists && deliveredBy === 'firebase-server') {
    try {
      await ctx.auth.sendPasswordResetEmail(email);
    } catch (err) {
      // Sending failed server-side. There is no safe client fallback here:
      // changing the response for an existing account would leak existence,
      // so the failure is audit-logged and the accepted response stands.
      await audit(ctx, AUDIT_ACTIONS.USER_PASSWORD_RESET, { result: 'error', code: 'backend-unavailable', meta: { reason: 'reset-email-send-failed', emailDeliveredBy: deliveredBy } });
    }
  }
  await audit(ctx, AUDIT_ACTIONS.USER_PASSWORD_RESET, { result: 'ok', meta: { reason: 'accepted-no-enumeration', emailDeliveredBy: deliveredBy } });
  return { status: 202, body: { accepted: true, emailDeliveredBy: deliveredBy } };
}

// ------------------------------------------------------------------ B9

/** B9 `POST /v1/me/phone` — the supported way to make an account phone-login capable. */
export async function setPhone(ctx, body, options = {}) {
  const user = await resolveUser(ctx, options.token || bearer(ctx));
  if (!user.found) throw e.notFound('user-not-found');
  assertNotBlocked(user);
  const value = String(body.phone !== undefined ? body.phone : body.number ?? '').trim();
  if (!value) throw e.validation([{ field: 'phone', rule: 'required' }]);
  if (value.length > 30) throw e.validation([{ field: 'phone', rule: 'maxLength:30' }]);
  const normalized = normalizePhone(value);
  if (normalized.reason === 'control-character' || normalized.reason === 'too-long') {
    throw e.validation([{ field: 'phone', rule: `invalid:${normalized.reason}` }]);
  }
  const byPhone = await findUsersByPhone(ctx, value);
  const others = byPhone.matches.filter((m) => m.key !== user.key);
  if (others.length > 1) throw e.conflict('phone-ambiguous', { reason: 'multiple-records-match' });
  if (others.length === 1) throw e.conflict('duplicate-phone', { reason: 'phone-already-registered' });

  await ctx.dbAdmin.update({ [`/users/${user.key}/number`]: value, [`/users/${user.key}/updatedAt`]: ctx.now });
  if (normalized.valid) {
    await ctx.dbAdmin.set(`/userPhones/${phoneIndexKey(normalized.normalized, ctx.config)}`, { key: user.key, uid: user.uid, normalized: normalized.normalized, createdAt: ctx.now });
  }
  const updated = await ctx.dbAdmin.get(`/users/${user.key}`);
  return { status: 200, body: { profile: projectUserProfile(user.key, updated), normalized: normalized.normalized, indexWritten: normalized.valid } };
}

// ------------------------------------------------------------------ B10

/**
 * B10 `DELETE /v1/me` — permanent `501 not-supported` in v1 (decision D-11). The storefront has no
 * user-facing "delete my account" UI; `deleteUser` is only used to roll back a failed signup
 * (`app.js:1333`). Exposing deletion is an owner decision with data-retention implications, so it is
 * recorded explicitly rather than silently missing.
 */
export async function deleteMe() {
  throw e.notSupported({ reason: 'account-deletion-is-owner-decision-D-11', decision: 'D-11' });
}

export { phoneMatches };
