/**
 * lib/services/admin-auth.js — F1, F2, F3, F4 (S3-14).
 *
 * Password **and** TOTP, always. F1 issues a single-use challenge and NEVER a session; F2 exchanges
 * that challenge plus a TOTP code (or a single-use recovery code) for exactly one token type:
 * `backend-session` (decision D-20 — the `firebase-custom` alternative is rejected and appears
 * nowhere in this file, not as a branch, not as a fallback, not as a negotiation).
 *
 * Credential resolution order (API-CONTRACT.md §8.1):
 *   1. `credentials/admin/<adminKey>` — the primary backend-owned scrypt record.
 *   2. env `ADMIN_EMAIL`/`ADMIN_USERNAME`/`ADMIN_PASSWORD_VERIFIER` — break-glass bootstrap only.
 *   3. legacy `admins/<adminKey>.password` — ONLY while `ADMIN_LEGACY_RTDB_FALLBACK=true` (D-6,
 *      default false). The backend never adopts the browser's plaintext comparison silently; when
 *      this path is used the response and the audit record both say so.
 */
import { e } from '../errors.js';
import { sha256, windowBucket } from '../ids.js';
import { verifyPassword, comparePlaintext, verifierFromRecord } from '../password.js';
import { issueChallenge, verifyChallenge, CHALLENGE_MAX_TOTP_ATTEMPTS } from '../challenge.js';
import { issueSessionToken, sessionRecord, ADMIN_TOKEN_TYPE, SESSION_TTL_SECONDS } from '../admin-token.js';
import { decryptSecret, verifyTotp, matchRecoveryCode, hashRecoveryCodes, generateRecoveryCodes, isPendingExpired } from '../totp.js';
import { AUDIT_ACTIONS, writeAudit } from '../audit.js';
import { adminKeyFromUidMapping, DEFAULT_ADMIN_CAPABILITIES, expandWildcardsSafe } from '../authz-admin.js';
import { maskEmail } from '../mask.js';

const FAILURE_LIMIT = 10;
const FAILURE_WINDOW_MS = 15 * 60 * 1000;
const FAILURE_NODE = '/rateLimits/admin-auth-failures';

/** `identifier` is an email when it contains `@`, otherwise a username (matches the panel today). */
export function identifierKind(identifier) {
  return String(identifier || '').includes('@') ? 'email' : 'username';
}

/**
 * The adminKey of the env-held bootstrap admin (API-CONTRACT.md §8.1: env credentials are
 * break-glass only). It is the configured `ADMIN_USERNAME`, because that is the real `admins/<key>`
 * record of the production database (`admins/admin1`), so the bootstrap admin's TOTP enrolment,
 * capability set and session records all live under the SAME node as the record the owner already
 * has — no second identity, no synthetic key. `adminKey` is a label, never a secret.
 */
export function envAdminKey(config) {
  const username = String((config && config.admin && config.admin.username) || '').trim();
  return username || 'admin1';
}

function normalizeEmail(value) {
  return String(value || '').trim().toLowerCase();
}

function audit(ctx, action, extra = {}) {
  return writeAudit(ctx.dbAdmin, {
    ts: ctx.now,
    action,
    actor: { type: extra.actorType || 'admin', adminKey: extra.adminKey || null, uid: extra.uid || null, sid: extra.sid || null },
    target: extra.target === undefined ? null : extra.target,
    result: extra.result || 'ok',
    code: extra.code || null,
    requestId: ctx.requestId,
    ip: ctx.ip,
    userAgent: ctx.userAgent,
    meta: extra.meta || null
  });
}

/**
 * Lockout of §9.4: 10 failed F1/F2 attempts in 15 min, counted per admin **and** per IP.
 * The admin record is never disabled — an attacker could otherwise lock the owner out.
 * Counters live under the `rateLimits` node (mapping §3) with their own class name so they can never
 * collide with a windowed counter.
 */
function failureIdentities(ctx, adminKey) {
  const identities = [`ip-${sha256(ctx.ip).slice(0, 24)}`];
  if (adminKey) identities.push(`admin-${sha256(adminKey).slice(0, 24)}`);
  return identities;
}

export async function checkLoginFailures(ctx, adminKey) {
  const identities = failureIdentities(ctx, adminKey);
  const bucket = windowBucket(FAILURE_WINDOW_MS, ctx.now);
  const paths = identities.map((id) => `${FAILURE_NODE}/${id}/${bucket}`);
  let counts;
  try {
    counts = await ctx.dbRest.multiGet(paths);
  } catch {
    // Fail closed on the admin auth surface: a store outage must not become an unlimited-attempt window.
    throw e.storeUnavailable({ class: 'admin-auth-failures', policy: 'fail-closed' });
  }
  for (const path of paths) {
    const record = counts[path];
    const count = Number(record && record.count) || 0;
    if (count >= FAILURE_LIMIT) {
      const reset = Math.max(1, Math.ceil((FAILURE_WINDOW_MS - (ctx.now % FAILURE_WINDOW_MS)) / 1000));
      const err = e.rateLimited(reset, { class: 'admin-auth-failures', limit: FAILURE_LIMIT });
      err.rateLimit = { limit: FAILURE_LIMIT, remaining: 0, reset: ctx.now + reset * 1000, degraded: false };
      throw err;
    }
  }
}

export async function recordLoginFailure(ctx, adminKey, reason) {
  const identities = failureIdentities(ctx, adminKey);
  const bucket = windowBucket(FAILURE_WINDOW_MS, ctx.now);
  let written = 0;
  for (const id of identities) {
    const path = `${FAILURE_NODE}/${id}/${bucket}`;
    try {
      await ctx.dbRest.transaction(path, (current) => {
        const count = Number(current && current.count) || 0;
        return { count: count + 1, windowMs: FAILURE_WINDOW_MS, reason: String(reason).slice(0, 40) };
      });
      written += 1;
    } catch {
      /* a failed counter write must not turn a denial into a 5xx */
    }
  }
  return written;
}

/** Read the backend-owned credential record, falling back to the env bootstrap admin. */
export async function readAdminCredential(ctx, adminKey) {
  // ALWAYS try the backend-owned record first — including for the adminKey the env bootstrap admin
  // resolves to (which is the real `admins/<key>`, e.g. `admin1`). Skipping that read would make the
  // env verifier primary and would silently ignore a seeded `credentials/admin/*` record.
  {
    const record = await ctx.dbAdmin.get(`/credentials/admin/${adminKey}`);
    if (record && typeof record === 'object') {
      const verifier = verifierFromRecord(record);
      if (verifier) {
        return {
          source: 'rtdb',
          adminKey,
          verifier,
          username: typeof record.username === 'string' ? record.username : null,
          email: typeof record.email === 'string' ? record.email : null,
          status: typeof record.status === 'string' ? record.status : 'active',
          // G12 revocation marker (migration fix #3): set when the admin
          // changes their password; while present the env verifier below is
          // dead even before ADMIN_PASSWORD_VERIFIER is rotated in Vercel.
          envVerifierRevokedAt: record.envVerifierRevokedAt || null
        };
      }
    }
  }
  // Break-glass: the env-held bootstrap admin (§8.1 "Env-held credentials remain as break-glass only").
  return {
    source: 'env',
    adminKey: envAdminKey(ctx.config),
    verifier: ctx.config.admin.passwordVerifier,
    username: ctx.config.admin.username,
    email: normalizeEmail(ctx.config.admin.email),
    status: 'active',
    envVerifierRevokedAt: null
  };
}

/**
 * Map a submitted identifier onto an `adminKey`. Resolution NEVER reveals whether the identifier
 * exists: an unmatched identifier falls through to password verification against the env bootstrap
 * admin and fails there with the identical `401 invalid-credentials`.
 */
export async function resolveAdminIdentifier(ctx, identifier) {
  const kind = identifierKind(identifier);
  const submitted = kind === 'email' ? normalizeEmail(identifier) : String(identifier).trim();
  const submittedLower = submitted.toLowerCase();
  const legacyAllowed = ctx.config.flags.adminLegacyRtdbFallback === true;

  // (a) uid → adminUids/<uid>. Only for uid-shaped identifiers: an email contains '.', which is
  // not a valid RTDB key character, and reading that path fails the whole login with 502.
  const mapping = /^[A-Za-z0-9_-]{1,128}$/.test(submitted)
    ? await ctx.dbAdmin.get(`/adminUids/${submitted}`)
    : null;
  const mapped = adminKeyFromUidMapping(mapping);
  if (mapped) return { adminKey: mapped, via: 'adminUids', kind: 'uid' };

  // (b) the env bootstrap admin, matched on its own email/username
  const envEmail = normalizeEmail(ctx.config.admin.email);
  const envUsername = String(ctx.config.admin.username || '').trim().toLowerCase();
  if ((kind === 'email' && submitted === envEmail) || (kind === 'username' && submittedLower === envUsername)) {
    return { adminKey: envAdminKey(ctx.config), via: 'env', kind };
  }

  // (c) `credentials/admin/*` — the primary post-migration store
  const credentials = (await ctx.dbAdmin.get('/credentials/admin')) || null;
  if (credentials && typeof credentials === 'object') {
    for (const [key, record] of Object.entries(credentials)) {
      if (!record || typeof record !== 'object' || record.status === 'disabled') continue;
      const recordEmail = normalizeEmail(record.email);
      const recordUsername = String(record.username || '').trim().toLowerCase();
      if ((kind === 'email' && recordEmail && recordEmail === submitted) ||
          (kind === 'username' && recordUsername && recordUsername === submittedLower)) {
        return { adminKey: key, via: 'credentials', kind };
      }
    }
  }

  // (d) legacy `admins/*` — only while D-6's flag is explicitly on
  if (legacyAllowed) {
    const admins = (await ctx.dbAdmin.get('/admins')) || null;
    if (admins && typeof admins === 'object') {
      const matches = [];
      for (const [key, record] of Object.entries(admins)) {
        if (!record || typeof record !== 'object') continue;
        const recordEmail = normalizeEmail(record.email);
        const recordUsername = String(record.username || '').trim().toLowerCase();
        if ((kind === 'email' && recordEmail && recordEmail === submitted) ||
            (kind === 'username' && recordUsername && recordUsername === submittedLower)) {
          matches.push(key);
        }
      }
      if (matches.length === 1) return { adminKey: matches[0], via: 'admins-legacy', kind };
      if (matches.length > 1) throw e.conflict('identifier-ambiguous', { reason: 'multiple-admin-records' });
    }
  }

  return { adminKey: envAdminKey(ctx.config), via: 'env-fallback', kind };
}

/**
 * Verify the submitted password. Returns `{ok, source}`; `source` records WHICH credential answered
 * so the response and the audit entry can state that a legacy plaintext record was consulted.
 */
export async function verifyAdminPassword(ctx, adminKey, password) {
  const submitted = String(password ?? '');
  const credential = await readAdminCredential(ctx, adminKey);

  // 1 — the PRIMARY path: the backend-owned scrypt record at `credentials/admin/<adminKey>` (§8.1).
  //     It is checked first so that changing the admin password (G12) takes effect immediately and
  //     the env verifier can never shadow it.
  if (credential.source === 'rtdb') {
    let rtdbOk = false;
    try {
      rtdbOk = verifyPassword(credential.verifier, submitted);
    } catch {
      rtdbOk = false; // a corrupted hash must never become an accept
    }
    if (rtdbOk) return { ok: true, source: 'credentials-admin', adminKey: credential.adminKey };
  }

  // 2 — BREAK-GLASS only: the env-held verifier, for a lost or corrupted `credentials/admin/*`.
  // Migration fix #3: if G12 ever wrote `envVerifierRevokedAt` on the RTDB record, the env
  // verifier is DEAD — the admin changed their password and the old env password must not
  // authenticate, even though ADMIN_PASSWORD_VERIFIER may not have been rotated in Vercel yet.
  // (Re-enabling break-glass needs the owner to rotate ADMIN_PASSWORD_VERIFIER in Vercel AND
  // delete `credentials/admin/<adminKey>/envVerifierRevokedAt` in the Firebase Console.)
  if (credential.envVerifierRevokedAt) {
    return { ok: false, source: null, adminKey: credential.adminKey, envVerifierRevoked: true };
  }
  let envOk = false;
  try {
    envOk = verifyPassword(ctx.config.admin.passwordVerifier, submitted);
  } catch {
    envOk = false; // an unparsable env verifier must never become an accept
  }
  if (envOk) return { ok: true, source: 'env-verifier', adminKey: credential.adminKey };

  if (ctx.config.flags.adminLegacyRtdbFallback === true) {
    const record = (await ctx.dbAdmin.get(`/admins/${adminKey}`)) || null;
    const stored = record && typeof record.password === 'string' ? record.password : null;
    if (stored && comparePlaintext(stored, submitted)) {
      return { ok: true, source: 'admins-legacy-plaintext', adminKey };
    }
  }
  return { ok: false, source: null, adminKey: credential.adminKey };
}

/**
 * Read `adminTotp/<adminKey>` and report enrolment state without decrypting anything.
 *
 * By default (`options.pruneExpired` true) an expired pending record is deleted best-effort
 * on read (§9.2 step 4) — that is the behaviour F1/F2/F5/F6 rely on. Pass
 * `{pruneExpired: false}` for a strictly read-only state read (the bootstrap dry-run):
 * the expired record is then reported as `expired-pending` and left untouched.
 */
export async function totpState(ctx, adminKey, options = {}) {
  const record = await ctx.dbAdmin.get(`/adminTotp/${adminKey}`);
  if (!record || typeof record !== 'object' || !record.ct) return { enrolled: false, status: 'none', record: null };
  const status = record.status === 'active' ? 'active' : 'pending';
  if (status === 'pending' && isPendingExpired(record, ctx.now)) {
    // A pending secret expires after 15 min and is deleted (§9.2 step 4) — unless the
    // caller asked for a read-only read (bootstrap dry-run), in which case it is only reported.
    if (options.pruneExpired !== false) {
      try {
        await ctx.dbAdmin.remove(`/adminTotp/${adminKey}`);
      } catch { /* best-effort */ }
    }
    return { enrolled: false, status: 'expired-pending', record: null };
  }
  return { enrolled: true, status, record };
}

/** Decrypt the TOTP secret. A key mismatch is a 503 (the operator's fault), never a 401. */
export function decryptTotpSecret(ctx, record) {
  try {
    return decryptSecret(record, ctx.config.totp.masterKey);
  } catch {
    throw e.backendUnavailable({ reason: 'totp-key-mismatch' });
  }
}

/**
 * Issue the ONE admin token type: sign `{adminKey,uid,sid,iat,exp}` and write `adminSessions/<sid>`.
 * Both admin clients receive the identical shape (contract F2: "mode-specific, never client-specific").
 */
export async function issueAdminSession(ctx, { adminKey, uid = null, capabilities = DEFAULT_ADMIN_CAPABILITIES }) {
  const issued = issueSessionToken({ adminKey, uid, now: ctx.now }, ctx.config.admin.sessionSigningKey);
  const record = sessionRecord({
    adminKey,
    uid,
    sid: issued.sid,
    issuedAt: issued.issuedAt,
    expiresAt: issued.expiresAt,
    ip: ctx.ip,
    userAgent: ctx.userAgent
  });
  await ctx.dbAdmin.set(`/adminSessions/${issued.sid}`, record);
  return {
    tokenType: ADMIN_TOKEN_TYPE,
    sessionToken: issued.token,
    expiresIn: SESSION_TTL_SECONDS,
    adminKey,
    capabilities: [...capabilities],
    sid: issued.sid,
    issuedAt: issued.issuedAt,
    expiresAt: issued.expiresAt
  };
}

// ------------------------------------------------------------------ F1

/**
 * F1 `POST /v1/admin/auth/login`.
 * 200 → `{challengeToken, expiresIn:300, totpRequired:true, totpEnrolled:true}` — no session, no
 * admin data, no hint about which factor failed.
 */
export async function login(ctx, body) {
  const identifier = String(body.identifier || '');
  const password = String(body.password || '');
  const resolution = await resolveAdminIdentifier(ctx, identifier);
  const adminKey = resolution.adminKey;

  await checkLoginFailures(ctx, resolution.via === 'env-fallback' ? null : adminKey);

  const verified = await verifyAdminPassword(ctx, adminKey, password);
  if (!verified.ok) {
    await recordLoginFailure(ctx, adminKey, 'password');
    await audit(ctx, AUDIT_ACTIONS.ADMIN_LOGIN_FAILURE, {
      adminKey,
      result: 'denied',
      code: 'invalid-credentials',
      meta: { identifierKind: resolution.kind, via: resolution.via }
    });
    throw e.invalidCredentials();
  }

  const adminRecord = (await ctx.dbAdmin.get(`/admins/${adminKey}`)) || null;
  if (adminRecord && adminRecord.blocked === true) {
    await audit(ctx, AUDIT_ACTIONS.ADMIN_LOGIN_FAILURE, { adminKey, result: 'denied', code: 'account-blocked' });
    throw e.accountBlocked();
  }

  // The uid comes from the reverse mapping; it is never taken from the request.
  let uid = null;
  const uidMap = (await ctx.dbAdmin.get('/adminUids')) || null;
  if (uidMap && typeof uidMap === 'object') {
    for (const [candidate, value] of Object.entries(uidMap)) {
      if (adminKeyFromUidMapping(value) === adminKey) {
        uid = candidate;
        break;
      }
    }
  }
  if (!uid && ctx.config.admin.allowedUids.length === 1) uid = ctx.config.admin.allowedUids[0];

  const totp = await totpState(ctx, adminKey);
  if (totp.status === 'none' || totp.status === 'expired-pending') {
    // TOTP is mandatory. Without an active (or bootstrap-pending) secret F2 can never succeed, so
    // the login stops here and points at the break-glass script — the only sanctioned way in (F8).
    await audit(ctx, AUDIT_ACTIONS.ADMIN_LOGIN_FAILURE, {
      adminKey,
      uid,
      result: 'denied',
      code: 'totp-not-enrolled',
      meta: { factorSource: verified.source, enrolmentState: totp.status }
    });
    const err = e.forbidden({ reason: 'totp-enrollment-required', totpEnrolled: false });
    err.details.breakGlass = 'tools/admin-totp-reset.mjs';
    throw err;
  }

  const challenge = issueChallenge({ identifier, adminKey, uid }, ctx.config.admin.challengeHmacKey, ctx.now);
  await ctx.dbAdmin.set(`/adminChallenges/${challenge.recordKey}`, challenge.record);
  await audit(ctx, AUDIT_ACTIONS.ADMIN_LOGIN_CHALLENGE, {
    adminKey,
    uid,
    result: 'ok',
    meta: { identifierKind: resolution.kind, via: resolution.via, factorSource: verified.source, enrolmentState: totp.status }
  });

  return {
    status: 200,
    body: {
      challengeToken: challenge.token,
      expiresIn: challenge.expiresIn,
      totpRequired: true,
      totpEnrolled: true,
      ...(verified.source === 'admins-legacy-plaintext' ? { legacyCredentialUsed: true } : {})
    }
  };
}

// ------------------------------------------------------------------ F2

/**
 * F2 `POST /v1/admin/auth/totp` — the single shared endpoint of both admin clients.
 * The body schema is CLOSED at the router (`{challengeToken, code?, recoveryCode?}`): any extra
 * field is `422 unexpected-field` before this function runs, so nothing in the request can influence
 * the token type, and no header (`User-Agent`, `Origin`, `X-Client`) is read here at all.
 */
export async function totp(ctx, body) {
  const token = String(body.challengeToken || '');
  const code = body.code === undefined || body.code === null ? null : String(body.code);
  const recoveryCode =
    body.recoveryCode === undefined || body.recoveryCode === null ? null : String(body.recoveryCode);

  const verified = verifyChallenge(token, ctx.config.admin.challengeHmacKey, { now: ctx.now });
  if (!verified.ok) {
    if (verified.reason === 'expired') throw e.challengeExpired();
    throw e.invalidCredentials();
  }
  const { adminKey, uid, identifier } = verified.payload;
  const recordPath = `/adminChallenges/${verified.recordKey}`;

  const record = await ctx.dbAdmin.get(recordPath);
  if (!record || record.consumedAt) throw e.challengeConsumed();
  if (Number(record.expiresAt) <= ctx.now) throw e.challengeExpired();
  if (Number(record.attempts) >= CHALLENGE_MAX_TOTP_ATTEMPTS) {
    // 5 attempts on one challenge → the challenge is burned and a new F1 is required (§9.4).
    await ctx.dbAdmin.update({ [`${recordPath}/consumedAt`]: ctx.now, [`${recordPath}/burnReason`]: 'attempts-exhausted' });
    await recordLoginFailure(ctx, adminKey, 'challenge-burned');
    await audit(ctx, AUDIT_ACTIONS.ADMIN_TOTP_FAILURE, { adminKey, uid, result: 'denied', code: 'challenge-burned' });
    throw e.challengeConsumed();
  }
  if ((code === null) === (recoveryCode === null)) {
    throw e.validation([{ field: 'code', rule: 'exactly-one-of:code|recoveryCode' }]);
  }

  const adminRecord = (await ctx.dbAdmin.get(`/admins/${adminKey}`)) || null;
  if (adminRecord && adminRecord.blocked === true) throw e.accountBlocked();

  const enrolled = await totpState(ctx, adminKey);
  if (!enrolled.enrolled) throw e.forbidden({ reason: 'totp-enrollment-required', totpEnrolled: false });

  // uid allowlist (step 4 of §8) — decisive even though the challenge carried a uid.
  if (uid && ctx.config.admin.allowedUids.length && !ctx.config.admin.allowedUids.includes(String(uid))) {
    await audit(ctx, AUDIT_ACTIONS.ADMIN_DENIED, { adminKey, uid, result: 'denied', code: 'admin-uid-not-allowlisted' });
    throw e.notAllowlisted({ uidPresent: true });
  }

  const secret = decryptTotpSecret(ctx, enrolled.record);
  const totpPath = `/adminTotp/${adminKey}`;
  let reEnrollmentRequired = false;
  let bootstrapConfirmed = false;
  let recoveryCodes = null;

  if (recoveryCode !== null) {
    const stored = (await ctx.dbAdmin.get(`${totpPath}/recovery`)) || null;
    const match = matchRecoveryCode(stored, recoveryCode);
    if (!match) {
      await ctx.dbAdmin.update({ [`${recordPath}/attempts`]: Number(record.attempts) + 1 });
      await recordLoginFailure(ctx, adminKey, 'recovery');
      await audit(ctx, AUDIT_ACTIONS.ADMIN_TOTP_FAILURE, { adminKey, uid, result: 'denied', code: 'recovery-invalid' });
      throw e.totpInvalid({ reason: 'recovery-invalid' });
    }
    // Single-use: the `usedAt` write is atomic, so one code can never be replayed.
    const used = await ctx.dbAdmin.transaction(`${totpPath}/recovery/${match}/usedAt`, (current) =>
      current ? current : ctx.now
    );
    if (!used.committed) throw e.conflict('state-conflict', { reason: 'recovery-code-in-use' });
    reEnrollmentRequired = true;
    await audit(ctx, AUDIT_ACTIONS.ADMIN_RECOVERY_USED, { adminKey, uid, result: 'ok', target: { recoveryKey: match } });
  } else {
    const result = verifyTotp(secret, code, { now: ctx.now });
    if (!result.ok) {
      await ctx.dbAdmin.update({ [`${recordPath}/attempts`]: Number(record.attempts) + 1 });
      await recordLoginFailure(ctx, adminKey, 'totp');
      await audit(ctx, AUDIT_ACTIONS.ADMIN_TOTP_FAILURE, { adminKey, uid, result: 'denied', code: 'totp-invalid' });
      throw e.totpInvalid({ reason: result.reason === 'malformed' ? 'malformed' : 'mismatch' });
    }
    const lastAcceptedStep = Number(enrolled.record.lastAcceptedStep) || 0;
    if (result.step <= lastAcceptedStep) {
      // Replay guard: one code can never be used twice, even inside the ±1 step window.
      await audit(ctx, AUDIT_ACTIONS.ADMIN_TOTP_REPLAY, { adminKey, uid, result: 'denied', code: 'totp-replay', meta: { step: result.step } });
      throw e.totpInvalid({ reason: 'replay' });
    }
    const advanced = await ctx.dbAdmin.transaction(`${totpPath}/lastAcceptedStep`, (current) => {
      const cur = Number(current) || 0;
      return result.step > cur ? result.step : undefined; // abort: replay/race loser
    });
    if (!advanced.committed) throw e.conflict('state-conflict', { reason: 'totp-step-race' });

    // Bootstrap: a `pending` secret created by the break-glass script is activated here, because the
    // very first enrolment cannot use F5 (F5 itself needs a session). The recovery codes are shown
    // exactly once. This is the documented F8 → F2 path, not a second authentication mechanism.
    if (enrolled.status === 'pending') {
      const codes = generateRecoveryCodes();
      const hashed = hashRecoveryCodes(codes);
      await ctx.dbAdmin.update({
        [`${totpPath}/status`]: 'active',
        [`${totpPath}/activatedAt`]: ctx.now,
        [`${totpPath}/recovery`]: null
      });
      await ctx.dbAdmin.set(`${totpPath}/recovery`, hashed);
      bootstrapConfirmed = true;
      recoveryCodes = codes;
      await audit(ctx, AUDIT_ACTIONS.ADMIN_TOTP_CONFIRM, { adminKey, uid, result: 'ok', meta: { via: 'bootstrap-f2' } });
    }
  }

  // The second factor is proven: record it separately from the session issuance, as AUDIT_ACTIONS
  // documents both `admin.totp.success` and `admin.auth.success`.
  await audit(ctx, AUDIT_ACTIONS.ADMIN_TOTP_SUCCESS, {
    adminKey,
    uid,
    result: 'ok',
    meta: { factor: recoveryCode !== null ? 'recovery' : 'totp' }
  });

  // Burn the challenge: it is single-use.
  await ctx.dbAdmin.update({ [`${recordPath}/consumedAt`]: ctx.now });

  const capabilities = expandWildcardsSafe(
    adminRecord && Array.isArray(adminRecord.capabilities) && adminRecord.capabilities.length
      ? adminRecord.capabilities
      : DEFAULT_ADMIN_CAPABILITIES
  );
  const issued = await issueAdminSession(ctx, { adminKey, uid, capabilities });
  await audit(ctx, AUDIT_ACTIONS.ADMIN_LOGIN_SUCCESS, {
    adminKey,
    uid,
    sid: issued.sid,
    result: 'ok',
    meta: {
      identifierPresent: Boolean(identifier),
      factor: recoveryCode !== null ? 'recovery' : 'totp',
      sessionTtlSeconds: SESSION_TTL_SECONDS
    }
  });

  const responseBody = {
    tokenType: issued.tokenType,
    sessionToken: issued.sessionToken,
    expiresIn: issued.expiresIn,
    adminKey: issued.adminKey,
    capabilities: issued.capabilities
  };
  if (reEnrollmentRequired) responseBody.reEnrollmentRequired = true;
  if (bootstrapConfirmed) {
    responseBody.totpActivated = true;
    responseBody.recoveryCodes = recoveryCodes; // returned ONCE; stored only as salted hashes
  }
  return { status: 200, body: responseBody, session: issued };
}

// ------------------------------------------------------------------ F3 / F4

/** F3 `GET /v1/admin/auth/session` — the panel's `restoreAdminSession()` and the app's cold start. */
export async function session(ctx, admin) {
  const state = await totpState(ctx, admin.adminKey);
  return {
    status: 200,
    body: {
      adminKey: admin.adminKey,
      email: maskEmail(admin.email || ''),
      username: admin.username || null,
      uid: admin.uid,
      tokenType: ADMIN_TOKEN_TYPE,
      capabilities: admin.capabilities,
      totp: {
        enrolled: state.enrolled,
        status: state.status,
        lastVerifiedAt: Number((admin.adminRecord && admin.adminRecord.lastTotpAt) || 0) || null
      },
      issuedAt: admin.issuedAt,
      sessionExpiresAt: admin.expiresAt
    }
  };
}

/**
 * F4 `POST /v1/admin/auth/logout` — deletes `adminSessions/*` for the adminKey (`revokeAllDevices`
 * defaults to true). `revokeRefreshTokens` is NOT part of the admin path: the admin surface does not
 * use Firebase Auth. Returns 204.
 */
export async function logout(ctx, admin, body) {
  const revokeAll = body.revokeAllDevices === undefined ? true : body.revokeAllDevices === true;
  let revoked = 0;
  if (revokeAll) {
    const sessions = (await ctx.dbAdmin.get('/adminSessions')) || null;
    const updates = {};
    if (sessions && typeof sessions === 'object') {
      for (const [sid, record] of Object.entries(sessions)) {
        if (record && String(record.adminKey) === String(admin.adminKey)) updates[`/adminSessions/${sid}`] = null;
      }
    }
    updates[`/adminSessions/${admin.sid}`] = null;
    await ctx.dbAdmin.update(updates);
    revoked = Object.keys(updates).length;
  } else {
    await ctx.dbAdmin.remove(`/adminSessions/${admin.sid}`);
    revoked = 1;
  }
  await audit(ctx, AUDIT_ACTIONS.ADMIN_SESSION_REVOKED, {
    adminKey: admin.adminKey,
    uid: admin.uid,
    sid: admin.sid,
    result: 'ok',
    meta: { revokeAllDevices: revokeAll, revoked }
  });
  return { status: 204, body: null };
}

export const __internals = Object.freeze({ FAILURE_LIMIT, FAILURE_WINDOW_MS, FAILURE_NODE, normalizeEmail, audit });
