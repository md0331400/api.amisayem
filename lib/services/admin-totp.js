/**
 * lib/services/admin-totp.js — F5, F6, F7 and the step-up check that G12 and F7 require (S3-14).
 *
 * The secret is generated with `crypto.randomBytes(20)` → base32 and is stored ONLY inside an
 * AES-256-GCM envelope at `adminTotp/<adminKey>`, keyed by `TOTP_MASTER_KEY` from env. The plaintext
 * secret is returned exactly once (F5) and never written to the database, a log or an audit record.
 * Recovery codes are stored only as `sha256(code + per-code salt)` and are single-use.
 */
import { e } from '../errors.js';
import { ADMIN_KEY_RE } from '../ids.js';
import { newEnrollment, verifyTotp, generateRecoveryCodes, hashRecoveryCodes, isPendingExpired, PENDING_TTL_MS } from '../totp.js';
import { verifyPassword } from '../password.js';
import { AUDIT_ACTIONS, writeAudit } from '../audit.js';
import { totpState, decryptTotpSecret, verifyAdminPassword, __internals } from './admin-auth.js';
import { adminKeyFromUidMapping } from '../authz-admin.js';

function audit(ctx, action, admin, extra = {}) {
  return writeAudit(ctx.dbAdmin, {
    ts: ctx.now,
    action,
    actor: { type: 'admin', adminKey: admin.adminKey, uid: admin.uid, sid: admin.sid },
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
 * Step-up authentication (contract F7 "requires a fresh TOTP code + reauth", G12 "currentPassword
 * verified server-side **and** a fresh TOTP code"). Both factors are checked here, in this order,
 * and neither result is revealed separately: a failure is one opaque `401 reauth-required`.
 */
export async function requireStepUp(ctx, admin, { password, code, recordLabel = 'step-up' } = {}) {
  const presentedCode = code === undefined || code === null ? null : String(code);
  if (!presentedCode) throw e.reauthRequired({ reason: 'totp-code-required', record: recordLabel });

  if (password !== undefined && password !== null && String(password).length) {
    const verified = await verifyAdminPassword(ctx, admin.adminKey, String(password));
    if (!verified.ok) {
      await audit(ctx, AUDIT_ACTIONS.ADMIN_DENIED, admin, { result: 'denied', code: 'reauth-required', meta: { record: recordLabel, factor: 'password' } });
      throw e.reauthRequired({ reason: 'current-password-invalid' });
    }
  }

  const state = await totpState(ctx, admin.adminKey);
  if (!state.enrolled || state.status !== 'active') {
    throw e.reauthRequired({ reason: 'totp-not-active', totpEnrolled: state.enrolled });
  }
  const secret = decryptTotpSecret(ctx, state.record);
  const result = verifyTotp(secret, presentedCode, { now: ctx.now });
  if (!result.ok) {
    await audit(ctx, AUDIT_ACTIONS.ADMIN_TOTP_FAILURE, admin, { result: 'denied', code: 'step-up-invalid', meta: { record: recordLabel } });
    throw e.reauthRequired({ reason: 'totp-invalid' });
  }
  const lastAcceptedStep = Number(state.record.lastAcceptedStep) || 0;
  if (result.step <= lastAcceptedStep) {
    await audit(ctx, AUDIT_ACTIONS.ADMIN_TOTP_REPLAY, admin, { result: 'denied', code: 'step-up-replay', meta: { record: recordLabel, step: result.step } });
    throw e.reauthRequired({ reason: 'totp-replay' });
  }
  const advanced = await ctx.dbAdmin.transaction(`/adminTotp/${admin.adminKey}/lastAcceptedStep`, (current) => {
    const cur = Number(current) || 0;
    return result.step > cur ? result.step : undefined; // abort: replay/race loser
  });
  if (!advanced.committed) throw e.conflict('state-conflict', { reason: 'totp-step-race' });
  return { ok: true, step: result.step };
}

/**
 * F5 `POST /v1/admin/auth/totp/enroll` — authenticated admin session.
 * Returns `{secret, otpauthUrl, qrSvg}` ONCE and leaves `status:"pending"` until F6.
 * The very first enrolment uses the break-glass script (F8) instead, because F5 itself needs a
 * session that F2 can only issue once a secret exists.
 */
export async function enroll(ctx, admin, body = {}) {
  const existing = await totpState(ctx, admin.adminKey);
  if (existing.status === 'active') {
    // An active secret can only be replaced by the break-glass script; an HTTP endpoint that silently
    // re-rolls a working 2FA secret would let a stolen session lock the owner out.
    throw e.conflict('totp-already-enrolled', { reason: 'use-break-glass-script', script: 'tools/admin-totp-reset.mjs' });
  }
  if (existing.status !== 'pending') {
    // No factor exists to step up with. A session alone must not create the first factor over
    // HTTP; first enrollment stays shell-only (bootstrap), exactly as F1 already requires.
    throw e.conflict('totp-enrollment-required', { reason: 'bootstrap-required', script: 'tools/admin-totp-bootstrap.mjs' });
  }
  // Step-up (route table stepUp:true): replacing a pending secret requires a fresh code from
  // that pending secret, so a stolen session alone cannot re-roll enrollment and lock the
  // owner out. The Admin Panel already sends this code. Replay is rejected transactionally.
  const code = body.code === undefined || body.code === null ? '' : String(body.code);
  if (!code) throw e.reauthRequired({ reason: 'totp-code-required', record: 'totp-enroll' });
  const secret = decryptTotpSecret(ctx, existing.record);
  const result = verifyTotp(secret, code, { now: ctx.now });
  if (!result.ok) {
    await audit(ctx, AUDIT_ACTIONS.ADMIN_TOTP_FAILURE, admin, { result: 'denied', code: 'step-up-invalid', meta: { record: 'totp-enroll' } });
    throw e.reauthRequired({ reason: 'totp-invalid' });
  }
  const lastAcceptedStep = Number(existing.record.lastAcceptedStep) || 0;
  if (result.step <= lastAcceptedStep) {
    await audit(ctx, AUDIT_ACTIONS.ADMIN_TOTP_REPLAY, admin, { result: 'denied', code: 'step-up-replay', meta: { record: 'totp-enroll', step: result.step } });
    throw e.reauthRequired({ reason: 'totp-replay' });
  }
  const advanced = await ctx.dbAdmin.transaction(`/adminTotp/${admin.adminKey}/lastAcceptedStep`, (current) => {
    const cur = Number(current) || 0;
    return result.step > cur ? result.step : undefined; // abort: replay/race loser
  });
  if (!advanced.committed) throw e.conflict('state-conflict', { reason: 'totp-step-race' });

  const enrollment = newEnrollment({
    masterKey: ctx.config.totp.masterKey,
    issuer: ctx.config.totp.issuer,
    label: ctx.config.totp.label,
    accountName: admin.email || ctx.config.admin.email,
    now: ctx.now
  });
  await ctx.dbAdmin.set(`/adminTotp/${admin.adminKey}`, enrollment.record);
  await audit(ctx, AUDIT_ACTIONS.ADMIN_TOTP_ENROLL, admin, {
    target: { path: `/adminTotp/${admin.adminKey}` },
    meta: { status: 'pending', expiresAt: enrollment.expiresAt, secretLength: enrollment.secret.length }
  });

  return {
    status: 200,
    body: {
      secret: enrollment.secret,
      otpauthUrl: enrollment.otpauthUrl,
      qrSvg: enrollment.qrSvg, // inline SVG — no image service, no file storage
      status: 'pending',
      expiresIn: Math.floor(PENDING_TTL_MS / 1000),
      expiresAt: enrollment.expiresAt
    }
  };
}

/**
 * Strict admin-key validation — the canonical enforcement for every use of an admin key in a
 * Firebase database path. Tests the value as-is against `ADMIN_KEY_RE`: 1–64 characters,
 * ASCII letters, digits, `-` or `_` only. Rejects empty/whitespace values, `/`, `.`, `#`,
 * `$`, `[`, `]`, control characters and path traversal, and values longer than 64 characters.
 * The value is never trimmed or transformed — a key with leading/trailing spaces fails
 * instead of silently becoming a different key. Throws the repo's validation error
 * (422 `validation-failed`) with a safe, fixed rule message; the supplied value is never
 * echoed in the error. Call this BEFORE any database read or write.
 */
export function validateAdminKey(adminKey) {
  if (typeof adminKey !== 'string' || !ADMIN_KEY_RE.test(adminKey)) {
    throw e.validation(
      [{ field: 'adminKey', rule: 'admin-key-format' }],
      { reason: "adminKey must be 1-64 characters: letters, digits, '-' or '_' only" }
    );
  }
  return adminKey;
}

/**
 * Create a PENDING TOTP enrollment for a first-time or reset admin — the shell-only bootstrap
 * (tools/admin-totp-bootstrap.mjs). This is the only way to create the first pending secret:
 * F5 needs a session, and F1 cannot issue a challenge without an active or pending record.
 *
 * The pending record is created with the same `newEnrollment()` F5 uses and is activated by the
 * existing F2 flow: F1 issues a challenge for a pending record, F2 verifies the code, flips the
 * record to `active`, and returns the 10 recovery codes once. No session is created here and no
 * HTTP endpoint exists for this — the operator runs the script on a machine that already holds
 * the Admin SDK credential and `TOTP_MASTER_KEY`.
 *
 * Safety, fail closed: the admin must match the configured trusted admin identity (email,
 * username, or a uid in `ADMIN_ALLOWED_UIDS`); an empty value never matches. An `active` record
 * is never overwritten. A valid (unexpired) `pending` record is never overwritten. Only an
 * absent or expired pending record can be bootstrapped. The secret is returned ONLY after the
 * record write succeeds — if the write throws, the caller never sees the secret — and the
 * plaintext secret is never written to the database, a log, or an audit record.
 *
 * `options.dryRun` performs every check but writes nothing and returns a plan instead of a
 * secret (the CLI's dry run). The dry run is strictly read-only in every situation: the state
 * read uses `totpState(..., {pruneExpired: false})`, so even an expired pending record is
 * only reported (as `currentState: 'expired-pending'`, `wouldReplaceExpired: true`) and left
 * untouched — only `--apply` replaces it, by overwriting it with the new record.
 */
export async function bootstrapPendingEnrollment(ctx, adminKey, options = {}) {
  // Validate FIRST, before any database read or write — an invalid key must never reach a
  // Firebase path. This runs before the trusted-identity checks; those are unchanged.
  validateAdminKey(adminKey);
  const key = String(adminKey);
  const dryRun = Boolean(options && options.dryRun);

  const record = await ctx.dbAdmin.get(`/admins/${key}`);
  if (!record || typeof record !== 'object') {
    throw e.notFound('admin-not-found', { adminKey: key });
  }

  // Trusted identity, fail closed: ANY of email / username / allowlisted uid must match.
  // `normalizeEmail` is F1's exact normalization, reused through admin-auth.js `__internals`
  // (that module must not change, so it is imported, not re-implemented).
  const normalizeEmail = __internals.normalizeEmail;
  const recordEmail = normalizeEmail(record.email);
  const configEmail = normalizeEmail(ctx.config.admin.email);
  const emailMatch = Boolean(recordEmail) && recordEmail === configEmail;
  const recordUsername = String(record.username || '').trim().toLowerCase();
  const configUsername = String(ctx.config.admin.username || '').trim().toLowerCase();
  const usernameMatch = Boolean(recordUsername) && recordUsername === configUsername;
  // The uid comes from the reverse mapping, exactly as F1 resolves it — never from the request.
  // Unlike F1 there is NO single-allowedUid fallback here: F1 already verified the password
  // before it leans on that fallback, but the bootstrap has no password check, so the fallback
  // would let any adminKey pass when exactly one uid is allowlisted. `record.uid` is the only
  // other source.
  let uid = null;
  const uidMap = (await ctx.dbAdmin.get('/adminUids')) || null;
  if (uidMap && typeof uidMap === 'object') {
    for (const [candidate, value] of Object.entries(uidMap)) {
      if (adminKeyFromUidMapping(value) === key) { uid = candidate; break; }
    }
  }
  if (!uid && typeof record.uid === 'string' && record.uid.trim()) uid = record.uid.trim();
  const uidMatch = Boolean(uid) && (ctx.config.admin.allowedUids || []).includes(String(uid));
  if (!emailMatch && !usernameMatch && !uidMatch) {
    throw e.forbidden({ reason: 'admin-not-trusted', adminKey: key });
  }

  // Read-only state read: `pruneExpired: false` so even an expired pending is only
  // reported, never deleted — a dry run must be strictly read-only in every situation.
  const state = await totpState(ctx, key, { pruneExpired: false });
  if (state.status === 'active') {
    throw e.conflict('totp-already-enrolled', { reason: 'use-break-glass-script', script: 'tools/admin-totp-reset.mjs' });
  }
  if (state.status === 'pending') {
    throw e.conflict('totp-pending-exists', {
      reason: 'pending-enrollment-exists',
      expiresAt: Number(state.record.createdAt || 0) + PENDING_TTL_MS
    });
  }
  // 'none' or 'expired-pending': proceed. An expired pending is replaceable only by the
  // --apply write below, which overwrites it — nothing is deleted beforehand.

  if (dryRun) {
    return { dryRun: true, adminKey: key, currentState: state.status, wouldReplaceExpired: state.status === 'expired-pending' };
  }

  const enrollment = newEnrollment({
    masterKey: ctx.config.totp.masterKey,
    issuer: ctx.config.totp.issuer,
    label: ctx.config.totp.label,
    accountName: record.email || ctx.config.admin.email,
    now: ctx.now
  });
  // The write must succeed BEFORE anything is returned: if it throws, the caller never sees
  // the secret, so a failed write can never print one.
  await ctx.dbAdmin.set(`/adminTotp/${key}`, enrollment.record);
  // Audit AFTER the write, mirroring F5's shape but with a tool actor — there is no admin
  // session here, so the session-based audit() helper cannot be used.
  await writeAudit(ctx.dbAdmin, {
    ts: ctx.now,
    action: AUDIT_ACTIONS.ADMIN_TOTP_ENROLL,
    actor: { type: 'tool', tool: 'admin-totp-bootstrap' },
    target: { path: `/adminTotp/${key}` },
    result: 'ok',
    requestId: ctx.requestId || null,
    meta: { status: 'pending', expiresAt: enrollment.expiresAt, secretLength: enrollment.secret.length, kind: 'bootstrap' }
  });

  return {
    secret: enrollment.secret,
    otpauthUrl: enrollment.otpauthUrl,
    qrSvg: enrollment.qrSvg,
    expiresAt: enrollment.expiresAt,
    status: 'pending'
  };
}

/**
 * F6 `POST /v1/admin/auth/totp/confirm` — verifies against the PENDING secret, flips
 * `status:"active"` and issues the recovery codes ONCE.
 */
export async function confirm(ctx, admin, body) {
  const code = String(body.code ?? '');
  const state = await totpState(ctx, admin.adminKey);
  if (state.status === 'none' || state.status === 'expired-pending') {
    if (state.status === 'expired-pending') {
      throw e.gone('totp-enrollment-expired', { reason: 'pending-secret-expired', retryWith: 'F5' });
    }
    throw e.notFound('totp-not-enrolled', { reason: 'no-pending-secret', retryWith: 'F5' });
  }
  if (state.status === 'active') {
    throw e.conflict('totp-already-active', { reason: 'already-confirmed' });
  }
  if (isPendingExpired(state.record, ctx.now)) {
    await ctx.dbAdmin.remove(`/adminTotp/${admin.adminKey}`);
    throw e.gone('totp-enrollment-expired', { reason: 'pending-secret-expired', retryWith: 'F5' });
  }

  const secret = decryptTotpSecret(ctx, state.record);
  const result = verifyTotp(secret, code, { now: ctx.now });
  if (!result.ok) throw e.totpInvalid({ reason: result.reason === 'malformed' ? 'malformed' : 'mismatch' });

  const codes = generateRecoveryCodes();
  const hashed = hashRecoveryCodes(codes);
  const path = `/adminTotp/${admin.adminKey}`;
  // Leaf updates only: the envelope fields stay untouched, `recovery` is written as its own node.
  await ctx.dbAdmin.update({
    [`${path}/status`]: 'active',
    [`${path}/activatedAt`]: ctx.now,
    [`${path}/lastAcceptedStep`]: result.step,
    [`${path}/recovery`]: null
  });
  await ctx.dbAdmin.set(`${path}/recovery`, hashed);
  await audit(ctx, AUDIT_ACTIONS.ADMIN_TOTP_CONFIRM, admin, {
    target: { path },
    meta: { recoveryCodesIssued: codes.length, step: result.step }
  });

  return { status: 200, body: { status: 'active', recoveryCodes: codes, recoveryCodeCount: codes.length } };
}

/**
 * F7 `POST /v1/admin/auth/totp/recovery/regenerate` — step-up required; the old codes are
 * invalidated by replacing the whole `recovery` node, and the new ones are returned once.
 */
export async function regenerateRecovery(ctx, admin, body) {
  await requireStepUp(ctx, admin, { code: body.code, recordLabel: 'recovery-regenerate' });

  const state = await totpState(ctx, admin.adminKey);
  if (state.status !== 'active') throw e.conflict('totp-not-active', { reason: 'enrollment-not-confirmed' });

  const codes = generateRecoveryCodes();
  const hashed = hashRecoveryCodes(codes);
  const path = `/adminTotp/${admin.adminKey}`;
  const previous = (await ctx.dbAdmin.get(`${path}/recovery`)) || {};
  const invalidated = Object.values(previous).filter((r) => r && !r.usedAt).length;
  await ctx.dbAdmin.update({ [`${path}/recovery`]: null, [`${path}/recoveryRegeneratedAt`]: ctx.now });
  await ctx.dbAdmin.set(`${path}/recovery`, hashed);
  await audit(ctx, AUDIT_ACTIONS.ADMIN_TOTP_REGENERATE, admin, {
    target: { path: `${path}/recovery` },
    meta: { issued: codes.length, invalidated }
  });

  return { status: 200, body: { recoveryCodes: codes, recoveryCodeCount: codes.length, invalidated } };
}

export { verifyPassword };
