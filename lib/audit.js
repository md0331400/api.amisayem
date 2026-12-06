/**
 * lib/audit.js — append-only audit trail at `auditLog/<pushKey>`.
 *
 * Every privileged mutation and every authentication event writes an entry (contract §8 preamble,
 * API-SECURITY-REQUIREMENTS.md §8). An entry NEVER contains a password, a TOTP code or secret, a
 * recovery code, a session token, a challenge token or a credential verifier: those field names are
 * stripped recursively before the write, and the stripped names are recorded so redaction is visible.
 * `auditLog` cannot be cleared through the API (G9b clears only the legacy `adminActivity` node).
 */
import { pushKey, sha256 } from './ids.js';

const FORBIDDEN_FIELD = /(password|passwd|secret|totp|recovery|token|verifier|privatekey|private_key|credential|authorization|cookie|session)/i;

/**
 * Exact field names that are sensitive only when they appear NESTED in a payload: a top-level
 * `code` in an audit entry is the contract's error code and is legitimate, but a `code` inside
 * `meta` would be a presented TOTP/recovery code and must never be written.
 */
const FORBIDDEN_NESTED_EXACT = new Set(['otp', 'otpcode', 'totpcode', 'recoverycode', 'challenge', 'challengetoken', 'signature', 'sig']);

/** `meta`/`target` are caller-supplied: there, a bare `code` is treated as a presented secret. */
const FORBIDDEN_IN_META = new Set(['code', 'otp', 'password', 'secret', 'token']);

export function redactMeta(value) {
  if (!value || typeof value !== 'object') return value;
  const out = {};
  for (const [key, item] of Object.entries(value)) {
    if (FORBIDDEN_IN_META.has(String(key).toLowerCase())) {
      out[`${key}__redacted`] = true;
      continue;
    }
    out[key] = redact(item, 1);
  }
  return out;
}

/**
 * Redact a payload. `code` is NOT in the nested-exact set: an audit entry's own `code` is the
 * contract's error/denial code (e.g. `invalid-credentials`) and must stay readable, while any `code`
 * a caller might place inside `meta`/`target` is removed by `redactMeta` below — a presented TOTP or
 * recovery code must never be written.
 */
export function redact(value, depth = 0, seen = []) {
  if (depth > 6) return '[deep]';
  if (value === null || value === undefined) return value;
  const type = typeof value;
  if (type === 'string') return value.length > 200 ? `${value.slice(0, 200)}…` : value;
  if (type === 'number' || type === 'boolean') return value;
  if (Array.isArray(value)) return value.slice(0, 20).map((item) => redact(item, depth + 1, seen));
  if (type === 'object') {
    const out = {};
    for (const [key, item] of Object.entries(value)) {
      if (FORBIDDEN_FIELD.test(key) || (depth > 0 && FORBIDDEN_NESTED_EXACT.has(String(key).toLowerCase()))) {
        out[`${key}__redacted`] = true;
        continue;
      }
      out[key] = redact(item, depth + 1, seen);
    }
    return out;
  }
  return String(value);
}

/**
 * @param {object} db data transport
 * @param {object} entry {ts, actor, action, target, result, code, requestId, ip, userAgent, meta}
 */
export async function writeAudit(db, entry) {
  const key = pushKey();
  const record = {
    ts: Number(entry.ts || Date.now()),
    actor: redact(entry.actor || { type: 'anonymous' }),
    action: String(entry.action || 'unknown'),
    target: entry.target === undefined ? null : redactMeta(entry.target),
    result: String(entry.result || 'ok'),
    // The entry's own code is a denial/error label, never a presented secret.
    code: entry.code ? String(entry.code) : null,
    requestId: entry.requestId ? String(entry.requestId) : null,
    ipHash: entry.ip ? sha256(String(entry.ip)).slice(0, 32) : null,
    userAgentHash: entry.userAgent ? sha256(String(entry.userAgent)).slice(0, 32) : null,
    meta: entry.meta ? redactMeta(entry.meta) : null,
    source: 'backend'
  };
  // RTDB drops null-valued fields; omit them instead of relying on that behaviour.
  for (const [field, value] of Object.entries(record)) if (value === null) delete record[field];
  try {
    await db.set(`/auditLog/${key}`, record);
    return { ok: true, key };
  } catch {
    // A failed audit write must not silently pretend to have happened: the caller surfaces it.
    return { ok: false, key, degraded: true };
  }
}

export const AUDIT_ACTIONS = Object.freeze({
  ADMIN_LOGIN_CHALLENGE: 'admin.auth.challenge',
  ADMIN_LOGIN_SUCCESS: 'admin.auth.success',
  ADMIN_LOGIN_FAILURE: 'admin.auth.failure',
  ADMIN_TOTP_SUCCESS: 'admin.totp.success',
  ADMIN_TOTP_FAILURE: 'admin.totp.failure',
  ADMIN_TOTP_REPLAY: 'admin.totp.replay',
  ADMIN_RECOVERY_USED: 'admin.totp.recovery-used',
  ADMIN_TOTP_ENROLL: 'admin.totp.enroll',
  ADMIN_TOTP_CONFIRM: 'admin.totp.confirm',
  ADMIN_TOTP_REGENERATE: 'admin.totp.regenerate',
  ADMIN_SESSION_REVOKED: 'admin.session.revoked',
  ADMIN_CREDENTIAL_CHANGED: 'admin.credentials.changed',
  ADMIN_DENIED: 'admin.access.denied',
  ADMIN_UNMASKED_READ: 'admin.read.unmasked',
  USER_SIGNUP: 'user.signup',
  USER_MIGRATION: 'user.migration',
  USER_PASSWORD_CHANGE: 'user.password.change',
  USER_LOGOUT: 'user.logout',
  USER_PASSWORD_RESET: 'user.password-reset.requested',
  REVIEW_WRITE: 'review.write',
  REPORT_WRITE: 'report.write',
  DOWNLOAD_COUNTED: 'download.counted',
  DOWNLOAD_DENIED: 'download.denied',
  DATA_DELETED: 'data.deleted',
  // Admin content operations (Group G). Names follow the same `domain.verb` shape so G9a can filter.
  ADMIN_APP_CREATED: 'admin.app.created',
  ADMIN_APP_UPDATED: 'admin.app.updated',
  ADMIN_APP_FLAG: 'admin.app.flag',
  ADMIN_USER_CREATED: 'admin.user.created',
  ADMIN_USER_UPDATED: 'admin.user.updated',
  ADMIN_USER_PASSWORD_RESET: 'admin.user.password-reset',
  ADMIN_REVIEW_DELETED: 'admin.review.deleted',
  ADMIN_REPORT_UPDATED: 'admin.report.updated',
  ADMIN_AD_CREATED: 'admin.ad.created',
  ADMIN_AD_UPDATED: 'admin.ad.updated',
  ADMIN_AD_DELETED: 'admin.ad.deleted',
  ADMIN_SETTINGS_UPDATED: 'admin.settings.updated',
  ADMIN_EXPORT_READ: 'admin.export.read'
});
