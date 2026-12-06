/**
 * lib/authz-admin.js — the admin authorization chain (S3-11).
 *
 * The 5-part check of API-CONTRACT.md §8, executed on EVERY `/v1/admin/*` request. Nothing here is
 * ever taken from the token: the token only carries `{adminKey, uid, sid}` and is re-validated
 * against `adminSessions/<sid>` in the database on every call, so revocation is immediate (D-20).
 *
 *   1. verified session token (HMAC + exp)              → lib/admin-token.js
 *   2. `adminSessions/<sid>` present, unrevoked, matches → RTDB, EVERY request
 *   3. `adminUids/<uid>` (string or `{adminKey}`)        → RTDB  (or the env bootstrap admin)
 *   4. `uid ∈ ADMIN_ALLOWED_UIDS`                        → env   (defense in depth)
 *   5. `admins/<adminKey>.blocked !== true` + capability  → RTDB
 *
 * `capabilities` returned to a client is INFORMATIONAL for UI rendering only and is never trusted
 * back: it is recomputed here on every request.
 */
import { e } from './errors.js';
import { verifySessionToken, isSessionRecordValid, ADMIN_TOKEN_TYPE, SESSION_TTL_SECONDS } from './admin-token.js';
import { maskEmail } from './mask.js';
import { AUDIT_ACTIONS, writeAudit } from './audit.js';

/** The capability vocabulary of §8. Nothing outside this list can ever be granted. */
export const CAPABILITIES = Object.freeze([
  'apps:read', 'apps:write', 'apps:delete',
  'users:read', 'users:write', 'users:delete',
  'ads:read', 'ads:write', 'ads:delete',
  'reports:read', 'reports:write', 'reports:delete',
  'settings:read', 'settings:write',
  'analytics:read', 'analytics:write',
  /** D-13: off by default. Grants raw IP/UA/email/phone in G8a/G8b/G11 and is always audit-logged. */
  'analytics:read-unmasked',
  'audit:read', 'audit:write',
  'export:read'
]);

/** The wildcard form documented in F2's example response, expanded to the same vocabulary. */
export const DEFAULT_ADMIN_CAPABILITIES = Object.freeze([
  'apps:*', 'users:*', 'ads:*', 'settings:*', 'reports:*',
  'analytics:read', 'audit:read', 'export:read'
]);

export function expandWildcardsSafe(list) {
  return expandWildcards(Array.isArray(list) ? list : []);
}

function expandWildcards(list) {
  const out = new Set();
  for (const entry of list) {
    const value = String(entry || '').trim();
    if (!value) continue;
    if (value.endsWith(':*')) {
      const prefix = value.slice(0, -1);
      for (const cap of CAPABILITIES) if (cap.startsWith(prefix)) out.add(cap);
      continue;
    }
    if (CAPABILITIES.includes(value)) out.add(value);
  }
  return [...out];
}

/** The capabilities the DEFAULT_ADMIN_CAPABILITIES shorthand actually grants. */
export const DEFAULT_EXPANDED = Object.freeze(expandWildcards(DEFAULT_ADMIN_CAPABILITIES));

export function hasCapability(granted, required) {
  if (!required) return true;
  const set = granted instanceof Set ? granted : new Set(granted || []);
  if (set.has(required)) return true;
  const [resource] = String(required).split(':');
  return set.has(`${resource}:*`);
}

/** `adminUids/<uid>` accepts a bare string OR `{adminKey}` (AUTHENTICATION-FLOW.md §9.6). */
export function adminKeyFromUidMapping(value) {
  if (typeof value === 'string' && value.trim()) return value.trim();
  if (value && typeof value === 'object' && typeof value.adminKey === 'string' && value.adminKey.trim()) {
    return value.adminKey.trim();
  }
  return null;
}

/**
 * Deny and audit in one step. EVERY authorization denial is written to `auditLog` before the error is
 * thrown — a denial that leaves no trace is a denial nobody can investigate. A failed audit write must
 * never turn a denial into a 5xx, so its own failure is reported on the error instead.
 */
async function deny(ctx, database, err, { reason, code = null, adminKey = null, uid = null, sid = null, target = null }) {
  const written = await writeAudit(database, {
    ts: ctx.now,
    action: AUDIT_ACTIONS.ADMIN_DENIED,
    result: 'denied',
    code: code || err.code,
    actor: { type: 'admin', adminKey, uid, sid },
    target,
    requestId: ctx.requestId,
    ip: ctx.ip,
    userAgent: ctx.userAgent,
    meta: { reason }
  });
  if (!written.ok && err.details && typeof err.details === 'object') err.details.auditDegraded = true;
  throw err;
}

function bearerToken(req) {
  const header =
    (req.headers && (req.headers.authorization || req.headers.get?.('authorization'))) || '';
  const raw = String(header).trim();
  if (!raw) return null;
  const [scheme, value] = raw.split(/\s+/);
  if (!value) return null;
  if (String(scheme).toLowerCase() !== 'bearer') return null;
  return value;
}

/**
 * Resolve and validate an admin session.
 * @returns {Promise<{adminKey:string, uid:string|null, sid:string, capabilities:string[],
 *                    granted:Set<string>, adminRecord:object|null, issuedAt:number, expiresAt:number}>}
 * @throws {ApiError} 401 unauthenticated|token-expired|token-revoked · 403 not-admin|
 *                    admin-uid-not-allowlisted|account-blocked|forbidden
 */
export async function resolveAdmin(ctx, { db } = {}) {
  const { config, requestId, ip, userAgent } = ctx;
  const database = db || ctx.dbAdmin;
  const token = bearerToken(ctx.req);
  if (!token) throw e.unauthenticated({ reason: 'missing-token', tokenType: ADMIN_TOKEN_TYPE });

  const verified = verifySessionToken(token, config.admin.sessionSigningKey, { now: ctx.now });
  if (!verified.ok) {
    if (verified.reason === 'expired') throw e.tokenExpired();
    // Signature, type and shape failures all collapse to one opaque 401: never say which.
    throw e.unauthenticated({ reason: 'invalid-token' });
  }
  const { adminKey, uid, sid } = verified.payload;

  // 2 — the session record is re-read on EVERY request. This is the whole revocation mechanism.
  const session = await database.get(`/adminSessions/${sid}`);
  if (!session) throw e.tokenRevoked({ reason: 'session-not-found' });
  if (!isSessionRecordValid(session, { adminKey, sid }, ctx.now)) {
    throw session.revokedAt ? e.tokenRevoked({ reason: 'revoked' }) : e.tokenExpired();
  }

  // 3 — the uid mapping. A token with no uid is the env bootstrap admin, whose adminKey comes from
  //     the token itself; a token WITH a uid must still resolve through `adminUids/<uid>`.
  let resolvedAdminKey = adminKey;
  if (uid) {
    const mapping = await database.get(`/adminUids/${uid}`);
    const mapped = adminKeyFromUidMapping(mapping);
    if (!mapped) {
      await deny(ctx, database, e.notAdmin(), { reason: 'admin-uid-not-mapped', code: 'not-admin', adminKey, uid, sid });
    }
    if (mapped !== adminKey) {
      // The mapping points at somebody else: a forged `adminUids` write must not be honoured, and the
      // mismatch itself is the interesting fact for the owner.
      await deny(ctx, database, e.notAdmin(), {
        reason: 'admin-uid-maps-to-another-admin',
        code: 'not-admin',
        adminKey,
        uid,
        sid,
        target: { path: `/adminUids/${uid}` }
      });
    }
    resolvedAdminKey = mapped;
  }

  // 4 — the env allowlist is decisive even when `adminUids` says otherwise (a forged write to
  //     `adminUids` must not grant access).
  if (uid && config.admin.allowedUids.length && !config.admin.allowedUids.includes(String(uid))) {
    await deny(ctx, database, e.notAllowlisted({ uidPresent: true }), {
      reason: 'uid-not-in-ADMIN_ALLOWED_UIDS',
      code: 'admin-uid-not-allowlisted',
      adminKey: resolvedAdminKey,
      uid,
      sid
    });
  }

  // 5 — the admin record itself: blocked, capabilities, username.
  const adminRecord = (await database.get(`/admins/${resolvedAdminKey}`)) || null;
  if (adminRecord && adminRecord.blocked === true) {
    await deny(ctx, database, e.accountBlocked(), {
      reason: 'admin-record-blocked',
      code: 'account-blocked',
      adminKey: resolvedAdminKey,
      uid,
      sid
    });
  }

  const rawCaps =
    adminRecord && Array.isArray(adminRecord.capabilities) && adminRecord.capabilities.length
      ? adminRecord.capabilities
      : DEFAULT_ADMIN_CAPABILITIES;
  const capabilities = expandWildcards(rawCaps);
  if (!capabilities.length) {
    await deny(ctx, database, e.forbidden({ reason: 'no-capabilities' }), {
      reason: 'admin-record-grants-no-capability',
      adminKey: resolvedAdminKey,
      uid,
      sid
    });
  }

  return {
    adminKey: resolvedAdminKey,
    uid: uid || null,
    sid,
    capabilities,
    granted: new Set(capabilities),
    adminRecord,
    email: adminRecord && typeof adminRecord.email === 'string' ? adminRecord.email : config.admin.email,
    username: adminRecord && typeof adminRecord.username === 'string' ? adminRecord.username : config.admin.username,
    issuedAt: Number(session.issuedAt) || verified.payload.iat,
    expiresAt: Number(session.expiresAt) || verified.payload.exp,
    ttlSeconds: SESSION_TTL_SECONDS
  };
}

/** Capability gate. `403 forbidden` with the capability name, never a hint about the record. */
export function requireCapability(admin, capability) {
  if (!capability) return;
  if (!hasCapability(admin.granted, capability)) throw e.forbidden({ capability });
}

/**
 * D-13 gate for unmasked analytics: `?unmasked=true` is honoured ONLY with
 * `analytics:read-unmasked`, and every honoured call is audit-logged.
 */
export async function resolveUnmasked(ctx, admin, requested) {
  const wants = requested === true || requested === 'true';
  if (!wants) return false;
  if (!hasCapability(admin.granted, 'analytics:read-unmasked')) return false;
  await writeAudit(ctx.dbAdmin, {
    ts: ctx.now,
    action: AUDIT_ACTIONS.ADMIN_UNMASKED_READ,
    result: 'ok',
    actor: { type: 'admin', adminKey: admin.adminKey, uid: admin.uid, sid: admin.sid },
    target: { path: ctx.opId || null },
    requestId: ctx.requestId,
    ip: ctx.ip,
    userAgent: ctx.userAgent,
    meta: { reason: 'unmasked-analytics-read' }
  });
  return true;
}

/** The masked admin identity used in F3 and in audit actors. */
export function adminIdentityForResponse(admin) {
  return {
    adminKey: admin.adminKey,
    email: maskEmail(admin.email || ''),
    username: admin.username || null,
    uid: admin.uid,
    capabilities: admin.capabilities,
    tokenType: ADMIN_TOKEN_TYPE,
    sessionExpiresAt: admin.expiresAt
  };
}
