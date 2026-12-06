/**
 * lib/admin-token.js — the D-20 module: `backend-session`, the ONLY admin token type.
 *
 * Owner decision 2026-11-22 (docs/api/STEP-2-FINAL-DECISIONS.md §0.4):
 *  • one token type, one verification path — `firebase-custom` is REJECTED and appears nowhere in
 *    this codebase as a mode, an alternative, a fallback or a compatibility branch;
 *  • HMAC-SHA256 over `{adminKey, uid, sid, iat, exp}`, 1 h lifetime, key from env only;
 *  • `adminSessions/<sid>` is re-checked on EVERY admin request, so revocation is immediate;
 *  • the client can never negotiate a token type: identification by User-Agent/Origin/X-Client is
 *    forbidden, and the request schema is closed (see lib/validate.js and handlers/admin-auth.js).
 */
import crypto from 'node:crypto';
import { base64url, constantTimeEqual, fromBase64url, randomHex, sha256 } from './ids.js';

export const ADMIN_TOKEN_TYPE = 'admin-session';
export const SESSION_TTL_SECONDS = 3600;
const VERSION = 'b1';

function signingKey(material) {
  const raw = Buffer.from(String(material), 'base64');
  const key = raw.length === 32 ? raw : Buffer.from(sha256(String(material)), 'hex');
  if (key.length !== 32) throw new Error('ADMIN_SESSION_SIGNING_KEY must provide 32 bytes of key material');
  return key;
}

function sign(payloadB64, keyMaterial) {
  return crypto.createHmac('sha256', signingKey(keyMaterial)).update(payloadB64).digest('base64url');
}

/**
 * @param {{adminKey:string, uid?:string|null, sid?:string, issuedAt?:number}} claims
 * @returns {{token:string, sid:string, issuedAt:number, expiresAt:number}}
 */
export function issueSessionToken(claims, keyMaterial, { now = Date.now(), ttlSeconds = SESSION_TTL_SECONDS } = {}) {
  const sid = claims.sid || randomHex(16);
  const issuedAt = Number(claims.now ?? now);
  const expiresAt = issuedAt + ttlSeconds * 1000;
  const payload = {
    v: VERSION,
    typ: ADMIN_TOKEN_TYPE,
    adminKey: String(claims.adminKey),
    uid: claims.uid === undefined || claims.uid === null ? null : String(claims.uid),
    sid,
    iat: issuedAt,
    exp: expiresAt
  };
  const payloadB64 = base64url(JSON.stringify(payload));
  return { token: `${payloadB64}.${sign(payloadB64, keyMaterial)}`, sid, issuedAt, expiresAt, payload };
}

/**
 * Verify signature and expiry. Returns `{ok:false, reason}` instead of throwing so the caller can
 * map the reason onto the contract's 401 codes without leaking detail.
 */
export function verifySessionToken(token, keyMaterial, { now = Date.now() } = {}) {
  const raw = String(token ?? '').trim();
  if (!raw || !raw.includes('.')) return { ok: false, reason: 'malformed' };
  const [payloadB64, signature] = raw.split('.');
  if (!payloadB64 || !signature) return { ok: false, reason: 'malformed' };
  const expected = sign(payloadB64, keyMaterial);
  if (!constantTimeEqual(expected, signature)) return { ok: false, reason: 'bad-signature' };
  let payload;
  try {
    payload = JSON.parse(fromBase64url(payloadB64));
  } catch {
    return { ok: false, reason: 'malformed' };
  }
  if (!payload || payload.typ !== ADMIN_TOKEN_TYPE || payload.v !== VERSION) return { ok: false, reason: 'wrong-type' };
  if (!payload.adminKey || !payload.sid) return { ok: false, reason: 'malformed' };
  if (Number(payload.exp) <= now) return { ok: false, reason: 'expired', payload };
  return { ok: true, payload };
}

/** The `adminSessions/<sid>` record written at issuance and deleted on revocation. */
export function sessionRecord({ adminKey, uid, sid, issuedAt, expiresAt, ip, userAgent }) {
  return {
    adminKey: String(adminKey),
    uid: uid === undefined || uid === null ? null : String(uid),
    sid: String(sid),
    issuedAt: Number(issuedAt),
    expiresAt: Number(expiresAt),
    ipHash: sha256(String(ip || 'unknown')).slice(0, 32),
    userAgentHash: sha256(String(userAgent || '')).slice(0, 32),
    revokedAt: null
  };
}

export function isSessionRecordValid(record, { adminKey, sid }, now = Date.now()) {
  if (!record || typeof record !== 'object') return false;
  if (record.revokedAt) return false;
  if (String(record.adminKey) !== String(adminKey)) return false;
  if (String(record.sid) !== String(sid)) return false;
  if (Number(record.expiresAt) <= now) return false;
  return true;
}
