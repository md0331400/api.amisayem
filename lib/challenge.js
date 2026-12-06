/**
 * lib/challenge.js — the F1 single-use login challenge (contract F1, AUTHENTICATION-FLOW.md §9.1).
 *
 * HMAC-SHA256(`ADMIN_CHALLENGE_HMAC_KEY`) over `{identifier, adminKey, issuedAt, nonce}`, 5-minute
 * TTL, burned on success and after 5 TOTP attempts. It is NOT a bearer credential for anything else.
 * State (consumed flag + attempt counter) lives in RTDB under `adminChallenges/<sha256(token)>` so
 * that burning works across function instances — a per-instance Map would not be a rate limit.
 */
import crypto from 'node:crypto';
import { base64url, constantTimeEqual, fromBase64url, randomHex, sha256 } from './ids.js';

export const CHALLENGE_TTL_MS = 5 * 60 * 1000;
export const CHALLENGE_MAX_TOTP_ATTEMPTS = 5;
const VERSION = 'c1';

function mac(keyMaterial, message) {
  const raw = Buffer.from(String(keyMaterial), 'base64');
  const key = raw.length >= 16 ? raw : Buffer.from(sha256(String(keyMaterial)), 'hex');
  return crypto.createHmac('sha256', key).update(message).digest('base64url');
}

export function issueChallenge({ identifier, adminKey, uid = null }, keyMaterial, now = Date.now()) {
  const nonce = randomHex(12);
  const payload = { v: VERSION, identifier: String(identifier), adminKey: String(adminKey), uid: uid === null ? null : String(uid), iat: now, nonce };
  const body = base64url(JSON.stringify(payload));
  const token = `${body}.${mac(keyMaterial, body)}`;
  return {
    token,
    expiresIn: Math.floor(CHALLENGE_TTL_MS / 1000),
    recordKey: sha256(token),
    record: { adminKey: String(adminKey), identifier: String(identifier), uid: uid === null ? null : String(uid), issuedAt: now, expiresAt: now + CHALLENGE_TTL_MS, consumedAt: null, attempts: 0 }
  };
}

export function verifyChallenge(token, keyMaterial, { now = Date.now() } = {}) {
  const raw = String(token ?? '').trim();
  if (!raw.includes('.')) return { ok: false, reason: 'malformed' };
  const [body, signature] = raw.split('.');
  if (!body || !signature) return { ok: false, reason: 'malformed' };
  if (!constantTimeEqual(mac(keyMaterial, body), signature)) return { ok: false, reason: 'bad-signature' };
  let payload;
  try {
    payload = JSON.parse(fromBase64url(body));
  } catch {
    return { ok: false, reason: 'malformed' };
  }
  if (!payload || payload.v !== VERSION || !payload.adminKey) return { ok: false, reason: 'malformed' };
  if (Number(payload.iat) + CHALLENGE_TTL_MS <= now) return { ok: false, reason: 'expired', payload };
  return { ok: true, payload, recordKey: sha256(raw) };
}
