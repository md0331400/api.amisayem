/**
 * lib/ids.js — identifiers, hashing, time buckets and cursors.
 * Push keys are byte-compatible with Firebase RTDB push ids so that records created by the
 * backend are indistinguishable from records created by the existing clients.
 */
import crypto from 'node:crypto';

const PUSH_ALPHABET = '-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz';
const PUSH_LENGTH = 20; // 8 timestamp chars + 12 random chars, from the 64-char RTDB alphabet

let lastTime = 0;
let lastRandom = new Array(12).fill(0);

/**
 * Firebase-compatible push id (20 characters). The leading '-' every RTDB push key has is not a
 * prefix: it is PUSH_ALPHABET[0], produced naturally because epoch-ms / 64^7 is still 0.
 */
export function pushKey(now = Date.now()) {
  let time = now;
  const chars = new Array(PUSH_LENGTH);
  const duplicate = time === lastTime;
  lastTime = time;
  for (let i = 7; i >= 0; i -= 1) {
    chars[i] = PUSH_ALPHABET[time % 64];
    time = Math.floor(time / 64);
  }
  if (!duplicate) {
    const buf = crypto.randomBytes(12);
    for (let i = 0; i < 12; i += 1) lastRandom[i] = buf[i] % 64;
  } else {
    let i = 11;
    for (; i >= 0; i -= 1) {
      lastRandom[i] += 1;
      if (lastRandom[i] < 64) break;
      lastRandom[i] = 0;
    }
    if (i < 0) return pushKey(now + 1);
  }
  for (let i = 0; i < 12; i += 1) chars[i + 8] = PUSH_ALPHABET[lastRandom[i]];
  return chars.join('');
}

export const PUSH_KEY_RE = /^-[0-9A-Za-z_-]{8,32}$/;
export const SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
export const PACKAGE_RE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$/;
export const IDEMPOTENCY_KEY_RE = /^[0-9a-fA-F-]{16,64}$/;

/**
 * Admin key (`admins/<adminKey>`) — used as a Firebase RTDB path segment, so it may only
 * contain characters that are safe in a path. ASCII letters, digits, `-` and `_`, 1–64
 * characters. Rejects empty/whitespace values, `/`, `.`, `#`, `$`, `[`, `]`, control
 * characters and path traversal (`..`, `a/b`) — all of which contain a character outside
 * this class. Test the value as-is: never trim or transform it first, or a key with
 * leading/trailing spaces would silently become a different key.
 */
export const ADMIN_KEY_RE = /^[A-Za-z0-9_-]{1,64}$/;

/** `req_…` request id, returned in `X-Request-Id` and written to the audit log. */
export function newRequestId() {
  return `req_${crypto.randomBytes(10).toString('base64url').replace(/[-_]/g, (c) => (c === '-' ? 'A' : 'B'))}`;
}

export function randomBytesBase64(n) {
  return crypto.randomBytes(n).toString('base64');
}

export function randomHex(n) {
  return crypto.randomBytes(n).toString('hex');
}

export function sha256(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

export function sha256b64(value) {
  return crypto.createHash('sha256').update(String(value)).digest('base64');
}

export function hmacSha256b64url(key, message) {
  return crypto.createHmac('sha256', key).update(message).digest('base64url');
}

/** Length-independent equality check for strings (no early exit on length mismatch leaks nothing). */
export function constantTimeEqual(a, b) {
  const ba = Buffer.from(String(a ?? ''));
  const bb = Buffer.from(String(b ?? ''));
  const hashA = crypto.createHash('sha256').update(ba).digest();
  const hashB = crypto.createHash('sha256').update(bb).digest();
  return crypto.timingSafeEqual(hashA, hashB) && ba.length === bb.length;
}

export function base64url(input) {
  return Buffer.from(typeof input === 'string' ? input : JSON.stringify(input)).toString('base64url');
}

export function fromBase64url(text) {
  return Buffer.from(String(text), 'base64url').toString('utf8');
}

/** `analytics/daily/<YYYY-MM-DD>` — identical rule to the website's `api/visit.js` (UTC). */
export function dayKey(ts = Date.now()) {
  return new Date(ts).toISOString().slice(0, 10);
}

/** `yyyymmddHH` hour bucket (plan §3, D-1). */
export function hourKey(ts = Date.now()) {
  return new Date(ts).toISOString().slice(0, 13).replace(/[-T]/g, '');
}

/**
 * Bucket label for a rate-limit window. The bucket encodes the window size so that a class
 * with several windows (auth-attempt = 10/15 min AND 20/hour) uses distinct leaves under the
 * same `rateLimits/<class>/<identity>/` node, and cleanup can delete whole expired buckets.
 * @param {number} windowMs
 * @returns {string} e.g. `m1-202611221324` (1-minute window) or `h-2026112213`
 */
export function windowBucket(windowMs, ts = Date.now(), prefix = '') {
  const n = Math.floor(ts / windowMs);
  const label = prefix || (windowMs >= 3600000 ? 'h' : windowMs >= 900000 ? 'q' : 'm');
  return `${label}${windowMs / 60000}-${n}`;
}

/** Seconds until the current window ends — used for `Retry-After` and `X-RateLimit-Reset`. */
export function windowResetSeconds(windowMs, ts = Date.now()) {
  return Math.max(1, Math.ceil(((Math.floor(ts / windowMs) + 1) * windowMs - ts) / 1000));
}

export function dayBucket(ts = Date.now()) {
  return new Date(ts).toISOString().slice(0, 10).replace(/-/g, '');
}

export function previousDayBucket(ts = Date.now()) {
  return dayBucket(ts - 86400000);
}

/** Opaque, tamper-evident list cursor. */
export function encodeCursor(payload) {
  return base64url(JSON.stringify(payload));
}

export function decodeCursor(text) {
  try {
    const value = JSON.parse(fromBase64url(text));
    return value && typeof value === 'object' ? value : null;
  } catch {
    return null;
  }
}

/** `ETag` payload fingerprint — sha256 truncated to 16 hex chars (contract §1.7). */
export function payloadEtag(body) {
  return `"${sha256(typeof body === 'string' ? body : JSON.stringify(body)).slice(0, 16)}"`;
}

/** sha256 of an IP + a fingerprint of the user agent, for anonymous rate-limit identities. */
export function anonymousIdentity(ip, userAgent) {
  const uaHash = sha256(String(userAgent || '')).slice(0, 16);
  return sha256(`${String(ip || 'unknown')}|${uaHash}`).slice(0, 32);
}

export function hashSecret(value, salt = '') {
  return sha256(`${value}|${salt}`);
}
