/**
 * lib/password.js — password verifiers (scrypt) and constant-time comparison.
 *
 * Format of `ADMIN_PASSWORD_VERIFIER` and of every stored verifier (API-CONTRACT.md §8.1):
 *   scrypt$N$r$p$<salt base64>$<hash base64>
 * Production target parameters: N=32768, r=8, p=1, 16-byte salt, 32-byte hash.
 *
 * A plaintext password is never stored, never returned, never logged, and never written to RTDB by
 * this backend. The legacy plaintext `users/<key>.password` field is only ever READ during a B2
 * migration, and B2 ALWAYS clears it on a successful migration (migration fix #4, 2026-12-06 —
 * the old `ALLOW_LEGACY_PASSWORD_CLEAR` flag is deprecated and ignored).
 */
import crypto from 'node:crypto';
import { constantTimeEqual } from './ids.js';

export const SCRYPT_DEFAULTS = Object.freeze({ N: 32768, r: 8, p: 1, keylen: 32, saltBytes: 16 });
const MAXMEM_FOR_32768 = 256 * 1024 * 1024;

export function parseVerifier(verifier) {
  const parts = String(verifier || '').split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return null;
  const [, N, r, p, saltB64, hashB64] = parts;
  const salt = Buffer.from(saltB64, 'base64');
  const hash = Buffer.from(hashB64, 'base64');
  const n = Number(N);
  const rr = Number(r);
  const pp = Number(p);
  if (!salt.length || !hash.length || !Number.isFinite(n) || !Number.isFinite(rr) || !Number.isFinite(pp)) return null;
  return { alg: 'scrypt', N: n, r: rr, p: pp, salt, hash, keylen: hash.length };
}

export function serializeVerifier({ N, r, p, salt, hash }) {
  return `scrypt$${N}$${r}$${p}$${Buffer.from(salt).toString('base64')}$${Buffer.from(hash).toString('base64')}`;
}

function scryptSync(password, salt, { N, r, p, keylen }) {
  return crypto.scryptSync(Buffer.from(String(password), 'utf8'), salt, keylen, { N, r, p, maxmem: MAXMEM_FOR_32768 });
}

/** Create a verifier for a password. Used by the owner-run seeding script and by tests. */
export function createVerifier(password, params = SCRYPT_DEFAULTS, salt = crypto.randomBytes(params.saltBytes)) {
  const hash = scryptSync(password, salt, params);
  return serializeVerifier({ N: params.N, r: params.r, p: params.p, salt, hash });
}

/** Verify a password against a verifier string. Returns false for a malformed verifier. */
export function verifyPassword(verifier, password) {
  const parsed = typeof verifier === 'string' ? parseVerifier(verifier) : verifier;
  if (!parsed) return false;
  let candidate;
  try {
    candidate = scryptSync(password ?? '', parsed.salt, parsed);
  } catch {
    return false;
  }
  return crypto.timingSafeEqual(candidate, parsed.hash);
}

/**
 * Compare a submitted password with a LEGACY plaintext value in constant time.
 * Used only by B2 (storefront migration) and, when `ADMIN_LEGACY_RTDB_FALLBACK=true`, by F1.
 */
export function comparePlaintext(stored, submitted) {
  return constantTimeEqual(String(stored ?? ''), String(submitted ?? ''));
}

/** Recovery codes and idempotency records are stored only as salted SHA-256 (never reversible). */
export function saltedSha256(value, salt) {
  return crypto.createHash('sha256').update(`${String(value)}${String(salt)}`).digest('hex');
}

export function newSalt(bytes = 16) {
  return crypto.randomBytes(bytes).toString('base64');
}

/** Password policy: 6–128 characters, matching the website's signup rule (`app.js:1298`). */
export function passwordPolicyFailure(password) {
  const value = typeof password === 'string' ? password : '';
  if (value.length < 6) return 'too-short';
  if (value.length > 128) return 'too-long';
  return null;
}

/**
 * The `credentials/<uid>` and `credentials/admin/<adminKey>` record shape of
 * RTDB-DATA-MAPPING.md §2, ready to write. `salt`/`hash` are BASE64 STRINGS — a Buffer would be
 * serialized by RTDB as an object of byte indices, which no verifier could ever read back.
 */
export function verifierRecord(password, params = SCRYPT_DEFAULTS) {
  const parsed = parseVerifier(createVerifier(password, params));
  const now = Date.now();
  return {
    v: 1,
    alg: 'scrypt',
    N: parsed.N,
    r: parsed.r,
    p: parsed.p,
    keylen: parsed.keylen,
    salt: Buffer.isBuffer(parsed.salt) ? parsed.salt.toString('base64') : String(parsed.salt),
    hash: Buffer.isBuffer(parsed.hash) ? parsed.hash.toString('base64') : String(parsed.hash),
    createdAt: now,
    updatedAt: now
  };
}

/** Rebuild the `scrypt$N$r$p$salt$hash` string from a stored record (both shapes accepted). */
export function verifierFromRecord(record) {
  if (!record || typeof record !== 'object') return null;
  if (typeof record.verifier === 'string' && record.verifier.startsWith('scrypt$')) return record.verifier;
  if (record.alg !== 'scrypt' || !record.salt || !record.hash) return null;
  const salt = Buffer.isBuffer(record.salt) ? record.salt.toString('base64') : String(record.salt);
  const hash = Buffer.isBuffer(record.hash) ? record.hash.toString('base64') : String(record.hash);
  return `scrypt$${Number(record.N) || SCRYPT_DEFAULTS.N}$${Number(record.r) || SCRYPT_DEFAULTS.r}$${Number(record.p) || SCRYPT_DEFAULTS.p}$${salt}$${hash}`;
}
