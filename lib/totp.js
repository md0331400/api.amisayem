/**
 * lib/totp.js — RFC 6238 TOTP (SHA-1, 6 digits, 30 s), secret encryption at rest, recovery codes
 * and the inline-SVG QR code required by F5. Plan task S3-06; crypto parameters from
 * AUTHENTICATION-FLOW.md §9.2/§9.3 and RTDB-DATA-MAPPING.md §8.
 *
 * The TOTP secret never leaves the backend in plaintext: at rest it is an AES-256-GCM envelope
 * keyed by `TOTP_MASTER_KEY` (env only — never in RTDB, never in a response, never in a log).
 */
import crypto from 'node:crypto';
import qrcode from 'qrcode-generator';
import { constantTimeEqual, randomBytesBase64 } from './ids.js';
import { saltedSha256, newSalt } from './password.js';

export const TOTP_PARAMS = Object.freeze({ algorithm: 'SHA1', digits: 6, period: 30, window: 1 });
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buffer) {
  const bytes = Buffer.from(buffer);
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(text) {
  const clean = String(text || '').toUpperCase().replace(/=+$/g, '').replace(/\s/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error('invalid base32 character');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** 20 random bytes → 32-character base32 secret (AUTHENTICATION-FLOW.md §9.2). */
export function generateSecret(bytes = 20) {
  return base32Encode(crypto.randomBytes(bytes));
}

export function hotp(secretBase32, counter, digits = TOTP_PARAMS.digits) {
  const key = base32Decode(secretBase32);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const digest = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  return String(binary % 10 ** digits).padStart(digits, '0');
}

export function totpStep(now = Date.now(), period = TOTP_PARAMS.period) {
  return Math.floor(now / 1000 / period);
}

export function totpAt(secretBase32, now = Date.now()) {
  return hotp(secretBase32, totpStep(now));
}

/**
 * Verify a presented code against steps `t-1, t, t+1`.
 * @returns {{ok:boolean, step?:number, reason?:string}}
 */
export function verifyTotp(secretBase32, code, { now = Date.now(), window = TOTP_PARAMS.window } = {}) {
  const presented = String(code ?? '').trim();
  if (!/^[0-9]{6}$/.test(presented)) return { ok: false, reason: 'malformed' };
  const current = totpStep(now);
  for (let offset = -window; offset <= window; offset += 1) {
    const step = current + offset;
    if (step < 0) continue;
    if (constantTimeEqual(hotp(secretBase32, step), presented)) return { ok: true, step };
  }
  return { ok: false, reason: 'mismatch' };
}

// ---------- AES-256-GCM envelope for the secret at rest ----------

function masterKey(material) {
  const raw = Buffer.from(String(material), 'base64');
  if (raw.length !== 32) throw new Error('TOTP_MASTER_KEY must decode to exactly 32 bytes');
  return raw;
}

export function encryptSecret(secretBase32, masterKeyMaterial, now = Date.now()) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', masterKey(masterKeyMaterial), iv);
  const ct = Buffer.concat([cipher.update(String(secretBase32), 'utf8'), cipher.final()]);
  return {
    v: 1,
    alg: 'aes-256-gcm',
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ct: ct.toString('base64'),
    createdAt: now,
    status: 'pending',
    lastAcceptedStep: 0
  };
}

export function decryptSecret(record, masterKeyMaterial) {
  if (!record || record.alg !== 'aes-256-gcm' || record.v !== 1) throw new Error('unsupported TOTP envelope');
  const decipher = crypto.createDecipheriv('aes-256-gcm', masterKey(masterKeyMaterial), Buffer.from(record.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(record.tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(record.ct, 'base64')), decipher.final()]).toString('utf8');
}

// ---------- recovery codes ----------

export const RECOVERY_CODE_COUNT = 10;
const PENDING_TTL_MS = 15 * 60 * 1000;
export { PENDING_TTL_MS };

function randomWord(len = 4) {
  const bytes = crypto.randomBytes(len);
  let out = '';
  for (const b of bytes) out += 'abcdefghijklmnopqrstuvwxyz'[b % 26];
  return out;
}

/** Generate 10 single-use recovery codes shaped like `abcd-efgh-1` (contract F6 example). */
export function generateRecoveryCodes(count = RECOVERY_CODE_COUNT) {
  return Array.from({ length: count }, (_, i) => `${randomWord()}-${randomWord()}-${i + 1}`);
}

/** Store only `sha256(code + per-code salt)`; the record key is a sha256 prefix (mapping §3). */
export function hashRecoveryCodes(codes) {
  const records = {};
  for (const code of codes) {
    const salt = newSalt(16);
    const hash = saltedSha256(code, salt);
    records[hash.slice(0, 16)] = { hash, salt, usedAt: null, createdAt: Date.now() };
  }
  return records;
}

/**
 * Find a presented recovery code among stored hashes. Constant-time per candidate; every candidate
 * is checked so timing does not reveal how many codes exist.
 * @returns {string|null} the record key to mark as used
 */
export function matchRecoveryCode(storedRecords, code) {
  const presented = String(code ?? '').trim();
  if (!presented) return null;
  let match = null;
  for (const [recordKey, record] of Object.entries(storedRecords || {})) {
    if (!record || record.usedAt) continue;
    if (constantTimeEqual(saltedSha256(presented, record.salt), record.hash) && match === null) match = recordKey;
  }
  return match;
}

// ---------- otpauth URL + inline SVG QR (no image service, no file storage) ----------

function safeDecode(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

export function buildOtpauthUrl({ secret, issuer, label, accountName }) {
  // `TOTP_ISSUER` is stored percent-encoded (`Sayem%20WebStore`, as the contract's example URL shows)
  // and URLSearchParams encodes again — decode first so the query carries exactly one level.
  const issuerText = safeDecode(String(issuer || 'Sayem WebStore'));
  const account = String(accountName || '');
  const labelText = `${String(label || 'Webstore Admin Panel')}:${account}`;
  // encodeURIComponent (not URLSearchParams) so a space is `%20`, exactly as the contract's example
  // URL shows: `issuer=Sayem%20WebStore`. Authenticators accept both, but the documented form wins.
  const params = [
    `secret=${encodeURIComponent(secret)}`,
    `issuer=${encodeURIComponent(issuerText)}`,
    `algorithm=${TOTP_PARAMS.algorithm}`,
    `digits=${TOTP_PARAMS.digits}`,
    `period=${TOTP_PARAMS.period}`
  ];
  return `otpauth://totp/${encodeURIComponent(labelText).replace(/%3A/g, ':')}?${params.join('&')}`;
}

export function buildQrSvg(text, cellSize = 4) {
  const qr = qrcode(0, 'M');
  qr.addData(String(text));
  qr.make();
  return qr.createSvgTag({ cellSize, margin: 2, scalable: true });
}

export function newEnrollment({ masterKey, issuer, label, accountName, now = Date.now() }) {
  const secret = generateSecret();
  const record = encryptSecret(secret, masterKey, now);
  const otpauthUrl = buildOtpauthUrl({ secret, issuer, label, accountName });
  return { record, secret, otpauthUrl, qrSvg: buildQrSvg(otpauthUrl), expiresAt: now + PENDING_TTL_MS };
}

export function isPendingExpired(record, now = Date.now()) {
  if (!record) return true;
  const createdAt = Number(record.createdAt) || 0;
  return now - createdAt > PENDING_TTL_MS;
}

export function newSecretMaterial() {
  return randomBytesBase64(32);
}
