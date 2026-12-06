/**
 * lib/services/phone.js — phone normalization, matching and the `userPhones` index.
 *
 * Ported from AUTHENTICATION-FLOW.md §6, which is explicit because production holds a MIX of formats
 * ([PROD-RO] `number` lengths 12×11, 14×2, 10×2, 13×1, 8×1) and careless matching would either lock
 * people out or merge two different people.
 *
 * Compatibility rule preserved: when either side is not normalizable, matching falls back to
 * `clean(input) === clean(stored)` — today's exact-string behaviour.
 *
 * The index pepper is DERIVED, not a new environment variable: the owner approved a closed list of
 * env names and `PHONE_INDEX_PEPPER` is not on it. It is HKDF-SHA256 over the existing
 * `ADMIN_SESSION_SIGNING_KEY` with a fixed context string, so the index keys are stable across
 * instances and are not the raw signing key. This deviation from §6's literal wording is recorded in
 * the S3-00 reconciliation report.
 */
import crypto from 'node:crypto';
import { sha256 } from '../ids.js';

export const PHONE_ALLOWED_CHARS = /^[0-9+()\-.\s]+$/;

export function cleanPhone(input) {
  return String(input ?? '').trim().replace(/[\s\-().]/g, '');
}

/**
 * `normalizePhone(input, defaultCountry = 'BD')` — §6 steps 1-8.
 * @returns {{valid:boolean, normalized:string|null, raw:string, reason?:string, normalizable?:boolean}}
 */
export function normalizePhone(input, defaultCountry = 'BD') {
  if (typeof input !== 'string') return { valid: false, normalized: null, raw: '', reason: 'not-a-string', normalizable: false };
  const trimmed = input.trim();
  if (!trimmed) return { valid: false, normalized: null, raw: '', reason: 'empty', normalizable: false };
  if (trimmed.length > 20) return { valid: false, normalized: null, raw: trimmed, reason: 'too-long', normalizable: false };
  if (!PHONE_ALLOWED_CHARS.test(trimmed)) {
    return { valid: false, normalized: null, raw: trimmed, reason: 'control-character', normalizable: false };
  }

  const cleaned = cleanPhone(trimmed); // step 2
  if (cleaned.startsWith('+')) {
    // step 3 — an E.164 candidate
    const digits = cleaned.slice(1);
    if (!/^[0-9]{8,15}$/.test(digits)) return { valid: false, normalized: null, raw: cleaned, reason: 'e164-length', normalizable: false };
    return { valid: true, normalized: `+${digits}`, raw: cleaned };
  }
  const withPlus = cleaned.startsWith('00') ? `+${cleaned.slice(2)}` : cleaned; // step 4
  const digits = withPlus.replace(/^\+/, '');
  if (withPlus.startsWith('+') && /^[0-9]{8,15}$/.test(digits)) return { valid: true, normalized: withPlus, raw: cleaned };
  if (digits.startsWith('880') && digits.length === 13) return { valid: true, normalized: `+${digits}`, raw: cleaned }; // step 5
  if (defaultCountry === 'BD') {
    if (digits.startsWith('0') && digits.length === 11) return { valid: true, normalized: `+880${digits.slice(1)}`, raw: cleaned }; // step 6
    if (digits.startsWith('1') && digits.length === 10) return { valid: true, normalized: `+880${digits}`, raw: cleaned }; // step 7
  }
  return { valid: false, normalized: null, raw: cleaned, reason: 'not-normalizable', normalizable: false }; // step 8
}

/** §6 matching rule. */
export function phoneMatches(input, stored) {
  const a = normalizePhone(input);
  const b = normalizePhone(stored);
  if (a.valid && b.valid) return a.normalized === b.normalized;
  const left = cleanPhone(input);
  const right = cleanPhone(stored);
  return Boolean(left) && left === right;
}

/** The derived pepper (see the header comment). Never logged, never returned to a client. */
export function phonePepper(config) {
  return crypto
    .hkdfSync('sha256', Buffer.from(String(config.admin.sessionSigningKey), 'utf8'), Buffer.from('sayem-webstore-phone-index-v1'), Buffer.from('userPhones'), 32)
    .toString('base64');
}

/** `userPhones/<sha256(E.164 + pepper)>` — the index key of §6. */
export function phoneIndexKey(normalizedE164, config) {
  return sha256(`${String(normalizedE164)}${phonePepper(config)}`);
}

/**
 * Find user records whose stored `number` matches the submitted phone.
 * Returns `{matches:[{key, record}], ambiguous:boolean}` — the ambiguity guard of §6: NEVER pick one,
 * never merge, never rewrite a stored `number`.
 */
export async function findUsersByPhone(ctx, phone) {
  const submitted = normalizePhone(phone);
  const indexKey = submitted.valid ? phoneIndexKey(submitted.normalized, ctx.config) : null;
  const matches = [];

  if (indexKey) {
    const indexed = await ctx.dbAdmin.get(`/userPhones/${indexKey}`);
    if (indexed && typeof indexed === 'object' && indexed.key) {
      const record = await ctx.dbAdmin.get(`/users/${indexed.key}`);
      if (record && typeof record === 'object') matches.push({ key: indexed.key, record, via: 'index' });
    }
  }

  // The index is optional and may not be backfilled (D-14 forbids rewriting stored identity data),
  // so the authoritative scan of `users` still runs. 18 records today; bounded and server-side only.
  const users = (await ctx.dbAdmin.get('/users')) || null;
  if (users && typeof users === 'object') {
    for (const [key, record] of Object.entries(users)) {
      if (!record || typeof record !== 'object') continue;
      if (matches.some((m) => m.key === key)) continue;
      if (phoneMatches(phone, record.number)) matches.push({ key, record, via: 'scan' });
    }
  }
  return { matches, ambiguous: matches.length > 1, normalized: submitted.valid ? submitted.normalized : null };
}
