/**
 * lib/validate.js — CLOSED request schemas (plan task S3-04).
 *
 * Every operation declares the exact fields it accepts. An unknown field is rejected with
 * `422 unexpected-field` BEFORE any verification, database read or crypto work happens — this is what
 * makes F2's token mode non-negotiable (a `tokenMode`/`client`/`platform` field never reaches the
 * issuing code) and what stops a caller from smuggling `url`/`link`/`href` into D1.
 */
import { e } from './errors.js';
import { IDEMPOTENCY_KEY_RE, PACKAGE_RE, PUSH_KEY_RE, SLUG_RE } from './ids.js';
import { AD_PLACEMENTS, checkAssetUrl, checkDownloadUrl } from './policy.js';

const TYPES = new Set(['string', 'number', 'integer', 'boolean', 'object', 'array', 'any']);

function typeOf(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  if (Number.isInteger(value)) return 'integer';
  return typeof value;
}

function matches(type, value) {
  const actual = typeOf(value);
  if (type === 'any') return true;
  if (type === 'number') return actual === 'number' || actual === 'integer';
  if (type === 'integer') return actual === 'integer' || (actual === 'number' && Number.isInteger(value));
  if (type === 'string') return actual === 'string';
  return actual === type;
}

/**
 * @param {object} schema map of field → rule
 *   {type, required, min, max, minLength, maxLength, pattern, enum, integer, items, fields, nullable}
 * @param {*} value
 * @param {string} path
 * @returns {string[]} list of `{field, rule}` failures
 */
function checkField(schema, value, path, failures) {
  const rule = schema;
  if (value === undefined || value === null) {
    if (value === null && rule.nullable) return;
    if (rule.required) failures.push({ field: path, rule: 'required' });
    return;
  }
  if (!matches(rule.type || 'any', value)) {
    failures.push({ field: path, rule: `type:${rule.type || 'any'}` });
    return;
  }
  if (rule.enum && !rule.enum.includes(value)) failures.push({ field: path, rule: `enum:${rule.enum.join('|')}` });
  if (rule.pattern && !rule.pattern.test(String(value))) failures.push({ field: path, rule: `pattern:${rule.pattern.source.slice(0, 40)}` });
  if ((rule.type === 'string' || rule.type === undefined) && typeof value === 'string') {
    if (rule.minLength !== undefined && value.length < rule.minLength) failures.push({ field: path, rule: `minLength:${rule.minLength}` });
    if (rule.maxLength !== undefined && value.length > rule.maxLength) failures.push({ field: path, rule: `maxLength:${rule.maxLength}` });
  }
  if (rule.type === 'number' || rule.type === 'integer') {
    if (rule.min !== undefined && value < rule.min) failures.push({ field: path, rule: `min:${rule.min}` });
    if (rule.max !== undefined && value > rule.max) failures.push({ field: path, rule: `max:${rule.max}` });
  }
  if (rule.type === 'array') {
    if (rule.minItems !== undefined && value.length < rule.minItems) failures.push({ field: path, rule: `minItems:${rule.minItems}` });
    if (rule.maxItems !== undefined && value.length > rule.maxItems) failures.push({ field: path, rule: `maxItems:${rule.maxItems}` });
    if (rule.itemType) {
      value.forEach((item, index) => {
        if (!matches(rule.itemType, item)) failures.push({ field: `${path}[${index}]`, rule: `type:${rule.itemType}` });
        else if (rule.itemEnum && !rule.itemEnum.includes(item)) failures.push({ field: `${path}[${index}]`, rule: `enum:${rule.itemEnum.join('|')}` });
        else if (rule.itemMaxLength && String(item).length > rule.itemMaxLength) failures.push({ field: `${path}[${index}]`, rule: `maxLength:${rule.itemMaxLength}` });
      });
    }
  }
  if (rule.type === 'object' && rule.fields) {
    for (const key of Object.keys(value)) {
      if (!(key in rule.fields)) failures.push({ field: `${path}.${key}`, rule: 'unexpected-field' });
    }
    for (const [key, sub] of Object.entries(rule.fields)) checkField(sub, value[key], `${path}.${key}`, failures);
  }
  if (rule.maxBytes && Buffer.byteLength(JSON.stringify(value)) > rule.maxBytes) {
    failures.push({ field: path, rule: `maxBytes:${rule.maxBytes}` });
  }
}

/**
 * Validate a body against a closed schema.
 * @returns the sanitized body containing ONLY declared fields.
 */
export function validateBody(schema, body, { allowEmpty = true } = {}) {
  const value = body === undefined || body === null ? {} : body;
  if (typeof value !== 'object' || Array.isArray(value)) throw e.validation([{ field: '(body)', rule: 'type:object' }]);
  if (!Object.keys(value).length && !allowEmpty) throw e.validation([{ field: '(body)', rule: 'required' }]);

  const unexpected = Object.keys(value).filter((key) => !(key in schema));
  if (unexpected.length) throw e.unexpectedField(unexpected);

  const failures = [];
  for (const [key, rule] of Object.entries(schema)) checkField(rule, value[key], key, failures);
  if (failures.length) throw e.validation(failures);

  const out = {};
  for (const key of Object.keys(schema)) if (value[key] !== undefined) out[key] = value[key];
  return out;
}

/** Validate query parameters against a closed schema (unknown parameter → 422). */
export function validateQuery(schema, query) {
  const source = { ...(query || {}) };
  const unexpected = Object.keys(source).filter((key) => !(key in schema));
  if (unexpected.length) throw e.unexpectedField(unexpected);
  const failures = [];
  for (const [key, rule] of Object.entries(schema)) {
    let raw = source[key];
    if (raw === undefined || raw === '') {
      if (rule.required) failures.push({ field: key, rule: 'required' });
      continue;
    }
    if (rule.type === 'integer' || rule.type === 'number') {
      const parsed = Number(raw);
      if (!Number.isFinite(parsed)) {
        failures.push({ field: key, rule: `type:${rule.type}` });
        continue;
      }
      raw = parsed;
      if (rule.type === 'integer' && !Number.isInteger(parsed)) {
        failures.push({ field: key, rule: 'type:integer' });
        continue;
      }
      source[key] = raw;
    } else if (rule.type === 'boolean') {
      if (raw === 'true') source[key] = true;
      else if (raw === 'false') source[key] = false;
      else failures.push({ field: key, rule: 'type:boolean' });
      continue;
    } else {
      source[key] = String(raw);
    }
    checkField(rule, source[key], key, failures);
  }
  if (failures.length) throw e.validation(failures);
  const out = {};
  for (const key of Object.keys(schema)) if (source[key] !== undefined && source[key] !== '') out[key] = source[key];
  return out;
}

/** Path parameter validation with the contract's patterns. */
export function requirePushKey(value, what = 'key') {
  const v = String(value ?? '').trim();
  if (!PUSH_KEY_RE.test(v)) throw e.validation([{ field: what, rule: 'pattern:rtdb-push-key' }]);
  return v;
}

export function requireSlug(value) {
  const v = String(value ?? '').trim();
  if (!SLUG_RE.test(v) || v.length > 120) throw e.validation([{ field: 'slug', rule: 'pattern:slug' }]);
  return v;
}

export function requirePackageName(value) {
  const v = String(value ?? '').trim();
  if (!v || v.length > 128 || !PACKAGE_RE.test(v)) throw new (e.invalidRequest().constructor)(400, 'invalid-package', 'packageName must be an Android package id (e.g. com.example.app).');
  return v;
}

export function requireVersionCode(value) {
  const raw = String(value ?? '').trim();
  const n = Number(raw);
  if (!raw || !Number.isInteger(n) || n < 0 || n > 2147483647) {
    throw new (e.invalidRequest().constructor)(400, 'invalid-version-code', 'versionCode must be a non-negative integer.');
  }
  return n;
}

export function requireIdempotencyKey(headerValue, bodyValue, { required = true } = {}) {
  const header = headerValue === undefined || headerValue === null ? '' : String(headerValue).trim();
  const body = bodyValue === undefined || bodyValue === null ? '' : String(bodyValue).trim();
  if (!header && !body) {
    if (required) throw e.invalidRequest({ reason: 'idempotency-key-required' });
    return null;
  }
  if (header && body && header !== body) throw e.invalidRequest({ reason: 'idempotency-key-mismatch' });
  const key = header || body;
  if (!IDEMPOTENCY_KEY_RE.test(key)) throw e.validation([{ field: 'idempotencyKey', rule: 'pattern:^[0-9a-fA-F-]{16,64}$' }]);
  return key;
}

/** URL policy checks used by admin writes (G2b/G2d/G7b) and by D1. */
export function requireDownloadUrl(value, field = 'link') {
  const check = checkDownloadUrl(value);
  if (!check.ok) {
    const err = e.validation([{ field, rule: 'download-url-not-allowed' }]);
    err.code = 'download-url-not-allowed';
    err.details = { reason: check.reason, field };
    throw err;
  }
  return check;
}

export function requireImageUrl(value, field = 'imageUrl') {
  const check = checkAssetUrl(value);
  if (!check.ok) {
    const err = e.validation([{ field, rule: 'image-url-not-allowed' }]);
    err.code = 'image-url-not-allowed';
    err.details = { reason: check.reason, field };
    throw err;
  }
  return check;
}

export function requireSlot(value, field = 'slot') {
  const v = String(value ?? '');
  if (!AD_PLACEMENTS.includes(v)) throw e.validation([{ field, rule: `enum:${AD_PLACEMENTS.join('|')}` }]);
  return v;
}

export { AD_PLACEMENTS };
