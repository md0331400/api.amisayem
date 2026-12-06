/**
 * lib/env.js — configuration load + startup validation (plan task S3-02).
 *
 * Rules this module enforces:
 *  • Every secret comes from the environment ONLY. Nothing is ever read from a file,
 *    from RTDB, or from a request. No default value exists for any secret.
 *  • `ADMIN_TOKEN_MODE` and `RATE_LIMIT_STORE` are startup-validated CONSTANTS
 *    (owner decisions D-20 and D-1, 2026-11-22). Any other value fails the cold start
 *    instead of silently selecting another mechanism.
 *  • No value is ever logged. `describe()` returns NAMES only.
 */

export class ConfigError extends Error {
  constructor(message, details) {
    super(message);
    this.name = 'ConfigError';
    this.details = details || {};
  }
}

/** Variables that must be present and non-empty before the backend will serve a request. */
export const REQUIRED_VARS = [
  'FIREBASE_PROJECT_ID',
  'FIREBASE_CLIENT_EMAIL',
  'FIREBASE_PRIVATE_KEY',
  'FIREBASE_DATABASE_URL',
  'ADMIN_EMAIL',
  'ADMIN_USERNAME',
  'ADMIN_PASSWORD_VERIFIER',
  'ADMIN_ALLOWED_UIDS',
  'ADMIN_CHALLENGE_HMAC_KEY',
  'TOTP_MASTER_KEY',
  'ADMIN_SESSION_SIGNING_KEY',
  'SERVICE_API_TOKEN',
  'ALLOWED_ORIGINS'
];

/** Constants with exactly one permitted value (D-1 / D-20). */
export const FIXED_CONSTANTS = {
  ADMIN_TOKEN_MODE: 'backend-session',
  RATE_LIMIT_STORE: 'rtdb'
};

/**
 * Optional booleans. The env NAME is the key; `config.flags` exposes the camelCase form so services
 * read `config.flags.adminLegacyRtdbFallback` rather than indexing SCREAMING_SNAKE strings.
 * Defaults are the owner-approved ones: D-6 legacy RTDB fallback OFF, backend download counting
 * REQUIRED.
 *
 * Migration 2026-12-06: `ALLOW_LEGACY_PASSWORD_CLEAR` and `LEGACY_SESSION_TOKENS_ENABLED` are
 * retained only so an existing Vercel config still parses — they no longer change behaviour.
 * B2 now ALWAYS clears the legacy plaintext password on a successful migration, and the dead
 * legacy-session token path was removed (see lib/services/storefront.js).
 */
const BOOL_VARS = {
  ADMIN_LEGACY_RTDB_FALLBACK: { key: 'adminLegacyRtdbFallback', dflt: false },
  ALLOW_LEGACY_PASSWORD_CLEAR: { key: 'allowLegacyPasswordClear', dflt: false },
  LEGACY_SESSION_TOKENS_ENABLED: { key: 'legacySessionTokensEnabled', dflt: false },
  BACKEND_DOWNLOAD_COUNTING_REQUIRED: { key: 'backendDownloadCountingRequired', dflt: true }
};

const TRUEISH = new Set(['1', 'true', 'yes', 'on']);
const FALSEISH = new Set(['', '0', 'false', 'no', 'off']);

function parseBool(name, raw, dflt) {
  if (raw === undefined || raw === null) return dflt;
  const v = String(raw).trim().toLowerCase();
  if (TRUEISH.has(v)) return true;
  if (FALSEISH.has(v)) return false;
  throw new ConfigError(`Environment variable ${name} must be a boolean`, { variable: name });
}

function parseList(raw) {
  return String(raw || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function decodeKey(raw) {
  // Vercel stores the private key either with literal "\n" escapes or base64-encoded.
  let v = String(raw || '').trim();
  if (!v) return '';
  if (!v.includes('\n') && v.includes('\\n')) v = v.replace(/\\n/g, '\n');
  if (!v.includes('-----BEGIN')) {
    try {
      const decoded = Buffer.from(v, 'base64').toString('utf8');
      if (decoded.includes('-----BEGIN')) return decoded;
    } catch {
      /* not base64 — fall through and use the raw value */
    }
  }
  return v;
}

/**
 * Build a validated configuration object.
 * @param {Record<string,string|undefined>} source usually `process.env`
 */
export function loadConfig(source = process.env) {
  const missing = REQUIRED_VARS.filter((n) => !String(source[n] ?? '').trim());
  if (missing.length) {
    throw new ConfigError('Backend configuration is incomplete', {
      missingVariables: missing,
      hint: 'Set them as Vercel environment variables (see .env.example). Values are never logged.'
    });
  }

  for (const [name, expected] of Object.entries(FIXED_CONSTANTS)) {
    const actual = String(source[name] ?? expected).trim();
    if (actual !== expected) {
      throw new ConfigError(
        `${name} must be exactly "${expected}" — no alternative mode or store exists`,
        { variable: name, permittedValue: expected }
      );
    }
  }

  const booleans = {};
  for (const [name, spec] of Object.entries(BOOL_VARS)) {
    booleans[spec.key] = parseBool(name, source[name], spec.dflt);
  }

  const databaseUrl = String(source.FIREBASE_DATABASE_URL).trim().replace(/\/+$/, '');
  if (!/^https:\/\/[a-z0-9.-]+\.firebasedatabase\.(app|com)$/i.test(databaseUrl)) {
    throw new ConfigError('FIREBASE_DATABASE_URL is not a valid RTDB https URL', {
      variable: 'FIREBASE_DATABASE_URL'
    });
  }

  const allowedOrigins = parseList(source.ALLOWED_ORIGINS);
  if (!allowedOrigins.length) {
    throw new ConfigError('ALLOWED_ORIGINS must list at least one origin', { variable: 'ALLOWED_ORIGINS' });
  }
  for (const o of allowedOrigins) {
    // CODE-03: `*` is rejected at cold start (contract §1.5: exact entries only). Echoing any
    // origin would break the "exact entries only" promise the moment `*` was set.
    if (o === '*') {
      throw new ConfigError('ALLOWED_ORIGINS must not contain "*" — list each origin exactly', { variable: 'ALLOWED_ORIGINS' });
    }
    if (!/^https?:\/\/[^\s/]+$/i.test(o)) {
      throw new ConfigError('ALLOWED_ORIGINS contains a malformed origin', { variable: 'ALLOWED_ORIGINS' });
    }
  }

  // CODE-05: the Upstash variables are FORBIDDEN by D-1 (RTDB is the only store). They were never
  // read, so setting them used to be silently ignored; fail the cold start instead so a
  // misconfiguration is noticed immediately.
  for (const name of ['UPSTASH_REDIS_REST_URL', 'UPSTASH_REDIS_REST_TOKEN']) {
    if (String(source[name] ?? '').trim()) {
      throw new ConfigError(`${name} is forbidden — D-1 allows only the RTDB store; remove it from the environment`, { variable: name });
    }
  }

  return Object.freeze({
    firebase: Object.freeze({
      projectId: String(source.FIREBASE_PROJECT_ID).trim(),
      clientEmail: String(source.FIREBASE_CLIENT_EMAIL).trim(),
      privateKey: decodeKey(source.FIREBASE_PRIVATE_KEY),
      databaseUrl,
      // OPTIONAL (migration fix #6): the Firebase web API key, used ONLY to send
      // password-reset emails server-side via the Identity Toolkit REST API
      // (`accounts:sendOobCode`). It is a public client identifier, not a
      // service-account secret — but it still lives in Vercel env, never in
      // code. When unset, B8/G3e fall back to the client SDK sending the email
      // (see lib/services/storefront.js passwordReset).
      webApiKey: String(source.FIREBASE_WEB_API_KEY || '').trim() || null
    }),
    admin: Object.freeze({
      email: String(source.ADMIN_EMAIL).trim(),
      username: String(source.ADMIN_USERNAME).trim(),
      passwordVerifier: String(source.ADMIN_PASSWORD_VERIFIER).trim(),
      allowedUids: Object.freeze(parseList(source.ADMIN_ALLOWED_UIDS)),
      challengeHmacKey: String(source.ADMIN_CHALLENGE_HMAC_KEY).trim(),
      sessionSigningKey: String(source.ADMIN_SESSION_SIGNING_KEY).trim(),
      tokenMode: FIXED_CONSTANTS.ADMIN_TOKEN_MODE
    }),
    totp: Object.freeze({
      masterKey: String(source.TOTP_MASTER_KEY).trim(),
      issuer: String(source.TOTP_ISSUER || 'Sayem%20WebStore').trim(),
      label: 'Webstore Admin Panel'
    }),
    service: Object.freeze({ token: String(source.SERVICE_API_TOKEN).trim() }),
    cors: Object.freeze({ allowedOrigins: Object.freeze(allowedOrigins) }),
    store: Object.freeze({ kind: FIXED_CONSTANTS.RATE_LIMIT_STORE }),
    flags: Object.freeze(booleans),
    runtime: Object.freeze({
      env: String(source.VERCEL_ENV || source.NODE_ENV || 'development'),
      node: process.version
    })
  });
}

let cached = null;
let cachedError = null;

/** Cold-start-validated singleton. Throws ConfigError on every call until fixed. */
export function getConfig(source = process.env) {
  if (cached) return cached;
  if (cachedError) throw cachedError;
  try {
    cached = loadConfig(source);
    return cached;
  } catch (err) {
    cachedError = err;
    throw err;
  }
}

/** Test/diagnostic helper: NAMES only, never values. */
export function describe(config) {
  return {
    present: REQUIRED_VARS.filter((n) => true).length,
    adminAllowedUids: config.admin.allowedUids.length,
    allowedOrigins: config.cors.allowedOrigins.length,
    adminTokenMode: config.admin.tokenMode,
    rateLimitStore: config.store.kind,
    flags: { ...config.flags }
  };
}

/** Reset the singleton (tests only). */
export function __resetConfig() {
  cached = null;
  cachedError = null;
}
