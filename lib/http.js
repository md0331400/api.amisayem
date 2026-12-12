/**
 * lib/http.js — the transport layer: response envelope, request id, CORS, security headers,
 * cache directives, rate-limit headers, ETag/304 and body reading with size limits.
 * Plan task S3-03; contract §1.2, §1.4, §1.7, §1.8, §1.9.
 *
 * The backend NEVER renders HTML or XML (contract §1.2). The preserved static `index.html` at the
 * repository root is served by Vercel's static handler, not by this code, so its headers and
 * rendering are untouched by everything below.
 */
import { ApiError, e, messageFor } from './errors.js';
import { newRequestId, payloadEtag } from './ids.js';

export const BODY_LIMIT_DEFAULT = 32 * 1024; // contract §1.2
export const BODY_LIMIT_ADMIN_PAYLOAD = 64 * 1024; // admin app/ad payloads
export const BODY_LIMIT_BEACON = 2 * 1024; // E1
export const BODY_LIMIT_CSP = 8 * 1024; // E3

/** Cache directives per contract §1.7, keyed by a directive name in the route table. */
export const CACHE_DIRECTIVES = Object.freeze({
  'public-read': 'public, max-age=60, stale-while-revalidate=300',
  'public-ads': 'public, max-age=30, stale-while-revalidate=120',
  'no-store': 'no-store',
  'download': 'no-store, no-cache, must-revalidate',
  admin: 'no-store, private'
});

const SECURITY_HEADERS = Object.freeze({
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
  'X-Frame-Options': 'DENY'
});

export function clientIp(req) {
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  if (forwarded) return forwarded;
  const real = String(req.headers['x-real-ip'] || '').trim();
  if (real) return real;
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}

/**
 * CORS per contract §1.8 / decision D-9, tightened 2026-12-06 (migration fix #13):
 * echo ONLY an origin listed exactly in ALLOWED_ORIGINS (canonical
 * https://sayemwebstore.vercel.app plus any localhost dev origin the owner lists
 * there), never `*`, with `Vary: Origin`, and credentials are never allowed
 * (bearer tokens, not cookies).
 *
 * Previously any `*.vercel.app` preview origin and any localhost origin were
 * echoed even when not listed. A preview deployment is not an authorized
 * origin: add it to ALLOWED_ORIGINS explicitly if preview testing needs it.
 */
export function applyCors(res, origin, allowedOrigins) {
  res.setHeader('Vary', 'Origin');
  if (!origin) return { allowed: false, echoed: null };
  const list = allowedOrigins || [];
  const exact = list.includes(origin);
  if (exact) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'false');
    // Let browser clients read the request id and rate-limit backoff.
    res.setHeader('Access-Control-Expose-Headers', 'x-request-id, retry-after');
    return { allowed: true, echoed: origin };
  }
  return { allowed: false, echoed: null };
}

export function preflightHeaders(res, methods) {
  res.setHeader('Access-Control-Allow-Methods', [...methods, 'OPTIONS'].join(', '));
  // x-request-id: the Admin Panel sends it on every request (router.js reads
  // it back). Missing here, the browser fails preflight and blocks the real
  // request entirely — login died as a network error on 2026-12-13.
  res.setHeader('Access-Control-Allow-Headers', 'authorization, content-type, idempotency-key, x-service-token, x-request-id');
  res.setHeader('Access-Control-Max-Age', '600');
}

export function applySecurityHeaders(res, requestId) {
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) res.setHeader(name, value);
  res.setHeader('X-Request-Id', requestId);
}

export function applyCache(res, directive, extra) {
  res.setHeader('Cache-Control', CACHE_DIRECTIVES[directive] || CACHE_DIRECTIVES['no-store']);
  if (directive === 'download') {
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
  }
  for (const [name, value] of Object.entries(extra || {})) {
    if (value !== undefined && value !== null) res.setHeader(name, String(value));
  }
}

export function applyRateHeaders(res, info) {
  if (!info) return;
  if (info.limit !== undefined) res.setHeader('X-RateLimit-Limit', String(info.limit));
  if (info.remaining !== undefined) res.setHeader('X-RateLimit-Remaining', String(info.remaining));
  if (info.reset !== undefined) res.setHeader('X-RateLimit-Reset', String(Math.ceil(info.reset / 1000)));
  if (info.degraded) res.setHeader('X-RateLimit-Degraded', 'true');
}

/**
 * Read and parse a JSON body with a hard size limit. Oversize → 413, malformed → 400 invalid-json.
 * Handles both a raw stream and a runtime that pre-parsed `req.body`.
 */
export async function readJsonBody(req, limit = BODY_LIMIT_DEFAULT) {
  if (req.body !== undefined && req.body !== null) {
    if (typeof req.body === 'string') {
      if (Buffer.byteLength(req.body) > limit) throw e.bodyTooLarge({ limit });
      if (!req.body.trim()) return {};
      try {
        return JSON.parse(req.body);
      } catch {
        throw e.invalidJson();
      }
    }
    if (Buffer.isBuffer(req.body)) {
      if (req.body.length > limit) throw e.bodyTooLarge({ limit });
      if (!req.body.length) return {};
      try {
        return JSON.parse(req.body.toString('utf8'));
      } catch {
        throw e.invalidJson();
      }
    }
    if (typeof req.body === 'object') return req.body;
  }

  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buf.length;
    if (size > limit) {
      // Stop consuming immediately; the client is told with 413, not with a silent truncation.
      try { req.destroy(); } catch { /* ignore */ }
      throw e.bodyTooLarge({ limit });
    }
    chunks.push(buf);
  }
  if (!chunks.length) return {};
  const text = Buffer.concat(chunks).toString('utf8');
  if (!text.trim()) return {};
  try {
    return JSON.parse(text);
  } catch {
    throw e.invalidJson();
  }
}

/** Raw body bytes for endpoints that accept a non-JSON document (E3 CSP reports may be JSON too). */
export async function readRawBody(req, limit) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buf.length;
    if (size > limit) {
      try { req.destroy(); } catch { /* ignore */ }
      throw e.bodyTooLarge({ limit });
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

export function isApiError(err) {
  return err instanceof ApiError || (err && err.name === 'ApiError' && typeof err.status === 'number');
}

/** Normalise anything thrown into an ApiError. Internals never reach the client. */
export function toApiError(err) {
  if (isApiError(err)) return err;
  if (err && err.name === 'ConfigError') return e.backendUnavailable({ missingVariables: err.details && err.details.missingVariables });
  if (err && err.name === 'DbError') return new ApiError(err.status || 502, err.code || 'upstream-firebase-error', messageFor(err.code || 'upstream-firebase-error'));
  return e.internal();
}

export function errorBody(err, requestId) {
  const body = {
    error: {
      code: err.code || 'internal-error',
      message: err.message && err.code !== 'internal-error' ? err.message : messageFor(err.code || 'internal-error'),
      requestId
    }
  };
  if (err.details && Object.keys(err.details).length) body.error.details = err.details;
  return body;
}

/**
 * Send a response. `body === null` means "no body" (204).
 */
export function send(res, status, body, headers) {
  for (const [name, value] of Object.entries(headers || {})) {
    if (value !== undefined && value !== null) res.setHeader(name, String(value));
  }
  if (body === null || body === undefined || status === 204) {
    res.statusCode = status === 204 ? 204 : status;
    if (res.statusCode === 204) {
      res.setHeader('Content-Length', '0');
      res.end();
      return;
    }
    res.end();
    return;
  }
  const payload = typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body);
  if (!res.getHeader('Content-Type')) {
    res.setHeader('Content-Type', typeof body === 'string' && !body.trim().startsWith('{') ? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8');
  }
  res.setHeader('Content-Length', String(Buffer.byteLength(payload)));
  res.statusCode = status;
  res.end(payload);
}

export function sendError(res, err, requestId, headers) {
  const apiError = toApiError(err);
  // An ApiError may carry its own headers (`Allow` on a 405, `X-Idempotency-Store: degraded` on a
  // D1 commit failure). They are applied first so an explicit argument can still override them.
  const extra = { ...(apiError.headers || {}), ...(headers || {}) };
  if (apiError.retryAfter) extra['Retry-After'] = String(apiError.retryAfter);
  if (apiError.rateLimit) applyRateHeaders(res, apiError.rateLimit);
  send(res, apiError.status, errorBody(apiError, requestId), extra);
  return apiError;
}

/** ETag / conditional GET support for cached public reads (contract §1.7). */
export function handleConditional(req, res, body) {
  const etag = payloadEtag(body);
  res.setHeader('ETag', etag);
  const ifNoneMatch = String(req.headers['if-none-match'] || '');
  if (ifNoneMatch && ifNoneMatch.split(',').map((s) => s.trim()).includes(etag)) {
    // A match is a COMPLETE 304 response: no body, and the response MUST be ended here. The
    // caller (lib/router.js) returns immediately on `true` and sends nothing further, so a
    // missing status/end here used to hang the request until function timeout (CODE-01).
    res.statusCode = 304;
    res.end();
    return true;
  }
  return false;
}

export { newRequestId };
