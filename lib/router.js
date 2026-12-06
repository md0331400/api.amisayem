/**
 * lib/router.js — the request pipeline every Vercel function delegates to.
 *
 * A handler is THIN by construction (plan §5): it never touches RTDB directly. The pipeline is
 *
 *   request id → CORS → security headers → cache directive → method gate → closed query schema →
 *   pre-auth rate limit → body read + closed body schema → idempotency key → authentication →
 *   authorization (capability / step-up) → post-auth rate limit → ONE service call →
 *   envelope (+ ETag/304, X-RateLimit-*) → audit of failures
 *
 * Everything a client sends is validated against a CLOSED schema, so an unknown field is refused with
 * `422 unexpected-field` before any work happens — that is what makes D-20 un-negotiable (no
 * `tokenMode`), what stops D1 from being handed a client-supplied `url`, and what stops B5 from
 * letting a user rewrite `blocked`.
 */
import { newRequestId, constantTimeEqual, sha256 } from './ids.js';
import { e, ApiError } from './errors.js';
import {
  applyCors, preflightHeaders, applySecurityHeaders, applyCache, applyRateHeaders, readJsonBody,
  send, sendError, handleConditional, isApiError, toApiError, clientIp, CACHE_DIRECTIVES
} from './http.js';
import { validateBody, validateQuery, requireIdempotencyKey } from './validate.js';
import { resolveAdmin, requireCapability, resolveUnmasked } from './authz-admin.js';
import { resolveUser, assertNotBlocked } from './services/storefront.js';
import { OPERATIONS, getOperation } from './route-table.js';
import { HANDLERS } from './handlers/index.js';
import { AUDIT_ACTIONS, writeAudit } from './audit.js';

const ALLOWED_METHODS = Object.freeze(['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'OPTIONS', 'HEAD']);

function header(req, name) {
  const headers = req.headers || {};
  if (typeof headers.get === 'function') return headers.get(name);
  for (const [key, value] of Object.entries(headers)) if (String(key).toLowerCase() === name) return value;
  return undefined;
}

function bearer(req) {
  const raw = String(header(req, 'authorization') || '').trim();
  if (!raw) return null;
  const [scheme, value] = raw.split(/\s+/);
  if (!value || String(scheme).toLowerCase() !== 'bearer') return null;
  return value;
}

/** Methods this path accepts, for `Allow` and the CORS preflight. */
export function methodsForPath(path) {
  // A concrete request URL carries a query string; templates never do.
  const template = String(path).split('?')[0].replace(/^\/api/, '');
  return [...new Set(OPERATIONS.filter((op) => matchesTemplate(op.path, template) !== null).map((op) => op.method))];
}

/**
 * Match a concrete path against a route template. `{name}` segments become named params.
 * Returns `null` when the path does not match, otherwise the params object.
 */
export function matchesTemplate(template, path) {
  const t = String(template).split('/').filter(Boolean);
  const p = String(path).split('/').filter(Boolean);
  if (t.length !== p.length) return null;
  const params = {};
  for (let i = 0; i < t.length; i += 1) {
    const segment = t[i];
    if (segment.startsWith('{') && segment.endsWith('}')) {
      const name = segment.slice(1, -1);
      const value = decodeURIComponent(p[i]);
      if (!value) return null;
      params[name] = value;
    } else if (segment !== p[i]) {
      return null;
    }
  }
  return params;
}

/**
 * The operation for a concrete (method, path) pair.
 *
 * MOST SPECIFIC WINS: a literal segment beats a `{param}` segment, so `GET /v1/apps/index` resolves
 * to A9 (`/v1/apps/index`) and never to A2 (`/v1/apps/{appKey}`) with `appKey="index"`. Table order
 * is only the tie-break between equally specific templates.
 */
export function resolveOperation(method, path) {
  const clean = String(path).replace(/^\/api/, '').split('?')[0];
  const matches = [];
  OPERATIONS.forEach((op, index) => {
    if (op.method !== method) return;
    const params = matchesTemplate(op.path, clean);
    if (!params) return;
    const wildcards = (op.path.match(/\{[^}]+\}/g) || []).length;
    matches.push({ operation: op, params, wildcards, index });
  });
  if (!matches.length) return null;
  matches.sort((a, b) => a.wildcards - b.wildcards || a.index - b.index);
  return { operation: matches[0].operation, params: matches[0].params };
}

async function enforceRate(ctx, className, phase) {
  if (!className) return null;
  const info = await ctx.store.enforce(className, ctx, { phase });
  return info;
}

/** Identity values the rate-limit rules read (lib/store.js rule identities). */
function rateContext(ctx, { user = null, admin = null, appKey = null, identifier = null, challenge = null, service = false } = {}) {
  return {
    ...ctx,
    identities: {
      ip: `ip-${sha256(ctx.ip).slice(0, 24)}`,
      identifier: identifier ? `id-${sha256(String(identifier).toLowerCase()).slice(0, 24)}` : `id-${sha256(ctx.ip).slice(0, 24)}`,
      challenge: challenge ? `ch-${sha256(challenge).slice(0, 32)}` : null,
      uid: user && user.uid ? `uid-${sha256(user.uid).slice(0, 24)}` : null,
      admin: admin ? `admin-${sha256(admin.adminKey).slice(0, 24)}` : null,
      service: service ? `svc-${sha256(ctx.config.service.token).slice(0, 24)}` : null,
      appIp: appKey ? `app-${sha256(`${appKey}${ctx.ip}`).slice(0, 24)}` : null,
      appUid: appKey && user && user.uid ? `app-${sha256(`${appKey}${user.uid}`).slice(0, 24)}` : null
    }
  };
}

/**
 * The presented service token, or null when the client sent none.
 *
 * `X-Service-Token` is the server-to-server shared secret the four website Vercel functions use
 * (contract §9). It is OPTIONAL on every public endpoint — A9 is "public, service-token-optional" and
 * the only effect of presenting it is the `service` rate class (1200/min instead of 120/min).
 */
function presentedServiceToken(ctx) {
  const raw = String(header(ctx.req, 'x-service-token') || '');
  return raw.trim() ? raw.trim() : null;
}

function hasServiceToken(ctx) {
  const token = presentedServiceToken(ctx);
  return Boolean(token) && Boolean(ctx.config.service.token) && constantTimeEqual(token, ctx.config.service.token);
}

/**
 * Run one operation. `req`/`res` are the Vercel (Node http) objects; `path` is the PUBLIC path
 * (`/v1/...`) — `vercel.json` rewrites `/v1/:path*` onto `/api/v1/:path*`, so the contract's public
 * surface is unchanged by the catch-all function layout.
 */
export async function handle(req, res, { path, operation, params = {}, instance } = {}) {
  const requestId = String(header(req, 'x-request-id') || newRequestId()).slice(0, 64);
  const origin = String(header(req, 'origin') || '');
  const ip = clientIp(req);

  res.setHeader('X-Request-Id', requestId);
  applySecurityHeaders(res, requestId);
  const corsApplied = applyCors(res, origin, instance.config.cors.allowedOrigins);

  if (req.method === 'OPTIONS') {
    // `preflightHeaders` appends OPTIONS itself — do not add it twice.
    preflightHeaders(res, methodsForPath(path));
    res.statusCode = 204;
    res.end();
    return;
  }

  // Method gate FIRST: a path the contract defines but not for this method is `405` + `Allow`
  // (RFC 9110 §15.5.6). Answering 404 here would hide the endpoint's existence from a client that
  // simply used the wrong verb.
  const known = methodsForPath(path);
  if (!known.includes(req.method)) {
    const err = known.length
      ? e.methodNotAllowed({ allowed: known })
      : e.notFound('endpoint-not-found', { path });
    if (known.length) err.headers = { Allow: known.join(', ') };
    sendError(res, err, requestId);
    return;
  }

  const resolved = operation ? { operation, params } : resolveOperation(req.method, path);
  const op = resolved ? resolved.operation : null;
  if (!op) {
    sendError(res, e.notFound('endpoint-not-found', { path }), requestId);
    return;
  }
  const resolvedParams = operation ? params : (resolved.params || {});
  if (!ALLOWED_METHODS.includes(req.method)) {
    sendError(res, e.methodNotAllowed({ allowed: known }), requestId);
    return;
  }

  const baseCtx = {
    ...instance,
    req,
    requestId,
    ip,
    userAgent: String(header(req, 'user-agent') || ''),
    now: Date.now(),
    op,
    opId: op.opId || op.id,
    params: resolvedParams
  };

  // Declared OUTSIDE the try: the catch block writes a 5xx audit entry that names the actor, and a
  // `let` scoped to the try body is not visible there (that was a ReferenceError masking the real error).
  let user = null;
  let admin = null;
  let service = false;

  try {
    // ---- cache directive (before anything can fail, so even errors carry the right policy) ----
    applyCache(res, op.cache || 'no-store');

    // ---- B10 is the one documented permanent 501 (D-11) ----
    if (op.access === 'none') {
      throw e.notSupported({ reason: 'documented-permanent-501', decision: 'D-11' });
    }

    // ---- closed query schema ----
    const query = op.query ? validateQuery(op.query, parseQuery(req.url)) : {};

    // ---- body: read ONCE (a Node request stream cannot be re-read), then closed-schema validated ----
    const body = readsBody(req.method) ? await readJsonBody(req, op.bodyLimit) : {};
    const validatedBody = op.body ? validateBody(op.body, body, { allowEmpty: op.id !== 'F1' }) : {};

    // ---- a PRESENTED but wrong service token is refused, never silently downgraded ----
    // The inventory lists `401 invalid-service-token` for A9. Downgrading instead would mean a
    // website function whose token was rotated wrongly keeps running at 120/min and starts returning
    // 429 under load — a silent misconfiguration. Failing loudly is the honest behaviour.
    const presentedToken = presentedServiceToken(baseCtx);
    if (presentedToken && !hasServiceToken(baseCtx)) {
      throw e.unauthenticated({ reason: 'invalid-service-token', tokenType: 'service' });
    }

    // ---- pre-auth rate limit ----
    // Identity-free rules (per IP, per submitted identifier, per challenge) run BEFORE authentication
    // and before any crypto, so a flood of bad logins costs a counter increment and nothing else.
    // F2's `totp-attempt` class is keyed on the challenge token from the body — which is why the body
    // is read first; reading it is bounded (32 KB) and far cheaper than a scrypt or HMAC verification.
    const preIdentifier = query.identifier || validatedBody.identifier || (op.id === 'B8' ? query.email : null);
    const preChallenge = op.rateIdentityFromBody ? String(op.rateIdentityFromBody(validatedBody) || '') : null;
    let rateCtx = rateContext(baseCtx, {
      identifier: preIdentifier,
      challenge: preChallenge || null,
      service: op.access === 'service-or-public' && hasServiceToken(baseCtx)
    });
    const preClass = rateCtx.identities.service && op.rateWhenService ? op.rateWhenService : op.rate;
    let rateInfo = await enforceRate(rateCtx, preClass, 'pre');

    // ---- authentication ----
    service = rateCtx.identities.service !== null;
    if (op.access === 'user' || op.access === 'public-optional-user') {
      const token = bearer(req);
      if (token || op.access === 'user') {
        user = await resolveUser(baseCtx, token);
        if (op.access === 'user') {
          assertNotBlocked(user);
          if (!user.found && REQUIRES_PROFILE.has(op.id)) throw e.notFound('user-not-found', { reason: 'no-profile-record' });
        } else if (user.found) {
          assertNotBlocked(user);
        } else {
          user = null; // D1: an invalid optional token must not break a guest download
        }
      }
    } else if (op.access === 'admin') {
      admin = await resolveAdmin(baseCtx);
      requireCapability(admin, op.capability);
    } else if (op.access === 'service-or-public' && !service) {
      service = false;
    } else if (op.access === 'public' && hasServiceToken(baseCtx)) {
      service = false; // a service token grants nothing on a public endpoint
    }

    // ---- post-auth rate limit (uid / adminKey / appKey+uid rules) ----
    rateCtx = rateContext(baseCtx, {
      user,
      admin,
      service,
      appKey: resolvedParams.appKey || resolvedParams.key || validatedBody.appKey || null,
      identifier: preIdentifier || validatedBody.identifier || null
    });
    if (op.rateSecondary) await enforceRate(rateCtx, op.rateSecondary, 'all');
    const postInfo = await enforceRate(rateCtx, admin ? op.rate : user ? op.rate : null, 'post');
    rateInfo = postInfo || rateInfo;
    if (rateInfo) applyRateHeaders(res, rateInfo);

    // ---- D-13 unmasked analytics ----
    let unmasked = false;
    if (admin && op.unmaskedCapability) unmasked = await resolveUnmasked(baseCtx, admin, query.unmasked);

    // ---- idempotency key ----
    const required = op.idempotency === 'required';
    const idempotencyKey = required || op.idempotency === 'optional'
      ? requireIdempotencyKey(header(req, 'idempotency-key'), validatedBody.idempotencyKey, { required })
      : null;

    // ---- step-up (F7, G12) ----
    const handler = HANDLERS[op.handler];
    if (!handler) throw new ApiError(500, 'internal-error', `No handler registered for ${op.handler}`);
    const options = {
      token: bearer(req),
      user,
      admin,
      idempotencyKey,
      unmasked,
      service,
      ifNoneMatch: header(req, 'if-none-match'),
      query
    };
    // Step-up (F7, G12) is verified INSIDE the service, never here: a TOTP code is single-use, so a
    // generic pre-check plus the service's own check would consume it twice and the second check
    // would fail as a replay. `op.stepUp` stays in the table as the declarative marker and is passed
    // through so a service can assert it was expected.
    if (op.stepUp) options.stepUpRequired = true;

    // ---- the ONE service call ----
    const result = await handler.run(baseCtx, { params: resolvedParams, query, body: validatedBody, options });

    // ---- envelope ----
    const status = result.status || 200;
    for (const [name, value] of Object.entries(result.headers || {})) res.setHeader(name, String(value));
    if (status === 204 || result.body === null || result.body === undefined) {
      res.statusCode = 204;
      res.end();
      return;
    }
    if (handleConditional(req, res, result.body)) return;
    send(res, status, result.body);
  } catch (err) {
    const apiError = isApiError(err) ? err : toApiError(err);
    if (apiError.status >= 500) {
      // Server-side failures are audit-worthy; client errors are not (they would flood the log).
      await writeAudit(instance.dbAdmin, {
        ts: Date.now(),
        action: AUDIT_ACTIONS.ADMIN_DENIED,
        result: 'error',
        code: apiError.code,
        actor: admin ? { type: 'admin', adminKey: admin.adminKey } : user ? { type: 'user', uid: user.uid } : { type: 'anonymous' },
        target: { path },
        requestId,
        ip,
        userAgent: String(header(req, 'user-agent') || '')
      }).catch(() => null);
    }
    if (!corsApplied) applyCors(res, origin, instance.config.cors.allowedOrigins);
    sendError(res, apiError, requestId);
  }
}

/** Operations whose caller must already have a profile record (B3/B4 hydrate an existing account). */
const REQUIRES_PROFILE = new Set(['B3', 'B4', 'B5', 'B6', 'B7', 'B9', 'C1', 'C2', 'C3', 'C4']);

function readsBody(method) {
  return method === 'POST' || method === 'PATCH' || method === 'PUT';
}

export function parseQuery(url) {
  const out = {};
  const index = String(url || '').indexOf('?');
  if (index === -1) return out;
  const params = new URLSearchParams(String(url).slice(index + 1));
  for (const [key, value] of params.entries()) {
    // Platform-injected query params (migration fix #2): Vercel's catch-all
    // routing can append a `...path` param to the request URL. It is metadata
    // about the route, never a client field, so strip it (and any other
    // `...`-prefixed param) BEFORE the closed query schema runs — otherwise
    // every endpoint with a closed schema would 422 on a param the client
    // never sent. Unknown client params are still refused by validateQuery.
    if (key === '...path' || key.startsWith('...')) continue;
    out[key] = value;
  }
  return out;
}

/** Query params the platform may inject; stripped before validation (see parseQuery). */
export const PLATFORM_QUERY_PARAMS = Object.freeze(['...path']);

export function __resetRouter() {
  /* the pipeline holds no per-request module state */
}

export { CACHE_DIRECTIVES, getOperation };
