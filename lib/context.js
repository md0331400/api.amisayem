/**
 * lib/context.js — the composition root.
 *
 * Decision D-1: ONE store (RTDB), no chain, no fallback transport. Two *transports* over that one
 * store are used deliberately and never interchangeably:
 *
 *   • `dbRest`  — RTDB REST + a short-lived Admin access token. Used on the HOT paths (rate-limit
 *                 counters, idempotency records, download counting, analytics increments) because the
 *                 Admin SDK opens a persistent websocket and a Vercel hobby plan gives ~100
 *                 concurrent database connections; one function instance per request would exhaust
 *                 that budget. REST is request-scoped and dies with the invocation.
 *   • `dbAdmin` — business reads/writes (catalogue, users, reports, ads, visitors, audit) and
 *                 transactions. Since 2026-12-13 this is the same REST transport: the Admin SDK
 *                 websocket stopped answering once RTDB rules were locked to deny-all, while REST
 *                 with the same service account kept working.
 *
 * There is NO runtime fallback between them (D-1): if the configured transport fails, the request
 * fails with `502 upstream-firebase-error` / `503 backend-unavailable`. `RATE_LIMIT_STORE` is
 * validated at cold start to be exactly `rtdb`.
 */
import { getConfig } from './env.js';
import { createRestDb } from './db.js';
import { createCache } from './cache.js';
import { createStore } from './store.js';
import { createAuthAdapter } from './firebase-auth.js';
import { newRequestId } from './ids.js';
import { clientIp } from './http.js';

let instance = null;
let instanceError = null;

/** Per-container singletons: config, transports, cache, store, auth adapter. */
export function createContext(overrides = {}) {
  if (instance && !overrides.force) return instance;
  if (instanceError && !overrides.force) throw instanceError;
  try {
    const config = overrides.config || getConfig();
    const dbRest = overrides.dbRest || createRestDb(config, { fetchImpl: overrides.fetchImpl });
    // 2026-12-13: after RTDB rules were locked to deny-all, the Admin SDK websocket transport
    // stopped answering (502 on admin login) while the REST transport with the same service
    // account kept working. Business data therefore uses the same REST transport; the interface
    // is identical and transactions are ETag compare-and-swap.
    const dbAdmin = overrides.dbAdmin || dbRest;
    const cache = overrides.cache || createCache({ ttlMs: 60_000 });
    // Rate limits and idempotency live on the request-scoped REST transport (see the header comment).
    const store = overrides.store || createStore(dbRest);
    const auth = overrides.auth || createAuthAdapter(config, { fetchImpl: overrides.fetchImpl });
    instance = Object.freeze({ config, dbAdmin, dbRest, store, cache, auth, overrides });
    return instance;
  } catch (err) {
    instanceError = err;
    throw err;
  }
}

/** Reset the singletons (tests only). */
export function __resetContext() {
  instance = null;
  instanceError = null;
}

/**
 * Build the per-request context every service receives. Handlers add `params`, `body`, `query`,
 * `admin`, `user`, `idempotency` as the pipeline resolves them.
 */
export function createRequestContext(ctx, req, { operation, now = Date.now() } = {}) {
  const requestId = (req.headers && (req.headers['x-request-id'] || req.headers.get?.('x-request-id'))) || newRequestId();
  return {
    ...ctx,
    op: operation || null,
    opId: operation ? operation.opId || operation.id : null,
    requestId: typeof requestId === 'string' ? requestId.slice(0, 64) : newRequestId(),
    req,
    ip: clientIp(req),
    userAgent: String((req.headers && (req.headers['user-agent'] || req.headers.get?.('user-agent'))) || ''),
    now
  };
}
