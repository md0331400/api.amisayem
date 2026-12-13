/**
 * lib/db.js — the single data-access surface (plan task S3-09).
 *
 * Two transports implement the SAME interface:
 *  • `createAdminSdkDb` — the Firebase Admin SDK (websocket). Used for reads and writes of business
 *    data. Initialisation is lazy and credential-guarded: no credential is ever logged, and a missing
 *    credential fails closed instead of degrading to an unauthenticated path.
 *  • `createRestDb` — RTDB REST with a short-lived Admin access token. Used on the HOT paths
 *    (rate limits, idempotency, download counting) because the socket client consumes the database's
 *    ~100 simultaneous connection budget (decision D-1, plan §3).
 *
 * There is NO fallback chain between them (D-1: one store, no chain). Which transport a call uses is
 * fixed by the wiring in lib/context.js, never decided at runtime by a failure.
 *
 * A multi-path `update()` on this database REPLACES subtrees when a value is a nested object
 * (verified behaviour in this project), so `update()` here accepts ONLY leaf paths with primitive
 * values and throws on anything else. That guard is what makes contract D1 step 8 safe.
 */
import { pushKey } from './ids.js';

export class DbError extends Error {
  constructor(message, { status = 502, code = 'upstream-firebase-error' } = {}) {
    super(message);
    this.name = 'DbError';
    this.status = status;
    this.code = code;
  }
}

/** Guard: multi-path updates must be leaf paths with primitive values. */
/**
 * `{'.sv':{increment:n}}` is RTDB's atomic server-side counter. It is an object, but it does NOT
 * replace a subtree — the server applies it as `current + n` — so it is the one object shape a leaf
 * update may carry. Every other object is refused (a root multi-path `update()` with a nested object
 * REPLACES that subtree: verified behaviour of this database).
 */
export function isServerIncrement(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const sv = value['.sv'];
  if (!sv || typeof sv !== 'object') return false;
  return typeof sv.increment === 'number' && Number.isFinite(sv.increment) && Object.keys(sv).length === 1;
}

export function assertLeafUpdates(updates) {
  if (!updates || typeof updates !== 'object' || Array.isArray(updates)) {
    throw new DbError('update() requires an object of leaf paths');
  }
  const keys = Object.keys(updates);
  if (!keys.length) throw new DbError('update() requires at least one path');
  for (const path of keys) {
    if (!path.startsWith('/')) throw new DbError(`update() paths must be absolute: ${path.slice(0, 32)}`);
    const value = updates[path];
    const type = typeof value;
    if (type === 'undefined') {
      // RTDB treats `undefined` as "delete or ignore" depending on the transport, so a caller passing
      // it is always a bug. Say so instead of writing something surprising.
      throw new DbError(`update() value at ${path.slice(0, 48)} is undefined — pass null to delete a leaf`);
    }
    if (isServerIncrement(value)) continue;
    if (value !== null && type !== 'string' && type !== 'number' && type !== 'boolean') {
      throw new DbError(
        `update() value at ${path.slice(0, 48)} must be a primitive or null — nested objects REPLACE subtrees in this database`
      );
    }
    if (type === 'number' && !Number.isFinite(value)) throw new DbError(`update() value at ${path.slice(0, 48)} is not finite`);
  }
  return keys;
}

export function normalizePath(path) {
  const p = String(path || '/');
  const withSlash = p.startsWith('/') ? p : `/${p}`;
  return withSlash.length > 1 ? withSlash.replace(/\/+$/, '') : '/';
}

// ---------------------------------------------------------------------------
// Admin SDK transport
// ---------------------------------------------------------------------------

let adminApp = null;
let adminInitError = null;

async function loadAdminApp(config) {
  if (adminApp) return adminApp;
  if (adminInitError) throw adminInitError;
  try {
    const [{ initializeApp, getApps, cert }, { getDatabase, ServerValue }] = await Promise.all([
      import('firebase-admin/app'),
      import('firebase-admin/database')
    ]);
    adminApp = getApps().length
      ? getApps()[0]
      : initializeApp({
          credential: cert({
            projectId: config.firebase.projectId,
            clientEmail: config.firebase.clientEmail,
            privateKey: config.firebase.privateKey
          }),
          databaseURL: config.firebase.databaseUrl
        });
    adminApp.__database = getDatabase(adminApp);
    adminApp.__ServerValue = ServerValue;
    return adminApp;
  } catch (err) {
    // Never include the credential or its error text verbatim: only the failure class.
    adminInitError = new DbError('Firebase Admin SDK could not be initialised', { status: 503, code: 'backend-unavailable' });
    adminInitError.cause = err && err.name;
    throw adminInitError;
  }
}

export function createAdminSdkDb(config) {
  const ref = async (path) => {
    const app = await loadAdminApp(config);
    return app.__database.ref(normalizePath(path));
  };
  return {
    name: 'admin-sdk',
    async get(path) {
      try {
        const snap = await (await ref(path)).once('value');
        return snap.val() ?? null;
      } catch {
        throw new DbError('RTDB read failed');
      }
    },
    async multiGet(paths) {
      const out = {};
      await Promise.all(
        paths.map(async (p) => {
          out[p] = await this.get(p);
        })
      );
      return out;
    },
    async set(path, value) {
      try {
        await (await ref(path)).set(value === undefined ? null : value);
      } catch {
        throw new DbError('RTDB write failed');
      }
    },
    async update(updates) {
      assertLeafUpdates(updates);
      try {
        const app = await loadAdminApp(config);
        await app.__database.ref('/').update(updates);
      } catch (err) {
        if (err instanceof DbError) throw err;
        throw new DbError('RTDB multi-path update failed');
      }
    },
    async remove(path) {
      try {
        await (await ref(path)).remove();
      } catch {
        throw new DbError('RTDB remove failed');
      }
    },
    async increment(path, by = 1) {
      try {
        const app = await loadAdminApp(config);
        await (await ref(path)).set(app.__ServerValue.increment(Number(by) || 0));
      } catch {
        throw new DbError('RTDB increment failed');
      }
    },
    /**
     * Increment many counters in ONE multi-path update. Each value is a server-side `.sv increment`,
     * so the counters are atomic individually and the request costs a single round trip (contract D1
     * step 8: "Steps 7 and 8 are issued as one multi-path update() with explicit leaf paths").
     */
    async incrementAll(increments) {
      const updates = {};
      for (const [path, by] of Object.entries(increments || {})) {
        updates[normalizePath(path)] = { '.sv': { increment: Number(by) || 0 } };
      }
      if (!Object.keys(updates).length) return 0;
      await this.update(updates);
      return Object.keys(updates).length;
    },
    async push(path, value, key = pushKey()) {
      await this.set(`${normalizePath(path)}/${key}`, value);
      return key;
    },
    async transaction(path, updateFn) {
      try {
        const result = await (await ref(path)).transaction((current) => {
          const next = updateFn(current ?? null);
          return next === undefined ? undefined : next;
        });
        return { committed: Boolean(result.committed), value: result.snapshot ? result.snapshot.val() ?? null : null };
      } catch {
        throw new DbError('RTDB transaction failed');
      }
    }
  };
}

// ---------------------------------------------------------------------------
// REST transport (hot paths; short-lived Admin access token, no socket)
// ---------------------------------------------------------------------------

let cachedToken = null;

async function accessToken(config) {
  const app = await loadAdminApp(config);
  if (cachedToken && cachedToken.expiresAt > Date.now() + 30000) return cachedToken.value;
  const credential = app.options.credential;
  if (!credential || typeof credential.getAccessToken !== 'function') {
    throw new DbError('The configured credential cannot mint access tokens', { status: 503, code: 'backend-unavailable' });
  }
  const result = await credential.getAccessToken();
  cachedToken = { value: result.access_token, expiresAt: Date.now() + (Number(result.expires_in) || 3600) * 1000 };
  return cachedToken.value;
}

export function createRestDb(config, { fetchImpl = fetch, accessTokenImpl } = {}) {
  const base = config.firebase.databaseUrl.replace(/\/+$/, '');
  async function call(path, { method = 'GET', body, match, requestEtag = false } = {}) {
    // accessTokenImpl is a test seam only; production wiring never supplies it, so production
    // always mints the short-lived Admin access token from the configured credential above.
    const token = accessTokenImpl ? await accessTokenImpl() : await accessToken(config);
    const headers = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };
    // RTDB REST only returns an ETag when it is explicitly requested. Without this header,
    // getWithEtag() always saw etag=null and every compare-and-swap transaction failed, which
    // surfaced as rate-limit-store-unavailable on admin login (fixed 2026-12-13). Firebase does
    // not support ETag requests on PATCH, so never send it there.
    if (requestEtag && method !== 'PATCH') headers['X-Firebase-ETag'] = 'true';
    if (match) headers['if-match'] = match;
    const response = await fetchImpl(`${base}${normalizePath(path)}.json`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body)
    });
    if (response.status === 409 || response.status === 412) return { conflict: true, response };
    if (!response.ok) throw new DbError(`RTDB REST ${method} failed with ${response.status}`);
    const etag = response.headers.get('etag') || undefined;
    const text = await response.text();
    return { value: text ? JSON.parse(text) : null, etag, response };
  }

  const db = {
    name: 'rest',
    async get(path) {
      const r = await call(path);
      return r.value ?? null;
    },
    async getWithEtag(path) {
      const r = await call(path, { requestEtag: true });
      return { value: r.value ?? null, etag: r.etag || null };
    },
    async multiGet(paths) {
      const out = {};
      await Promise.all(paths.map(async (p) => { out[p] = await db.get(p); }));
      return out;
    },
    async set(path, value) {
      await call(path, { method: 'PUT', body: value === undefined ? null : value });
    },
    async update(updates) {
      assertLeafUpdates(updates);
      // RTDB REST multi-location PATCH keys are relative paths; a leading '/' makes Firebase
      // reject the whole update (signup failed after rules lock moved business data to REST).
      const body = {};
      for (const [path, value] of Object.entries(updates)) body[path.replace(/^\/+/, '')] = value;
      await call('/', { method: 'PATCH', body });
    },
    async remove(path) {
      await call(path, { method: 'DELETE' });
    },
    async increment(path, by = 1) {
      await call(path, { method: 'PUT', body: { '.sv': { increment: Number(by) || 0 } } });
    },
    async incrementAll(increments) {
      const updates = {};
      for (const [path, by] of Object.entries(increments || {})) {
        updates[normalizePath(path)] = { '.sv': { increment: Number(by) || 0 } };
      }
      if (!Object.keys(updates).length) return 0;
      await db.update(updates);
      return Object.keys(updates).length;
    },
    async push(path, value, key = pushKey()) {
      await db.set(`${normalizePath(path)}/${key}`, value);
      return key;
    },
    /**
     * Compare-and-swap transaction over REST using ETags (REST has no native transaction).
     * Bounded to 25 attempts — the same bound the SDK client uses (plan §3).
     */
    async transaction(path, updateFn, { maxAttempts = 25 } = {}) {
      for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
        const current = await db.getWithEtag(path);
        const next = updateFn(current.value);
        if (next === undefined) return { committed: false, value: current.value, attempts: attempt + 1 };
        if (!current.etag) {
          // Never fall back to a wildcard or unconditional write: that would silently break the
          // compare-and-swap guarantee this transaction exists to provide.
          throw new DbError('RTDB REST transaction could not obtain an ETag', {
            status: 503,
            code: 'backend-unavailable'
          });
        }
        const res = await call(path, { method: 'PUT', body: next, match: current.etag, requestEtag: true });
        if (!res.conflict) return { committed: true, value: next, attempts: attempt + 1 };
      }
      throw new DbError('RTDB REST transaction exhausted its attempts');
    }
  };
  return db;
}

/** Test/diagnostic helper: reset module-level singletons (never used on a production path). */
export function __resetDb() {
  adminApp = null;
  adminInitError = null;
  cachedToken = null;
}
