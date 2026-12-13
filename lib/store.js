/**
 * lib/store.js — the D-1 module: rate limiting and idempotency on the EXISTING RTDB.
 *
 * Owner decision 2026-11-22 (docs/api/STEP-2-FINAL-DECISIONS.md §0.4):
 *  • the existing Firebase RTDB is the ONLY store — no Upstash, no Redis, no Vercel KV, no external
 *    storage service, and **no fallback chain**. There is exactly one implementation here and nothing
 *    selects between implementations at runtime; `RATE_LIMIT_STORE` must equal `rtdb` or the cold
 *    start fails (lib/env.js).
 *  • atomic transactions for check-and-increment, date-bucketed keys, lazy TTL cleanup (O(1): an
 *    expired bucket is deleted whole, never scanned).
 *  • duplicate download counting and idempotency conflicts must be prevented — hence the MANDATORY
 *    two-bucket read (today AND yesterday) on every idempotency lookup.
 *  • failure policy (D-5): FAIL CLOSED for auth attempts and download counting, FAIL OPEN for public
 *    reads and analytics beacons, with the degradation surfaced in the response.
 *
 * A local in-memory Map is NOT a rate limit on serverless and is NOT used for any counter here.
 * The only in-memory state this module keeps is the day marker used to trigger O(1) bucket cleanup;
 * losing it costs nothing but a later cleanup, so it can never affect a counting decision.
 */
import { ApiError, e } from './errors.js';
import { dayBucket, previousDayBucket, sha256, windowBucket, windowResetSeconds } from './ids.js';
import { CHALLENGE_TTL_MS } from './challenge.js';

const MIN = 60 * 1000;
const HOUR = 60 * MIN;

/**
 * The nine rate-limit classes of API-CONTRACT.md §1.5.
 * `failClosed` is the D-5 policy for that class. Each rule names its own window, limit and the
 * identity it is keyed by; several rules in one class are all enforced (auth-attempt has three).
 * `endpoints` restricts a rule to specific operation ids when a class serves two different limits.
 */
export const RATE_CLASSES = Object.freeze({
  'auth-attempt': Object.freeze({
    failClosed: true,
    rules: Object.freeze([
      { name: 'identifier', phase: 'pre', windowMs: 15 * MIN, limit: 10, identity: (ctx) => ctx.identities.identifier },
      { name: 'ip-window', phase: 'pre', windowMs: 15 * MIN, limit: 10, identity: (ctx) => ctx.identities.ip },
      { name: 'ip-hour', phase: 'pre', windowMs: HOUR, limit: 20, identity: (ctx) => ctx.identities.ip }
    ])
  }),
  'totp-attempt': Object.freeze({
    failClosed: true,
    rules: Object.freeze([
      { name: 'challenge', phase: 'pre', windowMs: CHALLENGE_TTL_MS, limit: 5, identity: (ctx) => ctx.identities.challenge },
      // F6 has no challenge token: key its limit by the server-resolved admin identity (post-auth),
      // never by a client-supplied value. 5 attempts per pending-enrollment window.
      { name: 'admin', phase: 'post', windowMs: CHALLENGE_TTL_MS, limit: 5, identity: (ctx) => ctx.identities.admin }
    ])
  }),
  'public-read': Object.freeze({
    failClosed: false,
    rules: Object.freeze([{ name: 'ip', phase: 'pre', windowMs: MIN, limit: 120, identity: (ctx) => ctx.identities.ip }])
  }),
  'user-write': Object.freeze({
    // Not named in D-5; a write class fails closed as the safe default (documented in the Step 3 report).
    failClosed: true,
    rules: Object.freeze([{ name: 'uid', phase: 'post', windowMs: MIN, limit: 20, identity: (ctx) => ctx.identities.uid }])
  }),
  'download-resolve': Object.freeze({
    failClosed: true,
    // Contract default = the RECOMMENDED re-based set; the withdrawn 30/h + 10/h draft is not used.
    // D-17 (final numbers) is a PRE-CUTOVER decision; changing them is a one-line edit here.
    rules: Object.freeze([
      { name: 'ip', phase: 'pre', windowMs: HOUR, limit: 120, identity: (ctx) => ctx.identities.ip },
      { name: 'app-ip', phase: 'pre', windowMs: HOUR, limit: 30, identity: (ctx) => ctx.identities.appIp },
      { name: 'app-uid', phase: 'post', windowMs: HOUR, limit: 60, identity: (ctx) => ctx.identities.appUid }
    ])
  }),
  'analytics-beacon': Object.freeze({
    failClosed: false,
    rules: Object.freeze([
      { name: 'visit', phase: 'pre', windowMs: HOUR, limit: 60, endpoints: ['E1'], identity: (ctx) => ctx.identities.ip },
      { name: 'impression', phase: 'pre', windowMs: HOUR, limit: 600, endpoints: ['E2'], identity: (ctx) => ctx.identities.ip },
      { name: 'csp-report', phase: 'pre', windowMs: HOUR, limit: 60, endpoints: ['E3'], identity: (ctx) => ctx.identities.ip }
    ])
  }),
  'admin-read': Object.freeze({
    failClosed: false,
    rules: Object.freeze([{ name: 'admin', phase: 'post', windowMs: MIN, limit: 300, identity: (ctx) => ctx.identities.admin }])
  }),
  'admin-write': Object.freeze({
    failClosed: true,
    rules: Object.freeze([{ name: 'admin', phase: 'post', windowMs: MIN, limit: 60, identity: (ctx) => ctx.identities.admin }])
  }),
  service: Object.freeze({
    failClosed: false,
    rules: Object.freeze([{ name: 'token', phase: 'pre', windowMs: MIN, limit: 1200, identity: (ctx) => ctx.identities.service }])
  })
});

export const RATE_CLASS_NAMES = Object.freeze(Object.keys(RATE_CLASSES));

/** Idempotency is MANDATORY on exactly these operations (contract §1.6). */
export const IDEMPOTENCY_REQUIRED = Object.freeze(['B1', 'C1', 'C3', 'D1', 'G2b', 'G3f', 'G6b']);
export const IDEMPOTENCY_TTL_MS = 24 * HOUR;

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

/**
 * @param {object} db hot-path transport (REST in production; a test double in tests)
 */
export function createStore(db, { now = () => Date.now() } = {}) {
  const cleanedDays = new Map(); // node -> last day this instance tidied (cleanup hint only)

  async function bumpCounter(path, windowMs, limit, ts) {
    const bucketWindow = windowMs;
    let before = null;
    const result = await db.transaction(path, (current) => {
      before = isPlainObject(current) ? current : null;
      const count = Number(before && before.count) || 0;
      return { count: count + 1, windowMs: bucketWindow, limit, windowStart: Math.floor(ts / windowMs) * windowMs };
    });
    const count = Number(result.value && result.value.count) || 0;
    if (!before) {
      // Lazy, O(1) TTL cleanup: this bucket is new, so the bucket two windows back is certainly
      // expired. It is deleted whole — never scanned (plan §3).
      const expiredLabel = windowBucket(windowMs, ts - 2 * windowMs);
      const expiredPath = path.slice(0, path.lastIndexOf('/')) + `/${expiredLabel}`;
      try {
        await db.remove(expiredPath);
      } catch {
        /* cleanup is best-effort; it can never affect a counting decision */
      }
    }
    return { count, committed: Boolean(result.committed) };
  }

  /**
   * Enforce every rule of a rate-limit class.
   * @returns {Promise<{allowed:boolean, limit:number, remaining:number, reset:number,
   *                    retryAfter?:number, degraded:boolean, rule?:string, class:string}>}
   */
  /**
   * Enforce every rule of a rate-limit class.
   * `phase` splits the rules so a request is counted exactly once per rule while still allowing the
   * cheap, identity-free rules (IP, submitted identifier, challenge) to be enforced BEFORE any
   * authentication or database work, and the identity-bound rules (uid, adminKey) right after it.
   * @param {'pre'|'post'|'all'} phase
   */
  async function enforce(className, ctx, { phase = 'all' } = {}) {
    const spec = RATE_CLASSES[className];
    if (!spec) throw new ApiError(500, 'internal-error', `Unknown rate-limit class ${className}`);
    const ts = now();
    const applicable = spec.rules.filter(
      (rule) =>
        (!rule.endpoints || rule.endpoints.includes(ctx.opId)) &&
        (phase === 'all' || (rule.phase || 'pre') === phase)
    );
    let tightest = null;
    let degraded = false;

    for (const rule of applicable) {
      const identity = typeof rule.identity === 'function' ? rule.identity(ctx) : null;
      if (!identity) continue; // a rule whose identity does not apply to this caller (e.g. app-uid for a guest)
      const bucket = windowBucket(rule.windowMs, ts);
      const path = `/rateLimits/${className}/${identity}/${bucket}`;
      let outcome;
      try {
        outcome = await bumpCounter(path, rule.windowMs, rule.limit, ts);
      } catch (err) {
        if (spec.failClosed) {
          throw e.storeUnavailable({ class: className, rule: rule.name, policy: 'fail-closed' });
        }
        degraded = true;
        continue;
      }
      const remaining = Math.max(0, rule.limit - outcome.count);
      const reset = windowResetSeconds(rule.windowMs, ts);
      const candidate = { rule: rule.name, limit: rule.limit, remaining, reset, exceeded: outcome.count > rule.limit };
      if (!tightest || candidate.remaining < tightest.remaining) tightest = candidate;
      if (candidate.exceeded) {
        const err = e.rateLimited(reset, { class: className, rule: rule.name, limit: rule.limit });
        err.rateLimit = { limit: rule.limit, remaining: 0, reset: ts + reset * 1000, degraded };
        throw err;
      }
    }

    if (!tightest) {
      tightest = { rule: applicable[0] ? applicable[0].name : 'none', limit: applicable[0] ? applicable[0].limit : 0, remaining: applicable[0] ? applicable[0].limit : 0, reset: ts + 60000 };
    }
    return {
      allowed: true,
      class: className,
      limit: tightest.limit,
      remaining: tightest.remaining,
      reset: tightest.reset,
      degraded,
      rule: tightest.rule
    };
  }

  // ---------------- idempotency ----------------

  function recordKey(key, endpoint, identity) {
    return sha256(`${String(key)}${String(endpoint)}${String(identity)}`);
  }

  /**
   * MANDATORY two-bucket read (today AND yesterday). Reading only today's bucket breaks exactly-once
   * across midnight and would double-count a download (contract §1.6, plan §3).
   */
  async function lookup(node, hash, ts) {
    const today = dayBucket(ts);
    const yesterday = previousDayBucket(ts);
    const paths = [`/${node}/${today}/${hash}`, `/${node}/${yesterday}/${hash}`];
    const found = await db.multiGet(paths);
    for (const path of paths) {
      const record = found[path];
      if (!isPlainObject(record)) continue;
      if (Number(record.expiresAt) && Number(record.expiresAt) <= ts) {
        try {
          await db.remove(path);
        } catch {
          /* best-effort */
        }
        continue;
      }
      return { record, path };
    }
    return null;
  }

  async function write(node, hash, record, ts) {
    const today = dayBucket(ts);
    await db.set(`/${node}/${today}/${hash}`, {
      ...record,
      createdAt: ts,
      expiresAt: ts + IDEMPOTENCY_TTL_MS
    });
    // Lazy TTL: once per day per instance, drop the bucket from two days ago whole (O(1), no scan).
    if (cleanedDays.get(node) !== today) {
      cleanedDays.set(node, today);
      const stale = dayBucket(ts - 2 * 24 * HOUR);
      try {
        await db.remove(`/${node}/${stale}`);
      } catch {
        /* best-effort */
      }
    }
  }

  return Object.freeze({
    kind: 'rtdb',
    enforce,
    classes: RATE_CLASSES,
    /** Claim an idempotency key before doing work; returns a replay record when one exists. */
    async claim({ node = 'idempotency', key, endpoint, identity, bodyHash, ts = now() }) {
      if (!key) return null;
      const hash = recordKey(key, endpoint, identity);
      const existing = await lookup(node, hash, ts);
      if (existing) {
        const { record } = existing;
        if (record.status === 'pending') {
          const err = e.conflict('state-conflict', { reason: 'in-progress' });
          err.retryAfter = 2;
          throw err;
        }
        if (record.bodyHash && bodyHash && record.bodyHash !== bodyHash) {
          throw e.conflict('idempotency-conflict', { reason: 'body-mismatch' });
        }
        return { replay: true, record, path: existing.path };
      }
      await write(node, hash, { status: 'pending', bodyHash: bodyHash || null }, ts);
      return { replay: false, hash, node };
    },
    /** Persist the final response so a replay returns it byte-for-byte with no second write. */
    async commit({ node = 'idempotency', key, endpoint, identity, bodyHash, status, body, headers, ts = now() }) {
      if (!key) return null;
      const hash = recordKey(key, endpoint, identity);
      await write(node, hash, { status, body, bodyHash: bodyHash || null, headers: headers || null }, ts);
      return hash;
    },
    async find({ node = 'idempotency', key, endpoint, identity, ts = now() }) {
      if (!key) return null;
      return lookup(node, recordKey(key, endpoint, identity), ts);
    },
    recordKey,
    /** Diagnostics only: never used as a counting path. */
    _state: { cleanedDays }
  });
}
