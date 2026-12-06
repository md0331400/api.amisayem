/**
 * lib/cache.js — per-instance in-memory read cache (contract A1: the catalogue is cached for ≤ 60 s
 * per function instance). This is a CACHE, not a store: it holds no rate-limit or idempotency state,
 * so it cannot become the second store that decision D-1 forbids. It is deliberately unreachable from
 * lib/store.js.
 */
export function createCache({ ttlMs = 60000, now = () => Date.now() } = {}) {
  const entries = new Map();
  const inflight = new Map();
  return {
    ttlMs,
    get(key) {
      const entry = entries.get(key);
      if (!entry) return undefined;
      // A per-entry TTL (set via `wrap`/`set`) overrides the cache default; the default stays 60 s.
      if (now() - entry.at > (entry.ttlMs ?? ttlMs)) {
        entries.delete(key);
        return undefined;
      }
      return entry.value;
    },
    set(key, value, entryTtlMs) {
      entries.set(key, { value, at: now(), ttlMs: entryTtlMs ?? ttlMs });
      return value;
    },
    /**
     * Read-through with IN-FLIGHT DEDUPLICATION: concurrent misses share one loader call, so a cold
     * instance hit by N parallel requests reads `apps` once, not N times.
     * `options.ttlMs` overrides the cache default for this key only (contract §1.7: ads cache 30 s).
     */
    async wrap(key, loader, options = {}) {
      const hit = this.get(key);
      if (hit !== undefined) return hit;
      if (inflight.has(key)) return inflight.get(key);
      const pending = (async () => {
        try {
          const value = await loader();
          return this.set(key, value, options.ttlMs);
        } finally {
          inflight.delete(key);
        }
      })();
      inflight.set(key, pending);
      return pending;
    },
    clear() {
      entries.clear();
      inflight.clear();
    },
    get size() {
      return entries.size;
    }
  };
}
