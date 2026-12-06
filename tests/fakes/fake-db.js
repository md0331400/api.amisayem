/**
 * tests/fakes/fake-db.js — an in-memory RTDB stand-in for the OFFLINE tests (L0/L1/L2).
 *
 * It implements the SAME interface as `lib/db.js`'s `createAdminSdkDb`/`createRestDb`
 * (`get, multiGet, set, update, remove, increment, push, transaction`) and deliberately reproduces
 * the two behaviours the whole design depends on:
 *
 *   1. **A root multi-path `update()` with a NESTED object REPLACES that subtree** (verified against
 *      the real database). The fake therefore applies the same `assertLeafUpdates` guard as the real
 *      transport, so a handler that builds a nested update fails offline exactly as it would fail in
 *      production.
 *   2. **`transaction()` is read-modify-write with a committed flag**, so a replay guard or a counter
 *      can be tested for its decision, not just its happy path.
 *
 * It holds no credentials and never touches the network: these tests are safe to run at any time and
 * prove nothing about production (BL-5 — Firebase Admin SDK execution stays UNVERIFIED).
 */
import { assertLeafUpdates, normalizePath, isServerIncrement } from '../../lib/db.js';

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function deepClone(value) {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(deepClone);
  const out = {};
  for (const [k, v] of Object.entries(value)) out[k] = deepClone(v);
  return out;
}

function splitPath(path) {
  const normalized = normalizePath(path);
  const clean = normalized.replace(/^\/+|\/+$/g, '');
  if (!clean) return [];
  return clean.split('/').filter(Boolean).map(decodeURIComponent);
}

function setAt(root, segments, value) {
  if (!segments.length) return value;
  const [head, ...rest] = segments;
  if (!isPlainObject(root[head])) root[head] = {};
  root[head] = setAt(root[head], rest, value);
  return root;
}

function getAt(root, segments) {
  let node = root;
  for (const segment of segments) {
    if (!isPlainObject(node)) return null;
    node = node[segment];
    if (node === undefined) return null;
  }
  return node === undefined ? null : node;
}

/**
 * Delete a leaf and then prune empty ancestors. Real RTDB has no empty objects: a node whose last
 * child is deleted ceases to exist and reads back as `null`. Reproducing that here matters because
 * services branch on "node absent" (e.g. `adminSessions` after a full logout).
 */
function unsetAt(root, segments) {
  if (!segments.length || !isPlainObject(root)) return;
  const [head, ...rest] = segments;
  if (!rest.length) {
    delete root[head];
    return;
  }
  if (!isPlainObject(root[head])) return;
  unsetAt(root[head], rest);
  if (isPlainObject(root[head]) && !Object.keys(root[head]).length) delete root[head];
}

export function createFakeDb(seed = {}, options = {}) {
  // `options.root` lets a caller share ONE state object across several fakes (a test scenario keeps a
  // direct reference to the seed so it can mutate it between calls, exactly like a console edit).
  const root = options.root ? options.root : deepClone(seed);
  const log = [];
  const failures = new Set(options.failPaths || []);
  let pushCounter = 0;
  const now = options.now || (() => Date.now());

  function guard(path) {
    if (failures.size && [...failures].some((p) => normalizePath(path).startsWith(normalizePath(p)))) {
      const err = new Error(`fake-db: injected failure at ${path}`);
      err.name = 'DbError';
      throw err;
    }
  }

  const db = {
    name: options.name || 'fake',
    root,
    log,

    async get(path) {
      guard(path);
      log.push({ op: 'get', path: normalizePath(path) });
      return deepClone(getAt(root, splitPath(path)));
    },

    async multiGet(paths) {
      const out = {};
      for (const path of paths) out[path] = await db.get(path);
      return out;
    },

    async set(path, value) {
      guard(path);
      log.push({ op: 'set', path: normalizePath(path) });
      const segments = splitPath(path);
      if (value === undefined || value === null) {
        unsetAt(root, segments);
        return;
      }
      setAt(root, segments, deepClone(value));
    },

    /** Leaf-only multi-path update — nested values throw, exactly like the real transport. */
    async update(updates) {
      assertLeafUpdates(updates);
      for (const [path, value] of Object.entries(updates)) {
        guard(path);
        log.push({ op: 'update', path: normalizePath(path), value });
        const segments = splitPath(path);
        if (value === null || value === undefined) unsetAt(root, segments);
        else if (isServerIncrement(value)) {
          const current = Number(getAt(root, segments)) || 0;
          setAt(root, segments, current + value['.sv'].increment);
        } else setAt(root, segments, deepClone(value));
      }
    },

    /** One multi-path update of atomic server-side counters (mirrors both real transports). */
    async incrementAll(increments) {
      const updates = {};
      for (const [path, by] of Object.entries(increments || {})) {
        updates[normalizePath(path)] = { '.sv': { increment: Number(by) || 0 } };
      }
      if (!Object.keys(updates).length) return 0;
      await db.update(updates);
      return Object.keys(updates).length;
    },

    async remove(path) {
      guard(path);
      log.push({ op: 'remove', path: normalizePath(path) });
      unsetAt(root, splitPath(path));
    },

    async increment(path, by = 1) {
      guard(path);
      log.push({ op: 'increment', path: normalizePath(path), by });
      return db.transaction(path, (current) => (Number(current) || 0) + Number(by));
    },

    async push(path, value, key) {
      guard(path);
      const generated = key || `-Fake${String(now()).slice(-8)}${String(pushCounter++).padStart(4, '0')}`;
      log.push({ op: 'push', path: normalizePath(path), key: generated });
      await db.set(`${normalizePath(path)}/${generated}`, value);
      return { key: generated };
    },

    async transaction(path, updateFn) {
      guard(path);
      const segments = splitPath(path);
      const current = deepClone(getAt(root, segments));
      const next = updateFn(current);
      log.push({ op: 'transaction', path: normalizePath(path) });
      if (next === undefined) return { committed: false, value: current };
      if (next === null) unsetAt(root, segments);
      else setAt(root, segments, deepClone(next));
      return { committed: true, value: deepClone(next) };
    },

    /** Test helpers ------------------------------------------------------ */
    ops(kind) {
      return kind ? log.filter((entry) => entry.op === kind) : [...log];
    },
    pathsTouched() {
      return [...new Set(log.map((entry) => entry.path))];
    },
    reset() {
      log.length = 0;
    },
    snapshot() {
      return deepClone(root);
    },
    /** Every record under a node as `{key: value}` — mirrors a whole-node read. */
    entries(path) {
      const node = getAt(root, splitPath(path));
      return isPlainObject(node) ? Object.entries(deepClone(node)) : [];
    }
  };
  return db;
}

/** A REST-shaped fake: identical behaviour, a different `name`, so transport selection is testable. */
export function createFakeRestDb(seed = {}, options = {}) {
  return createFakeDb(seed, { ...options, name: 'fake-rest' });
}

export function createFakeAdminDb(seed = {}, options = {}) {
  return createFakeDb(seed, { ...options, name: 'fake-admin-sdk' });
}
