/**
 * tests/helpers/context.js — build an offline request context from FAKE transports.
 *
 * Every value here is a generated test placeholder. Nothing in this file is a production credential,
 * and nothing here ever reaches the network: `dbAdmin`/`dbRest` are the in-memory fakes, and the
 * Firebase Admin Auth adapter is replaced by a stub. Per BL-5, Admin-SDK execution and all live
 * verification stay UNVERIFIED — these tests prove logic, not production.
 */
import crypto from 'node:crypto';
import { loadConfig } from '../../lib/env.js';
import { createVerifier } from '../../lib/password.js';
import { createFakeAdminDb, createFakeRestDb } from '../fakes/fake-db.js';
import { createStore } from '../../lib/store.js';
import { createCache } from '../../lib/cache.js';
import { newEnrollment } from '../../lib/totp.js';

export const TEST_PASSWORD = 'Test-Only-Passw0rd!';

/** A syntactically valid but obviously fake PEM-shaped key. Never a real private key. */
export function fakePrivateKeyPem() {
  const body = crypto.randomBytes(64).toString('base64').match(/.{1,64}/g).join('\n');
  return `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----\n`;
}

export function testEnv(overrides = {}) {
  return {
    FIREBASE_PROJECT_ID: 'test-project-only',
    FIREBASE_CLIENT_EMAIL: 'test-backend@test-project-only.iam.gserviceaccount.com',
    FIREBASE_PRIVATE_KEY: fakePrivateKeyPem(),
    FIREBASE_DATABASE_URL: 'https://test-project-only-default-rtdb.firebasedatabase.app',
    ADMIN_EMAIL: 'admin@example.test',
    ADMIN_USERNAME: 'admin1',
    ADMIN_PASSWORD_VERIFIER: createVerifier(TEST_PASSWORD).toString(),
    ADMIN_ALLOWED_UIDS: 'uid-allowed-1',
    ADMIN_CHALLENGE_HMAC_KEY: crypto.randomBytes(32).toString('base64'),
    TOTP_MASTER_KEY: crypto.randomBytes(32).toString('base64'),
    TOTP_ISSUER: 'Sayem%20WebStore',
    ADMIN_SESSION_SIGNING_KEY: crypto.randomBytes(32).toString('base64'),
    SERVICE_API_TOKEN: crypto.randomBytes(24).toString('hex'),
    ALLOWED_ORIGINS: 'https://sayemwebstore.vercel.app,http://localhost:5173',
    RATE_LIMIT_STORE: 'rtdb',
    ADMIN_TOKEN_MODE: 'backend-session',
    ...overrides
  };
}

export function testConfig(overrides = {}) {
  return loadConfig(testEnv(overrides));
}

/** A stub of the Firebase Admin **Auth** surface. D-8: setCustomUserClaims always throws. */
export function createFakeAuth(users = {}) {
  const store = new Map(Object.entries(users));
  const calls = [];
  return {
    name: 'fake-auth',
    calls,
    store,
    async verifyIdToken(token) {
      calls.push(['verifyIdToken', token]);
      const record = store.get(String(token));
      if (!record) {
        const err = new Error('invalid id token');
        err.code = 'auth/argument-error';
        throw err;
      }
      return { uid: record.uid, email: record.email, auth_time: record.authTime || Math.floor(Date.now() / 1000) };
    },
    async getUser(uid) {
      calls.push(['getUser', uid]);
      for (const record of store.values()) if (record.uid === uid) return record;
      const err = new Error('no such user');
      err.code = 'auth/user-not-found';
      throw err;
    },
    async getUserByEmail(email) {
      calls.push(['getUserByEmail', email]);
      for (const record of store.values()) if (record.email === email) return record;
      const err = new Error('no such user');
      err.code = 'auth/user-not-found';
      throw err;
    },
    async createUser(properties) {
      calls.push(['createUser', properties.email]);
      const uid = properties.uid || `uid-${store.size + 1}`;
      const record = { uid, email: properties.email, password: properties.password || null };
      store.set(uid, record);
      return record;
    },
    async updateUser(uid, properties) {
      calls.push(['updateUser', uid, Object.keys(properties)]);
      const record = store.get(uid) || { uid };
      Object.assign(record, properties);
      store.set(uid, record);
      return record;
    },
    async deleteUser(uid) {
      calls.push(['deleteUser', uid]);
      store.delete(uid);
    },
    async revokeRefreshTokens(uid) {
      calls.push(['revokeRefreshTokens', uid]);
    },
    async createCustomToken(uid, claims) {
      calls.push(['createCustomToken', uid, claims ? Object.keys(claims) : null]);
      if (claims && Object.keys(claims).length) {
        const err = new Error('Custom claims are refused by decision D-8');
        err.status = 501;
        err.code = 'not-supported';
        throw err;
      }
      return `fake-custom-token-for-${uid}`;
    },
    async generatePasswordResetLink(email) {
      calls.push(['generatePasswordResetLink', email]);
      return `https://test-project-only.firebaseapp.com/__/auth/action?mode=resetPassword&email=${encodeURIComponent(email)}`;
    },
    async sendPasswordResetEmail(email) {
      calls.push(['sendPasswordResetEmail', email]);
      return { email, sent: true };
    },
    async setCustomUserClaims() {
      calls.push(['setCustomUserClaims', 'REFUSED']);
      const err = new Error('Custom claims are refused by decision D-8');
      err.status = 501;
      err.code = 'not-supported';
      throw err;
    }
  };
}

/**
 * Build a full offline context.
 * @param {object} options {seed, env, ip, userAgent, now, headers, method, url, body, op, opId, params, query}
 */
export function makeContext(options = {}) {
  const config = options.config || testConfig(options.env || {});
  const seed = options.seed || {};
  const dbAdmin = options.dbAdmin || createFakeAdminDb(seed, { root: seed });
  // D-1: ONE store over TWO transports — both fakes must share one root object, or a test would be
  // exercising two imaginary databases instead of the single real one.
  const dbRest = options.dbRest || createFakeRestDb(seed, { root: seed });
  const nowFn = options.now ? () => options.now : undefined;
  const store = options.store || createStore(dbRest, nowFn ? { now: nowFn } : {});
  const cache = options.cache || createCache({ ttlMs: 60_000, ...(nowFn ? { now: nowFn } : {}) });
  const auth = options.auth || createFakeAuth(options.authUsers || {});
  const headers = options.headers || {};
  const req = {
    method: options.method || 'GET',
    url: options.url || '/v1/health',
    headers,
    socket: { remoteAddress: options.ip || '203.0.113.7' },
    body: options.body
  };
  return {
    config,
    dbAdmin,
    dbRest,
    store,
    cache,
    auth,
    req,
    requestId: options.requestId || 'req-test-0001',
    ip: options.ip || '203.0.113.7',
    userAgent: options.userAgent || 'Mozilla/5.0 (Linux; Android 13) TestBrowser/1.0',
    now: options.now || Date.now(),
    op: options.op || null,
    opId: options.opId || null,
    params: options.params || {},
    query: options.query || {},
    body: options.body || {},
    header(name) {
      const key = String(name).toLowerCase();
      for (const [k, v] of Object.entries(headers)) if (String(k).toLowerCase() === key) return v;
      return undefined;
    }
  };
}

/**
 * A whole OFFLINE scenario: ONE config (so key material is stable), ONE pair of fake databases that
 * every derived context shares, and `ctx(overrides)` to obtain further contexts (a second device, a
 * later timestamp, another IP) against the same state — which is what session, revocation, replay and
 * rate-limit tests need.
 */
export function makeScenario(options = {}) {
  const config = options.config || testConfig(options.env || {});
  const seed = options.seed || {};
  const dbAdmin = options.dbAdmin || createFakeAdminDb(seed, { root: seed });
  const dbRest = options.dbRest || createFakeRestDb(seed, { root: seed }); // one store, two transports (D-1)
  const store = createStore(dbRest);
  const cache = createCache({ ttlMs: 60_000 });
  const auth = options.auth || createFakeAuth(options.authUsers || {});
  const base = {
    ip: options.ip || '203.0.113.7',
    userAgent: options.userAgent || 'Mozilla/5.0 (Linux; Android 13) TestBrowser/1.0',
    now: options.now || Date.now(),
    requestId: options.requestId || 'req-test-0001'
  };

  function ctx(overrides = {}) {
    const headers = { ...(options.headers || {}), ...(overrides.headers || {}) };
    // Only DEFINED overrides replace a base value: a helper that passes `{now: undefined}` must not
    // silently erase the scenario clock (that produced non-finite timestamps in leaf updates).
    const merged = { ...base };
    for (const [key, value] of Object.entries(overrides)) if (value !== undefined) merged[key] = value;
    const req = {
      method: merged.method || 'GET',
      url: merged.url || '/v1/admin/auth/login',
      headers,
      socket: { remoteAddress: merged.ip },
      body: merged.body
    };
    return {
      config,
      dbAdmin,
      dbRest,
      store,
      cache,
      auth,
      req,
      requestId: merged.requestId,
      ip: merged.ip,
      userAgent: merged.userAgent,
      now: merged.now,
      op: overrides.op || null,
      opId: overrides.opId || null,
      params: overrides.params || {},
      query: overrides.query || {},
      body: overrides.body || {},
      header(name) {
        const key = String(name).toLowerCase();
        for (const [k, v] of Object.entries(headers)) if (String(k).toLowerCase() === key) return v;
        return undefined;
      }
    };
  }

  return { config, dbAdmin, dbRest, store, cache, auth, ctx, base };
}

/**
 * Seed a fully working admin: `admins/<key>`, `adminUids/<uid>`, and an `adminTotp/<key>` envelope.
 * Returns the plaintext base32 secret so a test can compute a valid code — the secret itself is never
 * stored, logged or returned by any endpoint.
 */
export function seedAdmin(config, { adminKey = 'admin1', uid = 'uid-allowed-1', email = 'admin@example.test', username = 'admin1', status = 'active', blocked = false, capabilities = null, extraSeed = {} } = {}) {
  const enrollment = newEnrollment({
    masterKey: config.totp.masterKey,
    issuer: config.totp.issuer,
    label: config.totp.label,
    accountName: email
  });
  enrollment.record.status = status;
  const seed = {
    admins: { [adminKey]: { email, username, blocked, ...(capabilities ? { capabilities } : {}) } },
    adminUids: { [uid]: adminKey },
    adminTotp: { [adminKey]: enrollment.record },
    ...extraSeed
  };
  return { seed, secret: enrollment.secret, enrollment, adminKey, uid };
}

/**
 * The admin nodes ONLY, for a config whose `TOTP_MASTER_KEY` differs from the one that built an
 * existing seed. A scenario always keeps ONE seed object shared by reference with the fake database,
 * so nodes are merged INTO it — replacing the object would detach the database from the test's view.
 */
export function adminNodes(config, options = {}) {
  const seeded = seedAdmin(config, options);
  return {
    admins: seeded.seed.admins,
    adminUids: seeded.seed.adminUids,
    adminTotp: seeded.seed.adminTotp,
    secret: seeded.secret
  };
}

/** A logged-in admin: returns `{sessionToken, admin, ctx}` after a real F1 → F2 round trip. */
export async function loginAdmin(scenario, { code = null, recoveryCode = null, identifier = 'admin@example.test', password = TEST_PASSWORD, now } = {}) {
  const adminAuth = await import('../../lib/services/admin-auth.js');
  const { resolveAdmin } = await import('../../lib/authz-admin.js');
  const { totpAt } = await import('../../lib/totp.js');
  const at = now || scenario.base.now;
  const loginCtx = scenario.ctx({ now: at, method: 'POST', url: '/v1/admin/auth/login', body: { identifier, password } });
  const f1 = await adminAuth.login(loginCtx, { identifier, password });
  const presented = code || (recoveryCode ? null : totpAt(scenario.secret, at));
  const totpCtx = scenario.ctx({ now: at, method: 'POST', url: '/v1/admin/auth/totp', body: { challengeToken: f1.body.challengeToken, code: presented, recoveryCode } });
  const f2 = await adminAuth.totp(totpCtx, { challengeToken: f1.body.challengeToken, code: presented, recoveryCode });
  const authedCtx = scenario.ctx({ now: at, headers: { authorization: `Bearer ${f2.body.sessionToken}` } });
  const admin = await resolveAdmin(authedCtx);
  return { f1, f2, sessionToken: f2.body.sessionToken, sid: f2.session.sid, admin, ctx: authedCtx, at };
}
