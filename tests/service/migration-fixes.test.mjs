/**
 * tests/service/migration-fixes.test.mjs — regression tests for the 2026-12-06
 * backend migration fixes (security → data integrity → compat → performance).
 *
 * All offline: fake in-memory RTDB, generated placeholder credentials, no
 * network, no Firebase, no port bound. Run with `npm test`.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeScenario, makeContext, seedAdmin, TEST_PASSWORD, testEnv } from '../helpers/context.js';
import { invoke, invokeJson, mockRes } from '../helpers/http.js';
import { totpAt } from '../../lib/totp.js';
import { parseQuery } from '../../lib/router.js';
import { resolve as downloadResolve } from '../../lib/services/download.js';
import { listAds } from '../../lib/services/catalogue.js';
import { createCache } from '../../lib/cache.js';
import { loadConfig } from '../../lib/env.js';
import { applyCors } from '../../lib/http.js';
import { RATE_CLASSES } from '../../lib/store.js';
import { createFakeAdminDb } from '../fakes/fake-db.js';

const APP = '-Oxy4c8Z6ZglkWAfKyhw';
const USER_KEY = '-User0000000000000001';
const PHONE_ONLY_KEY = '-PhoneOnly00000000001';
const LEGACY_PASSWORD = 'legacy-plaintext';
const IDEM1 = 'aaaaaaaa-1111-2222-3333-444444444444';
const IDEM2 = 'bbbbbbbb-1111-2222-3333-444444444444';
const IDEM3 = 'cccccccc-1111-2222-3333-444444444444';

function world(options = {}) {
  const seed = {};
  const scenario = makeScenario({ seed, ...(options.scenario || {}) });
  const seeded = seedAdmin(scenario.config, {});
  Object.assign(seed, seeded.seed, {
    apps: {
      [APP]: {
        name: 'Sam Calculator', packageName: 'com.sam.calculator', developerName: 'Sam',
        description: 'A calculator', versionCode: 12,
        link: 'https://github.com/sam/app/releases/download/v1.2.0/app.apk',
        category: 'Tools', appType: 'app', published: true, featured: true,
        downloads: 41, createdAt: 1700000000000, updatedAt: 1700000000000
      }
    },
    users: {
      [USER_KEY]: {
        name: 'Ayesha', email: 'ayesha@example.test', number: '01712345678', uid: 'uid-user-1',
        authProvider: 'password', gender: '', status: 'active', blocked: false,
        createdAt: 1700000000000, signupSource: 'Facebook', password: LEGACY_PASSWORD
      },
      ...(options.phoneOnly
        ? {
            [PHONE_ONLY_KEY]: {
              name: 'Phone Only', email: '', number: '01799999999', uid: '',
              authProvider: 'legacy', gender: '', status: 'active', blocked: false,
              createdAt: 1700000000000, password: LEGACY_PASSWORD
            }
          }
        : {})
    },
    userUids: { 'uid-user-1': USER_KEY },
    settings: { websiteName: 'Sayem WebStore', adsMaxPerSlot: 2, adsInitialized: true },
    ads: {},
    adStats: { total: 0, perAd: {}, perSlot: {}, daily: {} },
    analytics: { daily: {} },
    reports: {},
    visitors: {}
  });
  scenario.secret = seeded.secret;
  scenario.seed = seed;
  return { scenario, ctx: scenario.ctx(), seed, secret: seeded.secret, config: scenario.config };
}

async function adminSession(w, { stepOffset = 0 } = {}) {
  const f1 = await invokeJson(w.ctx, { method: 'POST', url: '/v1/admin/auth/login', body: { identifier: 'admin@example.test', password: TEST_PASSWORD } });
  assert.equal(f1.status, 200, `F1 should succeed: ${JSON.stringify(f1.body)}`);
  const f2 = await invokeJson(w.ctx, {
    method: 'POST', url: '/v1/admin/auth/totp',
    body: { challengeToken: f1.body.challengeToken, code: totpAt(w.secret, Date.now() + stepOffset * 30_000) }
  });
  assert.equal(f2.status, 200, `F2 should succeed: ${JSON.stringify(f2.body)}`);
  return { token: f2.body.sessionToken, headers: { authorization: `Bearer ${f2.body.sessionToken}` }, f1, f2 };
}

// ------------------------------------------------------------------ #2 ...path stripping

test('fix #2 — a platform-injected ...path query param is stripped before validation', async () => {
  assert.deepEqual(parseQuery('/v1/apps?...path=v1/apps&limit=50'), { limit: '50' });
  assert.deepEqual(parseQuery('/v1/apps?limit=50&...path=v1/apps'), { limit: '50' });
  const w = world();
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/apps?...path=v1/apps&limit=50' });
  assert.equal(r.status, 200, `...path must not 422: ${JSON.stringify(r.body)}`);
  const update = await invoke(w.ctx, { method: 'GET', url: '/v1/app-update?packageName=com.sam.calculator&versionCode=10&...path=v1/app-update' });
  assert.equal(update.status, 200);
  assert.equal(update.body.found, true);
});

test('fix #2 — stripping ...path does not weaken the closed schema', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/apps?...path=v1/apps&secret=1' });
  assert.equal(r.status, 422);
  assert.equal(r.body.error.code, 'unexpected-field');
  assert.deepEqual(r.body.error.details.fields, ['secret']);
});

// ------------------------------------------------------------------ #1 blocked source paths

test('fix #1 — the rewrite destination for blocked paths answers the 404 envelope, never source', async () => {
  const w = world();
  for (const path of ['/api/__blocked', '/lib/router.js', '/tools/gen-routes.mjs']) {
    const r = await invoke(w.ctx, { method: 'GET', url: path });
    assert.equal(r.status, 404, `${path} must not serve content`);
    assert.equal(r.body.error.code, 'endpoint-not-found');
    assert.ok(!JSON.stringify(r.body).includes('handle('), 'no source may leak through the error body');
  }
});

// ------------------------------------------------------------------ #13 CORS + rate headers

test('fix #13 — CORS echoes only listed origins: no preview echo, no unlisted localhost echo', async () => {
  const w = world();
  const preview = await invoke(w.ctx, { method: 'GET', url: '/v1/apps', headers: { origin: 'https://sayem-webstore-git-preview.vercel.app' } });
  assert.equal(preview.headers['access-control-allow-origin'], undefined, 'a preview origin must not be echoed unless listed');
  const localUnlisted = await invoke(w.ctx, { method: 'GET', url: '/v1/apps', headers: { origin: 'http://localhost:3000' } });
  assert.equal(localUnlisted.headers['access-control-allow-origin'], undefined, 'an unlisted localhost origin must not be echoed');
  const localListed = await invoke(w.ctx, { method: 'GET', url: '/v1/apps', headers: { origin: 'http://localhost:5173' } });
  assert.equal(localListed.headers['access-control-allow-origin'], 'http://localhost:5173', 'a localhost origin IN ALLOWED_ORIGINS is echoed');
  const canonical = await invoke(w.ctx, { method: 'GET', url: '/v1/apps', headers: { origin: 'https://sayemwebstore.vercel.app' } });
  assert.equal(canonical.headers['access-control-allow-origin'], 'https://sayemwebstore.vercel.app');
});

test('fix #13 — rate-limit headers are present on a public read', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/apps' });
  assert.equal(r.status, 200);
  assert.ok(Number(r.headers['x-ratelimit-limit']) > 0, 'X-RateLimit-Limit must be present');
  assert.ok(r.headers['x-ratelimit-remaining'] !== undefined, 'X-RateLimit-Remaining must be present');
});

// ------------------------------------------------------------------ #3 G12 rotation

test('fix #3 — after a G12 password change the old env password stops authenticating', async () => {
  const w = world();
  const s = await adminSession(w);
  const changed = await invokeJson(w.ctx, {
    method: 'PATCH', url: '/v1/admin/credentials', headers: s.headers,
    body: { currentPassword: TEST_PASSWORD, newPassword: 'New-Admin-Passw0rd!', code: totpAt(w.secret, Date.now() + 30_000) }
  });
  assert.equal(changed.status, 200, `G12 should succeed: ${JSON.stringify(changed.body)}`);
  assert.equal(changed.body.passwordChanged, true);
  assert.equal(changed.body.envVerifierRevoked, true, 'the old env verifier must be revoked server-side');
  assert.equal(changed.body.envUpdateRequired, false);
  assert.ok(Number(w.seed.credentials.admin.admin1.envVerifierRevokedAt) > 0, 'the revocation marker must be stored');

  const oldLogin = await invokeJson(w.ctx, { method: 'POST', url: '/v1/admin/auth/login', body: { identifier: 'admin@example.test', password: TEST_PASSWORD } });
  assert.equal(oldLogin.status, 401, 'the OLD env password must no longer authenticate');
  assert.equal(oldLogin.body.error.code, 'invalid-credentials');

  const newLogin = await invokeJson(w.ctx, { method: 'POST', url: '/v1/admin/auth/login', body: { identifier: 'admin@example.test', password: 'New-Admin-Passw0rd!' } });
  assert.equal(newLogin.status, 200, `the NEW password must authenticate: ${JSON.stringify(newLogin.body)}`);
  assert.equal(newLogin.body.totpRequired, true);
});

// ------------------------------------------------------------------ #4 plaintext clearing + #5 dead legacy session

test('fix #4 — a failed B2 migration leaves the plaintext in place (clear only on success)', async () => {
  const w = world();
  const r = await invokeJson(w.ctx, { method: 'POST', url: '/v1/auth/legacy/login', body: { identifier: 'ayesha@example.test', password: 'wrong-password' } });
  assert.equal(r.status, 401);
  assert.equal(w.seed.users[USER_KEY].password, LEGACY_PASSWORD, 'a failed login must not clear anything');
  assert.ok(!JSON.stringify(r.body).includes(LEGACY_PASSWORD), 'the plaintext must never appear in a response');
  // CODE-02: a failed migration returns no migration object at all — there is nothing to report
  // as cleared or retained, because the clear never ran.
  assert.equal(r.body.migration, undefined, 'a failed migration must not claim any clear outcome');
});

test('fix #5 — a phone-only legacy account gets an honest 503, never a dead legacy-session token', async () => {
  const w = world({ phoneOnly: true });
  const r = await invokeJson(w.ctx, { method: 'POST', url: '/v1/auth/legacy/login', body: { identifier: '01799999999', password: LEGACY_PASSWORD } });
  assert.equal(r.status, 503);
  assert.equal(r.body.error.code, 'backend-unavailable');
  assert.equal(r.body.error.details.reason, 'account-not-representable-in-firebase-auth');
  assert.equal(r.body.sessionToken, undefined, 'no legacy-session token may ever be minted');
  assert.ok(!JSON.stringify(r.body).includes('legacy-session'), 'the dead token type must not appear');
});

// ------------------------------------------------------------------ #6 B1 / B8 server-side

test('fix #6 — B1 creates the Auth user server-side and returns a custom token (no client SDK)', async () => {
  const w = world();
  const r = await invokeJson(w.ctx, {
    method: 'POST', url: '/v1/auth/signup',
    headers: { 'idempotency-key': IDEM1 },
    body: { email: 'new@example.test', password: 'New-User-Passw0rd!', displayName: 'New User' }
  });
  assert.equal(r.status, 201, `server-side signup should succeed: ${JSON.stringify(r.body)}`);
  assert.equal(r.body.tokenType, 'firebase-custom');
  assert.equal(typeof r.body.customToken, 'string');
  assert.equal(r.body.profile.email, 'new@example.test');
  assert.equal(r.body.authCreated, true);
  assert.ok(w.scenario.auth.calls.some(([name]) => name === 'createUser'), 'the Admin SDK createUser must have been called');
  const profiles = Object.values(w.seed.users);
  assert.equal(profiles.filter((p) => p.email === 'new@example.test').length, 1);

  // Idempotent replay: same key, no second profile.
  const replay = await invokeJson(w.ctx, {
    method: 'POST', url: '/v1/auth/signup',
    headers: { 'idempotency-key': IDEM1 },
    body: { email: 'new@example.test', password: 'New-User-Passw0rd!', displayName: 'New User' }
  });
  assert.equal(replay.status, 201);
  assert.equal(replay.headers['idempotency-replayed'], 'true');
  assert.equal(replay.body.customToken, undefined, 'a replay must never re-disclose a custom token');
  assert.equal(Object.values(w.seed.users).filter((p) => p.email === 'new@example.test').length, 1);
});

test('C-1 — B1 refuses signup for an existing Auth account without minting a token', async () => {
  const w = world({
    scenario: {
      authUsers: {
        'uid-user-1': { uid: 'uid-user-1', email: 'ayesha@example.test', password: 'Correct-Passw0rd!' }
      }
    }
  });
  const before = structuredClone(w.seed.users[USER_KEY]);
  const r = await invokeJson(w.ctx, {
    method: 'POST', url: '/v1/auth/signup',
    headers: { 'idempotency-key': IDEM2 },
    body: { email: 'ayesha@example.test', password: 'Attacker-Chosen1!', displayName: 'Attacker' }
  });
  assert.equal(r.status, 409, `existing-account signup must be refused: ${JSON.stringify(r.body)}`);
  assert.equal(r.body.error.code, 'duplicate-email');
  assert.equal(r.body.customToken, undefined);
  assert.ok(
    !w.scenario.auth.calls.some(([name]) => name === 'createCustomToken'),
    'no custom token may be minted for an existing account'
  );
  assert.ok(
    !w.scenario.auth.calls.some(([name]) => name === 'createUser'),
    'no replacement Auth account may be created'
  );
  assert.deepEqual(w.seed.users[USER_KEY], before, 'the existing profile must not be overwritten');
});

test('fix #6 — B1 still accepts the legacy bearer path, and refuses a request with neither password nor token', async () => {
  const w = world({ scenario: { authUsers: { 'token-1': { uid: 'uid-user-1', email: 'ayesha@example.test' } } } });
  const legacy = await invokeJson(w.ctx, {
    method: 'POST', url: '/v1/auth/signup',
    headers: { authorization: 'Bearer token-1', 'idempotency-key': IDEM1 },
    body: { email: 'ayesha@example.test', displayName: 'Ayesha' }
  });
  assert.equal(legacy.status, 201, `legacy bearer signup should succeed: ${JSON.stringify(legacy.body)}`);
  assert.equal(legacy.body.profile.key, USER_KEY);

  const bare = await invokeJson(w.ctx, {
    method: 'POST', url: '/v1/auth/signup',
    headers: { 'idempotency-key': IDEM2 },
    body: { email: 'bare@example.test', displayName: 'Bare' }
  });
  assert.equal(bare.status, 422);
  assert.equal(bare.body.error.code, 'validation-failed');

  const weak = await invokeJson(w.ctx, {
    method: 'POST', url: '/v1/auth/signup',
    headers: { 'idempotency-key': IDEM3 },
    body: { email: 'weak@example.test', password: '123', displayName: 'Weak' }
  });
  assert.equal(weak.status, 422);
});

test('fix #6 — B8 sends the reset email server-side when FIREBASE_WEB_API_KEY is set', async () => {
  const w = world({
    scenario: {
      env: { FIREBASE_WEB_API_KEY: 'test-web-api-key' },
      authUsers: { 'uid-user-1': { uid: 'uid-user-1', email: 'ayesha@example.test' } }
    }
  });
  const known = await invokeJson(w.ctx, { method: 'POST', url: '/v1/auth/password-reset', body: { email: 'ayesha@example.test' } });
  assert.equal(known.status, 202);
  assert.deepEqual(known.body, { accepted: true, emailDeliveredBy: 'firebase-server' });
  assert.ok(w.scenario.auth.calls.some(([name, arg]) => name === 'sendPasswordResetEmail' && arg === 'ayesha@example.test'));

  const unknown = await invokeJson(w.ctx, { method: 'POST', url: '/v1/auth/password-reset', body: { email: 'nobody@example.test' } });
  assert.equal(unknown.status, 202);
  assert.deepEqual(unknown.body, known.body, 'known and unknown emails stay indistinguishable');
  assert.equal(w.scenario.auth.calls.filter(([name]) => name === 'sendPasswordResetEmail').length, 1, 'no email is sent for an unknown address');
});

test('fix #6 — B8 without the web API key falls back to the documented client path', async () => {
  const w = world({ scenario: { authUsers: { 'uid-user-1': { uid: 'uid-user-1', email: 'ayesha@example.test' } } } });
  const r = await invokeJson(w.ctx, { method: 'POST', url: '/v1/auth/password-reset', body: { email: 'ayesha@example.test' } });
  assert.equal(r.status, 202);
  assert.deepEqual(r.body, { accepted: true, emailDeliveredBy: 'firebase-client' });
  assert.ok(!w.scenario.auth.calls.some(([name]) => name === 'sendPasswordResetEmail'));
});

test('fix #6 — G3e sends server-side with the key, generates a link without it', async () => {
  const w = world({
    scenario: {
      env: { FIREBASE_WEB_API_KEY: 'test-web-api-key' },
      authUsers: { 'uid-user-1': { uid: 'uid-user-1', email: 'ayesha@example.test' } }
    }
  });
  const s = await adminSession(w);
  const r = await invokeJson(w.ctx, { method: 'POST', url: `/v1/admin/users/${USER_KEY}/password-reset`, headers: s.headers, body: {} });
  assert.equal(r.status, 202);
  assert.equal(r.body.emailSent, true);
  assert.equal(r.body.emailDeliveredBy, 'firebase-server');
});

// ------------------------------------------------------------------ #9 download dedupe

test('fix #9 — rapid repeat clicks with fresh keys count once; a click after 24h counts again', async () => {
  const T = 1780000000000;
  const w = world();
  const base = { now: T };
  const ctx1 = w.scenario.ctx(base);
  const first = await downloadResolve(ctx1, { appKey: APP }, { idempotencyKey: IDEM1 });
  assert.equal(first.status, 200);
  assert.equal(first.body.countedNow, true);
  assert.equal(w.seed.apps[APP].downloads, 42);

  const ctx2 = w.scenario.ctx({ now: T + 30_000 });
  const second = await downloadResolve(ctx2, { appKey: APP }, { idempotencyKey: IDEM2 });
  assert.equal(second.status, 200);
  assert.equal(second.body.countedNow, false, 'a click 30s later must not count again');
  assert.equal(second.body.counted, true);
  assert.equal(second.headers['X-Download-Deduped'], 'true');
  assert.equal(w.seed.apps[APP].downloads, 42, 'the counter must be unchanged by the deduped click');

  const ctx3 = w.scenario.ctx({ now: T + 24*60*60*1000 + 1000 });
  const third = await downloadResolve(ctx3, { appKey: APP }, { idempotencyKey: IDEM3 });
  assert.equal(third.status, 200);
  assert.equal(third.body.countedNow, true, 'a click after the 24h window counts again');
  assert.equal(w.seed.apps[APP].downloads, 43);
});

test('fix #9 — the dedupe is per caller: a different IP counts its own click', async () => {
  const T = 1780000000000;
  const w = world();
  const first = await downloadResolve(w.scenario.ctx({ now: T, ip: '203.0.113.7' }), { appKey: APP }, { idempotencyKey: IDEM1 });
  assert.equal(first.body.countedNow, true);
  const other = await downloadResolve(w.scenario.ctx({ now: T + 10_000, ip: '198.51.100.9' }), { appKey: APP }, { idempotencyKey: IDEM2 });
  assert.equal(other.body.countedNow, true, 'a different caller is a different download');
  assert.equal(w.seed.apps[APP].downloads, 43);
});

// ------------------------------------------------------------------ CODE-01 ETag/304

test('CODE-01 — a matching If-None-Match gets a real 304 with the response ended', async () => {
  const w = world();
  // A5 has a deterministic body, so its ETag is stable across requests. (A1/A8/A9 embed
  // `generatedAt: Date.now()` in the body, so their ETags change on every request — see the
  // report; the 304 path itself is proven here.)
  const first = await invoke(w.ctx, { method: 'GET', url: '/v1/settings' });
  assert.equal(first.status, 200);
  const etag = first.headers.etag;
  assert.ok(etag, 'the first response must carry an ETag');
  const second = await invoke(w.ctx, { method: 'GET', url: '/v1/settings', headers: { 'if-none-match': etag } });
  assert.equal(second.status, 304, 'a matching ETag must answer 304, not hang');
  assert.equal(second.res.ended, true, 'the 304 response must be ended');
  assert.equal(second.body, null, 'a 304 carries no body');
  assert.equal(second.headers.etag, etag, 'the 304 still carries the ETag');
});

test('CODE-01 — a list-valued If-None-Match containing the ETag also matches', async () => {
  const w = world();
  const first = await invoke(w.ctx, { method: 'GET', url: '/v1/settings' });
  const etag = first.headers.etag;
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/settings', headers: { 'if-none-match': `"no-such-etag", ${etag}` } });
  assert.equal(r.status, 304);
  assert.equal(r.res.ended, true);
});

test('CODE-01 — a non-matching If-None-Match flows through as a normal 200', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/settings', headers: { 'if-none-match': '"no-such-etag"' } });
  assert.equal(r.status, 200, 'a non-matching ETag must not 304');
  assert.equal(r.res.ended, true);
  assert.ok(r.body && typeof r.body === 'object', 'the normal body must be sent');
  assert.ok(r.headers.etag, 'the 200 still carries an ETag for the next request');
});

// ------------------------------------------------------------------ CODE-02 B2 clear retry + retained flag

test('CODE-02 — a successful clear reports plaintextPasswordRetained false', async () => {
  const w = world();
  const r = await invokeJson(w.ctx, { method: 'POST', url: '/v1/auth/legacy/login', body: { identifier: 'ayesha@example.test', password: LEGACY_PASSWORD } });
  assert.equal(r.status, 200);
  assert.equal(r.body.migration.passwordFieldCleared, true);
  assert.equal(r.body.migration.plaintextPasswordRetained, false, 'the retained flag must reflect reality on success too');
  assert.equal(w.seed.users[USER_KEY].password, undefined, 'the legacy field must be gone after migration');
});

test('CODE-02 — a failing password clear retries once, still logs in, but flags the retained plaintext', async () => {
  const w = world();
  let clearAttempts = 0;
  // The migration's earlier writes (uid mapping, verifier) must succeed; only the clear fails.
  const failingDb = {
    ...w.scenario.dbAdmin,
    async update(updates) {
      if (Object.keys(updates).some((p) => p === `/users/${USER_KEY}/password`)) {
        clearAttempts += 1;
        throw new Error('injected clear failure');
      }
      return w.scenario.dbAdmin.update(updates);
    }
  };
  const r = await invokeJson({ ...w.ctx, dbAdmin: failingDb }, { method: 'POST', url: '/v1/auth/legacy/login', body: { identifier: 'ayesha@example.test', password: LEGACY_PASSWORD } });
  assert.equal(r.status, 200, 'login must still succeed when only the clear fails — the account is migrated');
  assert.equal(r.body.migration.passwordFieldCleared, false, 'the flag must reflect reality, not the intent');
  assert.equal(r.body.migration.plaintextPasswordRetained, true, 'the response must flag the retained plaintext');
  assert.equal(clearAttempts, 2, 'the clear must be retried once');
  assert.equal(w.seed.users[USER_KEY].password, LEGACY_PASSWORD, 'the plaintext stays until the manual purge');
  assert.ok(!JSON.stringify(r.body).includes(LEGACY_PASSWORD), 'the plaintext must never appear in a response');
  assert.equal(typeof r.body.customToken, 'string', 'the migrated account must still be usable');
  const auditEntries = Object.values(w.seed.auditLog || {});
  assert.ok(
    auditEntries.some((e) => e.code === 'legacy-password-clear-failed' && e.meta && e.meta.plaintextPasswordRetained === true),
    'the retained plaintext must be audit-logged so the manual purge step catches this record'
  );
});

// ------------------------------------------------------------------ CODE-03 CORS `*`

test('CODE-03 — `*` in ALLOWED_ORIGINS fails the cold start', () => {
  assert.throws(
    () => loadConfig(testEnv({ ALLOWED_ORIGINS: '*' })),
    (err) => err.name === 'ConfigError' && /ALLOWED_ORIGINS/.test(err.message),
    'a bare `*` must be rejected'
  );
  assert.throws(
    () => loadConfig(testEnv({ ALLOWED_ORIGINS: 'https://sayemwebstore.vercel.app,*' })),
    (err) => err.name === 'ConfigError' && /ALLOWED_ORIGINS/.test(err.message),
    'a `*` mixed in with exact origins must be rejected too'
  );
  // Exact origins still load.
  assert.equal(loadConfig(testEnv()).cors.allowedOrigins.length, 2);
});

test('CODE-03 — applyCors never echoes an origin from a `*` list', () => {
  const res = mockRes();
  const out = applyCors(res, 'https://evil.example', ['*']);
  assert.equal(out.allowed, false, 'even a `*` list must not echo an arbitrary origin');
  assert.equal(res.getHeader('access-control-allow-origin'), undefined);
  const listed = mockRes();
  assert.equal(applyCors(listed, 'https://sayemwebstore.vercel.app', ['https://sayemwebstore.vercel.app']).allowed, true);
  assert.equal(listed.getHeader('access-control-allow-origin'), 'https://sayemwebstore.vercel.app');
});

// ------------------------------------------------------------------ CODE-04 E3 rate rule

test('CODE-04 — E3 has a rate rule in the analytics-beacon class', () => {
  const rules = RATE_CLASSES['analytics-beacon'].rules;
  const e3 = rules.find((r) => (r.endpoints || []).includes('E3'));
  assert.ok(e3, 'E3 must have a rate rule');
  assert.equal(e3.name, 'csp-report');
  assert.equal(e3.phase, 'pre');
  assert.equal(e3.limit, 60);
  assert.equal(e3.windowMs, 60 * 60 * 1000);
});

test('CODE-04 — E3 is actually rate-limited: the 61st report in an hour is a 429', async () => {
  const w = world();
  const body = { 'csp-report': { 'blocked-uri': 'https://evil.example/x.js', 'violated-directive': 'script-src', 'document-uri': 'https://sayemwebstore.vercel.app/' } };
  let limited = null;
  for (let i = 0; i < 61; i += 1) {
    const r = await invokeJson(w.ctx, { method: 'POST', url: '/v1/analytics/csp-report', body });
    if (r.status === 429) { limited = r; break; }
    assert.equal(r.status, 204, `report ${i + 1} should be accepted`);
  }
  assert.ok(limited, 'the 61st CSP report in an hour must be rate limited');
  assert.equal(limited.body.error.code, 'rate-limited');
});

// ------------------------------------------------------------------ CODE-05 UPSTASH_* forbidden

test('CODE-05 — a set UPSTASH_* variable fails the cold start', () => {
  assert.throws(
    () => loadConfig(testEnv({ UPSTASH_REDIS_REST_URL: 'https://example.upstash.io' })),
    (err) => err.name === 'ConfigError' && /UPSTASH_REDIS_REST_URL/.test(err.message),
    'setting the forbidden URL must fail loudly, not be silently ignored'
  );
  assert.throws(
    () => loadConfig(testEnv({ UPSTASH_REDIS_REST_TOKEN: 'tok' })),
    (err) => err.name === 'ConfigError' && /UPSTASH_REDIS_REST_TOKEN/.test(err.message)
  );
});

// ------------------------------------------------------------------ CODE-06 G3e vocabulary

test('CODE-06 — G3e without the web API key reports firebase-client, like B8', async () => {
  const w = world({ scenario: { authUsers: { 'uid-user-1': { uid: 'uid-user-1', email: 'ayesha@example.test' } } } });
  const s = await adminSession(w);
  const r = await invokeJson(w.ctx, { method: 'POST', url: `/v1/admin/users/${USER_KEY}/password-reset`, headers: s.headers, body: {} });
  assert.equal(r.status, 202);
  assert.equal(r.body.emailDeliveredBy, 'firebase-client', 'the fallback path must use the same word as B8');
  assert.equal(r.body.linkGenerated, true);
  assert.equal(r.body.emailSent, false);
});

// ------------------------------------------------------------------ CODE-07 ads cache 30 s

test('CODE-07 — a per-key TTL overrides the cache default, and the default stays 60 s', async () => {
  let nowMs = 1780000000000;
  const cache = createCache({ ttlMs: 60_000, now: () => nowMs });
  let adsLoads = 0;
  let appsLoads = 0;
  const loadAds = async () => { adsLoads += 1; return { ads: true }; };
  const loadApps = async () => { appsLoads += 1; return { apps: true }; };
  await cache.wrap('ads', loadAds, { ttlMs: 30_000 });
  await cache.wrap('apps', loadApps);
  assert.equal(adsLoads, 1);
  assert.equal(appsLoads, 1);
  nowMs += 31_000;
  await cache.wrap('ads', loadAds, { ttlMs: 30_000 });
  await cache.wrap('apps', loadApps);
  assert.equal(adsLoads, 2, 'the 30 s ads entry must have expired after 31 s');
  assert.equal(appsLoads, 1, 'the 60 s default entry must still be cached after 31 s');
  nowMs += 30_000;
  await cache.wrap('apps', loadApps);
  assert.equal(appsLoads, 2, 'the default entry must expire after 60 s');
});

test('CODE-07 — listAds re-reads /ads after 30 s but /settings only after 60 s', async () => {
  let nowMs = 1780000000000;
  const cache = createCache({ ttlMs: 60_000, now: () => nowMs });
  const seed = {
    ads: { ad1: { name: 'Ad one', code: '<script src="https://pl30953956.effectivecpmnetwork.com/x.js" async></script>', placements: ['home_top'], enabled: true } },
    settings: { websiteName: 'Sayem WebStore', adsMaxPerSlot: 2, adsInitialized: true }
  };
  const dbAdmin = createFakeAdminDb(seed, { root: seed });
  const reads = (path) => dbAdmin.ops('get').filter((o) => o.path === path).length;
  await listAds(makeContext({ seed, cache, dbAdmin, now: nowMs }), {});
  assert.equal(reads('/ads'), 1);
  assert.equal(reads('/settings'), 1);
  nowMs += 31_000;
  await listAds(makeContext({ seed, cache, dbAdmin, now: nowMs }), {});
  assert.equal(reads('/ads'), 2, 'ads must be re-read after 30 s (contract §1.7)');
  assert.equal(reads('/settings'), 1, 'settings must still be cached after 31 s');
  nowMs += 30_000;
  await listAds(makeContext({ seed, cache, dbAdmin, now: nowMs }), {});
  assert.equal(reads('/settings'), 2, 'settings must be re-read after 60 s');
});
