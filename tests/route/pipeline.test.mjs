/**
 * tests/route/pipeline.test.mjs — L2 route tests: the WHOLE pipeline, not the services alone.
 *
 * These drive `lib/router.js` with in-process mock req/res objects (tests/helpers/http.js), so they
 * exercise exactly what a Vercel function executes: request id, CORS, security headers, cache
 * directive, method gate, closed query/body schemas, rate limiting, authentication, capability
 * authorization, step-up, idempotency, ONE service call, and the response envelope.
 *
 * OFFLINE: fake in-memory RTDB, generated placeholder credentials, no network, no Firebase, no port
 * bound. Per BL-5 these results say nothing about production — Admin-SDK execution and any live
 * behaviour stay UNVERIFIED until the owner supplies credentials in a staging project.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeScenario, seedAdmin, TEST_PASSWORD } from '../helpers/context.js';
import { invoke, invokeJson } from '../helpers/http.js';
import { totpAt } from '../../lib/totp.js';

const APP = '-Oxy4c8Z6ZglkWAfKyhw';
const HIDDEN = '-UnpublishedApp000000001';
const SECOND = '-SecondApp0000000000001';
const USER_KEY = '-User0000000000000001';
const VISITOR = '-Vis00000000000000001';
const AD = '-Ad000000000000000001';
const REPORT = '-Rep00000000000000001';
const LEGACY_PASSWORD = 'legacy-plaintext';
const IDEM = 'aaaaaaaa-1111-2222-3333-444444444444';

/** A seeded world: one shared seed object, so a test can inspect what the fake database stored. */
function world(options = {}) {
  const config = options.config || undefined;
  const seed = {};
  const scenario = makeScenario({ ...(config ? { config } : {}), seed });
  const seeded = seedAdmin(scenario.config, {});
  Object.assign(seed, seeded.seed, {
    apps: {
      [APP]: {
        name: 'Sam Calculator', packageName: 'com.sam.calculator', developerName: 'Sam',
        description: 'A calculator', version: '1.2.0', versionCode: 12, size: '12 MB',
        link: 'https://github.com/sam/app/releases/download/v1.2.0/app.apk',
        icon: 'https://cdn.phototourl.com/x.png', category: 'Tools', appType: 'app',
        published: true, featured: true, downloads: 41, createdAt: 1700000000000, updatedAt: 1700000000000,
        firebaseConfig: { apiKey: 'SECRET-NEVER-RETURNED' },
        reviews: { '-Review0000000000001': { userId: 'uid-user-1', username: 'Ayesha', rating: 5, comment: 'Great', date: 1700000000000, source: 'review' } }
      },
      [HIDDEN]: { name: 'Hidden', packageName: 'com.hidden', published: false, downloads: 0, createdAt: 1700000000000 },
      [SECOND]: { name: 'Board Game', packageName: 'com.game', published: true, category: 'Board Game', downloads: 3, createdAt: 1700000000001 }
    },
    users: {
      [USER_KEY]: {
        name: 'Ayesha', email: 'ayesha@example.test', number: '01712345678', uid: 'uid-user-1',
        authProvider: 'password', gender: '', status: 'active', blocked: false,
        createdAt: 1700000000000, signupSource: 'Facebook', password: LEGACY_PASSWORD
      }
    },
    userUids: { 'uid-user-1': USER_KEY },
    settings: { websiteName: 'Sayem WebStore', logoUrl: 'https://cdn.phototourl.com/logo.png', apkDownloadLink: 'https://github.com/legacy.apk', adsMaxPerSlot: 2, adsInitialized: true },
    ads: { [AD]: { name: 'Ad one', code: '<script src="https://pl30953956.effectivecpmnetwork.com/x.js" async></script><img src=x onerror=alert(1)>', placements: ['home_top'], enabled: true, createdAt: 1700000000000 } },
    adStats: { total: 7, perAd: { [AD]: 7 }, perSlot: { home_top: 7 }, daily: {} },
    analytics: { daily: {} },
    reports: { [REPORT]: { username: 'Ayesha', email: 'ayesha@example.test', userId: 'uid-user-1', subject: 'Bug', message: 'Broken', timestamp: 1700000000000, type: 'report_us' } },
    visitors: { [VISITOR]: { ip: '203.0.113.9', userAgent: 'Mozilla/5.0 Chrome/120', email: 'visitor@example.test', firstVisit: 1700000000000, lastVisit: 1700000000000, visitHistory: { h1: { path: '/', ts: 1700000000000 } } } },
    adminActivity: { '-Act00000000000000001': { action: 'legacy.login', admin: 'admin1', timestamp: 1700000000000 } }
  });
  scenario.secret = seeded.secret;
  scenario.seed = seed;
  return { scenario, ctx: scenario.ctx(), seed, secret: seeded.secret, config: scenario.config };
}

/**
 * A real admin session obtained THROUGH the router (F1 → F2), not by calling services directly.
 *
 * `stepOffset` exists because a TOTP step is single-use: a second login inside the same 30 s window
 * is (correctly) refused as a replay, so a test that logs in twice must present the next step.
 */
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

const today = () => new Date().toISOString().slice(0, 10);

// ------------------------------------------------------------------ envelope & headers

test('envelope — every response carries a request id and the security headers', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/settings' });
  assert.equal(r.status, 200);
  assert.match(r.headers['x-request-id'], /^req_[A-Za-z0-9_-]{8,64}$/);
  assert.equal(r.headers['x-content-type-options'], 'nosniff');
  assert.equal(r.headers['referrer-policy'], 'no-referrer');
  assert.ok(r.headers['content-security-policy'], 'a CSP header must be present');
  assert.equal(r.headers['x-frame-options'], 'DENY');
});

test('envelope — a 404 uses the documented error shape, not a bare string', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/does-not-exist' });
  assert.equal(r.status, 404);
  assert.equal(r.body.error.code, 'endpoint-not-found');
  assert.equal(typeof r.body.error.message, 'string');
  assert.equal(r.body.error.requestId, r.headers['x-request-id']);
  assert.equal(r.body.error.details.path, '/v1/does-not-exist');
});

test('envelope — catch-all serves routes across legacy file groups', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/settings' });
  assert.equal(r.status, 200);
});

test('cache — a public read is cacheable, an admin read is not', async () => {
  const w = world();
  const pub = await invoke(w.ctx, { method: 'GET', url: '/v1/apps' });
  assert.match(pub.headers['cache-control'], /max-age=/);
  const s = await adminSession(w);
  const adm = await invoke(w.ctx, { method: 'GET', url: '/v1/admin/apps', headers: s.headers });
  assert.match(adm.headers['cache-control'], /no-store/);
});

test('CORS — an allowed origin is echoed, a preflight lists the real methods', async () => {
  const w = world();
  const pre = await invoke(w.ctx, { method: 'OPTIONS', url: '/v1/apps', headers: { origin: 'https://sayemwebstore.vercel.app' } });
  assert.equal(pre.status, 204);
  assert.equal(pre.headers['access-control-allow-origin'], 'https://sayemwebstore.vercel.app');
  assert.equal(pre.headers['access-control-allow-methods'], 'GET, OPTIONS');
  assert.equal(pre.headers['access-control-max-age'], '600');
  const evil = await invoke(w.ctx, { method: 'GET', url: '/v1/apps', headers: { origin: 'https://evil.example' } });
  assert.equal(evil.status, 200);
  assert.equal(evil.headers['access-control-allow-origin'], undefined, 'an unlisted origin must not be echoed');
});

test('method gate — an unsupported method answers 405 with an Allow header', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'PUT', url: '/v1/apps' });
  assert.equal(r.status, 405);
  assert.equal(r.body.error.code, 'method-not-allowed');
  assert.equal(r.headers['allow'], 'GET');
});

// ------------------------------------------------------------------ Group A

test('A1 — published apps only, no firebaseConfig, and a documented meta block', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/apps?limit=50' });
  assert.equal(r.status, 200);
  const keys = r.body.items.map((i) => i.key);
  assert.ok(keys.includes(APP) && keys.includes(SECOND));
  assert.ok(!keys.includes(HIDDEN), 'an unpublished app must never appear in the public list');
  const json = JSON.stringify(r.body);
  assert.ok(!json.includes('SECRET-NEVER-RETURNED'), 'firebaseConfig must never leave the backend');
  assert.ok(!json.includes('firebaseConfig'));
  assert.ok(!json.includes('uid-user-1'), 'a review author uid must never leave the backend');
  assert.deepEqual(Object.keys(r.body.meta).sort(), ['clamped', 'count', 'generatedAt', 'limit', 'nextCursor', 'total'].sort());
});

test('A1 — an unknown query parameter is refused before any read (closed schema)', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/apps?published=any&secret=1' });
  assert.equal(r.status, 422);
  assert.equal(r.body.error.code, 'unexpected-field');
  assert.deepEqual(r.body.error.details.fields, ['secret']);
});

test('A1 — `published=any` is narrowed to published-only and the narrowing is reported', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/apps?published=any' });
  assert.equal(r.status, 200);
  assert.equal(r.body.meta.publishedRestricted, true);
  assert.ok(!r.body.items.some((i) => i.key === HIDDEN));
});

test('A2 — a published app resolves by key, an unpublished one is 410, an unknown one 404', async () => {
  const w = world();
  const ok = await invoke(w.ctx, { method: 'GET', url: `/v1/apps/${APP}` });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.key, APP);
  assert.equal(ok.body.slug, 'sam-calculator');
  assert.equal(ok.body.rating.average, 5);
  const gone = await invoke(w.ctx, { method: 'GET', url: `/v1/apps/${HIDDEN}` });
  assert.equal(gone.status, 410);
  assert.equal(gone.body.error.code, 'app-unpublished');
  const missing = await invoke(w.ctx, { method: 'GET', url: '/v1/apps/-NoSuchApp000000000001' });
  assert.equal(missing.status, 404);
  assert.equal(missing.body.error.code, 'app-not-found');
});

test('A3 — a slug resolves to the same app as its key', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/apps/by-slug/sam-calculator' });
  assert.equal(r.status, 200);
  assert.equal(r.body.key, APP);
  const bad = await invoke(w.ctx, { method: 'GET', url: '/v1/apps/by-slug/Not%20A%20Slug' });
  assert.equal(bad.status, 422);
});

test('A4 — the response field ORDER is byte-compatible with api/app-update.js', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/app-update?packageName=com.sam.calculator&versionCode=10' });
  assert.equal(r.status, 200);
  // The Android update checker reads these by name, but the website's own function returns them in
  // this order and the contract freezes it: any reordering is a breaking change to a shipped client.
  assert.deepEqual(Object.keys(r.body), [
    'found', 'packageName', 'name', 'latestVersionName', 'latestVersionCode',
    'installedVersionCode', 'updateAvailable', 'reason', 'downloadType', 'downloadUrl', 'appUrl'
  ]);
  assert.equal(r.body.found, true);
  assert.equal(r.body.latestVersionCode, 12);
  assert.equal(r.body.installedVersionCode, 10);
  assert.equal(r.body.updateAvailable, true);
  assert.equal(r.body.reason, 'update');
  assert.equal(r.body.downloadType, 'direct');
  assert.match(r.body.appUrl, /^https:\/\/[^/]+\/app\/sam-calculator$/);

  const current = await invoke(w.ctx, { method: 'GET', url: '/v1/app-update?packageName=com.sam.calculator&versionCode=12' });
  assert.equal(current.body.updateAvailable, false);
  assert.equal(current.body.reason, 'up-to-date');

  // api/app-update.js:88 answers the not-listed case with EXACTLY these four fields in this order;
  // the eleven-field shape belongs to the found case only.
  const unknown = await invoke(w.ctx, { method: 'GET', url: '/v1/app-update?packageName=com.nowhere&versionCode=1' });
  assert.equal(unknown.status, 200);
  assert.deepEqual(Object.keys(unknown.body), ['found', 'updateAvailable', 'reason', 'packageName']);
  assert.equal(unknown.body.found, false);
  assert.equal(unknown.body.updateAvailable, false);
  assert.equal(unknown.body.reason, 'not-listed');
  assert.equal(unknown.body.packageName, 'com.nowhere');

  const badPackage = await invoke(w.ctx, { method: 'GET', url: '/v1/app-update?packageName=nope&versionCode=1' });
  assert.equal(badPackage.status, 422, 'a malformed package name never reaches the catalogue');
});

test('A5 — public settings never carry the legacy global APK link', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/settings' });
  assert.equal(r.status, 200);
  assert.equal(r.body.websiteName, 'Sayem WebStore');
  assert.equal(r.body.apkDownloadLink, undefined);
  assert.ok(!JSON.stringify(r.body).includes('legacy.apk'));
});

test('A6 — an ad is returned as structured scripts, never as raw HTML', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/ads?slot=home_top' });
  assert.equal(r.status, 200);
  assert.equal(r.body.slot, 'home_top');
  const ad = r.body.items[0];
  assert.equal(ad.code, undefined, 'the raw stored code must never be public');
  assert.deepEqual(ad.scripts, [{ src: 'https://pl30953956.effectivecpmnetwork.com/x.js', attrs: { async: '' } }]);
  assert.deepEqual(ad.droppedReasons, ['non-script-markup']);
  assert.equal(ad.droppedCount, 1);
  assert.ok(!JSON.stringify(r.body).includes('onerror'), 'an inline handler must be dropped');
  const badSlot = await invoke(w.ctx, { method: 'GET', url: '/v1/ads?slot=not_a_slot' });
  assert.equal(badSlot.status, 422);
});

test('A9 — a wrong service token is refused, and a correct one only changes the rate class', async () => {
  const w = world();
  // The token is optional: without it A9 is a public read.
  const anon = await invoke(w.ctx, { method: 'GET', url: '/v1/apps/index' });
  assert.equal(anon.status, 200);

  // A PRESENTED but wrong token is a 401, not a silent downgrade to the public rate class: a website
  // function with a rotated key must fail loudly instead of drowning in 429s under load.
  const wrong = await invoke(w.ctx, { method: 'GET', url: '/v1/apps/index', headers: { 'x-service-token': 'not-the-token' } });
  assert.equal(wrong.status, 401);
  assert.equal(wrong.body.error.details.reason, 'invalid-service-token');

  const right = await invoke(w.ctx, { method: 'GET', url: '/v1/apps/index', headers: { 'x-service-token': w.config.service.token } });
  assert.equal(right.status, 200);
  assert.equal(right.body.items.length, anon.body.items.length, 'the projection is identical either way');
});

test('A9 — the index endpoint returns only the requested fields', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/apps/index?fields=key,slug,type,updatedAt,published' });
  assert.equal(r.status, 200);
  assert.ok(r.body.items.length >= 2);
  for (const item of r.body.items) {
    assert.deepEqual(Object.keys(item).sort(), ['key', 'published', 'slug', 'type', 'updatedAt'].sort());
  }
  assert.equal(r.body.items.find((i) => i.key === SECOND).type, 'game', 'appType("Board Game") is "game"');
});

// ------------------------------------------------------------------ Group D

test('D1 — a download resolves to the stored URL and counts exactly once', async () => {
  const w = world();
  const first = await invokeJson(w.ctx, { method: 'POST', url: '/v1/downloads/resolve', headers: { 'idempotency-key': IDEM }, body: { appKey: APP } });
  assert.equal(first.status, 200);
  assert.equal(first.body.url, 'https://github.com/sam/app/releases/download/v1.2.0/app.apk');
  assert.equal(first.body.counted, true);
  assert.equal(first.body.countedNow, true);
  assert.equal(w.seed.apps[APP].downloads, 42, 'the app counter must be incremented');
  assert.equal(w.seed.analytics.daily[today()].downloads, 1, 'the daily counter must be incremented');

  const replay = await invokeJson(w.ctx, { method: 'POST', url: '/v1/downloads/resolve', headers: { 'idempotency-key': IDEM }, body: { appKey: APP } });
  assert.equal(replay.status, 200);
  assert.equal(replay.body.counted, true, 'a replay still reports the download as counted');
  assert.equal(replay.body.countedNow, false, 'but it must not count a second time');
  assert.equal(replay.headers['idempotency-replayed'], 'true');
  assert.equal(w.seed.apps[APP].downloads, 42, 'a replay must not increment again');
});

test('D1 — a missing idempotency key is refused, and a client-supplied URL is never honoured', async () => {
  const w = world();
  const noKey = await invokeJson(w.ctx, { method: 'POST', url: '/v1/downloads/resolve', body: { appKey: APP } });
  assert.equal(noKey.status, 400);
  assert.equal(noKey.body.error.details.reason, 'idempotency-key-required');

  const smuggled = await invokeJson(w.ctx, {
    method: 'POST', url: '/v1/downloads/resolve',
    headers: { 'idempotency-key': 'bbbbbbbb-1111-2222-3333-444444444444' },
    body: { appKey: APP, url: 'https://evil.example/malware.apk' }
  });
  assert.equal(smuggled.status, 422, 'an unknown body field is refused by the closed schema');
  assert.equal(smuggled.body.error.code, 'unexpected-field');
});

test('D2 — download-info reports the policy without exposing the counter write path', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'GET', url: `/v1/apps/${APP}/download-info` });
  assert.equal(r.status, 200);
  assert.equal(r.body.downloadAllowed, true);
  assert.equal(r.body.host, 'github.com');
  assert.equal(r.body.downloadType, 'direct');
  assert.equal(r.body.downloads, 41);
});

// ------------------------------------------------------------------ Group E

test('E1 — a visit beacon answers 204 and increments all four counters', async () => {
  const w = world();
  const r = await invokeJson(w.ctx, { method: 'POST', url: '/v1/analytics/visit', body: { source: 'facebook', landing: '/app/sam-calculator', campaign: 'spring' } });
  assert.equal(r.status, 204);
  assert.equal(r.body, null, 'a beacon must have no body');
  const day = w.seed.analytics.daily[today()];
  assert.equal(day.visits, 1);
  assert.equal(day.sources.Facebook.visits, 1);
  assert.equal(day.landing['~app~sam-calculator'].visits, 1);
  // The campaign leaf key is `sourceKey(campaign)`, exactly as api/visit.js:109 computes it — a
  // lowercase single-word campaign is stored verbatim, so this is `spring`, not `Spring`.
  assert.equal(day.campaigns.spring.visits, 1);
});

test('E2 — an ad impression answers 204 and increments the ad counters', async () => {
  const w = world();
  const r = await invokeJson(w.ctx, { method: 'POST', url: '/v1/analytics/ad-impression', body: { adKey: AD, slot: 'home_top' } });
  assert.equal(r.status, 204);
  assert.equal(w.seed.adStats.total, 8);
  assert.equal(w.seed.adStats.perAd[AD], 8);
  assert.equal(w.seed.adStats.perSlot.home_top, 8);
});

test('E3 — a CSP report answers 204 and stores only the reduced aggregate', async () => {
  const w = world();
  const r = await invokeJson(w.ctx, {
    method: 'POST', url: '/v1/analytics/csp-report',
    body: { 'csp-report': { 'blocked-uri': 'https://evil.example/x.js', 'violated-directive': 'script-src', 'document-uri': 'https://sayemwebstore.vercel.app/' } }
  });
  assert.equal(r.status, 204);
  const json = JSON.stringify(w.seed);
  assert.ok(!json.includes('evil.example/x.js'), 'a raw blocked URI must not be stored');
});

// ------------------------------------------------------------------ Group B

test('B10 — DELETE /v1/me is the documented permanent 501 (D-11)', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'DELETE', url: '/v1/me' });
  assert.equal(r.status, 501);
  assert.equal(r.body.error.code, 'not-supported');
  assert.equal(r.body.error.details.decision, 'D-11');
});

test('B4/B5 — a protected user route needs a token and says so with the right reason', async () => {
  const w = world();
  const noToken = await invoke(w.ctx, { method: 'GET', url: '/v1/me' });
  assert.equal(noToken.status, 401);
  assert.equal(noToken.body.error.code, 'unauthenticated');
  assert.equal(noToken.body.error.details.reason, 'missing-token');
  const badToken = await invoke(w.ctx, { method: 'GET', url: '/v1/me', headers: { authorization: 'Bearer not-a-token' } });
  assert.equal(badToken.status, 401);
  assert.equal(badToken.body.error.details.reason, 'invalid-token');
});

test('B8 — a password reset answers 202 identically for a known and an unknown email', async () => {
  const w = world();
  const known = await invokeJson(w.ctx, { method: 'POST', url: '/v1/auth/password-reset', body: { email: 'ayesha@example.test' } });
  const unknown = await invokeJson(w.ctx, { method: 'POST', url: '/v1/auth/password-reset', body: { email: 'nobody@example.test' } });
  assert.equal(known.status, 202);
  assert.equal(unknown.status, 202);
  assert.deepEqual(known.body, unknown.body, 'the two responses must be indistinguishable (no enumeration)');
  assert.deepEqual(known.body, { accepted: true, emailDeliveredBy: 'firebase-client' });
});

test('B2 — a wrong legacy password is refused opaquely and audit-logged', async () => {
  const w = world();
  const r = await invokeJson(w.ctx, { method: 'POST', url: '/v1/auth/legacy/login', body: { identifier: 'ayesha@example.test', password: 'not-it' } });
  assert.equal(r.status, 401);
  assert.equal(r.body.error.code, 'invalid-credentials');
  assert.ok(!r.body.error.details || Object.keys(r.body.error.details).length === 0,
    'no detail may reveal which factor failed');
  const unknown = await invokeJson(w.ctx, { method: 'POST', url: '/v1/auth/legacy/login', body: { identifier: 'ghost@example.test', password: 'x' } });
  // The two envelopes must be identical apart from the per-request id.
  const strip = (body) => ({ code: body.error.code, message: body.error.message, details: body.error.details || null });
  assert.deepEqual(strip(unknown.body), strip(r.body), 'unknown account and wrong password are indistinguishable');
  assert.notEqual(unknown.body.error.requestId, r.body.error.requestId, 'each response still carries its own request id');
});

test('B2 — a correct legacy password migrates the account and clears the plaintext', async () => {
  const w = world();
  const r = await invokeJson(w.ctx, { method: 'POST', url: '/v1/auth/legacy/login', body: { identifier: 'ayesha@example.test', password: LEGACY_PASSWORD } });
  assert.equal(r.status, 200);
  // STOREFRONT vocabulary: `firebase-custom`. This is NOT the admin surface, where D-20 fixed the
  // token type to `admin-session` and rejected `firebase-custom` outright.
  assert.equal(r.body.tokenType, 'firebase-custom');
  assert.equal(typeof r.body.customToken, 'string');
  assert.equal(r.body.migration.performed, true);
  // Migration fix #4: the plaintext is ALWAYS cleared on a successful migration now (the old
  // ALLOW_LEGACY_PASSWORD_CLEAR flag is deprecated and ignored).
  assert.equal(r.body.migration.passwordFieldCleared, true);
  // CODE-02: the retained flag must reflect reality on success too.
  assert.equal(r.body.migration.plaintextPasswordRetained, false);
  assert.equal(r.body.profile.password, undefined, 'the stored password is never returned');
  assert.equal(w.seed.users[USER_KEY].password, undefined, 'the legacy field must be gone after migration');
  assert.ok(!JSON.stringify(w.seed.users[USER_KEY]).includes(LEGACY_PASSWORD), 'no plaintext may remain in the record');
  assert.ok(w.seed.credentials && w.seed.credentials[r.body.migration.authUid], 'a scrypt verifier must be written');
  const verifier = w.seed.credentials[r.body.migration.authUid];
  assert.equal(verifier.alg, 'scrypt');
  assert.equal(verifier.v, 1);
  assert.ok(verifier.salt && verifier.hash, 'a salt and a hash must be stored');
  assert.ok(!JSON.stringify(verifier).includes(LEGACY_PASSWORD), 'the plaintext must not be stored');
  assert.equal(w.seed.userUids[r.body.migration.authUid], USER_KEY);
});

test('B2 — a phone identifier resolves through normalization (01712345678 == +8801712345678)', async () => {
  const w = world();
  const r = await invokeJson(w.ctx, { method: 'POST', url: '/v1/auth/legacy/login', body: { identifier: '+8801712345678', password: LEGACY_PASSWORD } });
  assert.equal(r.status, 200);
  assert.equal(r.body.profile.key, USER_KEY);
});

// ------------------------------------------------------------------ Group F

test('F1 — a wrong password is 401 and an extra body field is refused before verification', async () => {
  const w = world();
  const bad = await invokeJson(w.ctx, { method: 'POST', url: '/v1/admin/auth/login', body: { identifier: 'admin@example.test', password: 'wrong-one' } });
  assert.equal(bad.status, 401);
  assert.equal(bad.body.error.code, 'invalid-credentials');
  // D-20 is un-negotiable: `tokenMode` is not a field, so it never reaches the credential check.
  const mode = await invokeJson(w.ctx, { method: 'POST', url: '/v1/admin/auth/login', body: { identifier: 'admin@example.test', password: TEST_PASSWORD, tokenMode: 'firebase-custom' } });
  assert.equal(mode.status, 422);
  assert.equal(mode.body.error.code, 'unexpected-field');
  assert.deepEqual(mode.body.error.details.fields, ['tokenMode']);
});

test('F2 — issues exactly one token field, of type admin-session, with the default capability set', async () => {
  const w = world();
  const s = await adminSession(w);
  assert.equal(s.f2.body.tokenType, 'admin-session');
  assert.equal(typeof s.f2.body.sessionToken, 'string');
  assert.equal(s.f2.body.expiresIn, 3600);
  assert.equal(s.f2.body.customToken, undefined, 'an admin session is never a Firebase custom token');
  assert.equal(s.f2.body.sessionToken === null, false);
  assert.deepEqual(s.f2.body.capabilities.sort(), [
    'ads:delete', 'ads:read', 'ads:write', 'analytics:read', 'apps:delete', 'apps:read', 'apps:write',
    'audit:read', 'export:read', 'reports:delete', 'reports:read', 'reports:write',
    'settings:read', 'settings:write', 'users:delete', 'users:read', 'users:write'
  ]);
  // The three capabilities that are NOT granted by default.
  for (const denied of ['analytics:read-unmasked', 'analytics:write', 'audit:write']) {
    assert.ok(!s.f2.body.capabilities.includes(denied), `${denied} must not be granted by default`);
  }
});

test('F3 — the session read masks the admin email', async () => {
  const w = world();
  const s = await adminSession(w);
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/admin/auth/session', headers: s.headers });
  assert.equal(r.status, 200);
  assert.equal(r.body.email, 'a***@***.test');
  assert.equal(r.body.tokenType, 'admin-session');
  assert.ok(!JSON.stringify(r.body).includes('admin@example.test'));
});

// ------------------------------------------------------------------ Group G

test('G — an admin route without a token is 401 and names the expected token type', async () => {
  const w = world();
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/admin/apps' });
  assert.equal(r.status, 401);
  assert.equal(r.body.error.details.tokenType, 'admin-session');
  const bogus = await invoke(w.ctx, { method: 'GET', url: '/v1/admin/apps', headers: { authorization: 'Bearer nope' } });
  assert.equal(bogus.status, 401);
});

test('G2a — an admin sees unpublished apps and admin-only fields, but never firebaseConfig', async () => {
  const w = world();
  const s = await adminSession(w);
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/admin/apps', headers: s.headers });
  assert.equal(r.status, 200);
  const keys = r.body.items.map((i) => i.key);
  assert.ok(keys.includes(HIDDEN), 'an admin list must include unpublished records');
  const json = JSON.stringify(r.body);
  assert.ok(!json.includes('SECRET-NEVER-RETURNED'));
  assert.ok(!json.includes('firebaseConfig'));
});

test('G2d/G2e — an immutable field is rejected, and deleting an app removes its reviews too', async () => {
  const w = world();
  const s = await adminSession(w);
  // `downloads` is not a writable field at all, so the CLOSED SCHEMA refuses it before the service
  // runs: no client can set a counter, whatever capability it holds.
  const immutable = await invokeJson(w.ctx, { method: 'PATCH', url: `/v1/admin/apps/${APP}`, headers: s.headers, body: { downloads: 99999 } });
  assert.equal(immutable.status, 422);
  assert.equal(immutable.body.error.code, 'unexpected-field');
  assert.deepEqual(immutable.body.error.details.fields, ['downloads']);
  assert.equal(w.seed.apps[APP].downloads, 41, 'the counter must be untouched');

  const patch = await invokeJson(w.ctx, { method: 'PATCH', url: `/v1/admin/apps/${APP}`, headers: s.headers, body: { name: 'Renamed' } });
  assert.equal(patch.status, 200);
  assert.equal(w.seed.apps[APP].name, 'Renamed');
  assert.equal(w.seed.apps[APP].downloads, 41, 'a patch must preserve the counter');
  assert.ok(w.seed.apps[APP].reviews['-Review0000000000001'], 'a patch must preserve nested reviews');

  const del = await invokeJson(w.ctx, { method: 'DELETE', url: `/v1/admin/apps/${SECOND}`, headers: s.headers });
  assert.equal(del.status, 200);
  assert.equal(w.seed.apps[SECOND], undefined);
});

test('G2f — publish/unpublish/feature/unfeature are explicit verbs writing one leaf each', async () => {
  const w = world();
  const s = await adminSession(w);
  const off = await invokeJson(w.ctx, { method: 'POST', url: `/v1/admin/apps/${APP}/unpublish`, headers: s.headers, body: {} });
  assert.equal(off.status, 200);
  assert.equal(off.body.published, false);
  assert.equal(off.body.changed, true);
  assert.equal(w.seed.apps[APP].published, false);
  const on = await invokeJson(w.ctx, { method: 'POST', url: `/v1/admin/apps/${APP}/publish`, headers: s.headers, body: {} });
  assert.equal(on.body.published, true);
  const flags = Object.entries(w.seed.auditLog || {}).filter(([, e]) => e.action === 'admin.app.flag');
  assert.ok(flags.length >= 2, 'every flag change must be audited under one action name');
});

test('G3a/G3b — the list is masked, the detail is not, and the unmasked read is audited', async () => {
  const w = world();
  const s = await adminSession(w);
  const list = await invoke(w.ctx, { method: 'GET', url: '/v1/admin/users', headers: s.headers });
  assert.equal(list.status, 200);
  assert.equal(list.body.items[0].email, 'a***@***.test');
  assert.equal(list.body.items[0].number, '017***678');
  assert.equal(list.body.items[0].name, 'A***a');
  assert.equal(list.body.items[0].password, undefined, 'a legacy plaintext password is never returned');
  assert.equal(list.body.meta.masked, true);

  const detail = await invoke(w.ctx, { method: 'GET', url: `/v1/admin/users/${USER_KEY}`, headers: s.headers });
  assert.equal(detail.status, 200);
  assert.equal(detail.body.email, 'ayesha@example.test');
  assert.equal(detail.body.password, undefined, 'not even the detail view returns the password');

  const audits = Object.values(w.seed.auditLog || {}).filter((e) => e.action === 'admin.read.unmasked');
  assert.equal(audits.length, 1, 'exactly one unmasked read must be audited');
  assert.equal(audits[0].target.path, `/users/${USER_KEY}`);
});

test('G3c — the block toggle accepts only `blocked` and derives status/updatedAt', async () => {
  const w = world();
  const s = await adminSession(w);
  const ok = await invokeJson(w.ctx, { method: 'PATCH', url: `/v1/admin/users/${USER_KEY}`, headers: s.headers, body: { blocked: true } });
  assert.equal(ok.status, 200);
  assert.equal(w.seed.users[USER_KEY].blocked, true);
  assert.equal(w.seed.users[USER_KEY].status, 'blocked');
  const smuggle = await invokeJson(w.ctx, { method: 'PATCH', url: `/v1/admin/users/${USER_KEY}`, headers: s.headers, body: { blocked: false, email: 'attacker@example.test' } });
  assert.equal(smuggle.status, 422);
  assert.equal(smuggle.body.error.code, 'unexpected-field');
  assert.equal(w.seed.users[USER_KEY].email, 'ayesha@example.test', 'the smuggled field must not be written');
});

test('G8a — `?unmasked=true` without the capability stays masked (D-13)', async () => {
  const w = world();
  const s = await adminSession(w);
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/admin/visitors?unmasked=true', headers: s.headers });
  assert.equal(r.status, 200);
  assert.equal(r.body.meta.unmasked, false);
  assert.equal(r.body.items[0].ip, '203.0.***.***');
  assert.ok(!JSON.stringify(r.body).includes('203.0.113.9'));
  assert.equal(r.body.items[0].visitHistory, undefined, 'the list view never carries visit history');
});

test('G8e — analytics:write is not granted by default, and ?confirm=all is required when it is', async () => {
  const w = world();
  const s = await adminSession(w);
  // The default capability set deliberately omits `analytics:write`: a destructive analytics
  // operation needs an explicit grant recorded on the admin record.
  const denied = await invoke(w.ctx, { method: 'DELETE', url: '/v1/admin/visitors?confirm=all', headers: s.headers });
  assert.equal(denied.status, 403);
  assert.equal(denied.body.error.details.capability, 'analytics:write');
  assert.ok(w.seed.visitors[VISITOR], 'nothing may be deleted without the capability');

  // Grant it the way an owner would: a capability list on the admin record.
  w.seed.admins.admin1.capabilities = ['analytics:read', 'analytics:write'];
  const granted = await adminSession(w, { stepOffset: 1 });
  const noConfirm = await invoke(w.ctx, { method: 'DELETE', url: '/v1/admin/visitors', headers: granted.headers });
  assert.equal(noConfirm.status, 422);
  assert.equal(noConfirm.body.error.details.reason, 'confirm-required');
  assert.ok(w.seed.visitors[VISITOR], 'nothing may be deleted without the confirmation');

  const cleared = await invoke(w.ctx, { method: 'DELETE', url: '/v1/admin/visitors?confirm=all', headers: granted.headers });
  assert.equal(cleared.status, 200);
  assert.equal(cleared.body.deleted, 1);
  assert.equal(w.seed.visitors, undefined, 'the node must be gone');
});

test('G9b — clearing the activity log needs audit:write, which the default set does not grant', async () => {
  const w = world();
  const s = await adminSession(w);
  const r = await invoke(w.ctx, { method: 'DELETE', url: '/v1/admin/audit?confirm=all', headers: s.headers });
  assert.equal(r.status, 403);
  assert.equal(r.body.error.code, 'forbidden');
  assert.equal(r.body.error.details.capability, 'audit:write');
  assert.ok(w.seed.adminActivity['-Act00000000000000001'], 'the legacy log must survive');
});

test('G9a — the audit read merges the backend log with the legacy activity log', async () => {
  const w = world();
  const s = await adminSession(w);
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/admin/audit?limit=100', headers: s.headers });
  assert.equal(r.status, 200);
  const sources = new Set(r.body.items.map((i) => i.source));
  assert.ok(sources.has('auditLog'), 'backend entries must be present');
  assert.ok(sources.has('adminActivity'), 'legacy entries must still be readable');
  assert.ok(r.body.items.every((i) => typeof i.ts === 'number'));
  const json = JSON.stringify(r.body);
  assert.ok(!json.includes(TEST_PASSWORD), 'a password must never reach the audit log');
  assert.ok(!json.includes(w.secret), 'a TOTP secret must never reach the audit log');
});

test('G10 — traffic aggregation decodes landing keys and reports conversion', async () => {
  const w = world();
  await invokeJson(w.ctx, { method: 'POST', url: '/v1/analytics/visit', body: { source: 'facebook', landing: '/app/sam-calculator' } });
  const s = await adminSession(w);
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/admin/analytics/traffic?range=30d', headers: s.headers });
  assert.equal(r.status, 200);
  assert.equal(r.body.range, '30d');
  assert.equal(r.body.label, 'Last 30 days');
  assert.equal(r.body.visits.byLanding['/app/sam-calculator'], 1, 'every "~" decodes to "/"');
  assert.equal(r.body.visits.bySource.Facebook, 1);
  assert.ok(Array.isArray(r.body.conversion));
});

test('G11 — the export is an attachment and contains no credential material at all', async () => {
  const w = world();
  const s = await adminSession(w);
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/admin/export', headers: s.headers });
  assert.equal(r.status, 200);
  assert.match(r.headers['content-disposition'], /^attachment; filename="sayem-backup-\d{4}-\d{2}-\d{2}\.json"$/);
  assert.equal(r.headers['x-export-unmasked'], 'false');
  assert.equal(r.body.schemaVersion, 3);
  for (const forbidden of ['credentials', 'adminTotp', 'adminSessions', 'adminChallenges', 'rateLimits', 'idempotency', 'downloadIdempotency']) {
    assert.equal(r.body.nodes[forbidden], undefined, `${forbidden} must never be exported`);
    assert.ok(r.body.excludedNodes.includes(forbidden));
  }
  const json = JSON.stringify(r.body);
  assert.ok(!json.includes(LEGACY_PASSWORD), 'a user password must be stripped');
  assert.ok(!json.includes('SECRET-NEVER-RETURNED'), 'firebaseConfig must be stripped');
  assert.ok(!json.includes(TEST_PASSWORD), 'an admin password must be stripped');
  assert.ok(!json.includes('legacy.apk'), 'the legacy global APK link is stripped from a downloadable artefact');
  assert.equal(r.body.nodes.users[USER_KEY].password, undefined);
  assert.equal(r.body.nodes.apps[APP].firebaseConfig, undefined);
  const audits = Object.values(w.seed.auditLog || {}).filter((e) => e.action === 'admin.export.read');
  assert.equal(audits.length, 1, 'an export must be audited');
});

test('G12 — changing the admin email is refused with 501 field-not-supported', async () => {
  const w = world();
  const s = await adminSession(w);
  const r = await invokeJson(w.ctx, { method: 'PATCH', url: '/v1/admin/credentials', headers: s.headers, body: { email: 'new@example.test' } });
  assert.equal(r.status, 501);
  assert.equal(r.body.error.code, 'field-not-supported');
  assert.equal(r.body.error.details.field, 'email');
});

test('G1 — the dashboard reports the documented counts shape', async () => {
  const w = world();
  const s = await adminSession(w);
  const r = await invoke(w.ctx, { method: 'GET', url: '/v1/admin/dashboard', headers: s.headers });
  assert.equal(r.status, 200);
  assert.deepEqual(Object.keys(r.body.counts).sort(), ['apps', 'blockedUsers', 'downloads', 'publishedApps', 'reports', 'reviews', 'users', 'visitors'].sort());
  assert.equal(r.body.counts.users, 1);
  assert.equal(r.body.counts.apps, 3);
  assert.equal(r.body.counts.publishedApps, 2);
  assert.equal(r.body.counts.reviews, 1);
  assert.deepEqual(Object.keys(r.body.ads).sort(), ['daily', 'maxPerSlot', 'perAd', 'perSlot', 'total'].sort());
  assert.deepEqual(Object.keys(r.body.today).sort(), ['day', 'downloads', 'signups', 'visits'].sort());
});

// ------------------------------------------------------------------ rate limiting

test('rate limit — the auth-attempt class returns 429 with Retry-After after 10 failures', async () => {
  const w = world();
  let limited = null;
  for (let i = 0; i < 12; i += 1) {
    const r = await invokeJson(w.ctx, { method: 'POST', url: '/v1/admin/auth/login', body: { identifier: 'admin@example.test', password: 'wrong-one' } });
    if (r.status === 429) { limited = r; break; }
    assert.equal(r.status, 401, `attempt ${i + 1} should be a plain 401`);
  }
  assert.ok(limited, 'the 11th or 12th attempt must be rate limited');
  assert.equal(limited.body.error.code, 'rate-limited');
  assert.ok(Number(limited.headers['retry-after']) > 0, 'Retry-After must be present');
  assert.ok(Number(limited.headers['x-ratelimit-limit']) > 0);
});
