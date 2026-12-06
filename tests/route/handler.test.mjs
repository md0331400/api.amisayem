/**
 * tests/route/handler.test.mjs — tests for api/handler.js, the single-segment entry point
 * every multi-segment API path rewrites to (vercel.json per-depth rewrites).
 *
 * WHY: live on 2026-12-06 the catch-all api/[...path].js only matched single-segment
 * /api/* paths at the Vercel edge, so every multi-segment operation 404'd. The handler
 * reads the original public path back out of a `path` query param and delegates to the
 * same shared router — the route table and every operation's behaviour are unchanged.
 *
 * The handler is exercised end-to-end (the real default export, the real router) with the
 * context singleton seeded from the same offline fakes the pipeline tests use
 * (tests/helpers/context.js). No network, no Firebase, no port bound. The `path` param is
 * routing metadata: it must be stripped before the router's closed query schema runs,
 * exactly like the platform-injected `...path` param (migration fix #2).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeScenario } from '../helpers/context.js';
import { mockReq, mockRes } from '../helpers/http.js';
import { createContext, __resetContext } from '../../lib/context.js';
import handler, { resolveHandlerUrl } from '../../api/handler.js';

const APP = '-Oxy4c8Z6ZglkWAfKyhw';
const HIDDEN = '-UnpublishedApp000000001';

function parseBody(res) {
  if (res.body === undefined || res.body === null) return null;
  const text = typeof res.body === 'string' ? res.body : res.body.toString('utf8');
  if (!text.trim()) return null;
  try { return JSON.parse(text); } catch { return text; }
}

/**
 * Seed the context singleton with offline fakes (one fresh fake RTDB per test, so
 * rate-limit counters and caches never leak between tests), then invoke the real
 * handler the way Vercel would: a mock req/res pair.
 */
function world() {
  __resetContext();
  const seed = {
    apps: {
      [APP]: {
        name: 'Sam Calculator', packageName: 'com.sam.calculator', developerName: 'Sam',
        description: 'A calculator', version: '1.2.0', versionCode: 12, size: '12 MB',
        link: 'https://github.com/sam/app/releases/download/v1.2.0/app.apk',
        icon: 'https://cdn.phototourl.com/x.png', category: 'Tools', appType: 'app',
        published: true, featured: true, downloads: 41, createdAt: 1700000000000, updatedAt: 1700000000000
      },
      [HIDDEN]: { name: 'Hidden', packageName: 'com.hidden', published: false, downloads: 0, createdAt: 1700000000000 }
    },
    settings: { websiteName: 'Sayem WebStore', logoUrl: 'https://cdn.phototourl.com/logo.png', apkDownloadLink: 'https://github.com/legacy.apk', adsMaxPerSlot: 2, adsInitialized: true }
  };
  const scenario = makeScenario({ seed });
  createContext({
    force: true,
    config: scenario.config,
    dbAdmin: scenario.dbAdmin,
    dbRest: scenario.dbRest,
    store: scenario.store,
    cache: scenario.cache,
    auth: scenario.auth
  });
  return { scenario, seed };
}

async function invokeHandler({ method = 'GET', url, headers = {}, body = undefined } = {}) {
  const req = mockReq({ method, url, headers, body });
  const res = mockRes();
  await handler(req, res);
  return { status: res.statusCode, body: parseBody(res), headers: res.getHeaders(), res };
}

// ------------------------------------------------------------------ URL resolution (pure)

test('handler — resolveHandlerUrl reads ?path= and keeps the client query', () => {
  assert.equal(resolveHandlerUrl('/api/handler?path=/v1/apps'), '/v1/apps');
  assert.equal(resolveHandlerUrl('/api/handler?path=/v1/apps&limit=5'), '/v1/apps?limit=5');
  assert.equal(resolveHandlerUrl('/api/handler?path=/v1/admin/auth/totp/recovery/regenerate'), '/v1/admin/auth/totp/recovery/regenerate');
  assert.equal(resolveHandlerUrl('/api/handler?path=/api/v1/settings'), '/api/v1/settings');
});

test('handler — resolveHandlerUrl decodes a percent-encoded ?path= (what Vercel actually sends)', () => {
  // Live 2026-12-06: Vercel builds the rewrite destination query with the path
  // percent-encoded (`path=%2Fv1%2Fapps`). Without the decode the router sees one
  // segment "%2Fv1%2Fapps" and answers endpoint-not-found (Sayem's screenshot).
  assert.equal(resolveHandlerUrl('/api/handler?path=%2Fv1%2Fapps'), '/v1/apps');
  assert.equal(resolveHandlerUrl('/api/handler?path=%2Fv1%2Fapps&limit=5'), '/v1/apps?limit=5');
  assert.equal(resolveHandlerUrl('/api/handler?path=%2Fv1%2Fadmin%2Fauth%2Ftotp%2Frecovery%2Fregenerate'), '/v1/admin/auth/totp/recovery/regenerate');
  assert.equal(resolveHandlerUrl('/api/handler?path=%2Fapi%2Fv1%2Fsettings'), '/api/v1/settings');
  // A malformed sequence keeps the raw value rather than throwing.
  assert.equal(resolveHandlerUrl('/api/handler?path=%2Fv1%2Fapps%ZZ'), '/%2Fv1%2Fapps%ZZ');
});

test('handler — resolveHandlerUrl falls back to req.url when ?path= is absent or empty', () => {
  assert.equal(resolveHandlerUrl('/api/handler?limit=5'), '/api/handler?limit=5');
  assert.equal(resolveHandlerUrl('/api/handler'), '/api/handler');
  assert.equal(resolveHandlerUrl('/api/handler?path=&limit=5'), '/api/handler?limit=5');
  assert.equal(resolveHandlerUrl('/api/handler?path=v1/apps'), '/v1/apps');
});

test('handler — resolveHandlerUrl drops rewrite segment params the platform may append', () => {
  assert.equal(resolveHandlerUrl('/api/handler?path=/v1/apps&a=apps'), '/v1/apps');
  assert.equal(resolveHandlerUrl('/api/handler?path=/v1/apps&a=apps&b=x&limit=5'), '/v1/apps?limit=5');
  assert.equal(resolveHandlerUrl('/api/handler?a=apps&limit=5'), '/api/handler?limit=5');
});

test('handler — resolveHandlerUrl leaves ...path alone (parseQuery strips it)', () => {
  assert.equal(resolveHandlerUrl('/api/handler?path=/v1/apps&...path=v1/apps'), '/v1/apps?...path=v1/apps');
});

// ------------------------------------------------------------------ cold start

test('handler — a failed cold start fails closed with the 503 envelope, never a stack trace', async () => {
  __resetContext();
  const { status, body } = await invokeHandler({ method: 'GET', url: '/api/handler?path=/v1/apps' });
  assert.equal(status, 503);
  assert.equal(body.error.code, 'backend-unavailable');
  assert.ok(!JSON.stringify(body).includes('-----BEGIN'), 'no credential material may leak');
});

// ------------------------------------------------------------------ routing through the handler

test('handler — a multi-segment path resolves to the right op (A1, published apps only)', async () => {
  world();
  const r = await invokeHandler({ method: 'GET', url: '/api/handler?path=/v1/apps' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.ok(Array.isArray(r.body.items), 'A1 returns an items list');
  assert.ok(r.body.items.some((i) => i.key === APP), 'the seeded published app is listed');
  assert.ok(!r.body.items.some((i) => i.key === HIDDEN), 'unpublished apps stay hidden');
});

test('handler — an encoded ?path= (the live Vercel form) resolves to the right op', async () => {
  world();
  const r = await invokeHandler({ method: 'GET', url: '/api/handler?path=%2Fv1%2Fapps' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.ok(Array.isArray(r.body.items), 'A1 returns an items list');
  assert.ok(r.body.items.some((i) => i.key === APP), 'the seeded published app is listed');
});

test('handler — client query params survive the rewrite (limit is honoured)', async () => {
  world();
  const r = await invokeHandler({ method: 'GET', url: '/api/handler?path=/v1/apps&limit=1' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.items.length, 1);
});

test('handler — the routing path param never reaches validation, but a real unknown param still 422s', async () => {
  world();
  const ok = await invokeHandler({ method: 'GET', url: '/api/handler?path=/v1/apps&limit=5' });
  assert.equal(ok.status, 200, 'the path param itself must not 422');
  const bad = await invokeHandler({ method: 'GET', url: '/api/handler?path=/v1/apps&secret=1' });
  assert.equal(bad.status, 422);
  assert.equal(bad.body.error.code, 'unexpected-field');
  assert.deepEqual(bad.body.error.details.fields, ['secret']);
});

test('handler — a direct /api/v1/* path resolves the same way (router strips /api)', async () => {
  world();
  const r = await invokeHandler({ method: 'GET', url: '/api/handler?path=/api/v1/settings' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.websiteName, 'Sayem WebStore');
});

test('handler — the deepest path resolves (F7, 5 segments after /v1/): wrong method is 405, not 404', async () => {
  world();
  const r = await invokeHandler({ method: 'GET', url: '/api/handler?path=/v1/admin/auth/totp/recovery/regenerate' });
  assert.equal(r.status, 405, 'the path must resolve to F7 (POST-only); a 404 would mean it did not resolve');
  assert.ok(String(r.headers.allow).includes('POST'), `Allow must list POST, got ${r.headers.allow}`);
});

test('handler — an unknown path is the JSON 404 envelope, never a platform page', async () => {
  world();
  const r = await invokeHandler({ method: 'GET', url: '/api/handler?path=/nope' });
  assert.equal(r.status, 404);
  assert.equal(r.body.error.code, 'endpoint-not-found');
});

test('handler — a direct call with no ?path= falls back to req.url and 404s as JSON', async () => {
  world();
  const r = await invokeHandler({ method: 'GET', url: '/api/handler' });
  assert.equal(r.status, 404);
  assert.equal(r.body.error.code, 'endpoint-not-found');
});

test('handler — the method gate still runs through the handler (POST on a GET-only op is 405)', async () => {
  world();
  const r = await invokeHandler({ method: 'POST', url: '/api/handler?path=/v1/apps', headers: { 'content-type': 'application/json' }, body: '{}' });
  assert.equal(r.status, 405);
  assert.ok(String(r.headers.allow).includes('GET'));
});
