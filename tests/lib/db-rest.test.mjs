/**
 * tests/lib/db-rest.test.mjs — RTDB REST compare-and-swap regression tests.
 *
 * Firebase only returns an ETag when the request explicitly sends
 * `X-Firebase-ETag: true`. The production transport originally omitted that
 * header, so every REST transaction failed and admin login surfaced
 * `rate-limit-store-unavailable`. These tests pin the request headers and the
 * fail-closed behaviour when no ETag is available.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRestDb, DbError } from '../../lib/db.js';

const config = { firebase: { databaseUrl: 'https://example.invalid/' } };

function fakeResponse({ status = 200, body = null, etag } = {}) {
  return {
    status,
    ok: status >= 200 && status < 300,
    headers: {
      get(name) {
        return name.toLowerCase() === 'etag' ? etag || null : null;
      }
    },
    async text() {
      return body === null ? 'null' : JSON.stringify(body);
    }
  };
}

function makeDb(responses) {
  const calls = [];
  const queue = [...responses];
  const db = createRestDb(config, {
    accessTokenImpl: async () => 'test-access-token',
    fetchImpl: async (url, options) => {
      calls.push({ url, ...options });
      const response = queue.shift();
      assert.ok(response, `unexpected REST call: ${options.method} ${url}`);
      return response;
    }
  });
  return { db, calls };
}

test('REST transaction requests an ETag and writes with if-match', async () => {
  const { db, calls } = makeDb([
    fakeResponse({ body: { count: 1 }, etag: 'etag-1' }),
    fakeResponse({ body: { count: 2 }, etag: 'etag-2' })
  ]);

  const result = await db.transaction('/rateLimits/auth-attempt/example/bucket', (current) => ({
    count: current.count + 1
  }));

  assert.deepEqual(result, { committed: true, value: { count: 2 }, attempts: 1 });
  assert.equal(calls.length, 2);
  assert.equal(calls[0].method, 'GET');
  assert.equal(calls[0].headers['X-Firebase-ETag'], 'true');
  assert.equal(calls[1].method, 'PUT');
  assert.equal(calls[1].headers['X-Firebase-ETag'], 'true');
  assert.equal(calls[1].headers['if-match'], 'etag-1');
  assert.deepEqual(JSON.parse(calls[1].body), { count: 2 });
});

test('REST transaction retries from the newest value after a 412 conflict', async () => {
  const { db, calls } = makeDb([
    fakeResponse({ body: { count: 1 }, etag: 'etag-1' }),
    fakeResponse({ status: 412, body: { count: 5 }, etag: 'etag-2' }),
    fakeResponse({ body: { count: 5 }, etag: 'etag-2' }),
    fakeResponse({ body: { count: 6 }, etag: 'etag-3' })
  ]);

  const result = await db.transaction('/counters/example', (current) => ({ count: current.count + 1 }));

  assert.deepEqual(result, { committed: true, value: { count: 6 }, attempts: 2 });
  assert.equal(calls.length, 4);
  assert.equal(calls[3].headers['if-match'], 'etag-2');
  assert.deepEqual(JSON.parse(calls[3].body), { count: 6 });
});

test('REST transaction fails closed instead of writing when Firebase returns no ETag', async () => {
  const { db, calls } = makeDb([fakeResponse({ body: null })]);

  await assert.rejects(
    () => db.transaction('/rateLimits/auth-attempt/example/bucket', () => ({ count: 1 })),
    (err) => err instanceof DbError && /could not obtain an ETag/.test(err.message)
  );
  assert.equal(calls.length, 1, 'no unconditional PUT may be attempted');
  assert.equal(calls[0].headers['X-Firebase-ETag'], 'true');
});

test('REST multi-path PATCH does not send the unsupported ETag request header', async () => {
  const { db, calls } = makeDb([fakeResponse({ body: { '/settings/logoUrl': 'https://example.invalid/logo.png' } })]);

  await db.update({ '/settings/logoUrl': 'https://example.invalid/logo.png' });

  assert.equal(calls.length, 1);
  assert.equal(calls[0].method, 'PATCH');
  assert.equal(calls[0].headers['X-Firebase-ETag'], undefined);
});


test('REST multi-path update strips leading slashes from PATCH keys', async () => {
  const calls = [];
  const db = createRestDb(config, {
    accessTokenImpl: async () => 'test-token',
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return new Response('null', { status: 200, headers: { 'content-type': 'application/json' } });
    }
  });
  await db.update({ '/users/key1/updatedAt': 123, '/userUids/uid1': 'key1' });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].init.method, 'PATCH');
  assert.deepEqual(JSON.parse(calls[0].init.body), { 'users/key1/updatedAt': 123, 'userUids/uid1': 'key1' });
});
