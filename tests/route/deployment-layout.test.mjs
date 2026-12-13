import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

test('deployment layout — exactly two API functions exist: generated catch-all + hand-written handler', () => {
  const apiDir = path.join(ROOT, 'api');
  const catchAll = path.join(apiDir, '[...path].js');
  assert.ok(fs.existsSync(catchAll), 'catch-all function must exist');
  assert.equal(fs.readFileSync(catchAll, 'utf8').includes('await handle(req, res'), true);
  const handler = path.join(apiDir, 'handler.js');
  assert.ok(fs.existsSync(handler), 'handler function must exist');
  const handlerSrc = fs.readFileSync(handler, 'utf8');
  assert.equal(handlerSrc.includes('await handle(req, res'), true, 'handler must delegate to the shared router');
  assert.equal(handlerSrc.includes('resolveHandlerUrl'), true, 'handler must resolve the rewritten path');
  const legacyDir = path.join(apiDir, 'v1');
  assert.equal(fs.existsSync(legacyDir), false, 'old per-route function tree must be absent');
  const files = fs.readdirSync(apiDir, { withFileTypes: true }).filter((entry) => entry.isFile());
  assert.deepEqual(files.map((entry) => entry.name), ['[...path].js', 'handler.js']);
});

test('deployment layout — per-depth rewrites to /api/handler, source paths blocked, /api/app-update aliased', () => {
  const config = JSON.parse(fs.readFileSync(path.join(ROOT, 'vercel.json'), 'utf8'));
  assert.equal(config.outputDirectory, 'public', 'only public/ is static output; lib/ must not be served');
  assert.deepEqual(config.functions, {
    'api/handler.js': { includeFiles: 'lib/**' },
    'api/[...path].js': { includeFiles: 'lib/**' }
  });
  assert.ok(fs.existsSync(path.join(ROOT, 'public/index.html')), 'public/index.html is the only static page');
  assert.deepEqual(config.rewrites, [
    { source: '/lib/:path*', destination: '/api/__blocked' },
    { source: '/tools/:path*', destination: '/api/__blocked' },
    { source: '/docs/:path*', destination: '/api/__blocked' },
    { source: '/tests/:path*', destination: '/api/__blocked' },
    { source: '/package.json', destination: '/api/__blocked' },
    { source: '/package-lock.json', destination: '/api/__blocked' },
    { source: '/.env.example', destination: '/api/__blocked' },
    { source: '/.gitignore', destination: '/api/__blocked' },
    { source: '/vercel.json', destination: '/api/__blocked' },
    { source: '/_FETCH-MANIFEST.json', destination: '/api/__blocked' },
    { source: '/v1/:a', destination: '/api/handler?path=/v1/:a' },
    { source: '/v1/:a/:b', destination: '/api/handler?path=/v1/:a/:b' },
    { source: '/v1/:a/:b/:c', destination: '/api/handler?path=/v1/:a/:b/:c' },
    { source: '/v1/:a/:b/:c/:d', destination: '/api/handler?path=/v1/:a/:b/:c/:d' },
    { source: '/v1/:a/:b/:c/:d/:e', destination: '/api/handler?path=/v1/:a/:b/:c/:d/:e' },
    { source: '/api/v1/:a', destination: '/api/handler?path=/api/v1/:a' },
    { source: '/api/v1/:a/:b', destination: '/api/handler?path=/api/v1/:a/:b' },
    { source: '/api/v1/:a/:b/:c', destination: '/api/handler?path=/api/v1/:a/:b/:c' },
    { source: '/api/v1/:a/:b/:c/:d', destination: '/api/handler?path=/api/v1/:a/:b/:c/:d' },
    { source: '/api/v1/:a/:b/:c/:d/:e', destination: '/api/handler?path=/api/v1/:a/:b/:c/:d/:e' },
    { source: '/api/app-update', destination: '/api/handler?path=/v1/app-update' }
  ]);
});

test('deployment layout — .vercelignore excludes server-only paths, never api/ or lib/', () => {
  const ignored = fs.readFileSync(path.join(ROOT, '.vercelignore'), 'utf8');
  const lines = ignored.split('\n').map((l) => l.trim());
  for (const entry of ['tests/', 'tools/', 'docs/', '.env.example', '_FETCH-MANIFEST.json', 'vercel.json']) {
    assert.ok(lines.includes(entry), `.vercelignore must exclude ${entry}`);
  }
  // package.json / package-lock.json must STAY deployed (2026-12-07 fix): the
  // build reads package.json to see "type": "module". Ignoring it makes Vercel
  // compile every ESM file to CommonJS, and in a cache-less redeploy the
  // function bundle then lacks `qrcode-generator` at runtime ("Cannot find
  // module 'qrcode-generator'" from lib/totp.js, HTTP 500 on all paths —
  // dpl_BuWqvsHb, same commit 1dd6744e as the working dpl_8jnrmLdK, whose
  // restored build cache masked the bug). vercel.json keeps the /api/__blocked
  // rewrites for them as a second layer; they contain no secrets.
  assert.ok(!lines.includes('package.json'), '.vercelignore must NOT exclude package.json: the build needs it to see "type": "module"');
  assert.ok(!lines.includes('package-lock.json'), '.vercelignore must NOT exclude package-lock.json: the build needs it to install dependencies');
  // lib/ must STAY deployed: the functions load it from /var/task at runtime
  // (relative imports). Ignoring it breaks every function at load time —
  // proven live 2026-12-06 ("Cannot find module '../lib/context.js'" + 500).
  // Consequence: /lib/*.js is served as static (rewrites cannot block an
  // existing static file). Accepted: no secrets live in lib/.
  assert.ok(!lines.includes('lib/'), '.vercelignore must NOT exclude lib/: the functions require it at runtime');
  // The functions themselves must stay deployed: api/ is the function directory, and the
  // handler + catch-all are the only two functions (Hobby limit is 12).
  assert.ok(!lines.some((l) => l === 'api/' || l === 'api' || l === 'api/handler.js' || l === 'api/[...path].js'),
    'api/ must stay deployed: the functions live there');
});
