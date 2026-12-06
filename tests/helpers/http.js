/**
 * tests/helpers/http.js — an in-process HTTP harness.
 *
 * Route tests must exercise the REAL pipeline (lib/router.js) rather than calling service functions
 * directly, because the pipeline is where the contract's cross-cutting guarantees live: closed
 * schemas, CORS, security headers, cache directives, rate limits, capability checks, idempotency and
 * the error envelope. A service-level test cannot see any of those.
 *
 * No server is started and no port is bound: `mockReq`/`mockRes` mimic the Node objects Vercel hands
 * a function, so a test runs in microseconds and cannot flake on a busy sandbox.
 *
 * `readJsonBody` accepts a pre-parsed `req.body` (Vercel does exactly this for JSON requests), so the
 * mock needs no readable stream.
 */
import { handle } from '../../lib/router.js';

export function mockReq({ method = 'GET', url = '/', headers = {}, body = undefined } = {}) {
  return { method, url, headers: { ...headers }, body };
}

export function mockRes() {
  const headers = new Map();
  const res = {
    statusCode: 200,
    headersSent: false,
    body: undefined,
    ended: false,
    setHeader(name, value) { headers.set(String(name).toLowerCase(), value); },
    getHeader(name) { return headers.get(String(name).toLowerCase()); },
    removeHeader(name) { headers.delete(String(name).toLowerCase()); },
    hasHeader(name) { return headers.has(String(name).toLowerCase()); },
    getHeaders() { return Object.fromEntries(headers); },
    end(chunk) {
      res.ended = true;
      res.headersSent = true;
      if (chunk !== undefined && chunk !== null) res.body = chunk;
      return res;
    },
    write(chunk) {
      res.headersSent = true;
      res.body = (res.body || '') + chunk;
      return true;
    },
    writeHead(status, maybeHeaders) {
      res.statusCode = status;
      if (maybeHeaders && typeof maybeHeaders === 'object') {
        for (const [k, v] of Object.entries(maybeHeaders)) res.setHeader(k, v);
      }
      return res;
    }
  };
  return res;
}

function parseBody(res) {
  if (res.body === undefined || res.body === null) return null;
  const text = typeof res.body === 'string' ? res.body : res.body.toString('utf8');
  if (!text.trim()) return null;
  try { return JSON.parse(text); } catch { return text; }
}

/**
 * Drive one request through the real pipeline.
 * @param {object} instance  a context from tests/helpers/context.js (fake db/store/auth)
 * @param {object} request   `{ method, url, headers, body }`
 * @param {{file?:string}} options  pass `file` to also assert the per-file operation guard
 * @returns {{status:number, body:any, headers:object, res:object}}
 */
export async function invoke(instance, request, options = {}) {
  const req = mockReq(request);
  const res = mockRes();
  await handle(req, res, { path: req.url, instance, file: options.file || null });
  return { status: res.statusCode, body: parseBody(res), headers: res.getHeaders(), res };
}

/** Convenience: `invoke` with a JSON body already stringified the way a client would send it. */
export async function invokeJson(instance, request, options = {}) {
  return invoke(instance, {
    ...request,
    headers: { 'content-type': 'application/json', ...(request.headers || {}) },
    body: request.body === undefined ? undefined : JSON.stringify(request.body)
  }, options);
}

export { handle };
