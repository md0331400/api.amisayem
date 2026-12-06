/**
 * api/handler.js — the single-segment entry point every multi-segment API path rewrites to.
 *
 * WHY THIS FILE EXISTS (live finding, 2026-12-06): the catch-all `api/[...path].js` only
 * matches SINGLE-segment `/api/*` paths at the Vercel edge — `/api/foo` and `/api/__blocked`
 * reach it, but `/api/v1/apps`, `/api/app-update` and `/v1/settings` all return the Vercel
 * PLATFORM 404, and a fresh redeploy does not fix it. Every real operation is multi-segment
 * (`/v1/apps`, `/v1/admin/*`, up to 5 segments after `/v1/`), so the catch-all alone can
 * never serve the API. `vercel.json` therefore rewrites each public path to this file by
 * depth (`/v1/:a/:b` → `/api/handler?path=/v1/:a/:b`, one rule per depth, for `/v1/*` and
 * for direct `/api/v1/*` calls), and this handler reads the original public path back out
 * of the `path` query param and delegates to the shared router. The public surface, the
 * route table and every operation's behaviour are unchanged — only the routing mechanism.
 *
 * The `path` param is routing metadata, never a client field: it is REMOVED from the query
 * string before the router runs, because the closed query schema refuses unknown fields
 * with 422 `unexpected-field` and no operation declares a `path` query field (verified
 * against `lib/route-table.js`). Client query params are preserved.
 *
 * Vercel's rewrite docs show captured source segments reaching the destination as query
 * params (the `/resize/:width/:height` → `/api/sharp` example becomes
 * `/api/sharp?width=800&height=600`). The per-depth rewrites reference every captured
 * segment inside `?path=...`, so none should be appended — but if the platform ever
 * appends them, the single-letter params `a`–`e` are dropped here too, so they can never
 * 422 a request the client did not cause. No operation declares a query field named
 * `a`, `b`, `c`, `d` or `e`, so dropping them cannot hide a client field.
 *
 * HAND-WRITTEN, not generated: `tools/gen-routes.mjs` only manages `api/[...path].js`.
 * `api/[...path].js` stays in place for direct `/api/<one-segment>` requests (notably
 * `/api/__blocked`, the destination of the source-exposure block rewrites). Total
 * functions: 2 — well within the Vercel Hobby 12-function limit.
 */
import { createContext } from '../lib/context.js';
import { handle } from '../lib/router.js';
import { sendError, toApiError } from '../lib/http.js';

/** Rewrite source segment names (one per path depth, `/v1/:a/:b/:c/:d/:e`). */
const REWRITE_SEGMENT_PARAMS = ['a', 'b', 'c', 'd', 'e'];

/**
 * Resolve the URL the router must see from a request URL that arrived via the
 * per-depth rewrites. Pure function, unit-tested in tests/route/handler.test.mjs.
 *
 * - `/api/handler?path=/v1/apps&limit=5` → `/v1/apps?limit=5`
 * - `/api/handler?limit=5` (no `path` param: direct call) → unchanged
 * - `/api/handler` → unchanged
 *
 * The kept query pairs are carried over byte-for-byte (no re-encoding): the router
 * parses them with URLSearchParams, so re-encoding would be semantically identical
 * but would needlessly rewrite what the client sent. The `path` value itself is
 * DECODED (decodeURIComponent, with a fallback to the raw value on a malformed
 * sequence): Vercel percent-encodes the substituted path when it builds the
 * rewrite destination query, so the handler receives `path=%2Fv1%2Fapps`, not
 * `path=/v1/apps` — proven live 2026-12-06 (the API answered
 * `endpoint-not-found` with `details.path` `"/%2Fv1%2Fapps"`). Without the
 * decode the router sees one segment `"%2Fv1%2Fapps"` and no operation matches.
 */
export function resolveHandlerUrl(rawUrl) {
  const raw = String(rawUrl || '/');
  const q = raw.indexOf('?');
  if (q === -1) return raw;
  let routed = null;
  const kept = [];
  for (const pair of raw.slice(q + 1).split('&')) {
    if (!pair) continue;
    const eq = pair.indexOf('=');
    const key = eq === -1 ? pair : pair.slice(0, eq);
    let name;
    try { name = decodeURIComponent(key.replace(/\+/g, ' ')); } catch { name = key; }
    if (name === 'path') {
      if (routed === null) {
        // Vercel percent-encodes the substituted path in the destination query
        // (live: `path=%2Fv1%2Fapps`), so decode the value — otherwise the
        // router sees one segment "%2Fv1%2Fapps" and no operation matches.
        // A malformed sequence keeps the raw value rather than throwing.
        let value = eq === -1 ? '' : pair.slice(eq + 1);
        try { value = decodeURIComponent(value.replace(/\+/g, ' ')); } catch { /* keep raw */ }
        routed = value;
      }
      continue;
    }
    if (REWRITE_SEGMENT_PARAMS.includes(name)) continue;
    kept.push(pair);
  }
  const rest = kept.join('&');
  if (!routed) return rest ? `${raw.slice(0, q)}?${rest}` : raw.slice(0, q);
  const path = routed.startsWith('/') ? routed : `/${routed}`;
  return rest ? `${path}?${rest}` : path;
}

export default async function handler(req, res) {
  let instance;
  try {
    instance = createContext();
  } catch (err) {
    sendError(res, toApiError(err), String((req.headers && req.headers['x-request-id']) || ''));
    return;
  }
  // The router reads the query from `req.url` (parseQuery), so the cleaned URL — with
  // the routing `path` param removed — must replace it, not just be passed as `path`.
  const url = resolveHandlerUrl(req.url);
  req.url = url;
  await handle(req, res, { path: url, instance });
}
