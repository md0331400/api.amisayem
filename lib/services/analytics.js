/**
 * lib/services/analytics.js — E1 visit, E2 ad-impression, E3 CSP report (S3-17).
 *
 * All three are BEST-EFFORT aggregation beacons:
 *   • they always answer `204` (a beacon must never break a visit — contract E1),
 *   • a failed increment is counted in the backend's own diagnostics and never surfaced as an error,
 *   • they store AGGREGATES ONLY: no IP, no user agent, no screen/RAM/battery, no per-pageview
 *     record, no fingerprint, no raw query string, no document URL.
 *
 * E1 replaces the RTDB writes of the website's `api/visit.js` and reuses its normalization verbatim
 * (lib/attribution.js) so the canonical source names and daily keys cannot drift.
 */
import { normalizeVisitPayload, landingLeafKey, sourceKey } from '../attribution.js';
import { AD_PLACEMENTS } from '../policy.js';
import { PUSH_KEY_RE } from '../ids.js';
import { e } from '../errors.js';

/** In-instance diagnostics: how many beacon writes failed. Never returned to a client. */
export const diagnostics = { e1FailedWrites: 0, e2DroppedUnknownAd: 0, e3Reports: 0, lastFailureAt: null };

async function incrementAll(ctx, increments) {
  if (!Object.keys(increments).length) return true;
  try {
    await ctx.dbAdmin.incrementAll(increments);
    return true;
  } catch {
    diagnostics.e1FailedWrites += 1;
    diagnostics.lastFailureAt = ctx.now;
    return false;
  }
}

/**
 * E1 `POST /v1/analytics/visit` → 204.
 * Writes `analytics/daily/<day>/{visits, sources/<sKey>/visits, landing/<~path>/visits,
 * campaigns/<sKey>/visits}` — the same four counters `api/visit.js` writes today.
 */
export async function visit(ctx, body) {
  const normalized = normalizeVisitPayload(body, { now: ctx.now });
  const increments = {};
  for (const path of normalized.paths) increments[path] = 1;
  await incrementAll(ctx, increments);
  return { status: 204, body: null };
}

/**
 * E2 `POST /v1/analytics/ad-impression` → 204.
 * Replaces the client-side multi-path `adStats` update at `app.js:1479-1484`. An impression for a
 * deleted ad is dropped silently and counted in diagnostics (never an error to the client).
 */
export async function adImpression(ctx, body) {
  const adKey = String(body.adKey || '');
  const slot = String(body.slot || '');
  if (!PUSH_KEY_RE.test(adKey)) throw e.validation([{ field: 'adKey', rule: 'pattern:push-key' }]);
  if (!AD_PLACEMENTS.includes(slot)) throw e.validation([{ field: 'slot', rule: `enum:${AD_PLACEMENTS.join('|')}` }]);

  const exists = await ctx.dbAdmin.get(`/ads/${adKey}`);
  if (!exists || typeof exists !== 'object') {
    diagnostics.e2DroppedUnknownAd += 1;
    return { status: 204, body: null };
  }
  const day = new Date(ctx.now).toISOString().slice(0, 10);
  await incrementAll(ctx, {
    '/adStats/total': 1,
    [`/adStats/perAd/${adKey}`]: 1,
    [`/adStats/perSlot/${slot}`]: 1,
    [`/adStats/daily/${day}`]: 1
  });
  return { status: 204, body: null };
}

/**
 * E3 `POST /v1/analytics/csp-report` → 204 (optional, decision D-12).
 * Accepts only the AGGREGATED, SANITIZED summary the website's `api/csp-report.js` forwards:
 * `{directive, blockedUriHost, count}`. A browser's raw `csp-report` object is accepted for shape
 * compatibility but reduced to those three values — document URLs and user data are never stored.
 */
export async function cspReport(ctx, body) {
  const raw = body && typeof body['csp-report'] === 'object' && body['csp-report'] ? body['csp-report'] : body;
  const directive = String((raw && raw['violated-directive']) || (raw && raw.directive) || 'unknown')
    .replace(/[^A-Za-z0-9-]/g, '')
    .slice(0, 60) || 'unknown';
  const blockedUri = String((raw && raw['blocked-uri']) || (raw && raw.blockedUriHost) || '');
  let host = 'unknown';
  try {
    host = blockedUri.includes('://') ? new URL(blockedUri).hostname : String(blockedUri).split('/')[0];
  } catch {
    host = 'unknown';
  }
  host = host.replace(/[^A-Za-z0-9.-]/g, '').slice(0, 253) || 'unknown';
  const count = Math.max(1, Math.min(1_000_000, Number(raw && raw.count) || 1));
  const day = new Date(ctx.now).toISOString().slice(0, 10);

  diagnostics.e3Reports += 1;
  await incrementAll(ctx, {
    [`/analytics/daily/${day}/csp/${directive}/reports`]: count,
    [`/analytics/daily/${day}/csp/${directive}/hosts/${host}`]: count,
    '/analytics/cspReports': count
  });
  return { status: 204, body: null };
}

export { landingLeafKey, sourceKey };
