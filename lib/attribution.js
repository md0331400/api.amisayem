/**
 * lib/attribution.js — traffic-source normalization, ported VERBATIM from the website's
 * `api/visit.js` so that E1 (`POST /v1/analytics/visit`) writes exactly the same keys with exactly
 * the same canonical names as the function it replaces. Contract §6/E1: "Server-side normalization is
 * the same code that runs today … moved into the backend so the rules stay identical."
 *
 * A parity test (tests/lib/attribution.test.mjs) compares this module against the website source when
 * the website repository is reachable, so the two can never drift silently.
 *
 * Privacy: aggregate counters only. No IP, no user agent, no screen/RAM/battery, no per-pageview
 * record, no fingerprint, no raw query string.
 */

/** [SOURCE api/visit.js:18] */
export const SOURCE_RE = /^[A-Za-z0-9][A-Za-z0-9 ._'&-]{0,39}$/;
/** [SOURCE api/visit.js:19] */
export const CAMPAIGN_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,59}$/;
/** [SOURCE api/visit.js:20] — the 7 source types. */
export const SOURCE_TYPES = Object.freeze(['Search', 'Social', 'Messaging', 'Referral', 'Direct', 'Other', 'Unknown']);
const TYPES = new Set(SOURCE_TYPES);

/** [SOURCE api/visit.js:22-24] UTC day key — the website's counters are UTC-day bucketed. */
export function dayKey(ts = Date.now()) {
  return new Date(ts).toISOString().slice(0, 10);
}

/**
 * [SOURCE api/visit.js:27-36] Keep only safe, public landing-path shapes; drop queries and exotic
 * paths. Returns '' when the value must not be stored at all.
 */
export function normalizeLanding(raw) {
  let p = String(raw || '');
  if (!p.startsWith('/')) return '';
  p = p.split('?')[0].split('#')[0];
  if (p.length > 80) return '';
  if (/^\/(app|game)\/[a-z0-9-]{1,80}$/.test(p)) return p;
  const first = p.split('/')[1] || '';
  if (/^[a-z-]{0,20}$/.test(first)) return first ? `/${first}` : '/';
  return '';
}

/** [SOURCE api/visit.js:38-42] Canonical display key so aggregate counters join with signup sources. */
export const CANON = Object.freeze({
  facebook: 'Facebook', google: 'Google', instagram: 'Instagram', tiktok: 'TikTok',
  youtube: 'YouTube', twitter: 'Twitter', x: 'X', whatsapp: 'WhatsApp',
  messenger: 'Messenger', reddit: 'Reddit', linkedin: 'LinkedIn', pinterest: 'Pinterest',
  snapchat: 'Snapchat', telegram: 'Telegram', direct: 'Direct', bing: 'Bing', duckduckgo: 'DuckDuckGo'
});

/** [SOURCE api/visit.js:45-51] */
export function sourceKey(source) {
  const s = String(source || '').trim();
  if (!SOURCE_RE.test(s)) return 'Unknown';
  const low = s.toLowerCase();
  if (CANON[low]) return CANON[low];
  return s.replace(/[.'&]/g, '').replace(/\s+/g, '_').slice(0, 40) || 'Unknown';
}

/** [SOURCE api/visit.js:105] the leaf key uses `~` in place of `/`. */
export function landingLeafKey(landing) {
  return String(landing || '').replace(/\//g, '~');
}

/**
 * Normalize a whole E1 payload the way `api/visit.js` does, returning the values AND the exact
 * counter paths to increment. Unknown/garbage input falls back to `Unknown`, never to an error: a
 * beacon must never break a visit.
 */
export function normalizeVisitPayload(payload, { now = Date.now() } = {}) {
  const body = payload && typeof payload === 'object' ? payload : {};
  const source = SOURCE_RE.test(String(body.source || '').trim()) ? String(body.source).trim() : 'Unknown';
  const sourceType = TYPES.has(body.sourceType) ? body.sourceType : 'Unknown';
  const campaign = CAMPAIGN_RE.test(String(body.campaign || '').trim()) ? String(body.campaign).trim() : '';
  const landing = normalizeLanding(body.landing);
  const day = dayKey(now);
  const sKey = sourceKey(source);

  const paths = [
    `/analytics/daily/${day}/visits`,
    `/analytics/daily/${day}/sources/${sKey}/visits`
  ];
  if (landing) paths.push(`/analytics/daily/${day}/landing/${landingLeafKey(landing)}/visits`);
  if (campaign) paths.push(`/analytics/daily/${day}/campaigns/${sourceKey(campaign)}/visits`);

  return { source, sourceType, campaign, landing, day, sourceKey: sKey, paths };
}

/**
 * The acquisition record shape B1 writes (`app.js:1328` field set plus the acquisition object built
 * by the website's own `attribution.js:285-291`). Shape-checked, size-bounded (≤ 4 KB) and reduced to
 * known keys only — an unknown key is dropped rather than stored, so a client cannot plant arbitrary
 * data in `users/<key>`.
 */
/**
 * The touch sub-keys, taken from the website's own builder (`attribution.js:199`, `:202-212`,
 * `:274-283`): a touch is `{source, sourceType, medium, campaign, content, term, landingPage,
 * firstSeenAt, lastSeenAt}` and `signup` adds `signupAt` instead of the two seen-at stamps.
 *
 * Anything else a client invents is dropped — the record is stored verbatim in `users/<key>` and read
 * back by the admin traffic tables, so an unbounded object there is an injection surface.
 */
export const ACQUISITION_SUBKEYS = Object.freeze([
  'source', 'sourceType', 'medium', 'campaign', 'content', 'term',
  'landingPage', 'firstSeenAt', 'lastSeenAt', 'signupAt'
]);
/** The three touch groups of `acquisition` (`RTDB-DATA-MAPPING.md` §2, `attribution.js:285-291`). */
export const ACQUISITION_KEYS = Object.freeze(['firstTouch', 'latestTouch', 'signup']);
/** `userSelectedSource` is the signup-question answer; the contract bounds `sourceAnswer` to 40. */
export const USER_SELECTED_SOURCE_MAX = 40;

export function normalizeAcquisition(value, { maxBytes = 4096 } = {}) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  if (JSON.stringify(value).length > maxBytes) return null;
  const out = {};
  for (const group of ACQUISITION_KEYS) {
    const node = value[group];
    if (!node || typeof node !== 'object' || Array.isArray(node)) continue;
    const cleaned = {};
    for (const key of ACQUISITION_SUBKEYS) {
      const item = node[key];
      if (typeof item === 'string') cleaned[key] = item.slice(0, 200);
      else if (typeof item === 'number' && Number.isFinite(item)) cleaned[key] = item;
    }
    if (Object.keys(cleaned).length) out[group] = cleaned;
  }
  // `userSelectedSource` is a TOP-LEVEL STRING (the signup-question answer), not a touch group:
  // `attribution.js:289` writes `String(userSelectedSource || "")` and the admin traffic table reads
  // it back through `getUserAnswer()` (`admin/index.html:1496`) to build the "by answer" column.
  // Dropping it would silently empty that column for every signup made through B1.
  if (typeof value.userSelectedSource === 'string') {
    out.userSelectedSource = value.userSelectedSource.slice(0, USER_SELECTED_SOURCE_MAX);
  }
  // `attributionVersion` is a number today (`ATTRIBUTION_VERSION = 1`); keep it so a future migration
  // can tell record generations apart.
  if (typeof value.attributionVersion === 'number' && Number.isFinite(value.attributionVersion)) {
    out.attributionVersion = value.attributionVersion;
  }
  return Object.keys(out).length ? out : null;
}

/** The source a signup should be credited to (B1 → `sources/<sKey>/signups`). */
export function signupSourceKey(payload) {
  const body = payload && typeof payload === 'object' ? payload : {};
  const chosen = body.sourceAnswer || body.signupSource || (body.acquisition && body.acquisition.signup && body.acquisition.signup.source) || '';
  return sourceKey(chosen);
}
