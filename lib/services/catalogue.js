/**
 * lib/services/catalogue.js — Group A: A1, A2, A3, A4, A5, A6, A8, A9 (S3-17).
 *
 * Public, read-only, allowlist-projected. The whole `apps` node is 11 records, so it is read once and
 * cached in memory for ≤ 60 s per instance (`lib/cache.js`); the cache is unreachable from any other
 * module, so it can never serve a stale ADMIN view (admins always read through, never from cache).
 * Ads are cached for 30 s only (contract §1.7), matching the `Cache-Control: max-age=30` header.
 *
 * A4 is byte-compatible with the website's existing `/api/app-update` (contract §2/A4): the same field
 * names, the same `reason` values, the same "highest published versionCode wins" rule and
 * `Cache-Control: no-store`.
 */
import { e } from '../errors.js';
import { buildAppSlugIndex, getAppPath, appsToArray, appType, getReviewList, getAverageRating, getReviewCount } from '../catalog.js';
import { projectAppPublic, projectAppIndexEntry, projectReviewPublic, projectSettingsPublic, projectAdPublic } from '../shapes.js';
import { checkDownloadUrl, resolveUpdateStatus, AD_PLACEMENTS, hostnameOf } from '../policy.js';
import { requirePushKey, requireSlug, requirePackageName } from '../validate.js';

const CACHE_KEY_APPS = 'apps';
const CACHE_KEY_SETTINGS = 'settings';
const CACHE_KEY_ADS = 'ads';

async function readApps(ctx) {
  return ctx.cache.wrap(CACHE_KEY_APPS, async () => {
    const node = await ctx.dbAdmin.get('/apps');
    return appsToArray(node);
  });
}

function sortApps(apps, sort) {
  const list = [...apps];
  switch (sort) {
    case 'oldest':
      return list.sort((a, b) => (Number(a.createdAt) || 0) - (Number(b.createdAt) || 0));
    case 'downloads':
      return list.sort((a, b) => (Number(b.downloads) || 0) - (Number(a.downloads) || 0));
    case 'name':
      return list.sort((a, b) => String(a.name || '').localeCompare(String(b.name || '')));
    case 'rating':
      return list.sort((a, b) => (Number(getAverageRating(b)) ?? -1) - (Number(getAverageRating(a)) ?? -1));
    case 'newest':
    default:
      return list.sort((a, b) => (Number(b.createdAt) || 0) - (Number(a.createdAt) || 0));
  }
}

/** Opaque cursor: the record key of the last item of the previous page. */
function applyCursor(list, cursor) {
  if (!cursor) return list;
  const index = list.findIndex((app) => app.key === cursor);
  return index === -1 ? list : list.slice(index + 1);
}

/**
 * Normalize A1's query into the values the filter uses. Written to accept BOTH the coerced values the
 * router produces and raw strings, so the filter can never be bypassed by a caller that reaches the
 * service directly (a `published` value that is not recognised means "published only", never "all").
 *
 * `published=any` requires admin, and A1 is a public endpoint (admins list unpublished records through
 * G2a). It is therefore narrowed to published-only and the narrowing is reported in `meta` rather than
 * answered with a new error code.
 */
export function normalizeListQuery(query = {}) {
  const raw = query && typeof query === 'object' ? query : {};
  const booleanish = (value) => (value === true || value === 'true' ? true : value === false || value === 'false' ? false : null);
  const publishedRaw = raw.published === undefined || raw.published === null || raw.published === '' ? 'true' : String(raw.published);
  // A1 is a PUBLIC endpoint: only `published=true` is honoured. `any` (which requires admin) and
  // `false` are narrowed to published-only and the narrowing is reported in `meta` — an unpublished
  // record is reachable by an admin through G2a, never through A1.
  const publishedRestricted = publishedRaw !== 'true';
  const limit = Math.min(200, Math.max(1, Number(raw.limit) || 50));
  return {
    type: raw.type === 'app' || raw.type === 'game' ? raw.type : null,
    category: raw.category ? String(raw.category).slice(0, 40) : null,
    q: raw.q ? String(raw.q).slice(0, 80) : null,
    featured: booleanish(raw.featured),
    published: true,
    publishedRestricted,
    sort: ['newest', 'oldest', 'downloads', 'name', 'rating'].includes(String(raw.sort)) ? String(raw.sort) : 'newest',
    limit,
    clamped: Number(raw.limit) > 200,
    cursor: raw.cursor ? String(raw.cursor).slice(0, 512) : null
  };
}

function matchesQuery(app, query) {
  if (query.type && appType(app) !== query.type) return false;
  if (query.category && String(app.category || '').toLowerCase() !== String(query.category).toLowerCase()) return false;
  if (query.featured === true && app.featured !== true) return false;
  if (query.featured === false && app.featured === true) return false;
  if (query.published === false) {
    if (app.published !== false) return false;
  } else if (app.published === false) {
    return false;
  }
  if (query.q) {
    const needle = String(query.q).trim().toLowerCase();
    if (!needle) return true;
    const haystack = [app.name, app.developerName, app.description].map((v) => String(v || '').toLowerCase()).join(' ');
    // `q` is only ever an in-memory filter — never passed to a query engine (contract A1).
    if (!haystack.includes(needle)) return false;
  }
  return true;
}

/** A1 `GET /v1/apps` */
export async function listApps(ctx, rawQuery) {
  const query = normalizeListQuery(rawQuery);
  const apps = await readApps(ctx);
  const filtered = applyCursor(sortApps(apps.filter((app) => matchesQuery(app, query)), query.sort), query.cursor);
  const page = filtered.slice(0, query.limit);
  const slugIndex = buildAppSlugIndex(apps);
  const nextCursor = filtered.length > query.limit && page.length ? page[page.length - 1].key : null;
  return {
    status: 200,
    body: {
      items: page.map((app) => projectAppPublic(app, { slugIndex })),
      meta: {
        count: page.length,
        total: filtered.length,
        limit: query.limit,
        nextCursor,
        clamped: query.clamped,
        ...(query.publishedRestricted ? { publishedRestricted: true } : {}),
        generatedAt: ctx.now
      }
    }
  };
}

function projectOne(app, slugIndex, query) {
  const body = projectAppPublic(app, { slugIndex });
  if (query && query.include === 'reviews') {
    body.reviews = getReviewList(app)
      .slice(0, 100)
      .map((review) => projectReviewPublic(review.id, review));
  }
  body.path = getAppPath(app, slugIndex);
  return body;
}

/** A2 `GET /v1/apps/{appKey}` — 404 app-not-found, 410 app-unpublished for anonymous callers. */
export async function getApp(ctx, params, query) {
  const appKey = requirePushKey(params.appKey, 'appKey');
  const apps = await readApps(ctx);
  const app = apps.find((item) => item.key === appKey);
  if (!app) throw e.notFound('app-not-found', { appKey });
  if (app.published === false) throw e.gone('app-unpublished', { appKey });
  return { status: 200, body: projectOne(app, buildAppSlugIndex(apps), query) };
}

/** A3 `GET /v1/apps/by-slug/{slug}` — never falls back to another app. */
export async function getAppBySlug(ctx, params) {
  const slug = requireSlug(params.slug);
  const apps = await readApps(ctx);
  const slugIndex = buildAppSlugIndex(apps);
  const appKey = slugIndex.bySlug.get(slug);
  if (!appKey) throw e.notFound('slug-not-found', { slug });
  const app = apps.find((item) => item.key === appKey);
  if (!app) throw e.notFound('slug-not-found', { slug });
  if (app.published === false) throw e.gone('app-unpublished', { appKey });
  return { status: 200, body: projectOne(app, slugIndex, {}) };
}

/**
 * A4 `GET /v1/app-update` — BYTE-COMPATIBLE with the website's existing `/api/app-update`
 * (`api/app-update.js:114-127`): the same field names, the same order, the same `reason` values and
 * the same "highest published versionCode wins" rule, so the future Android app and the existing
 * Phase 1 tests do not change.
 *
 * Two deliberate, documented differences (both required by the contract):
 *   1. Errors use the §1.4 envelope. The website function keeps its legacy flat body and translates.
 *   2. `downloadUrl` is returned only when the STORED url passes the server-side host policy; the
 *      website function only checks `/^https?:\/\//i`. The policy is strictly narrower, so a URL the
 *      website would have returned can be `null` here (with `downloadType: null`) — that is the point
 *      of moving the check server-side, and it cannot turn a working download into a broken one for
 *      the 11 live records (all `https://github.com/…`, verified [PROD-RO]).
 */
export async function appUpdate(ctx, query) {
  const packageName = requirePackageName(query.packageName);
  // `toIntegerCode` parity (api/app-update.js:36-40): empty/undefined → 400; any non-negative integer.
  const versionRaw = query.versionCode === undefined || query.versionCode === null ? '' : String(query.versionCode).trim();
  if (versionRaw === '') throw e.invalidRequest({ reason: 'invalid-version-code' });
  const installedVersionCode = Number(versionRaw);
  if (!Number.isInteger(installedVersionCode) || installedVersionCode < 0) {
    throw e.invalidRequest({ reason: 'invalid-version-code' });
  }

  const apps = await readApps(ctx);
  const matches = apps.filter((app) => app.published !== false && String(app.packageName || '') === packageName);
  if (!matches.length) {
    return { status: 200, body: { found: false, updateAvailable: false, reason: 'not-listed', packageName } };
  }
  const latest = [...matches].sort((a, b) => Number(b.versionCode) - Number(a.versionCode))[0];
  const latestVersionCode = Number.isInteger(Number(latest.versionCode)) && Number(latest.versionCode) >= 0
    ? Number(latest.versionCode)
    : null;
  const status = latestVersionCode === null
    ? { updateAvailable: false, reason: 'version-unavailable' }
    : resolveUpdateStatus(installedVersionCode, latestVersionCode);

  const slugIndex = buildAppSlugIndex(apps);
  let appUrl = null;
  try {
    appUrl = `${publicSiteUrl(ctx)}${getAppPath(latest, slugIndex)}`;
  } catch {
    appUrl = null;
  }

  const storedUrl = typeof latest.link === 'string' ? latest.link.trim() : '';
  const downloadUrl = storedUrl && checkDownloadUrl(storedUrl).ok ? storedUrl : null;

  return {
    status: 200,
    body: {
      found: true,
      packageName,
      name: typeof latest.name === 'string' ? latest.name : '',
      latestVersionName: typeof latest.versionName === 'string' && latest.versionName ? latest.versionName : null,
      latestVersionCode,
      installedVersionCode,
      updateAvailable: Boolean(status.updateAvailable),
      reason: status.reason,
      downloadType: downloadUrl ? 'direct' : null, // never proxied: a URL string only
      downloadUrl,
      appUrl
    }
  };
}

/**
 * The public site origin used to build `appUrl`. The website function reads `SITE_ORIGIN`; the
 * backend has no such variable in the owner-approved env list, so the FIRST entry of the
 * owner-controlled `ALLOWED_ORIGINS` is used (production: `https://sayemwebstore.vercel.app`), with
 * the documented production default as the last resort. No new environment variable is invented.
 */
export function publicSiteUrl(ctx) {
  const origins = (ctx.config.cors && ctx.config.cors.allowedOrigins) || [];
  const first = origins.find((origin) => origin !== '*');
  return String(first || 'https://sayemwebstore.vercel.app').replace(/\/+$/, '');
}

/** A5 `GET /v1/settings` — allowlist only; `apkDownloadLink` and unknown keys are dropped. */
export async function getSettings(ctx) {
  const settings = await ctx.cache.wrap(CACHE_KEY_SETTINGS, () => ctx.dbAdmin.get('/settings'));
  return { status: 200, body: projectSettingsPublic(settings) };
}

/** A6 `GET /v1/ads` — structured sanitized data, never raw HTML. */
export async function listAds(ctx, query) {
  const slot = query.slot ? String(query.slot) : null;
  if (slot && !AD_PLACEMENTS.includes(slot)) {
    throw e.validation([{ field: 'slot', rule: `enum:${AD_PLACEMENTS.join('|')}` }]);
  }
  // CODE-07: the ads cache is 30 s (contract §1.7), not the 60 s default — it matches the
  // `Cache-Control: public, max-age=30` header this route already sends (lib/http.js).
  const [adsNode, settings] = await Promise.all([
    ctx.cache.wrap(CACHE_KEY_ADS, () => ctx.dbAdmin.get('/ads'), { ttlMs: 30_000 }),
    ctx.cache.wrap(CACHE_KEY_SETTINGS, () => ctx.dbAdmin.get('/settings'))
  ]);
  const publicSettings = projectSettingsPublic(settings);
  const adsMaxPerSlot = publicSettings.adsMaxPerSlot;
  const enabled = Object.entries(adsNode && typeof adsNode === 'object' ? adsNode : {})
    .filter(([, ad]) => ad && typeof ad === 'object' && ad.enabled !== false)
    .filter(([, ad]) => !slot || !Array.isArray(ad.placements) || !ad.placements.length || ad.placements.includes(slot));

  const items = enabled
    .map(([key, ad]) => projectAdPublic(key, ad))
    .filter((item) => item.scripts.length > 0)
    .slice(0, adsMaxPerSlot);

  return { status: 200, body: { slot: slot || null, adsMaxPerSlot, adsInitialized: publicSettings.adsInitialized, items } };
}

/** A8 `GET /v1/stats/public` — the aggregates the landing page renders. */
export async function publicStats(ctx) {
  const apps = await readApps(ctx);
  const published = apps.filter((app) => app.published !== false);
  const categories = new Map();
  let totalDownloads = 0;
  let totalGames = 0;
  for (const app of published) {
    totalDownloads += Number(app.downloads) || 0;
    if (appType(app) === 'game') totalGames += 1;
    const name = String(app.category || 'Other').trim() || 'Other';
    categories.set(name, (categories.get(name) || 0) + 1);
  }
  return {
    status: 200,
    body: {
      totalApps: published.length - totalGames,
      totalGames,
      totalDownloads,
      categories: [...categories.entries()].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count),
      generatedAt: ctx.now
    }
  };
}

/** A9 `GET /v1/apps/index` — minimal projection for the sitemap and shell bootstrap (≤ 200 KB). */
export async function appsIndex(ctx, query) {
  const apps = await readApps(ctx);
  const slugIndex = buildAppSlugIndex(apps);
  const fields = String(query.fields || '')
    .split(',')
    .map((f) => f.trim())
    .filter(Boolean);
  let items = apps
    .filter((app) => app.published !== false)
    .map((app) => projectAppIndexEntry(app, { slugIndex }));
  if (fields.length) items = items.map((item) => Object.fromEntries(fields.filter((f) => f in item).map((f) => [f, item[f]])));
  return { status: 200, body: { items, generatedAt: ctx.now, count: items.length } };
}

export { hostnameOf };
