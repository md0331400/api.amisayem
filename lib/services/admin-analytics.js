/**
 * lib/services/admin-analytics.js — G1, G6g, G8a-G8e, G9a, G9b, G10, G11 (S3-16).
 *
 * The aggregations are PORTED, not redesigned, so the panel keeps showing the same numbers:
 *   `getRangeBounds`         admin/index.html:1700-1717  → rangeBounds()
 *   `getUserSignup*`         admin/index.html:1493-1501  → signupFields()
 *   `computeTrafficAnalytics`admin/index.html:1723-1744  → trafficFromUsers()
 *   `aggregateAnalytics`     admin/index.html:1857-1885  → aggregateDaily()
 *
 * Masking (decision D-13): G8a/G8b return MASKED visitor records unless `?unmasked=true` AND the
 * admin holds `analytics:read-unmasked`, which is NOT in the default capability set. Every unmasked
 * read is audit-logged. G9b clears only the legacy `adminActivity` node — the backend's own
 * `auditLog` is append-only and cannot be cleared through the API, so an intruder who obtains an
 * admin session cannot erase their traces.
 */
import { e } from '../errors.js';
import { sha256, PUSH_KEY_RE } from '../ids.js';
import { projectVisitorAdmin } from '../shapes.js';
import { AUDIT_ACTIONS, writeAudit, redactMeta } from '../audit.js';
import { AD_PLACEMENTS } from '../policy.js';
import { requirePushKey } from '../validate.js';

const DAY_MS = 86_400_000;
const AUDIT_LOG_PATH = '/auditLog';
const ACTIVITY_PATH = '/adminActivity';

/** Nodes that are backend-owned state and are NEVER exported or returned (G11). */
const NEVER_EXPORTED = Object.freeze([
  'credentials', 'adminTotp', 'adminSessions', 'adminChallenges',
  'rateLimits', 'idempotency', 'downloadIdempotency'
]);

function audit(ctx, admin, action, extra = {}) {
  return writeAudit(ctx.dbAdmin, {
    ts: ctx.now,
    action,
    actor: { type: 'admin', adminKey: admin.adminKey, uid: admin.uid, sid: admin.sid },
    target: extra.target === undefined ? null : extra.target,
    result: extra.result || 'ok',
    code: extra.code || null,
    requestId: ctx.requestId,
    ip: ctx.ip,
    userAgent: ctx.userAgent,
    meta: extra.meta || null
  });
}

// ---------------------------------------------------------------- range helpers (ported)

/** Local-time day boundaries, exactly as `getRangeBounds()` computes them (`:1700-1717`). */
export function rangeBounds(range, fromStr, toStr, now = Date.now()) {
  const date = new Date(now);
  const startOfToday = new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime();
  switch (range) {
    case 'today': return [startOfToday, Infinity];
    case 'yesterday': return [startOfToday - DAY_MS, startOfToday];
    case '7d': return [startOfToday - 6 * DAY_MS, Infinity];
    case '30d': return [startOfToday - 29 * DAY_MS, Infinity];
    case 'month': return [new Date(date.getFullYear(), date.getMonth(), 1).getTime(), Infinity];
    case 'custom': {
      const f = fromStr ? new Date(`${fromStr}T00:00:00`).getTime() : 0;
      const t = toStr ? new Date(`${toStr}T00:00:00`).getTime() + DAY_MS : Infinity;
      return [Number.isFinite(f) ? f : 0, Number.isFinite(t) ? t : Infinity];
    }
    default: return [0, Infinity]; // 'all'
  }
}

export function rangeLabel(range) {
  return { all: 'All time', today: 'Today', yesterday: 'Yesterday', '7d': 'Last 7 days', '30d': 'Last 30 days', month: 'This month', custom: 'Custom range' }[range] || 'All time';
}

/** `getUserSignup` / `getUserAcq` / `getUserSignupSource|Type|Campaign|Answer|Ts` (`:1489-1501`). */
export function signupFields(user) {
  const acq = user && user.acquisition && typeof user.acquisition === 'object' ? user.acquisition : null;
  const signup = acq && acq.signup && typeof acq.signup === 'object' ? acq.signup : null;
  return {
    source: (signup && signup.source) || user?.signupSource || '',
    sourceType: (signup && signup.sourceType) || '',
    campaign: (signup && signup.campaign) || user?.signupCampaign || '',
    answer: (acq && acq.userSelectedSource) || '',
    ts: Number((signup && signup.signupAt) || user?.createdAt) || 0
  };
}

/** `computeTrafficAnalytics()` (`:1723-1744`). */
export function trafficFromUsers(users, range, fromStr, toStr, now = Date.now()) {
  const [from, to] = rangeBounds(range, fromStr, toStr, now);
  const inRange = users.filter((u) => {
    const ts = signupFields(u).ts;
    return ts >= from && ts < to;
  });
  const bySource = {};
  const byType = {};
  const byCampaign = {};
  const byAnswer = {};
  let attributed = 0;
  let legacy = 0;
  for (const u of inRange) {
    const f = signupFields(u);
    if (!f.source) { legacy += 1; continue; }
    attributed += 1;
    bySource[f.source] = (bySource[f.source] || 0) + 1;
    if (f.sourceType) byType[f.sourceType] = (byType[f.sourceType] || 0) + 1;
    if (f.campaign) byCampaign[f.campaign] = (byCampaign[f.campaign] || 0) + 1;
    if (f.answer) byAnswer[f.answer] = (byAnswer[f.answer] || 0) + 1;
  }
  return { inRangeCount: inRange.length, attributed, legacy, bySource, byType, byCampaign, byAnswer };
}

/** `aggregateAnalytics()` (`:1857-1885`) — day buckets are UTC keys, compared as date strings. */
export function aggregateDaily(cache, range, fromStr, toStr, now = Date.now()) {
  const out = { visitsBySource: {}, signupsBySource: {}, landing: {}, totalVisits: 0, downloadsBySource: {}, totalDownloads: 0 };
  const [start, end] = rangeBounds(range, fromStr, toStr, now);
  const dayFrom = new Date(Math.min(start, now)).toISOString().slice(0, 10);
  const dayTo = new Date(Math.min(end === Infinity ? now : end, now)).toISOString().slice(0, 10);
  const daily = (cache && cache.daily) || {};
  for (const [day, d] of Object.entries(daily)) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(day) || day < dayFrom || day > dayTo) continue;
    if (!d || typeof d !== 'object') continue;
    out.totalVisits += Number(d.visits) || 0;
    out.totalDownloads += Number(d.downloads) || 0;
    for (const [src, v] of Object.entries(d.sources || {})) {
      if (!v || typeof v !== 'object') continue;
      out.visitsBySource[src] = (out.visitsBySource[src] || 0) + (Number(v.visits) || 0);
      out.signupsBySource[src] = (out.signupsBySource[src] || 0) + (Number(v.signups) || 0);
      out.downloadsBySource[src] = (out.downloadsBySource[src] || 0) + (Number(v.downloads) || 0);
    }
    for (const [lp, v] of Object.entries(d.landing || {})) {
      // api/visit.js:105 encodes EVERY '/' as '~' (`landing.replace(/\//g,'~')`), so decoding must
      // replace every '~', not just the leading one: '~app~sam-calculator' → '/app/sam-calculator'.
      // The old panel kept the raw encoded key (`:1871`); the API returns the readable path and the
      // panel prints it as-is. This is the one intentional presentational difference from `:1857`.
      const label = String(lp).replace(/~/g, '/');
      out.landing[label] = (out.landing[label] || 0) + (Number(v && v.visits) || 0);
    }
  }
  return out;
}

function entries(node) {
  return Object.entries(node && typeof node === 'object' ? node : {});
}

function parseDay(value) {
  const ts = Number(value);
  if (Number.isFinite(ts) && ts > 0) return ts;
  const parsed = Date.parse(String(value || ''));
  return Number.isNaN(parsed) ? null : parsed;
}

// ---------------------------------------------------------------- G1 dashboard

/**
 * G1 `GET /v1/admin/dashboard` → `{counts{…}, ads{total,perAd,perSlot,daily}, today{visits,signups,downloads}}`
 * (the shape the inventory row specifies). `loadDashboard()` (`:1832-1846`) plus the ad leaders of
 * `loadAdLeaders()` (`:1082-1083`), computed server-side.
 */
export async function dashboard(ctx, { query }) {
  const range = query.range || 'all';
  const [apps, users, reports, visitors, adStats, analytics, appStats, settings] = await Promise.all([
    ctx.dbAdmin.get('/apps'), ctx.dbAdmin.get('/users'), ctx.dbAdmin.get('/reports'), ctx.dbAdmin.get('/visitors'),
    ctx.dbAdmin.get('/adStats'), ctx.dbAdmin.get('/analytics'), ctx.dbAdmin.get('/appStats'), ctx.dbAdmin.get('/settings')
  ]);

  const appList = entries(apps).map(([key, app]) => ({ key, ...(app && typeof app === 'object' ? app : {}) }));
  const userList = entries(users).map(([key, u]) => ({ key, ...(u && typeof u === 'object' ? u : {}) }));
  const reviewCount = appList.reduce((sum, app) => sum + (app.reviews && typeof app.reviews === 'object' ? Object.keys(app.reviews).length : 0), 0);
  const downloadsFromApps = appList.reduce((sum, app) => sum + (Number(app.downloads) || 0), 0);
  const downloadsFromStats = entries(appStats).reduce((sum, [, v]) => sum + (Number(v && typeof v === 'object' ? v.downloads : v) || 0), 0);

  const today = new Date(ctx.now).toISOString().slice(0, 10);
  const todayBucket = analytics && analytics.daily && typeof analytics.daily === 'object' ? analytics.daily[today] : null;
  const traffic = trafficFromUsers(userList, range, query.from, query.to, ctx.now);

  return {
    status: 200,
    body: {
      counts: {
        users: userList.length,
        apps: appList.length,
        publishedApps: appList.filter((a) => a.published !== false).length,
        blockedUsers: userList.filter((u) => u.blocked === true).length,
        reports: entries(reports).length,
        visitors: entries(visitors).length,
        downloads: Math.max(downloadsFromApps, downloadsFromStats),
        reviews: reviewCount
      },
      ads: {
        total: Number(adStats && adStats.total) || 0,
        perAd: (adStats && adStats.perAd && typeof adStats.perAd === 'object') ? adStats.perAd : {},
        perSlot: (adStats && adStats.perSlot && typeof adStats.perSlot === 'object') ? adStats.perSlot : {},
        daily: (adStats && adStats.daily && typeof adStats.daily === 'object') ? adStats.daily : {},
        maxPerSlot: Number(settings && settings.adsMaxPerSlot) || 2
      },
      today: {
        day: today,
        visits: Number(todayBucket && todayBucket.visits) || 0,
        signups: entries(todayBucket && todayBucket.sources).reduce((sum, [, v]) => sum + (Number(v && v.signups) || 0), 0),
        downloads: Number(todayBucket && todayBucket.downloads) || 0
      },
      traffic: { range, label: rangeLabel(range), attributed: traffic.attributed, legacy: traffic.legacy, inRangeCount: traffic.inRangeCount }
    }
  };
}

/** G6g `GET /v1/admin/ad-stats` (`loadAdLeaders()`, `:1082-1083`). */
export async function adStats(ctx, { query }) {
  const [ads, stats] = await Promise.all([ctx.dbAdmin.get('/ads'), ctx.dbAdmin.get('/adStats')]);
  const node = stats && typeof stats === 'object' ? stats : {};
  const names = Object.fromEntries(entries(ads).map(([key, ad]) => [key, (ad && ad.name) || '']));
  const leaders = entries(node.perAd)
    .map(([key, value]) => ({ adKey: key, name: names[key] || null, impressions: Number(value) || 0 }))
    .sort((a, b) => b.impressions - a.impressions);
  return {
    status: 200,
    body: {
      total: Number(node.total) || 0,
      leaders,
      perSlot: entries(node.perSlot)
        .filter(([slot]) => AD_PLACEMENTS.includes(slot))
        .map(([slot, value]) => ({ slot, impressions: Number(value) || 0 }))
        .sort((a, b) => b.impressions - a.impressions),
      daily: entries(node.daily).map(([day, value]) => ({ day, impressions: Number(value) || 0 })).sort((a, b) => String(b.day).localeCompare(String(a.day))),
      range: query.range || null
    }
  };
}

// ---------------------------------------------------------------- G8 visitors

function withinRange(timestamp, from, to) {
  const value = Number(timestamp) || 0;
  if (from && value < from) return false;
  if (to && value > to) return false;
  return true;
}

/** G8a `GET /v1/admin/visitors` — `loadVisitors()` (`:938`), masked by default (D-13). */
export async function listVisitors(ctx, { query, options }) {
  const admin = options.admin;
  const unmasked = options.unmasked === true;
  const node = await ctx.dbAdmin.get('/visitors');
  const from = parseDay(query.from);
  const to = parseDay(query.to);
  const limit = Math.min(200, Math.max(1, Number(query.limit) || 50));

  let items = entries(node)
    .filter(([key, v]) => PUSH_KEY_RE.test(key) && v && typeof v === 'object')
    .map(([key, v]) => ({ key, record: v }))
    .filter(({ record }) => withinRange(record.firstVisit || record.lastVisit || record.createdAt, from, to))
    .sort((a, b) => (Number(b.record.lastVisit) || 0) - (Number(a.record.lastVisit) || 0));

  if (query.cursor) {
    const index = items.findIndex((item) => item.key === query.cursor);
    if (index !== -1) items = items.slice(index + 1);
  }
  const page = items.slice(0, limit);
  if (unmasked) await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_UNMASKED_READ, { target: { path: '/visitors' }, meta: { count: page.length } });
  return {
    status: 200,
    body: {
      // The list view never carries `visitHistory`: it can be large and G8b is the detail read.
      items: page.map(({ key, record }) => {
        const { visitHistory, ...rest } = record;
        return projectVisitorAdmin(key, rest, { unmasked });
      }),
      meta: {
        count: page.length,
        total: items.length,
        limit,
        nextCursor: items.length > limit && page.length ? page[page.length - 1].key : null,
        unmasked
      }
    }
  };
}

/** G8b `GET /v1/admin/visitors/{key}` — includes `visitHistory`, audited when unmasked. */
export async function getVisitor(ctx, { params, query, options }) {
  const admin = options.admin;
  const key = requirePushKey(params.key, 'key');
  const record = await ctx.dbAdmin.get(`/visitors/${key}`);
  if (!record || typeof record !== 'object') throw e.notFound('visitor-not-found', { visitorKey: key });
  const unmasked = options.unmasked === true;
  if (unmasked) await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_UNMASKED_READ, { target: { path: `/visitors/${key}` } });
  return { status: 200, body: projectVisitorAdmin(key, record, { unmasked }) };
}

/** G8c `DELETE /v1/admin/visitors/{key}/history` — the privacy action; the aggregate record stays. */
export async function deleteVisitorHistory(ctx, { params, options }) {
  const admin = options.admin;
  const key = requirePushKey(params.key, 'key');
  const record = await ctx.dbAdmin.get(`/visitors/${key}`);
  if (!record || typeof record !== 'object') throw e.notFound('visitor-not-found', { visitorKey: key });
  const removed = record.visitHistory && typeof record.visitHistory === 'object' ? Object.keys(record.visitHistory).length : 0;
  await ctx.dbAdmin.remove(`/visitors/${key}/visitHistory`);
  await audit(ctx, admin, AUDIT_ACTIONS.DATA_DELETED, { target: { path: `/visitors/${key}/visitHistory` }, meta: { removed } });
  return { status: 204, body: null };
}

/** G8d `DELETE /v1/admin/visitors/{key}` */
export async function deleteVisitor(ctx, { params, options }) {
  const admin = options.admin;
  const key = requirePushKey(params.key, 'key');
  const record = await ctx.dbAdmin.get(`/visitors/${key}`);
  if (!record || typeof record !== 'object') throw e.notFound('visitor-not-found', { visitorKey: key });
  await ctx.dbAdmin.remove(`/visitors/${key}`);
  await audit(ctx, admin, AUDIT_ACTIONS.DATA_DELETED, { target: { path: `/visitors/${key}` }, meta: { kind: 'visitor' } });
  return { status: 204, body: null };
}

/** G8e `DELETE /v1/admin/visitors` — requires `?confirm=all` (`400 confirm-required` otherwise). */
export async function clearVisitors(ctx, { query, options }) {
  const admin = options.admin;
  if (String(query.confirm || '') !== 'all') throw e.validation([{ field: 'confirm', rule: 'enum:all' }], { reason: 'confirm-required' });
  const node = await ctx.dbAdmin.get('/visitors');
  const deleted = entries(node).length;
  await ctx.dbAdmin.remove('/visitors');
  await audit(ctx, admin, AUDIT_ACTIONS.DATA_DELETED, { target: { path: '/visitors' }, meta: { kind: 'visitors', deleted } });
  return { status: 200, body: { deleted } };
}

// ---------------------------------------------------------------- G9 audit

/**
 * G9a `GET /v1/admin/audit` (`loadActivity()`, `:1046`) — the legacy `adminActivity` log PLUS the
 * backend's append-only `auditLog`, merged, newest first. Legacy entries are labelled so the panel
 * can tell the two apart.
 */
export async function listAudit(ctx, { query }) {
  const [legacy, backend] = await Promise.all([ctx.dbAdmin.get(ACTIVITY_PATH), ctx.dbAdmin.get(AUDIT_LOG_PATH)]);
  const from = parseDay(query.from);
  const to = parseDay(query.to);
  const limit = Math.min(500, Math.max(1, Number(query.limit) || 100));

  const items = [];
  for (const [key, record] of entries(legacy)) {
    if (!record || typeof record !== 'object') continue;
    const ts = Number(record.timestamp) || Number(record.ts) || 0;
    items.push({
      key,
      source: 'adminActivity',
      ts,
      action: typeof record.action === 'string' ? record.action : (typeof record.type === 'string' ? record.type : null),
      actor: record.admin || record.username || record.actor || null,
      detail: typeof record.detail === 'string' ? record.detail : null,
      meta: redactMeta(record.meta || null)
    });
  }
  for (const [key, record] of entries(backend)) {
    if (!record || typeof record !== 'object') continue;
    const ts = Number(record.ts) || 0;
    const actor = record.actor && typeof record.actor === 'object' ? record.actor : null;
    const actorLabel = actor ? (actor.adminKey ? `admin:${actor.adminKey}` : actor.uid ? `user:${sha256(actor.uid).slice(0, 8)}` : actor.type || 'anonymous') : 'anonymous';
    items.push({
      key,
      source: 'auditLog',
      ts,
      action: typeof record.action === 'string' ? record.action : null,
      actor: actorLabel,
      actorType: actor ? actor.type || null : null,
      result: record.result || null,
      code: record.code || null,
      target: record.target || null,
      requestId: record.requestId || null,
      meta: redactMeta(record.meta || null)
    });
  }

  let filtered = items.filter((item) => {
    if (from && item.ts < from) return false;
    if (to && item.ts > to) return false;
    if (query.action && String(item.action || '') !== String(query.action)) return false;
    if (query.actor && !String(item.actor || '').includes(String(query.actor))) return false;
    return true;
  }).sort((a, b) => b.ts - a.ts || String(b.key).localeCompare(String(a.key)));

  let nextCursor = null;
  if (query.cursor) {
    const index = filtered.findIndex((item) => item.key === query.cursor);
    if (index !== -1) filtered = filtered.slice(index + 1);
  }
  const page = filtered.slice(0, limit);
  if (filtered.length > limit && page.length) nextCursor = page[page.length - 1].key;
  return { status: 200, body: { items: page, meta: { count: page.length, total: items.length, limit, nextCursor } } };
}

/**
 * G9b `DELETE /v1/admin/audit` (`:766`) — clears the LEGACY `adminActivity` node only.
 * `auditLog` is append-only: it is deliberately not reachable from this operation, and no capability
 * grants its deletion.
 */
export async function clearActivity(ctx, { query, options }) {
  const admin = options.admin;
  if (String(query.confirm || '') !== 'all') throw e.validation([{ field: 'confirm', rule: 'enum:all' }], { reason: 'confirm-required' });
  const node = await ctx.dbAdmin.get(ACTIVITY_PATH);
  const deleted = entries(node).length;
  await ctx.dbAdmin.remove(ACTIVITY_PATH);
  await audit(ctx, admin, AUDIT_ACTIONS.DATA_DELETED, {
    target: { path: ACTIVITY_PATH },
    meta: { kind: 'adminActivity', deleted, auditLogUntouched: true }
  });
  return { status: 200, body: { deleted, auditLogCleared: false } };
}

// ---------------------------------------------------------------- G10 traffic

/** G10 `GET /v1/admin/analytics/traffic` (`loadTraffic()`, `:1838`) — server-side aggregation. */
export async function traffic(ctx, { query }) {
  const range = query.range || 'all';
  const [users, analytics] = await Promise.all([ctx.dbAdmin.get('/users'), ctx.dbAdmin.get('/analytics')]);
  const userList = entries(users).map(([, u]) => (u && typeof u === 'object' ? u : {}));
  const signups = trafficFromUsers(userList, range, query.from, query.to, ctx.now);
  const agg = aggregateDaily(analytics, range, query.from, query.to, ctx.now);

  // The conversion table the panel renders (`:1800-1810`): visits vs signups per source.
  const sources = new Set([...Object.keys(agg.visitsBySource), ...Object.keys(signups.bySource)]);
  const conversion = [...sources]
    .map((src) => {
      const visits = agg.visitsBySource[src] || 0;
      const signupCount = signups.bySource[src] || 0;
      return { source: src, visits, signups: signupCount, rate: visits > 0 ? Number(((signupCount / visits) * 100).toFixed(1)) : null };
    })
    .sort((a, b) => b.visits - a.visits);

  return {
    status: 200,
    body: {
      range,
      label: rangeLabel(range),
      from: query.from || null,
      to: query.to || null,
      signups: {
        inRangeCount: signups.inRangeCount,
        attributed: signups.attributed,
        legacy: signups.legacy,
        bySource: signups.bySource,
        byType: signups.byType,
        byCampaign: signups.byCampaign,
        byAnswer: signups.byAnswer
      },
      visits: {
        total: agg.totalVisits,
        bySource: agg.visitsBySource,
        byLanding: agg.landing,
        downloads: agg.totalDownloads,
        downloadsBySource: agg.downloadsBySource
      },
      conversion
    }
  };
}

// ---------------------------------------------------------------- G11 export

function scrubUsers(node, { unmasked }) {
  const out = {};
  for (const [key, record] of entries(node)) {
    if (!record || typeof record !== 'object') continue;
    // The panel's own export deletes `password` (`:889`). The backend additionally never emits it.
    const { password, ...rest } = record;
    out[key] = unmasked ? rest : projectVisitorAdmin(key, rest, { unmasked: false });
  }
  return out;
}

function scrubApps(node) {
  const out = {};
  for (const [key, record] of entries(node)) {
    if (!record || typeof record !== 'object') continue;
    // `firebaseConfig` is never returned by any endpoint (RTDB-DATA-MAPPING §4.1), including exports.
    const { firebaseConfig, ...rest } = record;
    out[key] = rest;
  }
  return out;
}

/**
 * G11 `GET /v1/admin/export` (`exportBackup()`, `:882`) — the password-free JSON backup, now with
 * every credential, TOTP, session and rate-limit node excluded server-side.
 *
 * Visitor PII inside the export follows the same D-13 rule as G8a: masked unless the caller holds
 * `analytics:read-unmasked`, and unmasked exports are audited.
 */
export async function exportBackup(ctx, { options }) {
  const admin = options.admin;
  const unmasked = options.unmasked === true;
  const [apps, users, settings, ads, reports, analytics, adStats, appStats, visitors, admins, activity, auditLog] = await Promise.all([
    ctx.dbAdmin.get('/apps'), ctx.dbAdmin.get('/users'), ctx.dbAdmin.get('/settings'), ctx.dbAdmin.get('/ads'),
    ctx.dbAdmin.get('/reports'), ctx.dbAdmin.get('/analytics'), ctx.dbAdmin.get('/adStats'), ctx.dbAdmin.get('/appStats'),
    ctx.dbAdmin.get('/visitors'), ctx.dbAdmin.get('/admins'), ctx.dbAdmin.get(ACTIVITY_PATH), ctx.dbAdmin.get(AUDIT_LOG_PATH)
  ]);

  const nodes = {
    apps: scrubApps(apps),
    users: scrubUsers(users, { unmasked }),
    settings: (() => {
      const out = settings && typeof settings === 'object' ? { ...settings } : {};
      // The legacy global APK link is stripped from every public projection; an export is not public,
      // but it is a downloadable artefact, so it is stripped here too and reported.
      const hadApkLink = typeof out.apkDownloadLink === 'string' && out.apkDownloadLink.length > 0;
      delete out.apkDownloadLink;
      out.__apkDownloadLinkStripped = hadApkLink;
      return out;
    })(),
    ads: ads && typeof ads === 'object' ? ads : {},
    reports: reports && typeof reports === 'object' ? reports : {},
    analytics: analytics && typeof analytics === 'object' ? analytics : {},
    adStats: adStats && typeof adStats === 'object' ? adStats : {},
    appStats: appStats && typeof appStats === 'object' ? appStats : {},
    visitors: scrubUsers(visitors, { unmasked }),
    // `admins/<key>.password` is legacy plaintext: never exported in any mode (D-7).
    admins: Object.fromEntries(entries(admins).map(([key, record]) => {
      const { password, ...rest } = (record && typeof record === 'object' ? record : {});
      return [key, rest];
    })),
    adminActivity: activity && typeof activity === 'object' ? activity : {},
    auditLog: auditLog && typeof auditLog === 'object' ? auditLog : {}
  };
  for (const forbidden of NEVER_EXPORTED) delete nodes[forbidden];

  const exportedAt = new Date(ctx.now).toISOString();
  const day = exportedAt.slice(0, 10);
  if (unmasked) await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_UNMASKED_READ, { target: { path: '/export' }, meta: { reason: 'unmasked-export' } });
  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_EXPORT_READ, {
    target: { path: '/export' },
    meta: { unmasked, nodeCount: Object.keys(nodes).length, apps: Object.keys(nodes.apps).length, users: Object.keys(nodes.users).length }
  });

  return {
    status: 200,
    body: { exportedAt, schemaVersion: 3, unmasked, excludedNodes: [...NEVER_EXPORTED], nodes },
    headers: {
      'Content-Disposition': `attachment; filename="sayem-backup-${day}.json"`,
      'X-Export-Unmasked': unmasked ? 'true' : 'false'
    }
  };
}
