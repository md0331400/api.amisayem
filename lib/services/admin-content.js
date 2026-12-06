/**
 * lib/services/admin-content.js — G4a/G4b (reviews), G5a-G5c (reports), G6a-G6g (ads).
 *
 * G6 is the one place the RAW stored ad code is returned, and only to an admin with `ads:read`
 * (they must be able to edit it). Every public projection goes through the shared sanitizer, so the
 * public never receives an HTML string — only `{scripts:[{src,attrs}], droppedReasons, length}`.
 */
import { e } from '../errors.js';
import { pushKey } from '../ids.js';
import { sanitizeAdCode, AD_PLACEMENTS } from '../policy.js';
import { projectReportAdmin, projectAdPublic } from '../shapes.js';
import { AUDIT_ACTIONS, writeAudit } from '../audit.js';
import { requirePushKey, requireSlot } from '../validate.js';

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

function parseTimestamp(value) {
  if (value === undefined || value === null || value === '') return null;
  const asNumber = Number(value);
  if (Number.isFinite(asNumber) && asNumber > 0) return asNumber;
  const parsed = Date.parse(String(value));
  return Number.isNaN(parsed) ? null : parsed;
}

// ---------------------------------------------------------------- reviews

/** G4a `GET /v1/admin/reviews` — every review across every app, for moderation. */
export async function listReviews(ctx, { query }) {
  const apps = (await ctx.dbAdmin.get('/apps')) || null;
  const from = parseTimestamp(query.from);
  const to = parseTimestamp(query.to);
  const limit = Math.min(200, Math.max(1, Number(query.limit) || 50));
  const items = [];
  for (const [appKey, app] of Object.entries(apps && typeof apps === 'object' ? apps : {})) {
    if (query.appKey && appKey !== query.appKey) continue;
    const reviews = app && typeof app === 'object' && app.reviews && typeof app.reviews === 'object' ? app.reviews : {};
    for (const [reviewId, review] of Object.entries(reviews)) {
      if (!review || typeof review !== 'object') continue;
      const date = Number(review.date) || 0;
      if (from && date < from) continue;
      if (to && date > to) continue;
      if (query.rating && Number(review.rating) !== Number(query.rating)) continue;
      items.push({
        appKey,
        appName: typeof app.name === 'string' ? app.name : '',
        reviewId,
        rating: Number(review.rating) || 0,
        comment: typeof review.comment === 'string' ? review.comment : '',
        // Admin moderation needs the reviewer's identity; the PUBLIC projection never carries it.
        userName: typeof review.username === 'string' ? review.username : '',
        userId: typeof review.userId === 'string' ? review.userId : null,
        date
      });
    }
  }
  items.sort((a, b) => b.date - a.date);
  const page = items.slice(0, limit);
  return { status: 200, body: { items: page, meta: { count: page.length, total: items.length, limit, nextCursor: null } } };
}

/** G4b `DELETE /v1/admin/reviews/{appKey}/{reviewId}` */
export async function deleteReview(ctx, { params, options }) {
  const admin = options.admin;
  const appKey = requirePushKey(params.appKey, 'appKey');
  const reviewId = requirePushKey(params.reviewId, 'reviewId');
  const review = await ctx.dbAdmin.get(`/apps/${appKey}/reviews/${reviewId}`);
  if (!review || typeof review !== 'object') throw e.notFound('review-not-found', { reviewId });
  await ctx.dbAdmin.remove(`/apps/${appKey}/reviews/${reviewId}`);
  await ctx.dbAdmin.update({ [`/apps/${appKey}/updatedAt`]: ctx.now });
  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_REVIEW_DELETED, { target: { path: `/apps/${appKey}/reviews/${reviewId}` }, meta: { rating: Number(review.rating) || 0 } });
  return { status: 204, body: null };
}

// ---------------------------------------------------------------- reports

/** G5a `GET /v1/admin/reports` (`loadReports()`, `admin/index.html:1980`). */
export async function listReports(ctx, { query }) {
  const node = (await ctx.dbAdmin.get('/reports')) || null;
  const from = parseTimestamp(query.from);
  const to = parseTimestamp(query.to);
  const limit = Math.min(200, Math.max(1, Number(query.limit) || 50));
  let items = Object.entries(node && typeof node === 'object' ? node : {})
    .filter(([, record]) => record && typeof record === 'object')
    .map(([key, record]) => projectReportAdmin(key, record))
    .filter((record) => {
      if (query.type && String(record.type || '') !== String(query.type)) return false;
      if (query.status && String(record.status || 'open') !== String(query.status)) return false;
      const ts = Number(record.timestamp) || 0;
      if (from && ts < from) return false;
      if (to && ts > to) return false;
      return true;
    })
    .sort((a, b) => (Number(b.timestamp) || 0) - (Number(a.timestamp) || 0));
  if (query.cursor) {
    const index = items.findIndex((item) => item.key === query.cursor);
    if (index !== -1) items = items.slice(index + 1);
  }
  const page = items.slice(0, limit);
  return { status: 200, body: { items: page, meta: { count: page.length, total: items.length, limit, nextCursor: items.length > limit && page.length ? page[page.length - 1].key : null } } };
}

/** G5b `PATCH /v1/admin/reports/{key}` — `{status}` only; the field is additive (records have none). */
export async function setReportStatus(ctx, { params, body, options }) {
  const admin = options.admin;
  const key = requirePushKey(params.key, 'key');
  if (!['open', 'resolved', 'spam'].includes(String(body.status))) {
    throw e.validation([{ field: 'status', rule: 'enum:open|resolved|spam' }]);
  }
  const record = await ctx.dbAdmin.get(`/reports/${key}`);
  if (!record || typeof record !== 'object') throw e.notFound('report-not-found', { reportKey: key });
  await ctx.dbAdmin.update({ [`/reports/${key}/status`]: String(body.status), [`/reports/${key}/updatedAt`]: ctx.now });
  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_REPORT_UPDATED, { target: { path: `/reports/${key}` }, meta: { status: String(body.status) } });
  return { status: 200, body: { key, status: String(body.status) } };
}

/** G5c `DELETE /v1/admin/reports/{key}` (`deleteReport()`, `:2021`). */
export async function deleteReport(ctx, { params, options }) {
  const admin = options.admin;
  const key = requirePushKey(params.key, 'key');
  const record = await ctx.dbAdmin.get(`/reports/${key}`);
  if (!record || typeof record !== 'object') throw e.notFound('report-not-found', { reportKey: key });
  await ctx.dbAdmin.remove(`/reports/${key}`);
  await audit(ctx, admin, AUDIT_ACTIONS.DATA_DELETED, { target: { path: `/reports/${key}` }, meta: { kind: 'report', type: record.type || null } });
  return { status: 204, body: null };
}

// ---------------------------------------------------------------- ads

/** G6a `GET /v1/admin/ads` — raw code for editing PLUS the sanitized projection the public gets. */
export async function listAds(ctx, { query }) {
  const [ads, adStats, settings] = await Promise.all([
    ctx.dbAdmin.get('/ads'),
    ctx.dbAdmin.get('/adStats'),
    ctx.dbAdmin.get('/settings/adsMaxPerSlot')
  ]);
  const limit = Math.min(200, Math.max(1, Number(query.limit) || 50));
  const items = Object.entries(ads && typeof ads === 'object' ? ads : {})
    .filter(([, ad]) => ad && typeof ad === 'object')
    .sort((a, b) => (Number(b[1].createdAt) || 0) - (Number(a[1].createdAt) || 0))
    .slice(0, limit)
    .map(([key, ad]) => ({
      key,
      name: typeof ad.name === 'string' ? ad.name : '',
      code: typeof ad.code === 'string' ? ad.code : '',
      placements: Array.isArray(ad.placements) ? ad.placements.filter((p) => AD_PLACEMENTS.includes(p)) : [],
      enabled: ad.enabled !== false,
      createdAt: Number(ad.createdAt) || 0,
      updatedAt: Number(ad.updatedAt) || 0,
      public: projectAdPublic(key, ad),
      stats: {
        impressions: Number(adStats && adStats.perAd && adStats.perAd[key]) || 0
      }
    }));
  return {
    status: 200,
    body: {
      items,
      meta: { count: items.length, limit, nextCursor: null },
      adsMaxPerSlot: Number(settings) || 2,
      adStats: adStats && typeof adStats === 'object' ? adStats : null
    }
  };
}

function validateAdInput(body, { partial = false }) {
  const out = {};
  const failures = [];
  if (body.name !== undefined || !partial) {
    const name = String(body.name ?? '').trim();
    if (!name || name.length > 120) failures.push({ field: 'name', rule: 'length:1..120' });
    else out.name = name;
  }
  if (body.code !== undefined || !partial) {
    const code = String(body.code ?? '');
    if (!code.trim()) failures.push({ field: 'code', rule: 'required' });
    else if (code.length > 20000) failures.push({ field: 'code', rule: 'maxLength:20000' });
    else out.code = code;
  }
  if (body.placements !== undefined || !partial) {
    const placements = body.placements;
    if (!Array.isArray(placements) || !placements.length || placements.length > 7) {
      failures.push({ field: 'placements', rule: 'array:1..7' });
    } else {
      const invalid = placements.filter((p) => !AD_PLACEMENTS.includes(String(p)));
      if (invalid.length) failures.push({ field: 'placements', rule: `enum:${AD_PLACEMENTS.join('|')}`, invalid });
      else out.placements = [...new Set(placements.map(String))];
    }
  }
  if (body.enabled !== undefined) {
    if (typeof body.enabled !== 'boolean') failures.push({ field: 'enabled', rule: 'type:boolean' });
    else out.enabled = body.enabled;
  }
  if (failures.length) throw e.validation(failures);
  return out;
}

/**
 * G6b `POST /v1/admin/ads` — `addAd()` + `ensureAdsSeeded()`. The backend VALIDATES the code with the
 * shared sanitizer and answers with the same field names as A6 (`accepted`, `droppedCount`,
 * `droppedReasons`, `length`) so the admin sees immediately whether an ad will render.
 */
export async function createAd(ctx, { body, options }) {
  const admin = options.admin;
  const validated = validateAdInput(body, { partial: false });
  const sanitized = sanitizeAdCode(validated.code);
  const identity = `admin:${admin.adminKey}`;
  const claim = options.idempotencyKey
    ? await ctx.store.claim({ key: options.idempotencyKey, endpoint: 'G6b', identity, bodyHash: `${validated.name}|${sanitized.length}` })
    : null;
  if (claim && claim.replay) {
    if (!claim.record || !claim.record.body) throw e.conflict('idempotency-conflict', { reason: 'stored-response-incomplete' });
    return { status: claim.record.status || 201, body: claim.record.body, headers: { 'Idempotency-Replayed': 'true' } };
  }

  const key = pushKey(ctx.now);
  const record = {
    name: validated.name,
    code: validated.code,
    placements: validated.placements,
    enabled: validated.enabled === undefined ? true : validated.enabled,
    createdAt: ctx.now,
    updatedAt: ctx.now
  };
  await ctx.dbAdmin.set(`/ads/${key}`, record);
  // `ensureAdsSeeded()` sets this flag; G6b keeps it true exactly as the panel does (`:2045-2051`).
  await ctx.dbAdmin.update({ '/settings/adsInitialized': true });

  const responseBody = {
    key,
    accepted: sanitized.scripts.length,
    droppedCount: sanitized.dropped.length,
    droppedReasons: sanitized.dropped,
    length: sanitized.length,
    scripts: sanitized.scripts.map((s) => ({ src: s.src, attrs: s.attrs })),
    enabled: record.enabled
  };
  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_AD_CREATED, {
    target: { path: `/ads/${key}` },
    meta: { accepted: responseBody.accepted, droppedCount: responseBody.droppedCount, length: sanitized.length }
  });
  if (claim) await ctx.store.commit({ key: options.idempotencyKey, endpoint: 'G6b', identity, bodyHash: `${validated.name}|${sanitized.length}`, status: 201, body: responseBody });
  return { status: 201, body: responseBody };
}

/** G6c `PATCH /v1/admin/ads/{key}` (`saveEditAd()`, `:2187`). */
export async function patchAd(ctx, { params, body, options }) {
  const admin = options.admin;
  const key = requirePushKey(params.key, 'key');
  const existing = await ctx.dbAdmin.get(`/ads/${key}`);
  if (!existing || typeof existing !== 'object') throw e.notFound('ad-not-found', { adKey: key });
  if (Object.keys(body).length === 0) throw e.validation([{ field: 'body', rule: 'no-writable-field-present' }]);
  const validated = validateAdInput(body, { partial: true });
  const updates = {};
  for (const [field, value] of Object.entries(validated)) {
    // `placements` is an array: write it with `set()` on its own path, never inside a leaf update.
    if (Array.isArray(value)) await ctx.dbAdmin.set(`/ads/${key}/${field}`, value);
    else updates[`/ads/${key}/${field}`] = value;
  }
  updates[`/ads/${key}/updatedAt`] = ctx.now;
  await ctx.dbAdmin.update(updates);
  const sanitized = sanitizeAdCode(validated.code !== undefined ? validated.code : existing.code);
  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_AD_UPDATED, { target: { path: `/ads/${key}` }, meta: { fields: Object.keys(validated), droppedCount: sanitized.dropped.length } });
  return {
    status: 200,
    body: {
      key,
      changedFields: Object.keys(validated),
      accepted: sanitized.scripts.length,
      droppedCount: sanitized.dropped.length,
      droppedReasons: sanitized.dropped,
      length: sanitized.length
    }
  };
}

/** G6d `POST /v1/admin/ads/{key}/toggle` (`toggleAdEnabled()`, `:2197`). */
export async function toggleAd(ctx, { params, body, options }) {
  const admin = options.admin;
  const key = requirePushKey(params.key, 'key');
  if (typeof body.enabled !== 'boolean') throw e.validation([{ field: 'enabled', rule: 'type:boolean' }]);
  const existing = await ctx.dbAdmin.get(`/ads/${key}`);
  if (!existing || typeof existing !== 'object') throw e.notFound('ad-not-found', { adKey: key });
  await ctx.dbAdmin.update({ [`/ads/${key}/enabled`]: body.enabled, [`/ads/${key}/updatedAt`]: ctx.now });
  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_AD_UPDATED, { target: { path: `/ads/${key}/enabled` }, meta: { kind: 'toggle', to: body.enabled } });
  return { status: 200, body: { key, enabled: body.enabled } };
}

/**
 * G6e `DELETE /v1/admin/ads/{key}` (`deleteAd()`, `:2208`) — then re-affirms
 * `settings/adsInitialized = true` exactly as `:2209` does: the flag is NOT cleared, the public slot
 * simply renders no ads.
 */
export async function deleteAd(ctx, { params, options }) {
  const admin = options.admin;
  const key = requirePushKey(params.key, 'key');
  const existing = await ctx.dbAdmin.get(`/ads/${key}`);
  if (!existing || typeof existing !== 'object') throw e.notFound('ad-not-found', { adKey: key });
  await ctx.dbAdmin.remove(`/ads/${key}`);
  await ctx.dbAdmin.update({ '/settings/adsInitialized': true });
  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_AD_DELETED, { target: { path: `/ads/${key}` }, meta: { kind: 'ad' } });
  return { status: 200, body: { deleted: true, key, adsInitialized: true } };
}

/** G6g lives in lib/services/admin-analytics.js (the route table binds it to `adminAnalytics.adStats`). */

export { requireSlot };
