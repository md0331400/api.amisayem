/**
 * lib/services/social.js — Group C: C1 review upsert, C2 review delete, C3 report, C4 my reports.
 *
 * C1 consolidates TWO records into one authenticated call — the review at
 * `apps/{appKey}/reviews/{reviewId}` and the auto-review report that `addAutoReport` writes today —
 * so they can never diverge and a client cannot skip the report (contract C1).
 *
 * C3 takes `email` and `userId` from the VERIFIED token/profile, never from the request body, so a
 * caller cannot forge somebody else's report.
 */
import { e } from '../errors.js';
import { pushKey, sha256 } from '../ids.js';
import { buildAppSlugIndex, getReviewList, getAverageRating, getReviewCount } from '../catalog.js';
import { projectReviewPublic, projectReportAdmin } from '../shapes.js';
import { AUDIT_ACTIONS, writeAudit } from '../audit.js';
import { resolveUser, assertNotBlocked } from './storefront.js';
import { requirePushKey } from '../validate.js';

function bearer(ctx) {
  const header = (ctx.req && ctx.req.headers && (ctx.req.headers.authorization || (ctx.req.headers.get && ctx.req.headers.get('authorization')))) || ctx.authorization || '';
  const [scheme, value] = String(header).trim().split(/\s+/);
  if (!value || String(scheme).toLowerCase() !== 'bearer') return null;
  return value;
}

function audit(ctx, action, extra = {}) {
  return writeAudit(ctx.dbAdmin, {
    ts: ctx.now,
    action,
    actor: extra.uid ? { type: 'user', uid: extra.uid } : { type: 'anonymous' },
    target: extra.target === undefined ? null : extra.target,
    result: extra.result || 'ok',
    code: extra.code || null,
    requestId: ctx.requestId,
    ip: ctx.ip,
    userAgent: ctx.userAgent,
    meta: extra.meta || null
  });
}

async function readPublishedApp(ctx, appKey) {
  const app = await ctx.dbAdmin.get(`/apps/${appKey}`);
  if (!app || typeof app !== 'object') throw e.notFound('app-not-found', { appKey });
  if (app.published === false) throw e.gone('app-unpublished', { appKey });
  return app;
}

/**
 * C1 `POST /v1/apps/{appKey}/reviews` — upsert. If the caller already reviewed this app the existing
 * review is updated (today's behaviour at `app.js:2218`); otherwise a new one is pushed with exactly
 * today's field set (`userId, username, rating, comment, date, source:"review"`).
 */
export async function createReview(ctx, params, body, options = {}) {
  const appKey = requirePushKey(params.appKey, 'appKey');
  const user = await resolveUser(ctx, options.token || bearer(ctx));
  assertNotBlocked(user);
  if (!user.found) throw e.notFound('user-not-found', { reason: 'no-profile-record' });

  const rating = Number(body.rating);
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) throw e.validation([{ field: 'rating', rule: 'integer:1..5' }]);
  const comment = body.comment === undefined || body.comment === null ? '' : String(body.comment);
  if (comment.length > 2000) throw e.validation([{ field: 'comment', rule: 'maxLength:2000' }]);

  const app = await readPublishedApp(ctx, appKey);

  const identity = `uid:${user.uid}`;
  const bodyHash = sha256(JSON.stringify({ appKey, rating, comment }));
  const claim = options.idempotencyKey
    ? await ctx.store.claim({ key: options.idempotencyKey, endpoint: 'C1', identity, bodyHash })
    : null;
  if (claim && claim.replay) {
    if (!claim.record || !claim.record.body) throw e.conflict('idempotency-conflict', { reason: 'stored-response-incomplete' });
    return { status: claim.record.status || 201, body: claim.record.body, headers: { 'Idempotency-Replayed': 'true' } };
  }

  const reviews = (app.reviews && typeof app.reviews === 'object' ? app.reviews : {}) || {};
  const existingId = Object.entries(reviews).find(([, review]) => review && review.userId === user.uid)?.[0] || null;
  // `If-None-Match: *` asks for create-only semantics → 409 duplicate-review when one exists.
  if (existingId && options.ifNoneMatch === '*') throw e.conflict('duplicate-review', { reviewId: existingId });

  const reviewId = existingId || pushKey(ctx.now);
  const username = String(user.record.name || user.email || 'User').slice(0, 100);
  const review = {
    userId: user.uid,
    username,
    rating,
    comment,
    date: existingId && Number(reviews[existingId]?.date) ? Number(reviews[existingId].date) : ctx.now,
    source: 'review'
  };
  if (existingId) review.updatedAt = ctx.now;

  // The auto-review report `addAutoReport` writes today, in the same request.
  const autoReportKey = pushKey(ctx.now + 1);
  const reportRecord = {
    username,
    email: String(user.record.email || user.email || ''),
    subject: String(app.name || ''),
    message: `${username} gave ${rating} stars and commented: ${comment}`,
    timestamp: ctx.now,
    userId: user.uid,
    type: 'auto_review',
    source: 'review_section'
  };

  // A review is a nested object, so it is written with `set()` on its own path — a root multi-path
  // `update()` may only carry leaf primitives (a nested value would REPLACE the subtree).
  await ctx.dbAdmin.set(`/apps/${appKey}/reviews/${reviewId}`, review);
  await ctx.dbAdmin.update({ [`/apps/${appKey}/updatedAt`]: ctx.now });
  await ctx.dbAdmin.set(`/reports/${autoReportKey}`, reportRecord);

  const updatedApp = await ctx.dbAdmin.get(`/apps/${appKey}`);
  const responseBody = {
    reviewId,
    updated: Boolean(existingId),
    autoReportKey,
    aggregate: { average: getAverageRating(updatedApp), count: getReviewCount(updatedApp) }
  };
  await audit(ctx, AUDIT_ACTIONS.REVIEW_WRITE, {
    uid: user.uid,
    target: { path: `/apps/${appKey}/reviews/${reviewId}` },
    meta: { updated: Boolean(existingId), rating, autoReport: autoReportKey }
  });
  if (claim) await ctx.store.commit({ key: options.idempotencyKey, endpoint: 'C1', identity, bodyHash, status: 201, body: responseBody });
  return { status: 201, body: responseBody };
}

/**
 * C2 `DELETE /v1/apps/{appKey}/reviews/{reviewId}` — the review OWNER only (admins use G4b).
 * The auto-review report is NOT removed: it is a separate record the admin triages.
 */
export async function deleteReview(ctx, params, options = {}) {
  const appKey = requirePushKey(params.appKey, 'appKey');
  const reviewId = requirePushKey(params.reviewId, 'reviewId');
  const user = await resolveUser(ctx, options.token || bearer(ctx));
  assertNotBlocked(user);

  const app = await ctx.dbAdmin.get(`/apps/${appKey}`);
  if (!app || typeof app !== 'object') throw e.notFound('app-not-found', { appKey });
  const review = app.reviews && typeof app.reviews === 'object' ? app.reviews[reviewId] : null;
  if (!review) throw e.notFound('review-not-found', { reviewId });
  if (review.userId !== user.uid) throw e.notOwner();

  await ctx.dbAdmin.remove(`/apps/${appKey}/reviews/${reviewId}`);
  await ctx.dbAdmin.update({ [`/apps/${appKey}/updatedAt`]: ctx.now });
  await audit(ctx, AUDIT_ACTIONS.DATA_DELETED, { uid: user.uid, target: { path: `/apps/${appKey}/reviews/${reviewId}` }, meta: { kind: 'own-review' } });
  return { status: 204, body: null };
}

/** C3 `POST /v1/reports` — authenticated; identity fields come from the token, never the body. */
export async function createReport(ctx, body, options = {}) {
  const user = await resolveUser(ctx, options.token || bearer(ctx));
  assertNotBlocked(user);
  if (!user.found) throw e.notFound('user-not-found', { reason: 'no-profile-record' });

  const subject = String(body.subject ?? '').trim();
  const message = String(body.message ?? '').trim();
  if (!subject || subject.length > 200) throw e.validation([{ field: 'subject', rule: 'length:1..200' }]);
  if (!message || message.length > 5000) throw e.validation([{ field: 'message', rule: 'length:1..5000' }]);

  const identity = `uid:${user.uid}`;
  const bodyHash = sha256(JSON.stringify({ subject, message, appKey: body.appKey || null }));
  const claim = options.idempotencyKey
    ? await ctx.store.claim({ key: options.idempotencyKey, endpoint: 'C3', identity, bodyHash })
    : null;
  if (claim && claim.replay) {
    if (!claim.record || !claim.record.body) throw e.conflict('idempotency-conflict', { reason: 'stored-response-incomplete' });
    return { status: claim.record.status || 201, body: claim.record.body, headers: { 'Idempotency-Replayed': 'true' } };
  }

  if (body.appKey !== undefined && body.appKey !== null && body.appKey !== '') {
    requirePushKey(body.appKey, 'appKey');
    const app = await ctx.dbAdmin.get(`/apps/${body.appKey}`);
    if (!app || typeof app !== 'object') throw e.notFound('app-not-found', { appKey: body.appKey });
  }

  const key = pushKey(ctx.now);
  const record = {
    username: String(user.record.name || user.email || 'User').slice(0, 100),
    email: String(user.record.email || user.email || ''),
    userId: user.uid,
    subject,
    message,
    timestamp: ctx.now,
    type: 'report_us',
    source: 'report_us'
  };
  if (body.appKey) record.appKey = String(body.appKey);
  await ctx.dbAdmin.set(`/reports/${key}`, record);
  const responseBody = { key };
  await audit(ctx, AUDIT_ACTIONS.REPORT_WRITE, { uid: user.uid, target: { path: `/reports/${key}` } });
  if (claim) await ctx.store.commit({ key: options.idempotencyKey, endpoint: 'C3', identity, bodyHash, status: 201, body: responseBody });
  return { status: 201, body: responseBody };
}

/** C4 `GET /v1/me/reports` — optional (T6): the caller's own reports only. */
export async function myReports(ctx, query, options = {}) {
  const user = await resolveUser(ctx, options.token || bearer(ctx));
  assertNotBlocked(user);
  const limit = Math.min(200, Math.max(1, Number(query.limit) || 50));
  const reports = (await ctx.dbAdmin.get('/reports')) || null;
  const items = Object.entries(reports && typeof reports === 'object' ? reports : {})
    .filter(([, record]) => record && record.userId === user.uid)
    .sort((a, b) => Number(b[1].timestamp) - Number(a[1].timestamp))
    .slice(0, limit)
    .map(([key, record]) => projectReportAdmin(key, record));
  return { status: 200, body: { items, meta: { count: items.length, limit, nextCursor: null } } };
}

/** A7 `GET /v1/apps/{appKey}/reviews` — public; never `userId`, never an email. */
export async function listReviews(ctx, params, query) {
  const appKey = requirePushKey(params.appKey, 'appKey');
  const app = await readPublishedApp(ctx, appKey);
  const limit = Math.min(100, Math.max(1, Number(query.limit) || 20));
  const list = getReviewList(app).slice(0, limit);
  return {
    status: 200,
    body: {
      items: list.map((review) => projectReviewPublic(review.id, review)),
      meta: { count: list.length, nextCursor: null },
      aggregate: { average: getAverageRating(app), count: getReviewCount(app) }
    }
  };
}

export { buildAppSlugIndex };
