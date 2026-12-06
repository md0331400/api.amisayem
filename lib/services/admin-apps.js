/**
 * lib/services/admin-apps.js — G2a-G2f (S3-16).
 *
 * The admin surface reads the RAW record (an admin must be able to edit what is stored) but never
 * `firebaseConfig`, which the allowlist strips. Writes re-enforce every rule the panel enforces
 * client-side, because a client-side check is not a check: URL host policy, package-name pattern,
 * version-code range, string lengths.
 *
 * G2d merges INSIDE a transaction so `downloads`, `reviews` and `createdAt` are preserved exactly as
 * `saveEditApp()` does today (`admin/index.html:1462-1466`).
 */
import { e } from '../errors.js';
import { pushKey, sha256 } from '../ids.js';
import { appsToArray, buildAppSlugIndex, appType } from '../catalog.js';
import { projectAppAdmin, validateAppRecord, APP_IMMUTABLE_FIELDS } from '../shapes.js';
import { AUDIT_ACTIONS, writeAudit } from '../audit.js';
import { requirePushKey } from '../validate.js';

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

/** G2a `GET /v1/admin/apps` — includes unpublished records and admin-only fields. */
export async function listApps(ctx, { query, options }) {
  const node = await ctx.dbAdmin.get('/apps');
  const apps = appsToArray(node);
  const slugIndex = buildAppSlugIndex(apps);
  const q = query.q ? String(query.q).trim().toLowerCase() : null;
  const limit = Math.min(200, Math.max(1, Number(query.limit) || 50));
  let list = apps.filter((app) => {
    if (query.published === true && app.published === false) return false;
    if (query.published === false && app.published !== false) return false;
    if (query.type && appType(app) !== query.type) return false;
    if (q && ![app.name, app.developerName, app.description, app.packageName].some((v) => String(v || '').toLowerCase().includes(q))) return false;
    return true;
  });
  if (query.cursor) {
    const index = list.findIndex((app) => app.key === query.cursor);
    if (index !== -1) list = list.slice(index + 1);
  }
  list = list.sort((a, b) => (Number(b.updatedAt) || Number(b.createdAt) || 0) - (Number(a.updatedAt) || Number(a.createdAt) || 0));
  const page = list.slice(0, limit);
  return {
    status: 200,
    body: {
      items: page.map((app) => ({ ...projectAppAdmin(app.key, app), slug: slugIndex.byKey.get(app.key) || null })),
      meta: { count: page.length, total: list.length, limit, nextCursor: list.length > limit && page.length ? page[page.length - 1].key : null }
    }
  };
}

/**
 * G2b `POST /v1/admin/apps` — the exact field set `addApp()` writes (`admin/index.html:1314-1324`),
 * plus `downloads: 0` and the timestamps. Idempotency is required.
 */
export async function createApp(ctx, { body, options }) {
  const admin = options.admin;
  const validated = validateAppRecord(body, { partial: false });
  for (const field of APP_IMMUTABLE_FIELDS) {
    if (field in body) throw e.validation([{ field, rule: 'not-writable-on-create' }]);
  }
  const identity = `admin:${admin.adminKey}`;
  const bodyHash = sha256(JSON.stringify(validated));
  const claim = options.idempotencyKey ? await ctx.store.claim({ key: options.idempotencyKey, endpoint: 'G2b', identity, bodyHash }) : null;
  if (claim && claim.replay) {
    if (!claim.record || !claim.record.body) throw e.conflict('idempotency-conflict', { reason: 'stored-response-incomplete' });
    return { status: claim.record.status || 201, body: claim.record.body, headers: { 'Idempotency-Replayed': 'true' } };
  }

  const key = pushKey(ctx.now);
  const record = {
    ...validated,
    key,
    downloads: 0,
    published: validated.published === undefined ? false : validated.published,
    featured: validated.featured === true,
    createdAt: ctx.now,
    updatedAt: ctx.now
  };
  await ctx.dbAdmin.set(`/apps/${key}`, record);
  const responseBody = { key, app: projectAppAdmin(key, record) };
  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_APP_CREATED, { target: { path: `/apps/${key}` }, meta: { name: record.name } });
  if (claim) await ctx.store.commit({ key: options.idempotencyKey, endpoint: 'G2b', identity, bodyHash, status: 201, body: responseBody });
  return { status: 201, body: responseBody };
}

/** G2c `GET /v1/admin/apps/{key}` */
export async function getApp(ctx, { params, options }) {
  const key = requirePushKey(params.key, 'key');
  const app = await ctx.dbAdmin.get(`/apps/${key}`);
  if (!app || typeof app !== 'object') throw e.notFound('app-not-found', { appKey: key });
  const slugIndex = buildAppSlugIndex([{ key, ...app }]);
  return { status: 200, body: { ...projectAppAdmin(key, app), slug: slugIndex.byKey.get(key) || null } };
}

/**
 * G2d `PATCH /v1/admin/apps/{key}` — merge semantics inside a transaction, preserving `downloads`,
 * `reviews` and `createdAt`. Immutable fields submitted in the body are rejected, not ignored.
 */
export async function patchApp(ctx, { params, body, options }) {
  const admin = options.admin;
  const key = requirePushKey(params.key, 'key');
  for (const field of APP_IMMUTABLE_FIELDS) {
    if (field in body) throw e.validation([{ field, rule: 'immutable' }]);
  }
  if (Object.keys(body).filter((f) => f !== 'idempotencyKey').length === 0) {
    throw e.validation([{ field: 'body', rule: 'no-writable-field-present' }]);
  }
  const validated = validateAppRecord(body, { partial: true });

  const result = await ctx.dbAdmin.transaction(`/apps/${key}`, (current) => {
    if (!current || typeof current !== 'object') return undefined; // abort → 404
    const merged = { ...current };
    for (const [field, value] of Object.entries(validated)) merged[field] = value;
    merged.updatedAt = ctx.now;
    // Belt and braces: the transaction result must never carry a client-supplied counter.
    merged.downloads = Number(current.downloads) || 0;
    merged.reviews = current.reviews || undefined;
    merged.createdAt = Number(current.createdAt) || merged.createdAt;
    return merged;
  });
  if (!result.committed) throw e.notFound('app-not-found', { appKey: key });

  const updated = await ctx.dbAdmin.get(`/apps/${key}`);
  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_APP_UPDATED, { target: { path: `/apps/${key}` }, meta: { fields: Object.keys(validated) } });
  return { status: 200, body: { key, app: projectAppAdmin(key, updated), changedFields: Object.keys(validated) } };
}

/**
 * G2e `DELETE /v1/admin/apps/{key}` — deletes the whole record INCLUDING nested reviews, exactly as
 * `deleteApp()` does today (`admin/index.html:1367-1371`). This is why the proposed ruleset f4's
 * delete guard must not be deployed before cutover (PRODUCTION-CHECKLIST.md).
 */
export async function deleteApp(ctx, { params, options }) {
  const admin = options.admin;
  const key = requirePushKey(params.key, 'key');
  const app = await ctx.dbAdmin.get(`/apps/${key}`);
  if (!app || typeof app !== 'object') throw e.notFound('app-not-found', { appKey: key });
  const reviewCount = app.reviews && typeof app.reviews === 'object' ? Object.keys(app.reviews).length : 0;
  await ctx.dbAdmin.remove(`/apps/${key}`);
  await audit(ctx, admin, AUDIT_ACTIONS.DATA_DELETED, {
    target: { path: `/apps/${key}` },
    meta: { kind: 'app', name: app.name, reviewCount, downloads: Number(app.downloads) || 0 }
  });
  return { status: 200, body: { deleted: true, key, reviewCount } };
}

/**
 * G2f `POST /v1/admin/apps/{key}/{publish|unpublish|feature|unfeature}` — the four toggles as
 * explicit verbs (safer than a free-form PATCH for the Android app). One leaf write each.
 */
export async function setFlag(ctx, { params, options }) {
  const admin = options.admin;
  const key = requirePushKey(params.key, 'key');
  const flag = ctx.op.flag;
  const value = ctx.op.value === true;
  if (flag !== 'published' && flag !== 'featured') throw e.internal();
  const app = await ctx.dbAdmin.get(`/apps/${key}`);
  if (!app || typeof app !== 'object') throw e.notFound('app-not-found', { appKey: key });
  const before = flag === 'published' ? app.published !== false : app.featured === true;
  await ctx.dbAdmin.update({ [`/apps/${key}/${flag}`]: value, [`/apps/${key}/updatedAt`]: ctx.now });
  // One declared action name (`admin.app.flag`) with the verb in `meta`, so G9a's `?action=` filter
  // can select every flag change instead of needing four dynamic action names.
  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_APP_FLAG, {
    target: { path: `/apps/${key}/${flag}` },
    meta: { flag, verb: value ? 'set' : 'cleared', from: before, to: value }
  });
  return { status: 200, body: { key, [flag]: value, changed: before !== value } };
}
