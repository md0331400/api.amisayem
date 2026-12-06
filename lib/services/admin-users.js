/**
 * lib/services/admin-users.js — G3a-G3f (S3-16).
 *
 * Masking (RTDB-DATA-MAPPING.md §4.3/§4.6 + decision D-13): a list read (G3a) returns MASKED
 * email/phone/name; the detail read (G3b) returns them unmasked and is audit-logged, because that is
 * the only place an admin legitimately needs the raw value. `password` is never returned anywhere —
 * not masked, not null, simply absent (18 legacy records still hold one [PROD-RO]).
 */
import crypto from 'node:crypto';
import { e } from '../errors.js';
import { pushKey } from '../ids.js';
import { projectUserAdmin } from '../shapes.js';
import { normalizePhone, phoneIndexKey } from './phone.js';
import { verifierRecord } from '../password.js';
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

function withinRange(timestamp, from, to) {
  const value = Number(timestamp) || 0;
  if (from && value < from) return false;
  if (to && value > to) return false;
  return true;
}

function parseTimestamp(value) {
  if (value === undefined || value === null || value === '') return null;
  const asNumber = Number(value);
  if (Number.isFinite(asNumber) && asNumber > 0) return asNumber;
  const parsed = Date.parse(String(value));
  return Number.isNaN(parsed) ? null : parsed;
}

/** G3a `GET /v1/admin/users` — server-side filtering replaces `filteredUsers()`/`userMatchesSource()`. */
export async function listUsers(ctx, { query, options }) {
  const node = await ctx.dbAdmin.get('/users');
  const from = parseTimestamp(query.from);
  const to = parseTimestamp(query.to);
  const q = query.q ? String(query.q).trim().toLowerCase() : null;
  const limit = Math.min(200, Math.max(1, Number(query.limit) || 50));

  let list = Object.entries(node && typeof node === 'object' ? node : {})
    .filter(([, record]) => record && typeof record === 'object')
    .map(([key, record]) => ({ key, record }))
    .filter(({ record }) => {
      if (query.blocked === true && record.blocked !== true) return false;
      if (query.blocked === false && record.blocked === true) return false;
      if (query.source && String(record.signupSource || '').toLowerCase() !== String(query.source).toLowerCase()) {
        const acq = record.acquisition && typeof record.acquisition === 'object' ? record.acquisition : {};
        const sources = [acq.signup && acq.signup.source, acq.firstTouch && acq.firstTouch.source, acq.userSelectedSource && acq.userSelectedSource.source];
        if (!sources.some((s) => String(s || '').toLowerCase() === String(query.source).toLowerCase())) return false;
      }
      if (query.campaign && String(record.signupCampaign || '').toLowerCase() !== String(query.campaign).toLowerCase()) return false;
      if (!withinRange(record.createdAt, from, to)) return false;
      if (q) {
        const haystack = [record.name, record.email, record.number].map((v) => String(v || '').toLowerCase()).join(' ');
        if (!haystack.includes(q)) return false;
      }
      return true;
    })
    .sort((a, b) => (Number(b.record.createdAt) || 0) - (Number(a.record.createdAt) || 0));

  if (query.cursor) {
    const index = list.findIndex((item) => item.key === query.cursor);
    if (index !== -1) list = list.slice(index + 1);
  }
  const page = list.slice(0, limit);
  return {
    status: 200,
    body: {
      // MASKED: the list view never carries a raw email or phone number.
      items: page.map(({ key, record }) => projectUserAdmin(key, record, { mask: true })),
      meta: { count: page.length, total: list.length, limit, nextCursor: list.length > limit && page.length ? page[page.length - 1].key : null, masked: true }
    }
  };
}

/**
 * G3b `GET /v1/admin/users/{key}` — the detail view: unmasked, `password` absent, and every call is
 * audit-logged (it is the one read that exposes personal data).
 */
export async function getUser(ctx, { params, options }) {
  const admin = options.admin;
  const key = requirePushKey(params.key, 'key');
  const record = await ctx.dbAdmin.get(`/users/${key}`);
  if (!record || typeof record !== 'object') throw e.notFound('user-not-found', { userKey: key });
  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_UNMASKED_READ, { target: { path: `/users/${key}` }, meta: { reason: 'user-detail-read' } });
  return { status: 200, body: projectUserAdmin(key, record, { mask: false }) };
}

/**
 * G3c `PATCH /v1/admin/users/{key}` — body `{blocked}` ONLY. The backend derives `status` and
 * `updatedAt` so the write stays byte-compatible with `toggleUserBlocked()` (`admin/index.html:1620`).
 * Every other field is rejected, so an admin session cannot silently rewrite identity data here.
 */
export async function setBlocked(ctx, { params, body, options }) {
  const admin = options.admin;
  const key = requirePushKey(params.key, 'key');
  if (typeof body.blocked !== 'boolean') throw e.validation([{ field: 'blocked', rule: 'type:boolean' }]);
  const record = await ctx.dbAdmin.get(`/users/${key}`);
  if (!record || typeof record !== 'object') throw e.notFound('user-not-found', { userKey: key });
  await ctx.dbAdmin.update({
    [`/users/${key}/blocked`]: body.blocked,
    [`/users/${key}/status`]: body.blocked ? 'blocked' : 'active',
    [`/users/${key}/updatedAt`]: ctx.now
  });
  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_USER_UPDATED, {
    target: { path: `/users/${key}` },
    meta: { kind: 'blocked', to: body.blocked }
  });
  return { status: 200, body: { key, blocked: body.blocked, status: body.blocked ? 'blocked' : 'active' } };
}

/**
 * G3d `DELETE /v1/admin/users/{key}` — removes the profile, `userUids/<uid>` and `credentials/<uid>`
 * in one request. The Firebase Auth user is deleted ONLY when `?deleteAuthUser=true` is passed
 * explicitly (destructive + irreversible, decision D-15).
 */
export async function deleteUser(ctx, { params, query, options }) {
  const admin = options.admin;
  const key = requirePushKey(params.key, 'key');
  const record = await ctx.dbAdmin.get(`/users/${key}`);
  if (!record || typeof record !== 'object') throw e.notFound('user-not-found', { userKey: key });
  const uid = typeof record.uid === 'string' && record.uid ? record.uid : null;
  const deleteAuthUser = query.deleteAuthUser === true || query.deleteAuthUser === 'true';

  const updates = { [`/users/${key}`]: null };
  if (uid) {
    updates[`/userUids/${uid}`] = null;
    updates[`/credentials/${uid}`] = null;
  }
  const phone = normalizePhone(record.number);
  if (phone.valid) updates[`/userPhones/${phoneIndexKey(phone.normalized, ctx.config)}`] = null;
  await ctx.dbAdmin.update(updates);

  let authDeleted = false;
  if (deleteAuthUser && uid) {
    try {
      await ctx.auth.deleteUser(uid);
      authDeleted = true;
    } catch {
      // The RTDB records are already gone; report honestly instead of claiming a full deletion.
      authDeleted = false;
    }
  }
  await audit(ctx, admin, AUDIT_ACTIONS.DATA_DELETED, {
    target: { path: `/users/${key}` },
    meta: { kind: 'user', uid: uid ? 'present' : null, deleteAuthUser, authDeleted }
  });
  return { status: 200, body: { deleted: true, key, authDeleted, deleteAuthUserRequested: deleteAuthUser } };
}

/**
 * G3e `POST /v1/admin/users/{key}/password-reset` → 202 with no enumeration detail.
 * Migration fix #6: when `FIREBASE_WEB_API_KEY` is configured the reset email
 * is actually SENT server-side (Identity Toolkit `sendOobCode`); otherwise
 * the link is generated server-side (proving the account is resettable) and
 * the admin panel's client SDK sends the email, as before. The link itself
 * is never returned.
 */
export async function passwordReset(ctx, { params, options }) {
  const admin = options.admin;
  const key = requirePushKey(params.key, 'key');
  const record = await ctx.dbAdmin.get(`/users/${key}`);
  if (!record || typeof record !== 'object') throw e.notFound('user-not-found', { userKey: key });
  const email = typeof record.email === 'string' ? record.email.trim() : '';
  let linkGenerated = false;
  let emailSent = false;
  // CODE-06: same vocabulary as B8 (`firebase-client` when the client SDK sends the email,
  // `firebase-server` when the server sends it) — the bare `firebase` value matched neither.
  let deliveredBy = 'firebase-client';
  if (email) {
    if (ctx.config.firebase.webApiKey && typeof ctx.auth.sendPasswordResetEmail === 'function') {
      try {
        await ctx.auth.sendPasswordResetEmail(email);
        emailSent = true;
        deliveredBy = 'firebase-server';
      } catch {
        emailSent = false;
      }
    }
    if (!emailSent) {
      try {
        await ctx.auth.generatePasswordResetLink(email);
        linkGenerated = true;
      } catch {
        linkGenerated = false;
      }
    }
  }
  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_USER_PASSWORD_RESET, {
    target: { path: `/users/${key}` },
    meta: { emailPresent: Boolean(email), linkGenerated, emailSent, deliveredBy }
  });
  return { status: 202, body: { accepted: true, emailDeliveredBy: deliveredBy, linkGenerated, emailSent } };
}

/**
 * G3f `POST /v1/admin/users` — optional (T6, decision D-15). Creates the RTDB profile AND the Auth
 * user with a RANDOM password that is never stored and never returned; the admin tells the user to
 * use "forgot password". No plaintext password is ever accepted or stored.
 */
export async function createUser(ctx, { body, options }) {
  const admin = options.admin;
  const name = String(body.name || '').trim();
  if (!name || name.length > 100) throw e.validation([{ field: 'name', rule: 'length:1..100' }]);
  const email = body.email ? String(body.email).trim().toLowerCase() : '';
  const number = body.number ? String(body.number).trim() : '';
  if (number.length > 30) throw e.validation([{ field: 'number', rule: 'maxLength:30' }]);

  const identity = `admin:${admin.adminKey}`;
  const claim = options.idempotencyKey
    ? await ctx.store.claim({ key: options.idempotencyKey, endpoint: 'G3f', identity, bodyHash: `${name}|${email}|${number}` })
    : null;
  if (claim && claim.replay) {
    if (!claim.record || !claim.record.body) throw e.conflict('idempotency-conflict', { reason: 'stored-response-incomplete' });
    return { status: claim.record.status || 201, body: claim.record.body, headers: { 'Idempotency-Replayed': 'true' } };
  }

  const randomPassword = crypto.randomBytes(24).toString('base64url'); // never stored, never returned
  let uid = null;
  if (email) {
    const created = await ctx.auth.createUser({ email, password: randomPassword, displayName: name });
    uid = String(created.uid);
  } else {
    uid = `local-${pushKey(ctx.now).replace(/[^A-Za-z0-9]/g, '')}`;
  }

  const key = pushKey(ctx.now);
  const record = {
    name,
    email,
    number,
    uid,
    authProvider: email ? 'password' : 'admin-created',
    gender: '',
    status: body.blocked === true ? 'blocked' : 'active',
    blocked: body.blocked === true,
    createdAt: ctx.now,
    updatedAt: ctx.now
  };
  await ctx.dbAdmin.set(`/users/${key}`, record);
  await ctx.dbAdmin.update({ [`/userUids/${uid}`]: key });
  await ctx.dbAdmin.set(`/credentials/${uid}`, { ...verifierRecord(randomPassword), email, username: null, status: 'active' });
  if (number) {
    const phone = normalizePhone(number);
    if (phone.valid) {
      await ctx.dbAdmin.set(`/userPhones/${phoneIndexKey(phone.normalized, ctx.config)}`, { key, uid, normalized: phone.normalized, createdAt: ctx.now });
    }
  }

  const responseBody = { key, uid, resetPath: '/v1/auth/password-reset' };
  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_USER_CREATED, { target: { path: `/users/${key}` }, meta: { uidPresent: Boolean(email), randomPassword: true } });
  if (claim) await ctx.store.commit({ key: options.idempotencyKey, endpoint: 'G3f', identity, bodyHash: `${name}|${email}|${number}`, status: 201, body: responseBody });
  return { status: 201, body: responseBody };
}
