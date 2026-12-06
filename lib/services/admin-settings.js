/**
 * lib/services/admin-settings.js — G7a, G7b, G7c, G6f and G12 (S3-16).
 *
 * G12 is a WORKING existing feature (`updateAdmin()`, `admin/index.html:2226`, wired at `:778`): it
 * changes the admin username and password. A bare `501` would silently remove it, so it is implemented
 * with step-up authentication (current password + a fresh TOTP code) and it revokes every other admin
 * session afterwards. Changing the admin EMAIL is not supported by the panel today and stays
 * unsupported → `501 field-not-supported` for that single field, with the reason stated.
 */
import { e } from '../errors.js';
import { checkAssetUrl } from '../policy.js';
import { passwordPolicyFailure, verifierRecord, verifierFromRecord, verifyPassword } from '../password.js';
import { projectSettingsAdmin, projectSettingsPublic } from '../shapes.js';
import { AUDIT_ACTIONS, writeAudit } from '../audit.js';
import { requireStepUp } from './admin-totp.js';
import { verifyAdminPassword } from './admin-auth.js';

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

/** G7a `GET /v1/admin/settings` (`loadSettingsDisplay()`, `:2294-2295`). */
export async function getSettings(ctx) {
  const settings = await ctx.dbAdmin.get('/settings');
  return { status: 200, body: projectSettingsAdmin(settings) };
}

/**
 * G7b `PATCH /v1/admin/settings` (`saveSettings()`, `:2275`/`:2277`/`:2282`).
 * `websiteName` ≤ 60; `logoUrl` must pass the image-host policy; an EMPTY logoUrl removes the field,
 * matching `:2282`.
 */
export async function patchSettings(ctx, { body, options }) {
  const admin = options.admin;
  const updates = {};
  const changed = [];
  if (body.websiteName !== undefined) {
    const name = String(body.websiteName ?? '').trim();
    if (!name || name.length > 60) throw e.validation([{ field: 'websiteName', rule: 'length:1..60' }]);
    updates['/settings/websiteName'] = name;
    changed.push('websiteName');
  }
  if (body.logoUrl !== undefined) {
    const value = body.logoUrl === null ? '' : String(body.logoUrl ?? '').trim();
    if (value === '') {
      updates['/settings/logoUrl'] = null; // empty removes the field (parity with `:2282`)
      changed.push('logoUrl:removed');
    } else {
      const check = checkAssetUrl(value);
      if (!check.ok) {
        const err = e.validation([{ field: 'logoUrl', rule: 'image-url-not-allowed' }]);
        err.code = 'image-url-not-allowed';
        err.details = { ...(err.details || {}), reason: check.reason };
        throw err;
      }
      updates['/settings/logoUrl'] = value;
      changed.push('logoUrl');
    }
  }
  if (!changed.length) throw e.validation([{ field: 'body', rule: 'no-writable-field-present' }]);
  updates['/settings/updatedAt'] = ctx.now;
  await ctx.dbAdmin.update(updates);
  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_SETTINGS_UPDATED, { target: { path: '/settings' }, meta: { changed } });
  return { status: 200, body: { changed, settings: projectSettingsAdmin(await ctx.dbAdmin.get('/settings')) } };
}

/** G7c `POST /v1/admin/settings/cleanup-legacy-apk-link` (`cleanupLegacyApkLink()`, `:1222-1226`). */
export async function cleanupLegacyApkLink(ctx, { options }) {
  const admin = options.admin;
  const current = await ctx.dbAdmin.get('/settings/apkDownloadLink');
  const existed = typeof current === 'string' && current.length > 0;
  if (existed) await ctx.dbAdmin.remove('/settings/apkDownloadLink');
  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_SETTINGS_UPDATED, {
    target: { path: '/settings/apkDownloadLink' },
    meta: { kind: 'cleanup-legacy-apk-link', existed, removed: existed }
  });
  return { status: 200, body: { removed: existed, existed } };
}

/** G6f `PUT /v1/admin/settings/ads-max-per-slot` (`saveMaxPerSlot()`, `:2219`) — integer 1-3. */
export async function setAdsMaxPerSlot(ctx, { body, options }) {
  const admin = options.admin;
  const value = Number(body.value);
  if (!Number.isInteger(value) || value < 1 || value > 3) throw e.validation([{ field: 'value', rule: 'integer:1..3' }]);
  await ctx.dbAdmin.update({ '/settings/adsMaxPerSlot': value, '/settings/updatedAt': ctx.now });
  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_SETTINGS_UPDATED, { target: { path: '/settings/adsMaxPerSlot' }, meta: { to: value } });
  return { status: 200, body: { adsMaxPerSlot: value } };
}

/**
 * G12 `PATCH /v1/admin/credentials` — step-up protected.
 *
 * Password storage: the new scrypt verifier is written to the backend-owned
 * `credentials/admin/<adminKey>`, which F1 checks FIRST. Migration fix #3:
 * the same write stamps `envVerifierRevokedAt` on that record, which makes
 * the OLD env-held `ADMIN_PASSWORD_VERIFIER` stop authenticating immediately
 * (verifyAdminPassword refuses the env path while the marker is present).
 * Rotating `ADMIN_PASSWORD_VERIFIER` in Vercel is still recommended as
 * defence in depth, but it is no longer the only thing standing between a
 * changed password and the old one — the marker enforces the rotation
 * server-side. To re-enable break-glass afterwards the owner rotates the
 * env var AND deletes the marker node in the Firebase Console.
 */
export async function updateCredentials(ctx, { body, options }) {
  const admin = options.admin;

  // `email` is DECLARED in the closed schema so that submitting it produces the contract's
  // `501 field-not-supported` (a field of an otherwise supported operation), not a generic 422.
  if (body.email !== undefined && body.email !== null) {
    throw e.fieldNotSupported({
      field: 'email',
      reason: 'The admin panel has no email-change feature and changing it would desynchronize the admin identity from ADMIN_EMAIL.',
      supportedFields: ['username', 'currentPassword', 'newPassword', 'code']
    });
  }

  const wantsUsername = body.username !== undefined && body.username !== null;
  const wantsPassword = body.newPassword !== undefined && body.newPassword !== null;
  if (!wantsUsername && !wantsPassword) throw e.validation([{ field: 'body', rule: 'nothing-to-change' }]);

  let usernameChanged = false;
  let passwordChanged = false;

  if (wantsUsername) {
    const username = String(body.username).trim();
    if (username.length < 3 || username.length > 60) throw e.validation([{ field: 'username', rule: 'length:3..60' }]);
    if (!/^[A-Za-z0-9._-]+$/.test(username)) throw e.validation([{ field: 'username', rule: 'pattern:alnum-dot-dash-underscore' }]);
    // `admins/<adminKey>.username` is what the panel writes today (`:2244`).
    await ctx.dbAdmin.update({ [`/admins/${admin.adminKey}/username`]: username, [`/admins/${admin.adminKey}/updatedAt`]: ctx.now });
    const credential = await ctx.dbAdmin.get(`/credentials/admin/${admin.adminKey}`);
    if (credential && typeof credential === 'object') {
      await ctx.dbAdmin.update({ [`/credentials/admin/${admin.adminKey}/username`]: username, [`/credentials/admin/${admin.adminKey}/updatedAt`]: ctx.now });
    }
    usernameChanged = true;
  }

  if (wantsPassword) {
    const failure = passwordPolicyFailure(String(body.newPassword));
    if (failure) throw e.validation([{ field: 'newPassword', rule: failure }]);
    if (!body.currentPassword) throw e.validation([{ field: 'currentPassword', rule: 'required-with-newPassword' }]);
    // Step-up: the current password AND a fresh TOTP code, verified here (the router already called
    // requireStepUp for `stepUp:true` operations; this is the password half plus an explicit re-check
    // so the two factors can never be satisfied by one another).
    const current = await verifyAdminPassword(ctx, admin.adminKey, String(body.currentPassword));
    if (!current.ok) throw e.reauthRequired({ reason: 'current-password-invalid' });
    await requireStepUp(ctx, admin, { code: body.code, recordLabel: 'admin-credentials' });

    const record = verifierRecord(String(body.newPassword));
    const existing = await ctx.dbAdmin.get(`/credentials/admin/${admin.adminKey}`);
    await ctx.dbAdmin.set(`/credentials/admin/${admin.adminKey}`, {
      ...(existing && typeof existing === 'object' ? existing : {}),
      ...record,
      username: admin.username || (existing && existing.username) || null,
      email: admin.email || (existing && existing.email) || null,
      status: 'active',
      // Migration fix #3: revoke the env break-glass verifier at once.
      envVerifierRevokedAt: ctx.now
    });
    // The legacy plaintext field stops being consulted the moment a verifier exists, but it is NOT
    // deleted here: clearing it is a separate destructive step (D-3/D-7) needing its own approval.
    passwordChanged = true;
  }

  // Success revokes every OTHER admin session; the caller keeps working with a fresh one issued below.
  const sessions = (await ctx.dbAdmin.get('/adminSessions')) || null;
  const updates = {};
  let sessionsRevoked = 0;
  for (const [sid, record] of Object.entries(sessions && typeof sessions === 'object' ? sessions : {})) {
    if (!record || typeof record !== 'object') continue;
    if (String(record.adminKey) !== String(admin.adminKey)) continue;
    if (sid === admin.sid) continue;
    updates[`/adminSessions/${sid}`] = null;
    sessionsRevoked += 1;
  }
  if (Object.keys(updates).length) await ctx.dbAdmin.update(updates);

  await audit(ctx, admin, AUDIT_ACTIONS.ADMIN_CREDENTIAL_CHANGED, {
    target: { path: `/credentials/admin/${admin.adminKey}` },
    meta: { usernameChanged, passwordChanged, sessionsRevoked, envVerifierRevoked: passwordChanged, envUpdateRequired: false }
  });

  return {
    status: 200,
    body: {
      usernameChanged,
      passwordChanged,
      sessionsRevoked,
      // Migration fix #3: the old env verifier is revoked server-side the
      // moment the password changes (marker `envVerifierRevokedAt`). Rotating
      // ADMIN_PASSWORD_VERIFIER in Vercel is still recommended, but the old
      // password already stops working without it.
      envVerifierRevoked: passwordChanged,
      envUpdateRequired: false,
      envVariableName: passwordChanged ? 'ADMIN_PASSWORD_VERIFIER' : null
    }
  };
}

export { verifierFromRecord, verifyPassword, projectSettingsPublic };
