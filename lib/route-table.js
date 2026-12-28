/**
 * lib/route-table.js — the machine-readable operation table.
 *
 * ONE row per HTTP operation of docs/api/ENDPOINT-INVENTORY.md §2 (76 operations, 75 requirement ids)
 * plus the two non-HTTP items (F8 = a local script, G13 = client-side only). This table is the single
 * source of truth for:
 *   • the router's middleware pipeline (access, rate-limit class, cache directive, idempotency,
 *     capability, body limit, closed request schemas),
 *   • `tools/gen-routes.mjs`, which writes one Vercel catch-all function under `api/[...path].js`,
 *   • `tests/route/coverage.test.mjs`, which proves the table matches the inventory exactly and that
 *     no endpoint exists that the contract does not define.
 *
 * `file` is retained as legacy inventory grouping metadata only; it does not create a deployed
 * function. `api/[...path].js` handles every operation, while `vercel.json` rewrites public `/v1/**` paths.
 */
import { AD_PLACEMENTS } from './policy.js';
import { IDEMPOTENCY_KEY_RE, PACKAGE_RE } from './ids.js';
import { APP_WRITE_FIELDS } from './shapes.js';

const S = (extra = {}) => ({ type: 'string', ...extra });
const I = (extra = {}) => ({ type: 'integer', ...extra });
const B = (extra = {}) => ({ type: 'boolean', ...extra });
const OPT_IDEM = { idempotencyKey: S({ pattern: IDEMPOTENCY_KEY_RE, maxLength: 64 }) };
const LIST_QUERY = { limit: I({ min: 1, max: 200 }), cursor: S({ maxLength: 512 }) };
const GENDER = ['male', 'female', 'other', ''];
const RANGES = ['today', 'yesterday', '7d', '30d', 'month', 'custom'];

/** Closed body schema for an app write (G2b/G2d): exactly the fields the panel writes today. */
const APP_BODY = Object.fromEntries([
  ...APP_WRITE_FIELDS.map((f) => [f, { type: 'any' }]),
  ['idempotencyKey', S({ pattern: IDEMPOTENCY_KEY_RE, maxLength: 64 })]
]);

export const NON_HTTP_ITEMS = Object.freeze([
  {
    id: 'F8',
    kind: 'script',
    path: 'tools/admin-totp-reset.mjs',
    note: 'Break-glass TOTP reset. Deliberately NOT an HTTP endpoint: exposed over HTTP it would be a complete 2FA bypass.'
  },
  {
    id: 'G13',
    kind: 'client-side',
    path: null,
    note: 'Campaign-link builder is pure client-side string building in the web panel and the Android app. No endpoint, therefore no database access.'
  }
]);

/** @type {Array<object>} one row per HTTP operation */
export const OPERATIONS = Object.freeze([
  // ---------------- Group A — public catalogue and content ----------------
  {
    id: 'A1', method: 'GET', path: '/v1/apps', file: 'v1/apps.js', handler: 'catalogue.listApps',
    access: 'public', rate: 'public-read', cache: 'public-read',
    query: {
      type: S({ enum: ['app', 'game'] }), category: S({ maxLength: 40 }), q: S({ maxLength: 80 }),
      published: S({ enum: ['true', 'false', 'any'] }), featured: S({ enum: ['true', 'false'] }),
      sort: S({ enum: ['newest', 'oldest', 'downloads', 'name', 'rating'] }),
      limit: I({ min: 1, max: 200 }), cursor: S({ maxLength: 512 })
    }
  },
  {
    id: 'A2', method: 'GET', path: '/v1/apps/{appKey}', file: 'v1/apps/[appKey].js', handler: 'catalogue.getApp',
    access: 'public', rate: 'public-read', cache: 'public-read',
    params: { appKey: 'pushKey' }, query: { include: S({ enum: ['reviews'] }) }
  },
  {
    id: 'A3', method: 'GET', path: '/v1/apps/by-slug/{slug}', file: 'v1/apps/by-slug/[slug].js', handler: 'catalogue.getAppBySlug',
    access: 'public', rate: 'public-read', cache: 'public-read', params: { slug: 'slug' }
  },
  {
    id: 'A4', method: 'GET', path: '/v1/app-update', file: 'v1/app-update.js', handler: 'catalogue.appUpdate',
    access: 'public', rate: 'public-read', cache: 'no-store',
    query: { packageName: S({ required: true, maxLength: 128, pattern: PACKAGE_RE }), versionCode: S({ maxLength: 12 }) }
  },
  { id: 'A5', method: 'GET', path: '/v1/settings', file: 'v1/settings.js', handler: 'catalogue.getSettings', access: 'public', rate: 'public-read', cache: 'public-read' },
  {
    id: 'A6', method: 'GET', path: '/v1/ads', file: 'v1/ads.js', handler: 'catalogue.listAds',
    access: 'public', rate: 'public-read', cache: 'public-ads', query: { slot: S({ enum: AD_PLACEMENTS }) }
  },
  {
    id: 'A7', method: 'GET', path: '/v1/apps/{appKey}/reviews', file: 'v1/apps/[appKey]/reviews.js', handler: 'social.listReviews',
    access: 'public', rate: 'public-read', cache: 'public-read', params: { appKey: 'pushKey' },
    query: { limit: I({ min: 1, max: 100 }), cursor: S({ maxLength: 512 }) }
  },
  { id: 'A8', method: 'GET', path: '/v1/stats/public', file: 'v1/stats/public.js', handler: 'catalogue.publicStats', access: 'public', rate: 'public-read', cache: 'public-read' },
  {
    id: 'A9', method: 'GET', path: '/v1/apps/index', file: 'v1/apps/index.js', handler: 'catalogue.appsIndex',
    access: 'service-or-public', rate: 'public-read', rateWhenService: 'service', cache: 'public-read',
    query: { fields: S({ maxLength: 200 }) }
  },

  // ---------------- Group B — storefront authentication and account ----------------
  {
    id: 'B1', method: 'POST', path: '/v1/auth/signup', file: 'v1/auth/signup.js', handler: 'storefront.signup',
    access: 'public', rate: 'auth-attempt', rateSecondary: 'user-write', cache: 'no-store', idempotency: 'required',
    body: {
      displayName: S({ minLength: 1, maxLength: 100 }), name: S({ minLength: 1, maxLength: 100 }),
      email: S({ required: true, maxLength: 254 }),
      // Server-side creation (migration fix #6): `password` creates the Auth
      // user via the Admin SDK. Optional in the schema so the legacy bearer
      // path (client-created account + ID token, no password) still validates;
      // the service refuses a request with neither a password nor a token.
      password: S({ minLength: 6, maxLength: 128 }),
      phone: S({ maxLength: 30 }), number: S({ maxLength: 30 }),
      gender: S({ enum: GENDER }), sourceAnswer: S({ maxLength: 40 }), signupSource: S({ maxLength: 40 }),
      signupCampaign: S({ maxLength: 60 }), acquisition: { type: 'object', maxBytes: 4096 }, ...OPT_IDEM
    }
  },
  {
    id: 'B2', method: 'POST', path: '/v1/auth/legacy/login', file: 'v1/auth/legacy/login.js', handler: 'storefront.legacyLogin',
    access: 'public', rate: 'auth-attempt', cache: 'no-store',
    body: { identifier: S({ required: true, maxLength: 254 }), password: S({ required: true, maxLength: 128 }), ...OPT_IDEM }
  },
  { id: 'B3', method: 'POST', path: '/v1/auth/session', file: 'v1/auth/session.js', handler: 'storefront.session', access: 'user', rate: 'user-write', cache: 'no-store', body: {} },
  { id: 'B4', method: 'GET', path: '/v1/me', file: 'v1/me.js', handler: 'storefront.me', access: 'user', rate: 'public-read', cache: 'no-store' },
  {
    id: 'B5', method: 'PATCH', path: '/v1/me', file: 'v1/me.js', handler: 'storefront.patchMe',
    access: 'user', rate: 'user-write', cache: 'no-store', idempotency: 'optional',
    body: { name: S({ minLength: 1, maxLength: 100 }), gender: S({ enum: GENDER }), phone: S({ maxLength: 30 }), number: S({ maxLength: 30 }), ...OPT_IDEM }
  },
  {
    id: 'B6', method: 'POST', path: '/v1/me/password', file: 'v1/me/password.js', handler: 'storefront.changePassword',
    access: 'user', rate: 'auth-attempt', cache: 'no-store', idempotency: 'optional', stepUp: true,
    body: { newPassword: S({ required: true, minLength: 6, maxLength: 128 }), currentPassword: S({ maxLength: 128 }), ...OPT_IDEM }
  },
  { id: 'B7', method: 'POST', path: '/v1/auth/logout', file: 'v1/auth/logout.js', handler: 'storefront.logout', access: 'user', rate: 'user-write', cache: 'no-store', body: { revokeAllDevices: B() } },
  { id: 'B8', method: 'POST', path: '/v1/auth/password-reset', file: 'v1/auth/password-reset.js', handler: 'storefront.passwordReset', access: 'public', rate: 'auth-attempt', cache: 'no-store', body: { email: S({ required: true, maxLength: 254 }) } },
  {
    id: 'B9', method: 'POST', path: '/v1/me/phone', file: 'v1/me/phone.js', handler: 'storefront.setPhone',
    access: 'user', rate: 'user-write', cache: 'no-store', idempotency: 'optional',
    body: { phone: S({ maxLength: 30 }), number: S({ maxLength: 30 }), password: S({ maxLength: 128 }), ...OPT_IDEM }
  },
  { id: 'B10', method: 'DELETE', path: '/v1/me', file: 'v1/me.js', handler: 'storefront.deleteMe', access: 'none', rate: 'user-write', cache: 'no-store' },

  // ---------------- Group C — reviews and reports ----------------
  {
    id: 'C1', method: 'POST', path: '/v1/apps/{appKey}/reviews', file: 'v1/apps/[appKey]/reviews.js', handler: 'social.createReview',
    access: 'user', rate: 'user-write', cache: 'no-store', idempotency: 'required', params: { appKey: 'pushKey' },
    body: { rating: I({ required: true, min: 1, max: 5 }), comment: S({ maxLength: 2000 }), ...OPT_IDEM }
  },
  {
    id: 'C2', method: 'DELETE', path: '/v1/apps/{appKey}/reviews/{reviewId}', file: 'v1/apps/[appKey]/reviews/[reviewId].js',
    handler: 'social.deleteReview', access: 'user', rate: 'user-write', cache: 'no-store', params: { appKey: 'pushKey', reviewId: 'pushKey' }
  },
  {
    id: 'C3', method: 'POST', path: '/v1/reports', file: 'v1/reports.js', handler: 'social.createReport',
    access: 'user', rate: 'user-write', cache: 'no-store', idempotency: 'required',
    body: { subject: S({ required: true, minLength: 1, maxLength: 200 }), message: S({ required: true, minLength: 1, maxLength: 5000 }), appKey: S({ maxLength: 32 }), ...OPT_IDEM }
  },
  { id: 'C4', method: 'GET', path: '/v1/me/reports', file: 'v1/me/reports.js', handler: 'social.myReports', access: 'user', rate: 'public-read', cache: 'no-store', query: { ...LIST_QUERY } },

  // ---------------- Group D — the binding download contract ----------------
  {
    id: 'D1', method: 'POST', path: '/v1/downloads/resolve', file: 'v1/downloads/resolve.js', handler: 'download.resolve',
    access: 'public-optional-user', rate: 'download-resolve', cache: 'download', idempotency: 'required',
    idempotencyNode: 'downloadIdempotency', idempotencyHeaderRequired: true,
    body: { appKey: S({ required: true, maxLength: 32 }), slug: S({ maxLength: 120 }), turnstileToken: S({ maxLength: 2048 }), deviceId: S({ maxLength: 64 }), ...OPT_IDEM }
  },
  {
    id: 'D2', method: 'GET', path: '/v1/apps/{appKey}/download-info', file: 'v1/apps/[appKey]/download-info.js',
    handler: 'download.info', access: 'public', rate: 'public-read', cache: 'public-read', params: { appKey: 'pushKey' }
  },

  // ---------------- Group E — analytics ----------------
  {
    id: 'E1', method: 'POST', path: '/v1/analytics/visit', file: 'v1/analytics/visit.js', handler: 'analytics.visit',
    access: 'public', rate: 'analytics-beacon', cache: 'no-store', bodyLimit: 2048,
    body: {
      source: S({ maxLength: 40 }), sourceType: S({ maxLength: 20 }), medium: S({ maxLength: 40 }),
      campaign: S({ maxLength: 60 }), content: S({ maxLength: 60 }), term: S({ maxLength: 60 }),
      landing: S({ maxLength: 80 }), referrer: S({ maxLength: 200 }), tz: S({ maxLength: 40 }),
      acquisition: { type: 'object', maxBytes: 1024 }
    }
  },
  {
    id: 'E2', method: 'POST', path: '/v1/analytics/ad-impression', file: 'v1/analytics/ad-impression.js', handler: 'analytics.adImpression',
    access: 'public', rate: 'analytics-beacon', cache: 'no-store',
    body: { adKey: S({ required: true, maxLength: 32 }), slot: S({ required: true, enum: AD_PLACEMENTS }) }
  },
  {
    id: 'E3', method: 'POST', path: '/v1/analytics/csp-report', file: 'v1/analytics/csp-report.js', handler: 'analytics.cspReport',
    access: 'public', rate: 'analytics-beacon', cache: 'no-store', bodyLimit: 8192,
    body: { directive: S({ maxLength: 60 }), blockedUriHost: S({ maxLength: 253 }), count: I({ min: 1, max: 1000000 }), 'csp-report': { type: 'object', maxBytes: 4096 } }
  },

  // ---------------- Group F — admin authentication ----------------
  {
    id: 'F1', method: 'POST', path: '/v1/admin/auth/login', file: 'v1/admin/auth/login.js', handler: 'adminAuth.login',
    access: 'public', rate: 'auth-attempt', cache: 'admin',
    body: { identifier: S({ required: true, maxLength: 254 }), password: S({ required: true, maxLength: 128 }) }
  },
  {
    // CLOSED schema: any extra field (tokenMode, mode, client, platform, firebase…) is rejected with
    // 422 unexpected-field BEFORE verification. The client can never negotiate a token type (D-20).
    id: 'F2', method: 'POST', path: '/v1/admin/auth/totp', file: 'v1/admin/auth/totp.js', handler: 'adminAuth.totp',
    access: 'public', rate: 'totp-attempt', rateSecondary: 'auth-attempt', cache: 'admin',
    // The `totp-attempt` class is keyed per CHALLENGE (5 attempts, then the challenge is burned), so
    // the identity comes from the request body rather than from the caller's IP.
    rateIdentityFromBody: (body) => (body && body.challengeToken) || null,
    body: { challengeToken: S({ required: true, maxLength: 4096 }), code: S({ maxLength: 16 }), recoveryCode: S({ maxLength: 32, nullable: true }) }
  },
  { id: 'F3', method: 'GET', path: '/v1/admin/auth/session', file: 'v1/admin/auth/session.js', handler: 'adminAuth.session', access: 'admin', rate: 'admin-read', cache: 'admin' },
  { id: 'F4', method: 'POST', path: '/v1/admin/auth/logout', file: 'v1/admin/auth/logout.js', handler: 'adminAuth.logout', access: 'admin', rate: 'admin-write', cache: 'admin', body: { revokeAllDevices: B() } },
  { id: 'F5', method: 'POST', path: '/v1/admin/auth/totp/enroll', file: 'v1/admin/auth/totp/enroll.js', handler: 'adminAuth.enroll', access: 'admin', rate: 'admin-write', cache: 'admin', stepUp: true, body: { code: S({ required: true, maxLength: 16 }) } },
  { id: 'F6', method: 'POST', path: '/v1/admin/auth/totp/confirm', file: 'v1/admin/auth/totp/confirm.js', handler: 'adminAuth.confirm', access: 'admin', rate: 'totp-attempt', rateSecondary: 'admin-write', cache: 'admin', body: { code: S({ required: true, maxLength: 16 }) } },
  {
    id: 'F7', method: 'POST', path: '/v1/admin/auth/totp/recovery/regenerate', file: 'v1/admin/auth/totp/recovery/regenerate.js',
    handler: 'adminAuth.regenerateRecovery', access: 'admin', rate: 'admin-write', cache: 'admin', stepUp: true,
    body: { code: S({ maxLength: 16 }), recoveryCode: S({ maxLength: 32 }) }
  },

  // ---------------- Group G — admin operations ----------------
  { id: 'G1', method: 'GET', path: '/v1/admin/dashboard', file: 'v1/admin/dashboard.js', handler: 'adminAnalytics.dashboard', access: 'admin', capability: 'analytics:read', rate: 'admin-read', cache: 'admin', query: { range: S({ enum: RANGES }) } },
  {
    id: 'G2a', method: 'GET', path: '/v1/admin/apps', file: 'v1/admin/apps.js', handler: 'adminApps.listApps',
    access: 'admin', capability: 'apps:read', rate: 'admin-read', cache: 'admin',
    query: { q: S({ maxLength: 80 }), published: S({ enum: ['true', 'false', 'any'] }), type: S({ enum: ['app', 'game'] }), ...LIST_QUERY }
  },
  {
    id: 'G2b', method: 'POST', path: '/v1/admin/apps', file: 'v1/admin/apps.js', handler: 'adminApps.createApp',
    access: 'admin', capability: 'apps:write', rate: 'admin-write', cache: 'admin', idempotency: 'required',
    bodyLimit: 65536, body: APP_BODY
  },
  { id: 'G2c', method: 'GET', path: '/v1/admin/apps/{key}', file: 'v1/admin/apps/[key].js', handler: 'adminApps.getApp', access: 'admin', capability: 'apps:read', rate: 'admin-read', cache: 'admin', params: { key: 'pushKey' } },
  {
    id: 'G2d', method: 'PATCH', path: '/v1/admin/apps/{key}', file: 'v1/admin/apps/[key].js', handler: 'adminApps.patchApp',
    access: 'admin', capability: 'apps:write', rate: 'admin-write', cache: 'admin', params: { key: 'pushKey' },
    bodyLimit: 65536, body: APP_BODY
  },
  { id: 'G2e', method: 'DELETE', path: '/v1/admin/apps/{key}', file: 'v1/admin/apps/[key].js', handler: 'adminApps.deleteApp', access: 'admin', capability: 'apps:delete', rate: 'admin-write', cache: 'admin', params: { key: 'pushKey' } },
  { id: 'G2f-publish', method: 'POST', path: '/v1/admin/apps/{key}/publish', file: 'v1/admin/apps/[key]/publish.js', handler: 'adminApps.setFlag', opId: 'G2f', flag: 'published', value: true, access: 'admin', capability: 'apps:write', rate: 'admin-write', cache: 'admin', params: { key: 'pushKey' }, body: {} },
  { id: 'G2f-unpublish', method: 'POST', path: '/v1/admin/apps/{key}/unpublish', file: 'v1/admin/apps/[key]/unpublish.js', handler: 'adminApps.setFlag', opId: 'G2f', flag: 'published', value: false, access: 'admin', capability: 'apps:write', rate: 'admin-write', cache: 'admin', params: { key: 'pushKey' }, body: {} },
  { id: 'G2f-feature', method: 'POST', path: '/v1/admin/apps/{key}/feature', file: 'v1/admin/apps/[key]/feature.js', handler: 'adminApps.setFlag', opId: 'G2f', flag: 'featured', value: true, access: 'admin', capability: 'apps:write', rate: 'admin-write', cache: 'admin', params: { key: 'pushKey' }, body: {} },
  { id: 'G2f-unfeature', method: 'POST', path: '/v1/admin/apps/{key}/unfeature', file: 'v1/admin/apps/[key]/unfeature.js', handler: 'adminApps.setFlag', opId: 'G2f', flag: 'featured', value: false, access: 'admin', capability: 'apps:write', rate: 'admin-write', cache: 'admin', params: { key: 'pushKey' }, body: {} },
  {
    id: 'G3a', method: 'GET', path: '/v1/admin/users', file: 'v1/admin/users.js', handler: 'adminUsers.listUsers',
    access: 'admin', capability: 'users:read', rate: 'admin-read', cache: 'admin',
    query: { q: S({ maxLength: 80 }), source: S({ maxLength: 40 }), campaign: S({ maxLength: 60 }), blocked: S({ enum: ['true', 'false'] }), from: S({ maxLength: 24 }), to: S({ maxLength: 24 }), ...LIST_QUERY }
  },
  {
    id: 'G3f', method: 'POST', path: '/v1/admin/users', file: 'v1/admin/users.js', handler: 'adminUsers.createUser',
    access: 'admin', capability: 'users:write', rate: 'admin-write', cache: 'admin', idempotency: 'required',
    body: { name: S({ required: true, minLength: 1, maxLength: 100 }), email: S({ maxLength: 254 }), number: S({ maxLength: 30 }), blocked: B(), ...OPT_IDEM }
  },
  { id: 'G3b', method: 'GET', path: '/v1/admin/users/{key}', file: 'v1/admin/users/[key].js', handler: 'adminUsers.getUser', access: 'admin', capability: 'users:read', rate: 'admin-read', cache: 'admin', params: { key: 'pushKey' }, audit: 'admin.read.user-detail' },
  {
    id: 'G3c', method: 'PATCH', path: '/v1/admin/users/{key}', file: 'v1/admin/users/[key].js', handler: 'adminUsers.setBlocked',
    access: 'admin', capability: 'users:write', rate: 'admin-write', cache: 'admin', params: { key: 'pushKey' },
    body: { blocked: B({ required: true }) }
  },
  {
    id: 'G3d', method: 'DELETE', path: '/v1/admin/users/{key}', file: 'v1/admin/users/[key].js', handler: 'adminUsers.deleteUser',
    access: 'admin', capability: 'users:delete', rate: 'admin-write', cache: 'admin', params: { key: 'pushKey' },
    query: { deleteAuthUser: S({ enum: ['true', 'false'] }) }
  },
  { id: 'G3e', method: 'POST', path: '/v1/admin/users/{key}/password-reset', file: 'v1/admin/users/[key]/password-reset.js', handler: 'adminUsers.passwordReset', access: 'admin', capability: 'users:write', rate: 'admin-write', cache: 'admin', params: { key: 'pushKey' }, body: {} },
  { id: 'G4a', method: 'GET', path: '/v1/admin/reviews', file: 'v1/admin/reviews.js', handler: 'adminContent.listReviews', access: 'admin', capability: 'reports:read', rate: 'admin-read', cache: 'admin', query: { appKey: S({ maxLength: 32 }), rating: I({ min: 1, max: 5 }), from: S({ maxLength: 24 }), to: S({ maxLength: 24 }), ...LIST_QUERY } },
  { id: 'G4b', method: 'DELETE', path: '/v1/admin/reviews/{appKey}/{reviewId}', file: 'v1/admin/reviews/[appKey]/[reviewId].js', handler: 'adminContent.deleteReview', access: 'admin', capability: 'reports:write', rate: 'admin-write', cache: 'admin', params: { appKey: 'pushKey', reviewId: 'pushKey' } },
  { id: 'G5a', method: 'GET', path: '/v1/admin/reports', file: 'v1/admin/reports.js', handler: 'adminContent.listReports', access: 'admin', capability: 'reports:read', rate: 'admin-read', cache: 'admin', query: { type: S({ maxLength: 30 }), status: S({ enum: ['open', 'resolved', 'spam'] }), from: S({ maxLength: 24 }), to: S({ maxLength: 24 }), ...LIST_QUERY } },
  { id: 'G5b', method: 'PATCH', path: '/v1/admin/reports/{key}', file: 'v1/admin/reports/[key].js', handler: 'adminContent.setReportStatus', access: 'admin', capability: 'reports:write', rate: 'admin-write', cache: 'admin', params: { key: 'pushKey' }, body: { status: S({ required: true, enum: ['open', 'resolved', 'spam'] }) } },
  { id: 'G5c', method: 'DELETE', path: '/v1/admin/reports/{key}', file: 'v1/admin/reports/[key].js', handler: 'adminContent.deleteReport', access: 'admin', capability: 'reports:delete', rate: 'admin-write', cache: 'admin', params: { key: 'pushKey' } },
  { id: 'G6a', method: 'GET', path: '/v1/admin/ads', file: 'v1/admin/ads.js', handler: 'adminContent.listAds', access: 'admin', capability: 'ads:read', rate: 'admin-read', cache: 'admin', query: { ...LIST_QUERY } },
  {
    id: 'G6b', method: 'POST', path: '/v1/admin/ads', file: 'v1/admin/ads.js', handler: 'adminContent.createAd',
    access: 'admin', capability: 'ads:write', rate: 'admin-write', cache: 'admin', idempotency: 'required', bodyLimit: 65536,
    body: { name: S({ required: true, minLength: 1, maxLength: 120 }), code: S({ required: true, maxLength: 20000 }), placements: { type: 'array', required: true, minItems: 1, maxItems: 7, itemType: 'string', itemEnum: AD_PLACEMENTS }, ...OPT_IDEM }
  },
  {
    id: 'G6c', method: 'PATCH', path: '/v1/admin/ads/{key}', file: 'v1/admin/ads/[key].js', handler: 'adminContent.patchAd',
    access: 'admin', capability: 'ads:write', rate: 'admin-write', cache: 'admin', params: { key: 'pushKey' }, bodyLimit: 65536,
    body: { name: S({ minLength: 1, maxLength: 120 }), code: S({ maxLength: 20000 }), placements: { type: 'array', minItems: 1, maxItems: 7, itemType: 'string', itemEnum: AD_PLACEMENTS }, enabled: B() }
  },
  { id: 'G6d', method: 'POST', path: '/v1/admin/ads/{key}/toggle', file: 'v1/admin/ads/[key]/toggle.js', handler: 'adminContent.toggleAd', access: 'admin', capability: 'ads:write', rate: 'admin-write', cache: 'admin', params: { key: 'pushKey' }, body: { enabled: B({ required: true }) } },
  { id: 'G6e', method: 'DELETE', path: '/v1/admin/ads/{key}', file: 'v1/admin/ads/[key].js', handler: 'adminContent.deleteAd', access: 'admin', capability: 'ads:delete', rate: 'admin-write', cache: 'admin', params: { key: 'pushKey' } },
  { id: 'G6f', method: 'PUT', path: '/v1/admin/settings/ads-max-per-slot', file: 'v1/admin/settings/ads-max-per-slot.js', handler: 'adminSettings.setAdsMaxPerSlot', access: 'admin', capability: 'ads:write', rate: 'admin-write', cache: 'admin', body: { value: I({ required: true, min: 1, max: 3 }) } },
  { id: 'G6g', method: 'GET', path: '/v1/admin/ad-stats', file: 'v1/admin/ad-stats.js', handler: 'adminAnalytics.adStats', access: 'admin', capability: 'analytics:read', rate: 'admin-read', cache: 'admin', query: { range: S({ enum: RANGES }) } },
  { id: 'G7a', method: 'GET', path: '/v1/admin/settings', file: 'v1/admin/settings.js', handler: 'adminSettings.getSettings', access: 'admin', capability: 'settings:read', rate: 'admin-read', cache: 'admin' },
  {
    id: 'G7b', method: 'PATCH', path: '/v1/admin/settings', file: 'v1/admin/settings.js', handler: 'adminSettings.patchSettings',
    access: 'admin', capability: 'settings:write', rate: 'admin-write', cache: 'admin',
    body: { websiteName: S({ maxLength: 60 }), logoUrl: S({ maxLength: 2048 }) }
  },
  { id: 'G7c', method: 'POST', path: '/v1/admin/settings/cleanup-legacy-apk-link', file: 'v1/admin/settings/cleanup-legacy-apk-link.js', handler: 'adminSettings.cleanupLegacyApkLink', access: 'admin', capability: 'settings:write', rate: 'admin-write', cache: 'admin', body: {} },
  {
    id: 'G8a', method: 'GET', path: '/v1/admin/visitors', file: 'v1/admin/visitors.js', handler: 'adminAnalytics.listVisitors',
    access: 'admin', capability: 'analytics:read', unmaskedCapability: 'analytics:read-unmasked', rate: 'admin-read', cache: 'admin',
    query: { from: S({ maxLength: 24 }), to: S({ maxLength: 24 }), unmasked: S({ enum: ['true', 'false'] }), ...LIST_QUERY }
  },
  { id: 'G8e', method: 'DELETE', path: '/v1/admin/visitors', file: 'v1/admin/visitors.js', handler: 'adminAnalytics.clearVisitors', access: 'admin', capability: 'analytics:write', rate: 'admin-write', cache: 'admin', query: { confirm: S({ enum: ['all'] }) } },
  { id: 'G8b', method: 'GET', path: '/v1/admin/visitors/{key}', file: 'v1/admin/visitors/[key].js', handler: 'adminAnalytics.getVisitor', access: 'admin', capability: 'analytics:read', unmaskedCapability: 'analytics:read-unmasked', rate: 'admin-read', cache: 'admin', params: { key: 'pushKey' }, query: { unmasked: S({ enum: ['true', 'false'] }) } },
  { id: 'G8d', method: 'DELETE', path: '/v1/admin/visitors/{key}', file: 'v1/admin/visitors/[key].js', handler: 'adminAnalytics.deleteVisitor', access: 'admin', capability: 'analytics:write', rate: 'admin-write', cache: 'admin', params: { key: 'pushKey' } },
  { id: 'G8c', method: 'DELETE', path: '/v1/admin/visitors/{key}/history', file: 'v1/admin/visitors/[key]/history.js', handler: 'adminAnalytics.deleteVisitorHistory', access: 'admin', capability: 'analytics:write', rate: 'admin-write', cache: 'admin', params: { key: 'pushKey' } },
  { id: 'G9a', method: 'GET', path: '/v1/admin/audit', file: 'v1/admin/audit.js', handler: 'adminAnalytics.listAudit', access: 'admin', capability: 'audit:read', rate: 'admin-read', cache: 'admin', query: { from: S({ maxLength: 24 }), to: S({ maxLength: 24 }), actor: S({ maxLength: 80 }), action: S({ maxLength: 80 }), ...LIST_QUERY } },
  { id: 'G9b', method: 'DELETE', path: '/v1/admin/audit', file: 'v1/admin/audit.js', handler: 'adminAnalytics.clearActivity', access: 'admin', capability: 'audit:write', rate: 'admin-write', cache: 'admin', query: { confirm: S({ enum: ['all'] }) } },
  { id: 'G10', method: 'GET', path: '/v1/admin/analytics/traffic', file: 'v1/admin/analytics/traffic.js', handler: 'adminAnalytics.traffic', access: 'admin', capability: 'analytics:read', rate: 'admin-read', cache: 'admin', query: { range: S({ enum: RANGES }), from: S({ maxLength: 24 }), to: S({ maxLength: 24 }) } },
  { id: 'G11', method: 'GET', path: '/v1/admin/export', file: 'v1/admin/export.js', handler: 'adminAnalytics.exportBackup', access: 'admin', capability: 'export:read', unmaskedCapability: 'analytics:read-unmasked', rate: 'admin-read', cache: 'admin' },
  {
    id: 'G12', method: 'PATCH', path: '/v1/admin/credentials', file: 'v1/admin/credentials.js', handler: 'adminSettings.updateCredentials',
    access: 'admin', capability: 'settings:write', rate: 'admin-write', rateSecondary: 'auth-attempt', cache: 'admin', stepUp: true,
    // `email` is DECLARED so that submitting it produces the contract's `501 field-not-supported`
    // (a field of an otherwise supported operation) rather than a generic 422.
    body: { username: S({ minLength: 3, maxLength: 60 }), currentPassword: S({ maxLength: 128 }), newPassword: S({ minLength: 6, maxLength: 128 }), code: S({ maxLength: 16 }), email: S({ maxLength: 254 }) }
  }
]);

export const HTTP_OPERATIONS = OPERATIONS.length;

const byId = new Map(OPERATIONS.map((op) => [op.id, op]));
export function getOperation(id) {
  return byId.get(id) || null;
}

/** Legacy inventory grouping by the former per-route file paths (not deployed functions). */
export function operationsByFile() {
  const map = new Map();
  for (const op of OPERATIONS) {
    if (!map.has(op.file)) map.set(op.file, []);
    map.get(op.file).push(op);
  }
  return map;
}

/** Requirement ids (G2f's four verbs collapse to one id, matching the inventory's 75 ids). */
export function requirementIds() {
  return [...new Set(OPERATIONS.map((op) => op.opId || op.id))].sort();
}

export function distinctOperations() {
  return OPERATIONS.length;
}
