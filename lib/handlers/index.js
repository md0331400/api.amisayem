/**
 * lib/handlers/index.js — the registry that binds the 73 handler names in lib/route-table.js to the
 * service functions that implement them.
 *
 * This indirection exists so that (a) the route table stays declarative and mechanically diffable
 * against ENDPOINT-INVENTORY.md, and (b) a generated `api/v1/**` file never imports a service module
 * directly — it imports `handle()` and the table. Adding an endpoint is a table row plus a service
 * function; there is no third place to forget.
 *
 * The registry is validated AT IMPORT TIME: if the table names a handler that does not exist, the
 * process fails to start rather than returning a 500 on the first request to that path.
 */
import { OPERATIONS } from '../route-table.js';
import * as catalogue from '../services/catalogue.js';
import * as storefront from '../services/storefront.js';
import * as social from '../services/social.js';
import * as download from '../services/download.js';
import * as analytics from '../services/analytics.js';
import * as adminAuth from '../services/admin-auth.js';
import * as adminTotp from '../services/admin-totp.js';
import * as adminApps from '../services/admin-apps.js';
import * as adminUsers from '../services/admin-users.js';
import * as adminContent from '../services/admin-content.js';
import * as adminSettings from '../services/admin-settings.js';
import * as adminAnalytics from '../services/admin-analytics.js';
import { ApiError } from '../errors.js';

/**
 * handler name → service function. Names are exactly `lib/route-table.js`'s `handler` values.
 *
 * Two call conventions exist in the service layer, and the adapters below make the difference
 * explicit instead of accidental:
 *   • Groups A-F were written first with POSITIONAL arguments (`(ctx, params, body, options)`).
 *   • Group G uses ONE destructured argument (`(ctx, { params, query, body, options })`).
 * Every adapter normalizes to the router's single call shape `(ctx, { params, query, body, options })`.
 */
/** Adapt a POSITIONAL service function to the router's single call shape. */
const pos = (fn, map) => (ctx, args) => fn(ctx, ...map(ctx, args));
/** Adapt a service function that already takes `(ctx, { params, query, body, options })`. */
const obj = (fn) => (ctx, args) => fn(ctx, args);

const IMPLEMENTATIONS = {
  // ---- A: public catalogue (positional) ----
  'catalogue.listApps': pos(catalogue.listApps, (ctx, a) => [a.query]),
  'catalogue.getApp': pos(catalogue.getApp, (ctx, a) => [a.params, a.query]),
  'catalogue.getAppBySlug': pos(catalogue.getAppBySlug, (ctx, a) => [a.params]),
  'catalogue.appUpdate': pos(catalogue.appUpdate, (ctx, a) => [a.query]),
  'catalogue.getSettings': pos(catalogue.getSettings, () => []),
  'catalogue.listAds': pos(catalogue.listAds, (ctx, a) => [a.query]),
  'catalogue.publicStats': pos(catalogue.publicStats, () => []),
  'catalogue.appsIndex': pos(catalogue.appsIndex, (ctx, a) => [a.query]),

  // ---- B: storefront identity (positional) ----
  'storefront.signup': pos(storefront.signup, (ctx, a) => [a.body, a.options]),
  'storefront.legacyLogin': pos(storefront.legacyLogin, (ctx, a) => [a.body]),
  'storefront.session': pos(storefront.session, (ctx, a) => []),
  'storefront.me': pos(storefront.me, (ctx, a) => []),
  'storefront.patchMe': pos(storefront.patchMe, (ctx, a) => [a.body, a.options]),
  'storefront.changePassword': pos(storefront.changePassword, (ctx, a) => [a.body, a.options]),
  'storefront.logout': pos(storefront.logout, (ctx, a) => [a.body, a.options]),
  'storefront.passwordReset': pos(storefront.passwordReset, (ctx, a) => [a.body]),
  'storefront.setPhone': pos(storefront.setPhone, (ctx, a) => [a.body, a.options]),
  'storefront.deleteMe': pos(storefront.deleteMe, () => []),

  // ---- C: social (positional) ----
  'social.createReview': pos(social.createReview, (ctx, a) => [a.params, a.body, a.options]),
  'social.deleteReview': pos(social.deleteReview, (ctx, a) => [a.params, a.options]),
  'social.createReport': pos(social.createReport, (ctx, a) => [a.body, a.options]),
  'social.myReports': pos(social.myReports, (ctx, a) => [a.query, a.options]),
  'social.listReviews': pos(social.listReviews, (ctx, a) => [a.params, a.query]),

  // ---- D / E (positional) ----
  'download.resolve': pos(download.resolve, (ctx, a) => [a.body, a.options]),
  'download.info': pos(download.info, (ctx, a) => [a.params]),
  'analytics.visit': pos(analytics.visit, (ctx, a) => [a.body]),
  'analytics.adImpression': pos(analytics.adImpression, (ctx, a) => [a.body]),
  'analytics.cspReport': pos(analytics.cspReport, (ctx, a) => [a.body]),

  // ---- F: admin auth (positional; F5-F7 are the TOTP lifecycle in admin-totp.js) ----
  'adminAuth.login': pos(adminAuth.login, (ctx, a) => [a.body]),
  'adminAuth.totp': pos(adminAuth.totp, (ctx, a) => [a.body]),
  'adminAuth.session': pos(adminAuth.session, (ctx, a) => [a.options.admin]),
  'adminAuth.logout': pos(adminAuth.logout, (ctx, a) => [a.options.admin, a.body]),
  'adminAuth.enroll': pos(adminTotp.enroll, (ctx, a) => [a.options.admin, a.body]),
  'adminAuth.confirm': pos(adminTotp.confirm, (ctx, a) => [a.options.admin, a.body]),
  'adminAuth.regenerateRecovery': pos(adminTotp.regenerateRecovery, (ctx, a) => [a.options.admin, a.body]),

  // ---- G: admin (single destructured argument) ----
  'adminApps.listApps': obj(adminApps.listApps),
  'adminApps.createApp': obj(adminApps.createApp),
  'adminApps.getApp': obj(adminApps.getApp),
  'adminApps.patchApp': obj(adminApps.patchApp),
  'adminApps.deleteApp': obj(adminApps.deleteApp),
  'adminApps.setFlag': obj(adminApps.setFlag),
  'adminUsers.listUsers': obj(adminUsers.listUsers),
  'adminUsers.getUser': obj(adminUsers.getUser),
  'adminUsers.setBlocked': obj(adminUsers.setBlocked),
  'adminUsers.deleteUser': obj(adminUsers.deleteUser),
  'adminUsers.passwordReset': obj(adminUsers.passwordReset),
  'adminUsers.createUser': obj(adminUsers.createUser),
  'adminContent.listReviews': obj(adminContent.listReviews),
  'adminContent.deleteReview': obj(adminContent.deleteReview),
  'adminContent.listReports': obj(adminContent.listReports),
  'adminContent.setReportStatus': obj(adminContent.setReportStatus),
  'adminContent.deleteReport': obj(adminContent.deleteReport),
  'adminContent.listAds': obj(adminContent.listAds),
  'adminContent.createAd': obj(adminContent.createAd),
  'adminContent.patchAd': obj(adminContent.patchAd),
  'adminContent.toggleAd': obj(adminContent.toggleAd),
  'adminContent.deleteAd': obj(adminContent.deleteAd),
  'adminSettings.setAdsMaxPerSlot': obj(adminSettings.setAdsMaxPerSlot),
  'adminSettings.getSettings': obj(adminSettings.getSettings),
  'adminSettings.patchSettings': obj(adminSettings.patchSettings),
  'adminSettings.cleanupLegacyApkLink': obj(adminSettings.cleanupLegacyApkLink),
  'adminSettings.updateCredentials': obj(adminSettings.updateCredentials),
  'adminAnalytics.dashboard': obj(adminAnalytics.dashboard),
  'adminAnalytics.adStats': obj(adminAnalytics.adStats),
  'adminAnalytics.listVisitors': obj(adminAnalytics.listVisitors),
  'adminAnalytics.getVisitor': obj(adminAnalytics.getVisitor),
  'adminAnalytics.deleteVisitorHistory': obj(adminAnalytics.deleteVisitorHistory),
  'adminAnalytics.deleteVisitor': obj(adminAnalytics.deleteVisitor),
  'adminAnalytics.clearVisitors': obj(adminAnalytics.clearVisitors),
  'adminAnalytics.listAudit': obj(adminAnalytics.listAudit),
  'adminAnalytics.clearActivity': obj(adminAnalytics.clearActivity),
  'adminAnalytics.traffic': obj(adminAnalytics.traffic),
  'adminAnalytics.exportBackup': obj(adminAnalytics.exportBackup)
};

/** Operations that require a fresh TOTP step-up before the service call (F5, F7, G12). */
const STEP_UP = new Set(['F5', 'F7', 'G12']);

export const HANDLERS = Object.freeze(
  Object.fromEntries(
    Object.entries(IMPLEMENTATIONS).map(([name, fn]) => [
      name,
      {
        name,
        /** Already normalized to `(ctx, { params, query, body, options })` by the adapters above. */
        run: fn
        // No step-up wrapper here on purpose: F7 and G12 verify step-up INSIDE the service, because a
        // TOTP code is single-use and verifying it twice would fail the second check as a replay.
      }
    ])
  )
);

/** Fail at import time rather than at request time if the table and the registry disagree. */
export function validateRegistry() {
  const missing = [...new Set(OPERATIONS.map((op) => op.handler))].filter((handler) => !IMPLEMENTATIONS[handler]);
  const unused = Object.keys(IMPLEMENTATIONS).filter((handler) => !OPERATIONS.some((op) => op.handler === handler));
  if (missing.length || unused.length) {
    throw new ApiError(500, 'internal-error', `handler registry out of sync (missing: ${missing.join(',') || 'none'}; unused: ${unused.join(',') || 'none'})`);
  }
  return { handlers: Object.keys(IMPLEMENTATIONS).length, operations: OPERATIONS.length };
}

/** Which operations the registry marks as step-up (kept next to the table's `stepUp:true`). */
export function stepUpOperations() {
  return [...STEP_UP];
}

validateRegistry();

export { STEP_UP };
