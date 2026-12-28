/**
 * lib/services/download.js — D1 `POST /v1/downloads/resolve` and D2 `GET …/download-info` (S3-17).
 *
 * D1 is the BINDING download contract (API-CONTRACT.md §5). What it does, in the contract's exact
 * order, and what it never does:
 *
 *   • It returns a STRING. It never proxies, fetches, streams, buffers, stores, re-hosts or inspects
 *     the APK. There is no `Content-Disposition`, no binary body, no `arrayBuffer`/`Blob` anywhere.
 *   • The destination comes ONLY from `apps/{appKey}/link`, read with the Admin SDK. A client-supplied
 *     `url`/`link`/`href` is rejected with `422 unexpected-field` by the closed request schema.
 *   • Counting is settled by the backend: `counted` is TRUE on every 200 — first call and replay —
 *     because the Phase 1 client suppresses its own local increment only when `counted === true`
 *     (`app.js:2495`). `countedNow` distinguishes "this request incremented" from a replay.
 *   • The idempotency lookup reads TODAY **and** YESTERDAY's bucket, so a retry that straddles
 *     midnight cannot double-count (D-1, contract §1.6).
 *   • Fail CLOSED: if the idempotency store is unreachable the request fails with 503 rather than
 *     risk a duplicate count (D-5).
 */
import { e } from '../errors.js';
import { sha256, dayKey } from '../ids.js';
import { checkDownloadUrl, hostnameOf } from '../policy.js';
import { buildAppSlugIndex } from '../catalog.js';
import { normalizeAcquisition, sourceKey, dayKey as attributionDayKey } from '../attribution.js';
import { AUDIT_ACTIONS, writeAudit } from '../audit.js';
import { requirePushKey, requireSlug } from '../validate.js';

/** The URL is valid for 10 minutes (`X-Download-Expires`), which is far longer than the countdown. */
export const DOWNLOAD_URL_TTL_MS = 10 * 60 * 1000;

/** Rapid-repeat clicks for the same app by the same caller do not count twice (migration fix #9). */
export const DOWNLOAD_DEDUPE_WINDOW_MS = 24 * 60 * 60 * 1000; // one count per device per app per day

function dedupeIdentity(ctx, options) {
  const device = options && options.deviceId ? String(options.deviceId) : null;
  if (device) return `dev:${sha256(device).slice(0, 24)}`;
  const uid = options && options.user && options.user.uid ? String(options.user.uid) : null;
  return uid ? `uid:${uid}` : `ip:${sha256(String(ctx.ip || 'unknown')).slice(0, 24)}`;
}

function dedupePath(ctx, options, appKey, day) {
  return `/downloadDedupe/${day}/${sha256(`${dedupeIdentity(ctx, options)}|${appKey}`)}`;
}

/**
 * D1's idempotency identity is a CONSTANT, so the record key is `sha256(key + endpoint + identity)`
 * with a fixed identity — i.e. keyed on the client-generated key alone, exactly as §5 step 3 writes
 * it (`downloadIdempotency/<today>/<sha256(key)>`). Keying it on the IP instead would double-count a
 * retry that arrives over a different mobile network.
 */
export const DOWNLOAD_IDEMPOTENCY_IDENTITY = 'download';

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

/** Read the app record once and enforce the two existence rules (404 / 410). */
async function readPublishedApp(ctx, appKey) {
  const app = await ctx.dbAdmin.get(`/apps/${appKey}`);
  if (!app || typeof app !== 'object') throw e.notFound('app-not-found', { appKey });
  if (app.published === false) throw e.gone('app-unpublished', { appKey });
  return app;
}

/**
 * Enforce the external URL host policy on the STORED url. The URL that fails is never echoed back —
 * only the reason code — so the endpoint cannot be used as an oracle or an open redirect.
 */
export function enforceDownloadUrl(url) {
  const stored = typeof url === 'string' ? url.trim() : '';
  if (!stored) {
    const err = e.validation([{ field: 'link', rule: 'download-url-not-allowed' }]);
    err.code = 'download-url-not-allowed';
    err.details = { ...(err.details || {}), reason: 'empty' };
    throw err;
  }
  const check = checkDownloadUrl(stored);
  if (!check.ok) {
    const err = e.validation([{ field: 'link', rule: 'download-url-not-allowed' }]);
    err.code = 'download-url-not-allowed';
    err.details = { ...(err.details || {}), reason: check.reason };
    throw err;
  }
  return stored;
}

/**
 * D1 `POST /v1/downloads/resolve`.
 * @param {object} ctx request context (rate limits already enforced for the identity-free rules)
 * @param {object} body `{appKey, slug?, idempotencyKey?}` — closed schema, validated by the router
 * @param {object} options `{idempotencyKey, uid?, acquisition?}` resolved by the router
 */
export async function resolve(ctx, body, options = {}) {
  // Cloudflare Turnstile bot check (active once TURNSTILE_SECRET_KEY is set).
  const tsSecret = process.env.TURNSTILE_SECRET_KEY;
  if (tsSecret) {
    const token = String(body.turnstileToken || '');
    if (!token) throw e.validation([{ field: 'turnstileToken', rule: 'required' }]);
    const form = new URLSearchParams({ secret: tsSecret, response: token });
    const vr = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: form });
    const vj = await vr.json().catch(() => ({}));
    if (!vj.success) throw e.validation([{ field: 'turnstileToken', rule: 'verify-failed' }]);
  }
  if (body.deviceId) options.deviceId = String(body.deviceId);
  const appKey = requirePushKey(body.appKey, 'appKey');
  const idempotencyKey = String(options.idempotencyKey || body.idempotencyKey || '');
  if (!idempotencyKey) throw e.invalidRequest({ reason: 'idempotency-key-required' });
  if (body.slug !== undefined && body.slug !== null && body.slug !== '') {
    // `slug` is optional and cross-checked against `appKey` when present (§5).
    const slug = requireSlug(body.slug);
    const app = await readPublishedApp(ctx, appKey);
    const index = buildAppSlugIndex([{ key: appKey, ...app }]);
    const expected = index.byKey.get(appKey);
    if (expected && expected !== slug) throw e.validation([{ field: 'slug', rule: 'slug-does-not-match-appKey' }]);
  }

  // ---- step 3: idempotency lookup (today AND yesterday), before any counting work ----
  let claim = null;
  try {
    claim = await ctx.store.claim({
      node: 'downloadIdempotency',
      key: idempotencyKey,
      endpoint: 'D1',
      identity: DOWNLOAD_IDEMPOTENCY_IDENTITY,
      bodyHash: sha256(`${appKey}`),
      ts: ctx.now
    });
  } catch (err) {
    if (err && err.status === 409) throw err; // state-conflict / idempotency-conflict are real answers
    // D-5: fail CLOSED for counting. No duplicate count is worth a 200.
    throw e.storeUnavailable({ node: 'downloadIdempotency', policy: 'fail-closed' });
  }

  if (claim && claim.replay) {
    const stored = claim.record || {};
    const replayBody = stored.body && typeof stored.body === 'object'
      ? { ...stored.body, counted: true, countedNow: false }
      : { url: null, counted: true, countedNow: false, appKey };
    if (!replayBody.url) {
      // A record with no stored body cannot be replayed honestly: say so instead of inventing a URL.
      throw e.conflict('idempotency-conflict', { reason: 'stored-response-incomplete' });
    }
    await audit(ctx, AUDIT_ACTIONS.DOWNLOAD_COUNTED, {
      uid: options.uid || null,
      target: { path: `/apps/${appKey}` },
      meta: { replay: true, countedNow: false }
    });
    return {
      status: stored.status || 200,
      body: replayBody,
      headers: {
        'X-Idempotency-Key': idempotencyKey,
        'Idempotency-Replayed': 'true',
        'X-Download-Host': hostnameOf(replayBody.url) || '',
        'X-Download-Expires': String(Number(stored.expiresAt) || ctx.now + DOWNLOAD_URL_TTL_MS)
      }
    };
  }

  // ---- steps 4-6: read the record, enforce publication and the host policy ----
  const app = await readPublishedApp(ctx, appKey);
  const url = enforceDownloadUrl(app.link);

  // ---- step 6b: rapid-repeat dedupe (migration fix #9) ----
  // Count-on-click, but a second click for the SAME app by the SAME caller
  // (uid when signed in, otherwise IP hash — never the raw IP) inside 60 s
  // does not count again, even with a fresh idempotency key. The first
  // response is returned with `countedNow: false` and the new key's claim is
  // committed with that response, so a later retry of the second key replays
  // instead of hanging on a `pending` claim. A click after the window counts
  // again — this is a double-click guard, not a per-day cap.
  const day = attributionDayKey(ctx.now);
  const dedupeKey = dedupePath(ctx, options, appKey, day);
  let dedupeHit = null;
  try {
    dedupeHit = await ctx.dbAdmin.get(dedupeKey);
  } catch {
    dedupeHit = null; // a dedupe-store failure must never block a download
  }
  if (dedupeHit && typeof dedupeHit === 'object' && dedupeHit.body && typeof dedupeHit.body === 'object'
    && Number(dedupeHit.ts) && ctx.now - Number(dedupeHit.ts) < DOWNLOAD_DEDUPE_WINDOW_MS) {
    const dedupedBody = { ...dedupeHit.body, counted: true, countedNow: false };
    const dedupedHeaders = {
      'X-Idempotency-Key': idempotencyKey,
      'X-Download-Host': hostnameOf(dedupedBody.url) || '',
      'X-Download-Expires': String(ctx.now + DOWNLOAD_URL_TTL_MS),
      'X-Download-Deduped': 'true'
    };
    try {
      await ctx.store.commit({
        node: 'downloadIdempotency', key: idempotencyKey, endpoint: 'D1',
        identity: DOWNLOAD_IDEMPOTENCY_IDENTITY, bodyHash: sha256(`${appKey}`),
        status: 200, body: dedupedBody, headers: dedupedHeaders, ts: ctx.now
      });
    } catch { /* best-effort; the count was already settled by the first click */ }
    await audit(ctx, AUDIT_ACTIONS.DOWNLOAD_COUNTED, {
      uid: options.uid || null, target: { path: `/apps/${appKey}` },
      meta: { replay: false, countedNow: false, deduped: true }
    });
    return { status: 200, body: dedupedBody, headers: dedupedHeaders };
  }

  // ---- steps 7+8: ONE multi-path update of atomic `.sv increment` leaf counters ----
  // Never a nested object: a root multi-path `update()` with a nested value REPLACES that subtree.
  const increments = {
    [`/apps/${appKey}/downloads`]: 1,
    [`/analytics/daily/${day}/downloads`]: 1,
    [`/analytics/daily/${day}/apps/${appKey}/downloads`]: 1
  };
  const acquisition = normalizeAcquisition(options.acquisition);
  const signupSource = acquisition && acquisition.signup && acquisition.signup.source ? sourceKey(acquisition.signup.source) : null;
  if (signupSource) increments[`/analytics/daily/${day}/sources/${signupSource}/downloads`] = 1;

  try {
    await ctx.dbAdmin.incrementAll(increments);
  } catch (err) {
    // The claim stays `pending`, so a retry gets `409 state-conflict` + `Retry-After: 2` rather than a
    // second increment. Never fall back to a client-side count (D-4: no silent bypass).
    await audit(ctx, AUDIT_ACTIONS.DOWNLOAD_DENIED, {
      uid: options.uid || null,
      result: 'error',
      code: 'upstream-firebase-error',
      target: { path: `/apps/${appKey}/downloads` }
    });
    throw e.upstream();
  }

  const responseBody = { url, counted: true, countedNow: true, appKey };
  const headers = {
    'X-Idempotency-Key': idempotencyKey,
    'X-Download-Host': hostnameOf(url) || '',
    'X-Download-Expires': String(ctx.now + DOWNLOAD_URL_TTL_MS)
  };

  // ---- step 9: store the response for replay, then audit ----
  try {
    await ctx.store.commit({
      node: 'downloadIdempotency',
      key: idempotencyKey,
      endpoint: 'D1',
      identity: DOWNLOAD_IDEMPOTENCY_IDENTITY,
      bodyHash: sha256(`${appKey}`),
      status: 200,
      body: responseBody,
      headers,
      ts: ctx.now
    });
  } catch {
    // The count already happened; losing the replay record must not turn a counted download into a
    // 5xx (that would make the client show a retry state for a download that was counted).
    headers['X-Idempotency-Store'] = 'degraded';
  }
  // Record this click for the 60 s rapid-repeat dedupe (migration fix #9).
  try {
    await ctx.dbAdmin.set(dedupeKey, { ts: ctx.now, body: responseBody, expiresAt: ctx.now + DOWNLOAD_DEDUPE_WINDOW_MS });
  } catch { /* best-effort; the count is already settled */ }
  await audit(ctx, AUDIT_ACTIONS.DOWNLOAD_COUNTED, {
    uid: options.uid || null,
    target: { path: `/apps/${appKey}/downloads` },
    meta: { replay: false, countedNow: true, host: headers['X-Download-Host'] }
  });

  return { status: 200, body: responseBody, headers };
}

/**
 * D2 `GET /v1/apps/{appKey}/download-info` — button state and host label WITHOUT the URL and WITHOUT
 * counting, so the website can render correctly before a click and the Android app can show
 * "download available" without inflating counters.
 */
export async function info(ctx, params) {
  const appKey = requirePushKey(params.appKey, 'appKey');
  const app = await readPublishedApp(ctx, appKey);
  const stored = typeof app.link === 'string' ? app.link.trim() : '';
  const check = stored ? checkDownloadUrl(stored) : { ok: false, reason: 'empty' };
  return {
    status: 200,
    body: {
      appKey,
      downloadAllowed: Boolean(check.ok),
      host: check.ok ? hostnameOf(stored) : null,
      downloadType: app.downloadType === null ? null : typeof app.downloadType === 'string' && app.downloadType ? app.downloadType : check.ok ? 'direct' : null,
      downloadBlockReason: check.ok ? null : check.reason,
      fileSize: typeof app.fileSize === 'string' ? app.fileSize : null,
      versionName: typeof app.versionName === 'string' ? app.versionName : null,
      downloads: Number(app.downloads) || 0
    }
  };
}

export const __internals = { dayKey, DOWNLOAD_URL_TTL_MS };
