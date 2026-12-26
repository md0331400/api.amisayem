/**
 * lib/shapes.js — response projections (allowlists) and record validation.
 *
 * Rule (RTDB-DATA-MAPPING.md §4): every endpoint projects through an ALLOWLIST. Unknown fields
 * present in RTDB are dropped, never forwarded — fail-closed. That is why `firebaseConfig` cannot
 * leak even though nothing deletes it, and why a future field added by hand in the console cannot
 * either.
 */
import { checkAssetUrl, checkDownloadUrl, sanitizeAdCode } from './policy.js';
import { appType, buildAppSlugIndex, getAverageRating, getReviewCount, getReviewList, screenshotList } from './catalog.js';
import { maskEmail, maskIp, maskName, maskPhone, maskUserAgent } from './mask.js';
import { e } from './errors.js';
import { PACKAGE_RE } from './ids.js';

/** Fields that must never appear in ANY response, log or export (§6 of the mapping doc). */
export const NEVER_RETURNED = Object.freeze([
  'firebaseConfig', 'password', 'uid_linked_credential', 'totpSecret', 'secret', 'ct', 'iv', 'tag',
  'sessionToken', 'challengeToken', 'customToken', 'recoveryCodes', 'hash', 'salt', 'verifier'
]);

export function stripNeverReturned(record, extra = []) {
  if (!record || typeof record !== 'object') return record;
  const blocked = new Set([...NEVER_RETURNED, ...extra]);
  const out = {};
  for (const [key, value] of Object.entries(record)) {
    if (blocked.has(key)) continue;
    out[key] = value;
  }
  return out;
}

function omitUndefined(object) {
  const out = {};
  for (const [key, value] of Object.entries(object)) if (value !== undefined) out[key] = value;
  return out;
}

/**
 * `AppPublic` — §4.1. `downloadUrl` is returned ONLY when the stored URL passes the host policy;
 * otherwise the field is omitted and `downloadAllowed:false` + a reason code are included. The URL
 * that failed policy is never echoed.
 */
export function projectAppPublic(app, { slugIndex = null } = {}) {
  if (!app || typeof app !== 'object') return null;
  const index = slugIndex || buildAppSlugIndex([app]);
  const slug = index.byKey.get(app.key) || null;
  const storedUrl = typeof app.link === 'string' ? app.link.trim() : '';
  const urlCheck = checkDownloadUrl(storedUrl);
  const reviews = getReviewList(app);
  const average = getAverageRating(app);
  const count = getReviewCount(app);

  return omitUndefined({
    key: app.key,
    name: typeof app.name === 'string' ? app.name : '',
    slug: slug || undefined,
    type: appType(app),
    icon: app.icon === undefined ? undefined : app.icon,
    imageUrl: typeof app.imageUrl === 'string' && checkAssetUrl(app.imageUrl).ok ? app.imageUrl : app.imageUrl === null ? null : undefined,
    backgroundImageUrl: typeof app.backgroundImageUrl === 'string' && checkAssetUrl(app.backgroundImageUrl).ok ? app.backgroundImageUrl : app.backgroundImageUrl === null ? null : undefined,
    category: typeof app.category === 'string' ? app.category : '',
    description: typeof app.description === 'string' ? app.description : '',
    downloadUrl: urlCheck.ok ? storedUrl : undefined,
    downloadAllowed: urlCheck.ok,
    downloadBlockReason: urlCheck.ok ? undefined : urlCheck.reason,
    downloadType: app.downloadType === null ? null : typeof app.downloadType === 'string' && app.downloadType ? app.downloadType : urlCheck.ok ? 'direct' : undefined,
    downloads: Number(app.downloads) || 0,
    published: app.published !== false,
    featured: Boolean(app.featured),
    developerName: app.developerName === null ? null : app.developerName === undefined ? undefined : String(app.developerName),
    fileSize: app.fileSize === null ? null : app.fileSize === undefined ? undefined : String(app.fileSize),
    minAndroid: app.minAndroid === null ? null : app.minAndroid === undefined ? undefined : String(app.minAndroid),
    changelog: app.changelog === null ? null : app.changelog === undefined ? undefined : String(app.changelog),
    versionName: app.versionName === null ? null : app.versionName === undefined ? undefined : String(app.versionName),
    versionCode: app.versionCode === null || app.versionCode === undefined ? null : Number(app.versionCode),
    packageName: app.packageName === null ? null : app.packageName === undefined ? undefined : String(app.packageName),
    screenshots: screenshotList(app),
    rating: { average, count },
    createdAt: Number(app.createdAt) || 0,
    updatedAt: Number(app.updatedAt) || Number(app.createdAt) || 0,
    reviews: reviews.length ? undefined : undefined
  });
}

/** A9 minimal projection — no descriptions, no URLs. */
export function projectAppIndexEntry(app, { slugIndex }) {
  return omitUndefined({
    key: app.key,
    slug: slugIndex ? slugIndex.byKey.get(app.key) || undefined : undefined,
    type: appType(app),
    updatedAt: Number(app.updatedAt) || Number(app.createdAt) || 0,
    published: app.published !== false,
    name: typeof app.name === 'string' ? app.name : ''
  });
}

/** `ReviewPublic` — §4.2. Never `userId`, never an email, never the reviewer's record key. */
export function projectReviewPublic(reviewId, review) {
  return omitUndefined({
    reviewId,
    rating: Number(review.rating) || 0,
    comment: typeof review.comment === 'string' ? review.comment : '',
    userName: typeof review.username === 'string' ? review.username : '',
    date: Number(review.date) || 0,
    source: typeof review.source === 'string' ? review.source : 'review'
  });
}

/** `UserProfile` — §4.3. `password` is omitted entirely, never sent as null. */
export function projectUserProfile(key, record) {
  if (!record || typeof record !== 'object') return null;
  return omitUndefined({
    key,
    name: typeof record.name === 'string' ? record.name : '',
    email: typeof record.email === 'string' ? record.email : undefined,
    number: typeof record.number === 'string' ? record.number : undefined,
    gender: typeof record.gender === 'string' ? record.gender : undefined,
    status: typeof record.status === 'string' ? record.status : 'active',
    blocked: Boolean(record.blocked),
    createdAt: Number(record.createdAt) || 0,
    uid: typeof record.uid === 'string' ? record.uid : undefined,
    authProvider: typeof record.authProvider === 'string' ? record.authProvider : undefined,
    acquisition: record.acquisition && typeof record.acquisition === 'object' ? record.acquisition : undefined,
    signupSource: typeof record.signupSource === 'string' ? record.signupSource : undefined,
    signupCampaign: typeof record.signupCampaign === 'string' ? record.signupCampaign : undefined,
    updatedAt: Number(record.updatedAt) || undefined
  });
}

/** `SettingsPublic` — §4.4. `apkDownloadLink` and anything unknown are dropped. */
export function projectSettingsPublic(settings) {
  const source = settings && typeof settings === 'object' ? settings : {};
  const out = {};
  if (typeof source.websiteName === 'string' && source.websiteName) out.websiteName = source.websiteName;
  if (typeof source.logoUrl === 'string' && source.logoUrl && checkAssetUrl(source.logoUrl).ok) out.logoUrl = source.logoUrl;
  out.adsInitialized = Boolean(source.adsInitialized);
  out.adsMaxPerSlot = Number.isFinite(Number(source.adsMaxPerSlot)) ? Number(source.adsMaxPerSlot) : 2;
  return out;
}

/** `SettingsAdmin` — G7a: the same allowlist plus the legacy `apkDownloadLink` when present. */
export function projectSettingsAdmin(settings) {
  const out = projectSettingsPublic(settings);
  const source = settings && typeof settings === 'object' ? settings : {};
  if (typeof source.apkDownloadLink === 'string') out.apkDownloadLink = source.apkDownloadLink;
  return out;
}

/** `AdPublic` — §4.5: structured data only, NEVER the raw code string. */
export function projectAdPublic(key, ad) {
  const sanitized = sanitizeAdCode(ad && ad.code);
  return {
    key,
    name: typeof (ad && ad.name) === 'string' ? ad.name : '',
    scripts: sanitized.scripts.map((s) => ({ src: s.src, attrs: s.attrs })),
    droppedReasons: sanitized.dropped,
    droppedCount: sanitized.dropped.length,
    length: sanitized.length
  };
}

/** `AppAdmin` — G2a/G2c: raw fields for editing, but never `firebaseConfig`. */
export function projectAppAdmin(key, app) {
  const record = stripNeverReturned({ ...(app || {}), key });
  const reviews = record.reviews && typeof record.reviews === 'object' ? record.reviews : {};
  record.reviews = Object.fromEntries(
    Object.entries(reviews).map(([id, r]) => [id, stripNeverReturned(r || {}, ['userId'])])
  );
  record.downloadUrlPolicy = checkDownloadUrl(typeof record.link === 'string' ? record.link : '').ok;
  return record;
}

/** `UserAdmin` — G3a (masked) / G3b (unmasked). `password` is never returned, masked or not. */
export function projectUserAdmin(key, record, { mask = true } = {}) {
  const base = stripNeverReturned({ ...(record || {}), key }, ['password']);
  delete base.password;
  if (!mask) return base;
  return {
    ...base,
    email: base.email ? maskEmail(base.email) : base.email,
    number: base.number ? maskPhone(base.number) : base.number,
    name: base.name ? maskName(base.name) : base.name
  };
}

/** `ReportAdmin` — G5a/G5b/G5c. */
export function projectReportAdmin(key, record) {
  return stripNeverReturned({ key, ...(record || {}) });
}

/** `VisitorAdmin` — G8a/G8b with §4.6 masking; `unmasked` requires `analytics:read-unmasked`. */
export function projectVisitorAdmin(key, record, { unmasked = false } = {}) {
  const source = record && typeof record === 'object' ? record : {};
  if (unmasked) return stripNeverReturned({ key, ...source });
  const out = { key, ...stripNeverReturned(source, ['ip', 'userAgent', 'email', 'number', 'phone']) };
  if (source.ip) out.ip = maskIp(source.ip);
  if (source.userAgent) out.userAgent = maskUserAgent(source.userAgent);
  if (source.email) out.email = maskEmail(source.email);
  if (source.number) out.number = maskPhone(source.number);
  if (source.phone) out.phone = maskPhone(source.phone);
  if (source.name) out.name = maskName(source.name);
  return out;
}

/**
 * Validate an app record for G2b (create) / G2d (patch). Every rule the admin panel enforces
 * client-side is re-enforced here — client-side checks are never trusted.
 * @param {object} input raw body
 * @param {{partial?:boolean}} options
 */
export function validateAppRecord(input, { partial = false } = {}) {
  const failures = [];
  const out = {};
  const value = input && typeof input === 'object' ? input : {};

  const stringField = (name, { required = false, maxLength = 4000 } = {}) => {
    const v = value[name];
    if (v === undefined || v === null) {
      if (required && !partial) failures.push({ field: name, rule: 'required' });
      if (v === null) out[name] = null;
      return;
    }
    if (typeof v !== 'string') {
      failures.push({ field: name, rule: 'type:string' });
      return;
    }
    if (required && !partial && !v.trim()) failures.push({ field: name, rule: 'required' });
    if (v.length > maxLength) failures.push({ field: name, rule: `maxLength:${maxLength}` });
    out[name] = v;
  };

  stringField('name', { required: true, maxLength: 120 });
  stringField('description', { required: true, maxLength: 8000 });
  stringField('category', { maxLength: 40 });
  stringField('icon', { maxLength: 500 }); // legacy emoji or icon image URL
  stringField('developerName', { maxLength: 120 });
  stringField('fileSize', { maxLength: 40 });
  stringField('minAndroid', { maxLength: 40 });
  stringField('changelog', { maxLength: 8000 });
  stringField('versionName', { maxLength: 40 });
  stringField('downloadType', { maxLength: 20 });

  // Image URLs: policy-checked, or explicitly null (the record shape allows null).
  for (const field of ['imageUrl', 'backgroundImageUrl', 'screenshot1', 'screenshot2', 'screenshot3', 'screenshot4', 'screenshot5']) {
    const v = value[field];
    if (v === undefined) continue;
    if (v === null || v === '') {
      out[field] = null;
      continue;
    }
    if (typeof v !== 'string') {
      failures.push({ field, rule: 'type:string' });
      continue;
    }
    const check = checkAssetUrl(v);
    if (!check.ok) {
      failures.push({ field, rule: `image-url-not-allowed:${check.reason}` });
      continue;
    }
    out[field] = v;
  }

  // Download URL: the binding policy of D1 is enforced at write time too.
  if (value.link !== undefined) {
    if (value.link === null || value.link === '') out.link = null;
    else if (typeof value.link !== 'string') failures.push({ field: 'link', rule: 'type:string' });
    else {
      const check = checkDownloadUrl(value.link);
      if (!check.ok) failures.push({ field: 'link', rule: `download-url-not-allowed:${check.reason}` });
      else out.link = value.link.trim();
    }
  }

  if (value.versionCode !== undefined && value.versionCode !== null) {
    const n = Number(value.versionCode);
    if (!Number.isInteger(n) || n < 0 || n > 2147483647) failures.push({ field: 'versionCode', rule: 'integer:0..2147483647' });
    else out.versionCode = n;
  } else if (value.versionCode === null) out.versionCode = null;

  if (value.packageName !== undefined && value.packageName !== null) {
    const p = String(value.packageName);
    if (p.length > 128 || !PACKAGE_RE.test(p)) failures.push({ field: 'packageName', rule: 'pattern:android-package' });
    else out.packageName = p;
  } else if (value.packageName === null) out.packageName = null;

  for (const field of ['published', 'featured']) {
    if (value[field] === undefined) continue;
    if (typeof value[field] !== 'boolean') failures.push({ field, rule: 'type:boolean' });
    else out[field] = value[field];
  }

  if (failures.length) {
    const hasUrlFailure = failures.some((f) => String(f.rule).startsWith('download-url-not-allowed'));
    const hasImageFailure = failures.some((f) => String(f.rule).startsWith('image-url-not-allowed'));
    if (hasUrlFailure && !hasImageFailure) {
      const err = e.validation(failures);
      err.code = 'download-url-not-allowed';
      throw err;
    }
    if (hasImageFailure && !hasUrlFailure) {
      const err = e.validation(failures);
      err.code = 'image-url-not-allowed';
      throw err;
    }
    throw e.validation(failures);
  }
  return out;
}

/** Fields of an app record that can never be changed by a PATCH (G2d). */
export const APP_IMMUTABLE_FIELDS = Object.freeze(['downloads', 'reviews', 'createdAt']);

/** Allowed body fields for G2b/G2d, so an unknown field is rejected before validation. */
export const APP_WRITE_FIELDS = Object.freeze([
  'name', 'icon', 'imageUrl', 'backgroundImageUrl', 'category', 'description', 'link', 'downloadType', 'published', 'featured',
  'developerName', 'fileSize', 'minAndroid', 'changelog', 'versionName', 'versionCode', 'packageName',
  'screenshot1', 'screenshot2', 'screenshot3', 'screenshot4', 'screenshot5'
]);
