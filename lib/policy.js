/**
 * lib/policy.js — URL host policy and advertisement-code sanitising (plan task S3-05).
 *
 * This is a faithful PORT of the website's `seo-utils.js` implementation (the contract names it as
 * the single source of truth: API-CONTRACT.md A1/A6/D1 and §8.1 of the review report). The website
 * repository is a different deployment, so the logic is copied verbatim rather than imported; a
 * parity test in `tests/unit/policy-parity.test.mjs` runs both implementations side by side whenever
 * the website source is reachable, so the two can never silently drift.
 *
 * Nothing here renders HTML. Ad markup is parsed and REBUILT as structured data; the raw string is
 * never forwarded to a public caller.
 */

export const DOWNLOAD_HOST_ALLOWLIST = [
  'github.com',
  'release-assets.githubusercontent.com',
  'objects.githubusercontent.com',
  'raw.githubusercontent.com'
];

export const IMAGE_HOST_ALLOWLIST = [
  'cdn.phototourl.com',
  'github.com',
  'raw.githubusercontent.com',
  'release-assets.githubusercontent.com',
  'objects.githubusercontent.com',
  'camo.githubusercontent.com',
  'sayemwebstore.vercel.app',
  'sayemadmin.vercel.app',
  'i.imgur.com',
  'images.unsplash.com'
];

export const AD_SCRIPT_HOST_ALLOWLIST = ['effectivecpmnetwork.com'];

const RESERVED_TEST_SUFFIXES = ['.test', '.example', '.localhost', '.invalid'];
const LOOPBACK_HOSTNAMES = ['localhost', '127.0.0.1', '::1'];
const MAX_URL_LENGTH = 2048;

const AD_SAFE_SCRIPT_ATTRS = new Set([
  'src', 'async', 'defer', 'type', 'id', 'class', 'charset', 'crossorigin', 'referrerpolicy'
]);
export const AD_MAX_LENGTH = 20000;
const AD_MAX_SCRIPTS = 12;

export function hostnameOf(url) {
  try {
    return new URL(String(url)).hostname.toLowerCase().replace(/^\[|\]$/g, '');
  } catch {
    return '';
  }
}

export function isTestOnlyHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return false;
  if (LOOPBACK_HOSTNAMES.includes(h)) return true;
  return RESERVED_TEST_SUFFIXES.some((suffix) => h === suffix.slice(1) || h.endsWith(suffix));
}

/** Suffix match: "cdn.example.com" matches allowlist entry "example.com". */
export function hostMatchesAllowlist(hostname, allowlist) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return false;
  return (allowlist || []).some((entry) => {
    const entryName = String(entry).toLowerCase().replace(/^\*\./, '');
    return h === entryName || h.endsWith(`.${entryName}`);
  });
}

/** Structure only (scheme, host, credentials, length, control characters) — no allowlist. */
export function checkUrlStructure(url) {
  const u = String(url === undefined || url === null ? '' : url).trim();
  if (!u) return { ok: false, reason: 'empty' };
  if (u.length > MAX_URL_LENGTH) return { ok: false, reason: 'too-long' };
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u0020\u007f]/.test(u)) return { ok: false, reason: 'control-character' };
  let parsed;
  try {
    parsed = new URL(u);
  } catch {
    return { ok: false, reason: 'unparsable' };
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return { ok: false, reason: 'missing-host' };
  if (parsed.username || parsed.password) return { ok: false, reason: 'credentials-in-url', host };
  const testHost = isTestOnlyHost(host);
  if (parsed.protocol !== 'https:') {
    if (parsed.protocol === 'http:' && testHost) return { ok: true, url: parsed, host, testHost };
    return { ok: false, reason: parsed.protocol === 'http:' ? 'insecure-scheme' : 'disallowed-scheme', host };
  }
  return { ok: true, url: parsed, host, testHost };
}

function checkUrlAgainstPolicy(url, allowlist) {
  const base = checkUrlStructure(url);
  if (!base.ok) return base;
  if (!base.testHost && !hostMatchesAllowlist(base.host, allowlist)) {
    return { ok: false, reason: 'host-not-allowlisted', host: base.host };
  }
  return base;
}

export function checkDownloadUrl(url) {
  return checkUrlAgainstPolicy(url, DOWNLOAD_HOST_ALLOWLIST);
}

export function checkAssetUrl(url) {
  return checkUrlAgainstPolicy(url, IMAGE_HOST_ALLOWLIST);
}

export function isSafeDownloadUrl(url) {
  return checkDownloadUrl(url).ok;
}

export function isSafeAssetUrl(url) {
  return checkAssetUrl(url).ok;
}

export function explainUrlRejection(check, kind = 'download') {
  if (!check || check.ok) return '';
  const allowlist = kind === 'image' ? IMAGE_HOST_ALLOWLIST : DOWNLOAD_HOST_ALLOWLIST;
  switch (check.reason) {
    case 'empty': return 'A URL is required.';
    case 'too-long': return `URLs must be ${MAX_URL_LENGTH} characters or fewer.`;
    case 'control-character': return 'URL contains a control character or space.';
    case 'unparsable': return 'URL could not be parsed.';
    case 'missing-host': return 'URL has no host.';
    case 'credentials-in-url': return 'URL must not embed a username or password.';
    case 'insecure-scheme': return 'URL must use https:// (plain http:// is not accepted).';
    case 'disallowed-scheme': return 'Only https:// URLs are accepted.';
    case 'host-not-allowlisted':
      return `Host "${check.host}" is not on the approved ${kind} host list (${allowlist.join(', ')}).`;
    default: return 'URL rejected.';
  }
}

/**
 * Parse untrusted advertisement markup into structured data.
 * Returns `{ scripts:[{src, attrs}], dropped:[reason…], length }` — exactly the website's shape.
 */
export function sanitizeAdCode(code) {
  const result = { scripts: [], dropped: [], length: 0 };
  const raw = String(code === undefined || code === null ? '' : code).trim();
  result.length = raw.length;
  if (!raw) return result;
  if (raw.length > AD_MAX_LENGTH) {
    result.dropped.push('ad-code-too-long');
    return result;
  }

  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  const found = [];
  let m;
  while ((m = scriptRe.exec(raw)) !== null) {
    found.push({ attrText: m[1] || '', body: (m[2] || '').trim() });
    if (found.length > AD_MAX_SCRIPTS) {
      result.dropped.push('too-many-scripts');
      break;
    }
  }

  for (const tag of found) {
    if (tag.body) {
      result.dropped.push('inline-script-body');
      continue;
    }
    const srcMatch = /\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(tag.attrText);
    if (!srcMatch) {
      result.dropped.push('script-without-src');
      continue;
    }
    const src = String(srcMatch[1] ?? srcMatch[2] ?? srcMatch[3] ?? '').trim();
    const structure = checkUrlStructure(src);
    if (!structure.ok) {
      result.dropped.push(`script-src-rejected:${structure.reason}`);
      continue;
    }
    if (!structure.testHost && !hostMatchesAllowlist(structure.host, AD_SCRIPT_HOST_ALLOWLIST)) {
      result.dropped.push('script-host-not-allowlisted');
      continue;
    }

    const attrs = {};
    const attrRe = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*(?:=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g;
    let a;
    while ((a = attrRe.exec(tag.attrText)) !== null) {
      const name = String(a[1]).toLowerCase();
      const value = String(a[2] ?? a[3] ?? a[4] ?? '').trim();
      if (name === 'src') continue;
      if (!AD_SAFE_SCRIPT_ATTRS.has(name)) {
        result.dropped.push(`unsafe-attr:${name}`);
        continue;
      }
      if (name === 'type' && value && !/^(module|text\/javascript)$/i.test(value)) {
        result.dropped.push('unsafe-attr:type');
        continue;
      }
      attrs[name] = value;
    }
    result.scripts.push({ src, attrs });
  }

  const residue = raw.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, '').trim();
  if (residue) result.dropped.push('non-script-markup');
  if (!found.length) result.dropped.push('no-script-tags');
  return result;
}

/** The 7 advertisement placements defined by `AD_PLACEMENTS` in the website's `app.js:1424`. */
export const AD_PLACEMENTS = Object.freeze([
  'home_top', 'home_mid', 'home_bottom', 'games_top', 'apps_top', 'detail_bottom', 'floating'
]);

/** Single comparison rule for update checks (`seo-utils.js` `resolveUpdateStatus`). */
export function resolveUpdateStatus(installedVersionCode, latestVersionCode) {
  const installed = Number(installedVersionCode);
  const latest = Number(latestVersionCode);
  if (!Number.isFinite(installed) || !Number.isFinite(latest) || latest <= 0) {
    return { updateAvailable: false, reason: 'missing' };
  }
  if (latest > installed) return { updateAvailable: true, reason: 'update' };
  if (latest === installed) return { updateAvailable: false, reason: 'up-to-date' };
  return { updateAvailable: false, reason: 'newer-installed' };
}
