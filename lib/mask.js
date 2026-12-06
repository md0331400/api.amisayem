/**
 * lib/mask.js — PII masking for admin responses (decision D-13, RTDB-DATA-MAPPING.md §4.6).
 * Masking is the DEFAULT. Unmasked values are returned only when `?unmasked=true` is passed AND the
 * `analytics:read-unmasked` capability is granted, and every such call is audit-logged.
 */

export function maskIp(ip) {
  const value = String(ip || '').trim();
  if (!value) return '';
  if (value.includes(':')) {
    const groups = value.split(':');
    return `${groups[0] || '0'}:${groups[1] || '0'}:***:***`;
  }
  const parts = value.split('.');
  if (parts.length !== 4) return '***';
  return `${parts[0]}.${parts[1]}.***.***`;
}

const BROWSERS = [
  ['Edg/', 'Edge'], ['OPR/', 'Opera'], ['SamsungBrowser', 'Samsung Browser'], ['Chrome/', 'Chrome'],
  ['Firefox/', 'Firefox'], ['Safari/', 'Safari']
];
const OSSES = [
  ['Windows NT', 'Windows'], ['Android', 'Android'], ['iPhone', 'iOS'], ['iPad', 'iOS'],
  ['Mac OS X', 'macOS'], ['CrOS', 'ChromeOS'], ['Linux', 'Linux']
];

/** User agent → "Chrome / Android" style family only; the raw string is never returned masked-side. */
export function maskUserAgent(userAgent) {
  const ua = String(userAgent || '');
  if (!ua) return '';
  let browser = 'Other';
  if (/curl\//i.test(ua)) browser = 'curl';
  else if (/bot|crawler|spider|slurp|bingpreview|headless/i.test(ua)) browser = 'Bot';
  else {
    for (const [needle, name] of BROWSERS) {
      if (ua.includes(needle)) {
        // "Safari/" also appears in Chrome's UA; Chrome is matched first above.
        if (needle === 'Safari/' && ua.includes('Chrome/')) continue;
        browser = name;
        break;
      }
    }
  }
  let os = 'Other';
  for (const [needle, name] of OSSES) {
    if (ua.includes(needle)) {
      os = name;
      break;
    }
  }
  return `${browser} / ${os}`;
}

/** `rahim@example.com` → `r***@***.com` (RTDB-DATA-MAPPING.md §4.3). */
export function maskEmail(email) {
  const value = String(email || '').trim();
  if (!value || !value.includes('@')) return value ? '***' : '';
  const [local, domain] = value.split('@');
  const tld = domain.includes('.') ? domain.slice(domain.lastIndexOf('.') + 1) : '';
  return `${local.slice(0, 1) || 'r'}***@***${tld ? `.${tld}` : ''}`;
}

/** `01712345678` → `017***678`. */
export function maskPhone(phone) {
  const value = String(phone || '').trim();
  if (value.length < 6) return value ? '***' : '';
  return `${value.slice(0, 3)}***${value.slice(-3)}`;
}

export function maskName(name) {
  const value = String(name || '').trim();
  if (!value) return '';
  if (value.length <= 2) return `${value.slice(0, 1)}***`;
  return `${value.slice(0, 1)}***${value.slice(-1)}`;
}
