/**
 * lib/catalog.js — catalogue derivation rules ported verbatim from the website's `seo-utils.js`
 * (slug building, app/game routing, honest rating aggregation). The contract requires these rules to
 * be copied, not reinvented, so `/app/{slug}` vs `/game/{slug}`, the sitemap and JSON-LD stay stable.
 */

export function isGameApp(app) {
  return String((app && app.category) || '').toLowerCase().includes('game');
}

/** "app" for regular apps, "game" for games — based on the real category. */
export function appTypeSegment(app) {
  return isGameApp(app) ? 'game' : 'app';
}

/** `"app" | "game"` — the value the public API exposes as `type`. */
export function appType(app) {
  return appTypeSegment(app);
}

export function slugify(name, fallbackKey = '') {
  const base = String(name || '')
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60)
    .replace(/-+$/g, '');
  if (base) return base;
  const keyTail = String(fallbackKey || '').replace(/[^a-zA-Z0-9]/g, '').slice(-6).toLowerCase();
  return keyTail ? `app-${keyTail}` : 'app';
}

/**
 * Deterministic slug index over the whole catalogue. Duplicate names are disambiguated with a key
 * suffix so the same slug is produced by the website, by this backend and by the sitemap function.
 * @param {Array<{key:string, name?:string}>} apps
 */
export function buildAppSlugIndex(apps) {
  const list = Array.isArray(apps) ? apps.filter((a) => a && a.key) : [];
  const groups = new Map();
  for (const app of list) {
    const base = slugify(app.name, app.key);
    if (!groups.has(base)) groups.set(base, []);
    groups.get(base).push(app);
  }

  const byKey = new Map();
  const bySlug = new Map();
  for (const [base, members] of groups) {
    if (members.length === 1) {
      byKey.set(members[0].key, base);
      bySlug.set(base, members[0].key);
    } else {
      for (const app of members) {
        const suffix =
          String(app.key).replace(/[^a-zA-Z0-9]/g, '').slice(-5).toLowerCase() ||
          String(members.indexOf(app));
        const unique = `${base}-${suffix}`;
        byKey.set(app.key, unique);
        if (!bySlug.has(unique)) bySlug.set(unique, app.key);
      }
    }
  }
  return { byKey, bySlug };
}

/** Public website path for an app: `/app/{slug}` or `/game/{slug}`. */
export function getAppPath(app, slugIndex) {
  if (!app || !slugIndex) return '/';
  const slug = slugIndex.byKey.get(app.key);
  if (!slug) return '/';
  return `/${appTypeSegment(app)}/${slug}`;
}

/**
 * Average rating from REAL reviews only. `null` when there are none — never 0, never fabricated.
 * A legacy numeric `rating` field is honoured only when it is > 0 and <= 5.
 */
export function getAverageRating(app) {
  if (!app) return null;
  const reviews = app.reviews && typeof app.reviews === 'object' ? app.reviews : {};
  const values = Object.values(reviews)
    .map((r) => Number(r && r.rating))
    .filter((n) => Number.isFinite(n) && n > 0 && n <= 5);
  if (values.length) {
    return Number((values.reduce((s, n) => s + n, 0) / values.length).toFixed(1));
  }
  const legacy = Number(app.rating);
  if (Number.isFinite(legacy) && legacy > 0 && legacy <= 5) return Number(legacy.toFixed(1));
  return null;
}

export function getReviewCount(app) {
  const reviews = (app && app.reviews) || {};
  return Object.values(reviews).filter((r) => r && Number(r.rating) > 0).length;
}

export function getReviewList(app) {
  const reviews = (app && app.reviews) || {};
  return Object.entries(reviews)
    .map(([id, r]) => ({ id, ...(r || {}) }))
    .filter((r) => r && Number(r.rating) > 0)
    .sort((a, b) => (Number(b.date) || 0) - (Number(a.date) || 0));
}

/** `screenshot1…screenshot5` → ordered array with empties dropped (A1 `screenshots`). */
export function screenshotList(app) {
  const out = [];
  for (let i = 1; i <= 5; i += 1) {
    const value = app && app[`screenshot${i}`];
    if (typeof value === 'string' && value.trim()) out.push(value.trim());
  }
  return out;
}

/** Turn an RTDB `apps` node into an array of `{key, …record}`. */
export function appsToArray(node) {
  if (!node || typeof node !== 'object') return [];
  return Object.entries(node)
    .filter(([, value]) => value && typeof value === 'object')
    .map(([key, value]) => ({ key, ...value }));
}
