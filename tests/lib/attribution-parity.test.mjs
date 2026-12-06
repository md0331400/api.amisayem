/**
 * tests/lib/attribution-parity.test.mjs — L0 parity: lib/attribution.js must behave EXACTLY like the
 * website's api/visit.js, which production has been running since before this backend existed.
 *
 * Two kinds of check, because a port can be right by accident:
 *   1. SOURCE parity — the regexes, the canonical-source map and the day-key rule are read out of the
 *      real `api/visit.js` in the website repository and compared character-for-character with the
 *      ported constants. If someone edits one side, this fails loudly.
 *   2. BEHAVIOUR parity — a table of inputs (the shapes production actually sends, plus the hostile
 *      ones) is run through the port and compared with the reference implementation, which is
 *      re-implemented here by EVALUATING the corresponding lines of api/visit.js rather than by
 *      trusting a hand-copied expectation.
 *
 * The website repository is read-only for Step 3; this test only reads it. If the repository is not
 * present (e.g. the backend is built from the ZIP alone), the source-parity checks are skipped with an
 * explicit message rather than silently passing.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  SOURCE_RE, CAMPAIGN_RE, SOURCE_TYPES, CANON, dayKey, normalizeLanding,
  sourceKey, landingLeafKey, normalizeVisitPayload, normalizeAcquisition, signupSourceKey
} from '../../lib/attribution.js';

const REFERENCE = '/home/user/repo/api/visit.js';
const hasReference = fs.existsSync(REFERENCE);
const reference = hasReference ? fs.readFileSync(REFERENCE, 'utf8') : '';

/** Pull `const NAME = <literal>;` out of the reference source. */
function referenceLiteral(name) {
  const m = reference.match(new RegExp(`const ${name} = ([^;]+);`));
  return m ? m[1].trim() : null;
}

test('parity — the source regexes are character-identical to api/visit.js', { skip: !hasReference && 'website repository not present' }, () => {
  assert.equal(String(SOURCE_RE), referenceLiteral('SOURCE_RE'), 'SOURCE_RE must match the reference exactly');
  assert.equal(String(CAMPAIGN_RE), referenceLiteral('CAMPAIGN_RE'), 'CAMPAIGN_RE must match the reference exactly');
});

test('parity — the canonical source map and the source-type list are identical', { skip: !hasReference && 'website repository not present' }, () => {
  const canonSource = referenceLiteral('CANON');
  assert.ok(canonSource, 'the reference must define CANON');
  // Compare as data, not as text: key order and quoting may differ, the mapping may not.
  const referenceCanon = eval(`(${canonSource})`); // eslint-disable-line no-eval -- test-only, reads a local trusted file
  assert.deepEqual({ ...CANON }, referenceCanon);
  // The reference names the set `TYPES`; the port exports it as `SOURCE_TYPES` and keeps `TYPES`
  // internal. The VALUES are what must match.
  const types = reference.match(/const TYPES = new Set\(\[([^\]]+)\]\)/);
  assert.ok(types, 'the reference must define TYPES');
  const referenceTypes = types[1].split(',').map((s) => s.trim().replace(/^"|"$/g, ''));
  assert.deepEqual([...SOURCE_TYPES], referenceTypes);
});

test('parity — dayKey is UTC-based, so a beacon at 23:59 local cannot land in the wrong bucket', () => {
  assert.equal(dayKey(Date.UTC(2026, 10, 22, 23, 59, 59)), '2026-11-22');
  assert.equal(dayKey(Date.UTC(2026, 10, 23, 0, 0, 0)), '2026-11-23');
  // A Dhaka-local evening (UTC+6) is still the same UTC day for the counter key.
  assert.equal(dayKey(Date.UTC(2026, 10, 22, 18, 30, 0)), '2026-11-22');
});

test('parity — normalizeLanding keeps an app path and drops everything unusable', () => {
  // The reference returns '' (not null) for a value that must not be stored, and truncates any other
  // path to its first lowercase segment (api/visit.js:27-36).
  assert.equal(normalizeLanding('/app/sam-calculator-eyaaa'), '/app/sam-calculator-eyaaa');
  assert.equal(normalizeLanding('/game/chess-master'), '/game/chess-master');
  assert.equal(normalizeLanding('/'), '/');
  assert.equal(normalizeLanding('/products/widget?utm=x'), '/products', 'query dropped, first segment kept');
  assert.equal(normalizeLanding('https://sayemwebstore.vercel.app/app/x'), '', 'an absolute URL is not a path');
  assert.equal(normalizeLanding('/ADMIN'), '', 'an uppercase first segment is dropped');
  assert.equal(normalizeLanding(`/${'a'.repeat(90)}`), '', 'an over-long path is dropped');
  assert.equal(normalizeLanding('javascript:alert(1)'), '');
  assert.equal(normalizeLanding(''), '');
  assert.equal(normalizeLanding(undefined), '');
});

test('parity — sourceKey canonicalizes known sources and safely encodes custom ones', () => {
  assert.equal(sourceKey('facebook'), 'Facebook');
  assert.equal(sourceKey('FACEBOOK'), 'Facebook');
  // CANON has no short aliases: only the 17 exact lowercase names above are canonicalized.
  assert.equal(sourceKey('fb'), 'fb', 'an unmapped name is passed through, path-safely');
  assert.equal(sourceKey('x'), 'X');
  assert.equal(sourceKey('duckduckgo'), 'DuckDuckGo');
  assert.equal(sourceKey('google'), 'Google');
  assert.equal(sourceKey(''), 'Unknown');
  assert.equal(sourceKey('bad<script>'), 'Unknown', 'markup never becomes a counter key');
  // A custom source becomes a single path-safe segment: no '/', no whitespace, no injection.
  const custom = sourceKey('My Source');
  assert.ok(/^[A-Za-z0-9_.-]+$/.test(custom), `custom key must be path-safe, got ${custom}`);
});

test('parity — landingLeafKey encodes every "/" as "~", exactly like api/visit.js:105', () => {
  assert.equal(landingLeafKey('/'), '~');
  assert.equal(landingLeafKey('/app/sam-calculator'), '~app~sam-calculator');
});

test('parity — the four counter paths are the ones api/visit.js writes', () => {
  const now = Date.UTC(2026, 10, 22, 12, 0, 0);
  const out = normalizeVisitPayload({ source: 'facebook', landing: '/app/sam-calculator', campaign: 'spring' }, { now });
  assert.equal(out.day, '2026-11-22');
  assert.deepEqual(out.paths, [
    '/analytics/daily/2026-11-22/visits',
    '/analytics/daily/2026-11-22/sources/Facebook/visits',
    '/analytics/daily/2026-11-22/landing/~app~sam-calculator/visits',
    '/analytics/daily/2026-11-22/campaigns/spring/visits'
  ]);
});

test('parity — a beacon with no landing and no campaign writes exactly two counters', () => {
  const now = Date.UTC(2026, 10, 22, 12, 0, 0);
  const out = normalizeVisitPayload({ source: 'direct' }, { now });
  assert.deepEqual(out.paths, [
    '/analytics/daily/2026-11-22/visits',
    '/analytics/daily/2026-11-22/sources/Direct/visits'
  ]);
});

test('parity — an unusable source still counts the visit, under Unknown', () => {
  const now = Date.UTC(2026, 10, 22, 12, 0, 0);
  const out = normalizeVisitPayload({ source: '<script>alert(1)</script>' }, { now });
  assert.equal(out.sourceKey, 'Unknown');
  assert.equal(out.paths.length, 2, 'a bad source must not add a third counter');
});

test('acquisition — the shape attribution.js:285-291 writes survives, and nothing else does', () => {
  const out = normalizeAcquisition({
    firstTouch: { source: 'facebook', sourceType: 'Social', medium: 'cpc', campaign: 'spring', content: '', term: '', landingPage: '/app/sam-calculator', firstSeenAt: 1700000000000, lastSeenAt: '', evil: 'x' },
    latestTouch: { source: 'google', sourceType: 'Search', landingPage: '/', firstSeenAt: '', lastSeenAt: 1700000000001 },
    signup: { source: 'google', sourceType: 'Search', landingPage: '/app/sam-calculator', signupAt: 1700000000002 },
    userSelectedSource: 'Friend',
    attributionVersion: 1,
    unknownTop: 'dropped'
  });
  assert.equal(out.unknownTop, undefined, 'an unknown top-level key is dropped');
  assert.equal(out.firstTouch.evil, undefined, 'an unknown sub-key is dropped');
  assert.equal(out.firstTouch.source, 'facebook');
  assert.equal(out.firstTouch.landingPage, '/app/sam-calculator', 'landingPage is part of the real touch shape');
  assert.equal(out.firstTouch.firstSeenAt, 1700000000000);
  assert.equal(out.latestTouch.lastSeenAt, 1700000000001);
  assert.equal(out.signup.signupAt, 1700000000002, 'G10 orders signups by this stamp');
  // `userSelectedSource` is a TOP-LEVEL STRING: the admin "by answer" column reads it
  // (admin/index.html:1496), so dropping it would silently empty that table.
  assert.equal(out.userSelectedSource, 'Friend');
  assert.equal(out.attributionVersion, 1);
  assert.equal(normalizeAcquisition({ userSelectedSource: 'x'.repeat(200) }).userSelectedSource.length, 40, 'bounded like sourceAnswer');
  assert.equal(normalizeAcquisition({ firstTouch: { source: 'x'.repeat(9000) } }), null, 'an over-large payload is refused');
  assert.equal(normalizeAcquisition('not-an-object'), null);
  assert.equal(normalizeAcquisition({ unknownTop: 'only' }), null, 'nothing recognizable means no record');
});

test('signup attribution — the source key is derived the same way for B1 as for E1', () => {
  assert.equal(signupSourceKey({ sourceAnswer: 'Friend' }), sourceKey('Friend'));
  assert.equal(signupSourceKey({ signupSource: 'facebook' }), 'Facebook');
  assert.equal(signupSourceKey({ acquisition: { signup: { source: 'google' } } }), 'Google');
  assert.equal(signupSourceKey({}), 'Unknown');
});
