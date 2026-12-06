/**
 * tests/service/admin-totp-bootstrap.test.mjs — L1 service tests for the shell-only TOTP
 * first-enrollment bootstrap (tools/admin-totp-bootstrap.mjs + bootstrapPendingEnrollment).
 *
 * OFFLINE: fake in-memory RTDB, generated placeholder credentials, no network, no Firebase.
 * The CLI script itself is never executed here — only its exported `isInteractiveEnvironment`
 * helper is imported (its main() is guarded and does not run on import). Per BL-5 these results
 * say nothing about production — Admin-SDK execution stays UNVERIFIED.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeScenario, testConfig, TEST_PASSWORD } from '../helpers/context.js';
import * as adminAuth from '../../lib/services/admin-auth.js';
import { bootstrapPendingEnrollment, validateAdminKey } from '../../lib/services/admin-totp.js';
import { isInteractiveEnvironment } from '../../tools/admin-totp-bootstrap.mjs';
import { newEnrollment, totpAt, decryptSecret, generateRecoveryCodes, hashRecoveryCodes, PENDING_TTL_MS } from '../../lib/totp.js';

/**
 * A scenario with an admin record (and optionally a TOTP record), but no session and no
 * `credentials/admin` record — so F1 verifies the password against the env break-glass verifier.
 * The default admin matches the test config's trusted identity on all three checks
 * (email `admin@example.test`, username `admin1`, uid `uid-allowed-1`).
 */
function bootstrapScenario({ email = 'admin@example.test', username = 'admin1', uid = 'uid-allowed-1', mapUid = true, totp = null, adminKey = 'admin1', config = null, env = null } = {}) {
  const seed = {};
  const scenario = makeScenario({ ...(config ? { config } : env ? { env } : {}), seed });
  const adminRecord = { email, username };
  if (uid) adminRecord.uid = uid;
  seed.admins = { [adminKey]: adminRecord };
  if (mapUid && uid) seed.adminUids = { [uid]: adminKey };
  if (totp) seed.adminTotp = { [adminKey]: totp };
  scenario.adminKey = adminKey;
  scenario.seed = seed;
  return scenario;
}

/** Build a TOTP record with `newEnrollment`, optionally backdated (for the expired case). */
function totpRecord(config, { now, status = 'pending' } = {}) {
  const enrollment = newEnrollment({ masterKey: config.totp.masterKey, issuer: config.totp.issuer, label: config.totp.label, accountName: 'admin@example.test', now });
  enrollment.record.status = status;
  return enrollment;
}

/**
 * Run `fn` and capture the ApiError it must throw. `assert.rejects` resolves to `undefined` on Node
 * 20, so assertions about the error's status/code/details are made explicitly here instead.
 */
async function capture(fn, validator) {
  let err = null;
  try {
    const value = await fn();
    assert.fail(`expected a rejection, got ${JSON.stringify(value)}`);
  } catch (caught) {
    if (caught && caught.code === 'ERR_ASSERTION') throw caught;
    err = caught;
  }
  assert.ok(err instanceof Error, 'the rejection must be an Error');
  if (validator) assert.equal(validator(err), true, `validator rejected: ${err.status} ${err.code} ${JSON.stringify(err.details)}`);
  return err;
}

async function doLogin(scenario, overrides = {}) {
  const body = { identifier: overrides.identifier ?? 'admin@example.test', password: overrides.password ?? TEST_PASSWORD };
  return adminAuth.login(scenario.ctx({ now: overrides.now, method: 'POST', url: '/v1/admin/auth/login', body }), body);
}

async function doTotp(scenario, challengeToken, code, overrides = {}) {
  const body = { challengeToken, code: code ?? null, recoveryCode: overrides.recoveryCode ?? null };
  return adminAuth.totp(scenario.ctx({ now: overrides.now, method: 'POST', url: '/v1/admin/auth/totp', body }), body);
}

async function bootstrap(scenario, adminKey = 'admin1', options = {}) {
  return bootstrapPendingEnrollment(scenario.ctx({}), adminKey, options);
}

// ------------------------------------------------------------------ dry run

test('bootstrap — dry-run writes nothing and returns a plan, never a secret', async () => {
  const s = bootstrapScenario();
  const before = s.dbAdmin.snapshot();
  const plan = await bootstrap(s, 'admin1', { dryRun: true });
  assert.equal(plan.dryRun, true);
  assert.equal(plan.adminKey, 'admin1');
  assert.equal(plan.currentState, 'none');
  assert.equal(plan.wouldReplaceExpired, false);
  assert.equal('secret' in plan, false, 'a dry run must never return a secret');
  assert.deepEqual(s.dbAdmin.snapshot(), before, 'dry run must not write');
  assert.equal(await s.dbAdmin.get('/adminTotp/admin1'), null);
  assert.equal(await s.dbAdmin.get('/auditLog'), null, 'dry run must not audit either');
});

test('bootstrap — dry-run with an expired pending record leaves Firebase data completely unchanged', async () => {
  const s = bootstrapScenario();
  const old = totpRecord(s.config, { now: s.base.now - 16 * 60 * 1000, status: 'pending' });
  await s.dbAdmin.set('/adminTotp/admin1', old.record);
  const before = s.dbAdmin.snapshot();
  const plan = await bootstrap(s, 'admin1', { dryRun: true });
  assert.equal(plan.dryRun, true);
  assert.equal(plan.currentState, 'expired-pending');
  assert.equal(plan.wouldReplaceExpired, true, 'dry run must report that --apply would replace the expired pending');
  assert.equal('secret' in plan, false, 'a dry run must never return a secret');
  assert.deepEqual(s.dbAdmin.snapshot(), before, 'dry run must not write — not even an expired pending record');
  const stored = await s.dbAdmin.get('/adminTotp/admin1');
  assert.equal(stored.ct, old.record.ct, 'the expired pending record is untouched');
  assert.equal(stored.createdAt, old.record.createdAt, 'the expired record is byte-identical');
  assert.equal(await s.dbAdmin.get('/auditLog'), null, 'dry run must not audit either');
});

test('bootstrap — dry-run refuses an active enrollment without writing', async () => {
  const s = bootstrapScenario();
  await s.dbAdmin.set('/adminTotp/admin1', totpRecord(s.config, { now: s.base.now, status: 'active' }).record);
  const before = s.dbAdmin.snapshot();
  const err = await capture(() => bootstrap(s, 'admin1', { dryRun: true }));
  assert.equal(err.status, 409);
  assert.equal(err.code, 'totp-already-enrolled');
  assert.deepEqual(s.dbAdmin.snapshot(), before, 'a refused dry run must not write');
});

// ------------------------------------------------------------------ admin-key validation

const ADMIN_KEY_RULE = "adminKey must be 1-64 characters: letters, digits, '-' or '_' only";

/** Assert `validateAdminKey` throws the repo's validation error for `value`, without echoing it.
 * The no-echo proof is exact equality: the message, the fields array and the reason are all
 * fixed strings that do not depend on the input, so the supplied value cannot appear in them.
 * (A substring check on the serialized error is wrong here — the JSON syntax itself contains
 * `[`, `]` and the fixed reason text contains spaces.) */
function assertInvalidKey(value) {
  let err = null;
  try {
    validateAdminKey(value);
  } catch (caught) {
    err = caught;
  }
  assert.ok(err, `validateAdminKey(${JSON.stringify(value)}) must throw`);
  assert.equal(err.status, 422);
  assert.equal(err.code, 'validation-failed');
  assert.equal(err.message, 'validation-failed', 'the message must be the fixed code, never the supplied value');
  assert.deepEqual(err.details.fields, [{ field: 'adminKey', rule: 'admin-key-format' }]);
  assert.equal(err.details.reason, ADMIN_KEY_RULE, 'the reason must be the fixed rule text, never the supplied value');
}

test('validateAdminKey — accepts valid keys', () => {
  assert.equal(validateAdminKey('admin1'), 'admin1');
  assert.equal(validateAdminKey('admin-1_x'), 'admin-1_x');
  assert.equal(validateAdminKey('a'), 'a');
  assert.equal(validateAdminKey('A-Z_9'), 'A-Z_9');
  assert.equal(validateAdminKey('a'.repeat(64)), 'a'.repeat(64));
});

test('validateAdminKey — rejects invalid characters', () => {
  for (const bad of ['.', '#', '$', '[', ']', '/', 'a b', 'a\nb', 'a\tb', 'admin1.', 'a/b', 'a#b', 'a$b', 'a[b', 'a]b', 'a\x00b']) {
    assertInvalidKey(bad);
  }
});

test('validateAdminKey — rejects empty and whitespace values', () => {
  for (const bad of ['', ' ', '   ', '\t', '\n']) {
    assertInvalidKey(bad);
  }
});

test('validateAdminKey — rejects leading and trailing whitespace (never trims)', () => {
  for (const bad of [' admin1', 'admin1 ', ' admin1 ']) {
    assertInvalidKey(bad);
  }
});

test('validateAdminKey — rejects path traversal attempts', () => {
  for (const bad of ['..', '../admin1', 'admin1/../x', 'a/../b', '..\\admin1']) {
    assertInvalidKey(bad);
  }
});

test('validateAdminKey — rejects length over 64, accepts exactly 64', () => {
  assertInvalidKey('a'.repeat(65));
  assertInvalidKey('a'.repeat(100));
  assert.equal(validateAdminKey('a'.repeat(64)), 'a'.repeat(64));
});

test('validateAdminKey — rejects non-string values', () => {
  for (const bad of [null, undefined, 123, {}, []]) {
    assertInvalidKey(bad);
  }
});

test('bootstrap — an invalid admin key performs no database read or write', async () => {
  const s = bootstrapScenario();
  const before = s.dbAdmin.snapshot();
  for (const bad of ['../admin1', ' admin1 ', 'admin1/x', '']) {
    const err = await capture(() => bootstrap(s, bad));
    assert.equal(err.status, 422);
    assert.equal(err.code, 'validation-failed');
    assert.equal(err.message, 'validation-failed', 'the message must be the fixed code, never the supplied value');
    assert.deepEqual(err.details.fields, [{ field: 'adminKey', rule: 'admin-key-format' }]);
    assert.equal(err.details.reason, ADMIN_KEY_RULE, 'the reason must be the fixed rule text, never the supplied value');
  }
  assert.deepEqual(s.dbAdmin.snapshot(), before, 'an invalid key must not read or write the database');
  assert.equal(await s.dbAdmin.get('/auditLog'), null, 'an invalid key must not audit either');
});

test('bootstrap — valid keys with "-" and "_" and a 64-character key bootstrap successfully', async () => {
  for (const key of ['admin-1_x', 'a'.repeat(64)]) {
    const s = bootstrapScenario({ adminKey: key });
    const out = await bootstrap(s, key);
    assert.equal(out.status, 'pending');
    const stored = await s.dbAdmin.get(`/adminTotp/${key}`);
    assert.equal(stored.status, 'pending');
  }
});

// ------------------------------------------------------------------ state guards

test('bootstrap — refuses an already-active enrollment (apply)', async () => {
  const s = bootstrapScenario();
  const existing = totpRecord(s.config, { now: s.base.now, status: 'active' });
  await s.dbAdmin.set('/adminTotp/admin1', existing.record);
  const err = await capture(() => bootstrap(s, 'admin1'));
  assert.equal(err.status, 409);
  assert.equal(err.code, 'totp-already-enrolled');
  assert.equal(err.details.reason, 'use-break-glass-script');
  const stored = await s.dbAdmin.get('/adminTotp/admin1');
  assert.equal(stored.status, 'active');
  assert.equal(stored.ct, existing.record.ct, 'the active record is untouched');
});

test('bootstrap — refuses an existing valid (unexpired) pending enrollment', async () => {
  const s = bootstrapScenario();
  const existing = totpRecord(s.config, { now: s.base.now, status: 'pending' });
  await s.dbAdmin.set('/adminTotp/admin1', existing.record);
  const err = await capture(() => bootstrap(s, 'admin1'));
  assert.equal(err.status, 409);
  assert.equal(err.code, 'totp-pending-exists');
  assert.equal(err.details.reason, 'pending-enrollment-exists');
  const stored = await s.dbAdmin.get('/adminTotp/admin1');
  assert.equal(stored.ct, existing.record.ct, 'the pending record is untouched');
});

test('bootstrap — replaces an expired pending enrollment', async () => {
  const s = bootstrapScenario();
  const old = totpRecord(s.config, { now: s.base.now - 16 * 60 * 1000, status: 'pending' });
  await s.dbAdmin.set('/adminTotp/admin1', old.record);
  const out = await bootstrap(s, 'admin1');
  assert.equal(out.status, 'pending');
  const stored = await s.dbAdmin.get('/adminTotp/admin1');
  assert.equal(stored.status, 'pending');
  assert.notEqual(stored.ct, old.record.ct, 'the expired secret is replaced, not reused');
  assert.equal(decryptSecret(stored, s.config.totp.masterKey), out.secret);
});

// ------------------------------------------------------------------ trusted identity

test('bootstrap — trusted identity: a matching email is enough', async () => {
  const s = bootstrapScenario({ email: 'admin@example.test', username: 'someone-else', uid: 'uid-other', mapUid: false });
  const out = await bootstrap(s, 'admin1');
  assert.equal(out.status, 'pending');
});

test('bootstrap — trusted identity: a matching username is enough', async () => {
  const s = bootstrapScenario({ email: 'other@example.test', username: 'admin1', uid: 'uid-other', mapUid: false });
  const out = await bootstrap(s, 'admin1');
  assert.equal(out.status, 'pending');
});

test('bootstrap — trusted identity: a uid in ADMIN_ALLOWED_UIDS is enough', async () => {
  const s = bootstrapScenario({ email: 'other@example.test', username: 'other', uid: 'uid-allowed-1', mapUid: true });
  const out = await bootstrap(s, 'admin1');
  assert.equal(out.status, 'pending');
});

test('bootstrap — trusted identity: refusal when nothing matches (fail closed)', async () => {
  const s = bootstrapScenario({ email: 'other@example.test', username: 'other', uid: 'uid-other', mapUid: false });
  const err = await capture(() => bootstrap(s, 'admin1'));
  assert.equal(err.status, 403);
  assert.equal(err.code, 'forbidden');
  assert.equal(err.details.reason, 'admin-not-trusted');
  assert.equal(await s.dbAdmin.get('/adminTotp/admin1'), null, 'a refused bootstrap writes nothing');
  assert.equal(await s.dbAdmin.get('/auditLog'), null, 'a refused bootstrap audits nothing');
});

test('bootstrap — trusted identity: empty values never match', async () => {
  // Without the non-empty guard, '' === '' would let an admin with no email/username pass
  // against an empty config identity. Build the config with empty identities directly.
  const baseConfig = testConfig();
  const emptyIdentityConfig = { ...baseConfig, admin: { ...baseConfig.admin, email: '', username: '' } };
  const s = bootstrapScenario({ email: '', username: '', uid: 'uid-other', mapUid: false, config: emptyIdentityConfig });
  const err = await capture(() => bootstrap(s, 'admin1'));
  assert.equal(err.status, 403);
  assert.equal(err.details.reason, 'admin-not-trusted');
  assert.equal(await s.dbAdmin.get('/adminTotp/admin1'), null);
});

test('bootstrap — a missing admin record is a 404 and writes nothing', async () => {
  const s = bootstrapScenario();
  const err = await capture(() => bootstrap(s, 'no-such-admin'));
  assert.equal(err.status, 404);
  assert.equal(err.code, 'admin-not-found');
  assert.equal(await s.dbAdmin.get('/adminTotp/no-such-admin'), null);
});

// ------------------------------------------------------------------ record format

test('bootstrap — creates a valid encrypted pending record', async () => {
  const s = bootstrapScenario();
  const out = await bootstrap(s, 'admin1');
  assert.equal(out.status, 'pending');
  assert.match(out.secret, /^[A-Z2-7]{32}$/, 'a 32-character base32 secret');
  assert.ok(out.otpauthUrl.startsWith('otpauth://totp/'), 'an otpauth URL');
  assert.ok(out.qrSvg.includes('<svg'), 'an inline SVG QR');
  assert.equal(out.expiresAt, s.base.now + PENDING_TTL_MS, 'the 15-minute TTL');

  const stored = await s.dbAdmin.get('/adminTotp/admin1');
  assert.equal(stored.status, 'pending');
  assert.equal(stored.alg, 'aes-256-gcm');
  assert.equal(stored.v, 1);
  assert.ok(typeof stored.iv === 'string' && stored.iv.length > 0);
  assert.ok(typeof stored.tag === 'string' && stored.tag.length > 0);
  assert.ok(typeof stored.ct === 'string' && stored.ct.length > 0);
  assert.equal(stored.lastAcceptedStep, 0);
  assert.equal(stored.createdAt, s.base.now);
  assert.equal(await s.dbAdmin.get('/adminTotp/admin1/recovery'), null, 'no recovery codes yet');
  assert.equal(decryptSecret(stored, s.config.totp.masterKey), out.secret, 'decrypts to the returned secret');
  assert.equal(JSON.stringify(stored).includes(out.secret), false, 'no plaintext secret in the stored record');

  // The audit entry is a tool actor with metadata only — never the secret.
  const auditEntries = Object.values((await s.dbAdmin.get('/auditLog')) || {});
  const enrollEntry = auditEntries.find((entry) => entry.action === 'admin.totp.enroll');
  assert.ok(enrollEntry, 'the bootstrap is audited');
  assert.equal(enrollEntry.actor.type, 'tool');
  assert.equal(enrollEntry.actor.tool, 'admin-totp-bootstrap');
  assert.equal(enrollEntry.meta.status, 'pending');
  assert.equal(enrollEntry.meta.kind, 'bootstrap');
  assert.equal(JSON.stringify(enrollEntry).includes(out.secret), false, 'the audit entry never carries the secret');
});

// ------------------------------------------------------------------ write failure + CI guard + no sessions

test('bootstrap — a database write failure never returns the secret', async () => {
  const s = bootstrapScenario();
  const originalSet = s.dbAdmin.set.bind(s.dbAdmin);
  s.dbAdmin.set = async (path, value) => {
    if (String(path).startsWith('/adminTotp/')) throw new Error('simulated write failure');
    return originalSet(path, value);
  };
  const err = await capture(() => bootstrap(s, 'admin1'));
  assert.equal(err.message, 'simulated write failure');
  assert.equal(await s.dbAdmin.get('/adminTotp/admin1'), null, 'no record was written');
  assert.equal(await s.dbAdmin.get('/auditLog'), null, 'no audit entry for a failed write');
});

test('bootstrap — CI / non-interactive environments abort (helper)', () => {
  const tty = { isTTY: true };
  const piped = { isTTY: false };
  assert.equal(isInteractiveEnvironment({ env: {}, stdout: tty }), true, 'an interactive terminal runs');
  assert.equal(isInteractiveEnvironment({ env: {}, stdout: piped }), false, 'piped output aborts');
  assert.equal(isInteractiveEnvironment({ env: {}, stdout: undefined }), false, 'no stdout aborts');
  assert.equal(isInteractiveEnvironment({ env: { CI: 'true' }, stdout: tty }), false, 'CI aborts');
  assert.equal(isInteractiveEnvironment({ env: { GITHUB_ACTIONS: 'true' }, stdout: tty }), false, 'GitHub Actions aborts');
  assert.equal(isInteractiveEnvironment({ env: { GITLAB_CI: '1' }, stdout: tty }), false, 'GitLab CI aborts');
  assert.equal(isInteractiveEnvironment({ env: { CI: 'false' }, stdout: tty }), true, 'an explicit CI=false is not CI');
  assert.equal(isInteractiveEnvironment({ env: { CI: '' }, stdout: tty }), true, 'an empty CI value is not CI');
});

test('bootstrap — never creates a session and never touches credentials', async () => {
  const s = bootstrapScenario();
  const out = await bootstrap(s, 'admin1');
  assert.equal('sessionToken' in out, false);
  assert.equal(await s.dbAdmin.get('/adminSessions'), null, 'no session is created');
  assert.equal(await s.dbAdmin.get('/credentials/admin/admin1'), null, 'credentials are untouched');
  assert.equal(await s.dbAdmin.get('/credentials'), null, 'no credentials node is created');
});

// ------------------------------------------------------------------ F1 / F2 integration

test('F1/F2 — a bootstrap pending enrollment activates through F2', async () => {
  const s = bootstrapScenario();
  const out = await bootstrap(s, 'admin1');

  // F1 accepts the pending state and issues a challenge after password verification.
  const f1 = await doLogin(s);
  assert.equal(f1.status, 200);
  assert.equal(f1.body.totpRequired, true);
  assert.equal(f1.body.totpEnrolled, true);
  assert.ok(f1.body.challengeToken);
  assert.equal('sessionToken' in f1.body, false, 'F1 never issues a session');

  // F2 verifies the code, activates the enrollment, returns the 10 recovery codes once.
  const f2 = await doTotp(s, f1.body.challengeToken, totpAt(out.secret, s.base.now));
  assert.equal(f2.status, 200);
  assert.equal(f2.body.totpActivated, true);
  assert.equal(f2.body.recoveryCodes.length, 10);
  assert.ok(f2.body.sessionToken);
  assert.equal((await s.dbAdmin.get('/adminTotp/admin1')).status, 'active');
  assert.equal(Object.keys(await s.dbAdmin.get('/adminTotp/admin1/recovery')).length, 10);
  assert.ok(await s.dbAdmin.get('/adminSessions'), 'a normal session is issued');
});

test('F1/F2 — an invalid code cannot activate a pending enrollment', async () => {
  const s = bootstrapScenario();
  const out = await bootstrap(s, 'admin1');
  const f1 = await doLogin(s);
  const other = totpRecord(s.config, { now: s.base.now, status: 'pending' });
  const wrongCode = totpAt(other.secret, s.base.now);
  assert.notEqual(wrongCode, totpAt(out.secret, s.base.now), 'the wrong code must actually differ');
  const err = await capture(() => doTotp(s, f1.body.challengeToken, wrongCode));
  assert.equal(err.status, 401);
  assert.equal(err.code, 'totp-invalid');
  assert.equal((await s.dbAdmin.get('/adminTotp/admin1')).status, 'pending', 'a failed activation changes nothing');
  assert.equal(await s.dbAdmin.get('/adminTotp/admin1/recovery'), null, 'no recovery codes are issued');
  const challenges = Object.values((await s.dbAdmin.get('/adminChallenges')) || {});
  assert.equal(challenges.length, 1);
  assert.ok(Number(challenges[0].attempts) >= 1, 'the failed attempt is counted against the challenge');
});

test('F1/F2 — a replayed code cannot activate twice', async () => {
  const s = bootstrapScenario();
  const out = await bootstrap(s, 'admin1');
  const f1 = await doLogin(s);
  const code = totpAt(out.secret, s.base.now);
  const f2 = await doTotp(s, f1.body.challengeToken, code);
  assert.equal(f2.status, 200);
  assert.equal(f2.body.totpActivated, true);
  // Same code again on a fresh challenge: the step is already accepted.
  const f1b = await doLogin(s);
  const err = await capture(() => doTotp(s, f1b.body.challengeToken, code));
  assert.equal(err.status, 401);
  assert.equal(err.code, 'totp-invalid');
  assert.equal(err.details.reason, 'replay');
});

test('F1/F2 — enrolled-admin login is unchanged', async () => {
  const s = bootstrapScenario();
  const enrollment = totpRecord(s.config, { now: s.base.now, status: 'active' });
  await s.dbAdmin.set('/adminTotp/admin1', enrollment.record);
  const f1 = await doLogin(s);
  assert.equal(f1.status, 200);
  const f2 = await doTotp(s, f1.body.challengeToken, totpAt(enrollment.secret, s.base.now));
  assert.equal(f2.status, 200);
  assert.ok(f2.body.sessionToken);
  assert.equal('totpActivated' in f2.body, false, 'an enrolled login does not re-activate');
  assert.equal('recoveryCodes' in f2.body, false, 'recovery codes are returned only on activation');
  assert.equal((await s.dbAdmin.get('/adminTotp/admin1')).status, 'active');
});

test('F1/F2 — recovery codes are single-use and returned only once', async () => {
  const s = bootstrapScenario();
  const enrollment = totpRecord(s.config, { now: s.base.now, status: 'active' });
  await s.dbAdmin.set('/adminTotp/admin1', enrollment.record);
  const codes = generateRecoveryCodes();
  await s.dbAdmin.set('/adminTotp/admin1/recovery', hashRecoveryCodes(codes));

  const f1 = await doLogin(s);
  const f2 = await doTotp(s, f1.body.challengeToken, null, { recoveryCode: codes[0] });
  assert.equal(f2.status, 200);
  assert.ok(f2.body.sessionToken);
  assert.equal(f2.body.reEnrollmentRequired, true);

  // The same code again on a fresh challenge: rejected.
  const f1b = await doLogin(s);
  const err = await capture(() => doTotp(s, f1b.body.challengeToken, null, { recoveryCode: codes[0] }));
  assert.equal(err.status, 401);
  assert.equal(err.code, 'totp-invalid');
  assert.equal(err.details.reason, 'recovery-invalid');
  const stored = await s.dbAdmin.get('/adminTotp/admin1/recovery');
  const used = Object.values(stored).filter((r) => r && r.usedAt);
  assert.equal(used.length, 1, 'exactly one code is marked used');
});
