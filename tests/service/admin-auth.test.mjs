/**
 * tests/service/admin-auth.test.mjs — L1 service tests for F1, F2, F3, F4, F5, F6, F7 (S3-14).
 *
 * OFFLINE: fake in-memory RTDB, generated placeholder credentials, no network, no Firebase.
 * Per BL-5 these results say nothing about production — Admin-SDK execution stays UNVERIFIED.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { makeScenario, seedAdmin, adminNodes, testConfig, TEST_PASSWORD } from '../helpers/context.js';
import * as adminAuth from '../../lib/services/admin-auth.js';
import * as adminTotp from '../../lib/services/admin-totp.js';
import { resolveAdmin } from '../../lib/authz-admin.js';
import { newEnrollment, totpAt, decryptSecret, generateRecoveryCodes, hashRecoveryCodes, matchRecoveryCode } from '../../lib/totp.js';
import { ADMIN_TOKEN_TYPE } from '../../lib/admin-token.js';

/** A scenario with a working admin already enrolled (TOTP active). */
function adminScenario(options = {}) {
  // ONE seed object shared by reference with the fake database, so a test can mutate the stored state
  // directly (like an edit in the Firebase console) and every derived context sees it.
  const seed = {};
  const scenario = makeScenario({ ...(options.env ? { env: options.env } : {}), seed });
  const seeded = seedAdmin(scenario.config, options);
  Object.assign(seed, seeded.seed);
  scenario.secret = seeded.secret;
  scenario.seed = seed;
  return scenario;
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

/** A bare `admin` object for the F5/F6/F7 services, which take an already-resolved identity. */
function plainAdmin(scenario, capabilities = ['apps:read', 'settings:write']) {
  return {
    adminKey: 'admin1',
    uid: 'uid-allowed-1',
    sid: 'sid-test',
    adminRecord: scenario.dbAdmin.root.admins ? scenario.dbAdmin.root.admins.admin1 : null,
    email: 'admin@example.test',
    username: 'admin1',
    capabilities,
    granted: new Set(capabilities),
    issuedAt: scenario.base.now,
    expiresAt: scenario.base.now + 3_600_000
  };
}

async function doLogin(scenario, overrides = {}) {
  const body = { identifier: overrides.identifier ?? 'admin@example.test', password: overrides.password ?? TEST_PASSWORD };
  return adminAuth.login(scenario.ctx({ now: overrides.now, ip: overrides.ip, method: 'POST', url: '/v1/admin/auth/login', body }), body);
}

async function doTotp(scenario, challengeToken, code, overrides = {}) {
  const body = { challengeToken, code: code ?? null, recoveryCode: overrides.recoveryCode ?? null };
  return adminAuth.totp(scenario.ctx({ now: overrides.now, ip: overrides.ip, method: 'POST', url: '/v1/admin/auth/totp', body }), body);
}

// ---------------------------------------------------------------- F1

test('F1 — a correct password issues a challenge and never a session', async () => {
  const s = adminScenario();
  const out = await doLogin(s);
  assert.equal(out.status, 200);
  assert.equal(out.body.totpRequired, true);
  assert.equal(out.body.totpEnrolled, true);
  assert.equal(out.body.expiresIn, 300);
  assert.equal(out.body.challengeToken.split('.').length, 2, 'an HMAC-signed pair');
  for (const field of ['sessionToken', 'tokenType', 'capabilities', 'customToken', 'adminKey', 'email']) {
    assert.equal(field in out.body, false, `F1 must not return ${field}`);
  }
  assert.equal(await s.dbAdmin.get('/adminSessions'), null, 'F1 creates no session');
  assert.equal(Object.keys(await s.dbAdmin.get('/adminChallenges')).length, 1);
});

test('F1 — a wrong password and an unknown identifier are indistinguishable', async () => {
  const s = adminScenario();
  const wrong = await capture(() => doLogin(s, { password: 'not-the-password' }));
  const unknown = await capture(() => doLogin(s, { identifier: 'nobody@example.test', password: 'not-the-password' }));
  assert.equal(wrong.status, 401);
  assert.equal(wrong.code, 'invalid-credentials');
  assert.deepEqual(
    { status: wrong.status, code: wrong.code, message: wrong.message, details: wrong.details },
    { status: unknown.status, code: unknown.code, message: unknown.message, details: unknown.details },
    'identical bodies: never reveal which factor failed or whether the identifier exists'
  );
});

test('F1 — the username identifier resolves the same adminKey as the email', async () => {
  const s = adminScenario();
  const byEmail = await doLogin(s, { identifier: 'admin@example.test' });
  const byUsername = await doLogin(s, { identifier: 'admin1' });
  const challenges = Object.values(await s.dbAdmin.get('/adminChallenges'));
  assert.equal(challenges.length, 2);
  assert.equal(new Set(challenges.map((c) => c.adminKey)).size, 1, 'both identifiers map to one adminKey');
  assert.equal(challenges[0].adminKey, 'admin1');
  assert.ok(byEmail.body.challengeToken !== byUsername.body.challengeToken, 'a fresh nonce each time');
});

test('F1 — a blocked admin record is refused even with the correct password', async () => {
  const s = adminScenario({ blocked: true });
  const err = await capture(() => doLogin(s));
  assert.equal(err.status, 403);
  assert.equal(err.code, 'account-blocked');
  assert.equal(await s.dbAdmin.get('/adminSessions'), null);
});

test('F1 — without an enrolled TOTP secret the login stops and names the break-glass script', async () => {
  const s = adminScenario();
  await s.dbAdmin.remove('/adminTotp/admin1');
  const err = await capture(() => doLogin(s));
  assert.equal(err.status, 403);
  assert.equal(err.details.reason, 'totp-enrollment-required');
  assert.equal(err.details.breakGlass, 'tools/admin-totp-reset.mjs');
  assert.equal(await s.dbAdmin.get('/adminSessions'), null);
  const auditLog = await s.dbAdmin.get('/auditLog');
  assert.ok(Object.values(auditLog).some((r) => r.code === 'totp-not-enrolled'));
});

test('F1 — the legacy plaintext `admins` password is refused while D-6 stays false', async () => {
  const s = adminScenario();
  s.dbAdmin.root.admins.admin1.password = 'legacy-plain';
  const err = await capture(() => doLogin(s, { password: 'legacy-plain' }));
  assert.equal(err.status, 401);
  assert.equal(err.code, 'invalid-credentials');
});

test('F1 — with ADMIN_LEGACY_RTDB_FALLBACK=true the legacy password works and is flagged + audited', async () => {
  const s = adminScenario({ env: { ADMIN_LEGACY_RTDB_FALLBACK: 'true' } });
  s.dbAdmin.root.admins.admin1.password = 'legacy-plain';
  const out = await doLogin(s, { password: 'legacy-plain' });
  assert.equal(out.status, 200);
  assert.equal(out.body.legacyCredentialUsed, true, 'the transitional path must be visible to the client');
  const entry = Object.values(await s.dbAdmin.get('/auditLog')).find((r) => r.action === 'admin.auth.challenge');
  assert.equal(entry.meta.factorSource, 'admins-legacy-plaintext');
  // The diagnostic keys must survive the audit redactor (it matches secret-ish names as substrings).
  assert.equal(JSON.stringify(entry.meta).includes('__redacted'), false, JSON.stringify(entry.meta));
  assert.equal(entry.meta.enrolmentState, 'active');
});

test('F1 — a `credentials/admin/<key>` scrypt record is the primary verification path', async () => {
  const s = adminScenario();
  const { verifierRecord } = await import('../../lib/password.js');
  await s.dbAdmin.set('/credentials/admin/admin1', {
    ...verifierRecord('Rtdb-Only-Passw0rd!'),
    username: 'admin1', email: 'admin@example.test', status: 'active'
  });
  const storedRecord = await s.dbAdmin.get('/credentials/admin/admin1');
  assert.equal(typeof storedRecord.salt, 'string', 'salt must be a base64 string, never a Buffer');
  assert.equal(typeof storedRecord.hash, 'string', 'hash must be a base64 string, never a Buffer');
  const out = await doLogin(s, { password: 'Rtdb-Only-Passw0rd!' });
  assert.equal(out.status, 200);
  const entry = Object.values(await s.dbAdmin.get('/auditLog')).find((r) => r.action === 'admin.auth.challenge');
  assert.equal(entry.meta.factorSource, 'credentials-admin', 'the RTDB record is the PRIMARY path');
  await capture(() => doLogin(s, { password: 'another-wrong-password' }), (e) => e.status === 401);
  // The env verifier still answers as break-glass (§8.1: usable if `credentials/admin/*` is unusable),
  // and the audit record says which credential answered.
  const breakGlass = await doLogin(s, { password: TEST_PASSWORD });
  assert.equal(breakGlass.status, 200);
  const entries = Object.values(await s.dbAdmin.get('/auditLog')).filter((r) => r.action === 'admin.auth.challenge');
  assert.equal(entries[entries.length - 1].meta.factorSource, 'env-verifier');
});

test('F1 — 10 failed attempts in 15 minutes lock out per admin AND per IP; the record is never disabled', async () => {
  const s = adminScenario();
  const ctx = s.ctx({ method: 'POST', url: '/v1/admin/auth/login' });
  for (let i = 0; i < 10; i += 1) {
    await capture(() => adminAuth.login(ctx, { identifier: 'admin@example.test', password: 'wrong' }));
  }
  const err = await capture(() => adminAuth.login(ctx, { identifier: 'admin@example.test', password: TEST_PASSWORD }));
  assert.equal(err.status, 429);
  assert.equal(err.code, 'rate-limited');
  assert.equal(err.details.class, 'admin-auth-failures');
  assert.ok(err.retryAfter > 0 && err.retryAfter <= 900);
  assert.equal(s.dbAdmin.root.admins.admin1.blocked, false, 'an attacker must not be able to disable the owner');
  // A different IP is limited too: the per-admin counter is shared.
  const otherIp = s.ctx({ ip: '198.51.100.9', method: 'POST', url: '/v1/admin/auth/login' });
  const err2 = await capture(() => adminAuth.login(otherIp, { identifier: 'admin@example.test', password: TEST_PASSWORD }));
  assert.equal(err2.status, 429);
});

// ---------------------------------------------------------------- F2

test('F2 — a valid TOTP code exchanges the challenge for exactly one admin-session token', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const code = totpAt(s.secret, s.base.now);
  const out = await doTotp(s, f1.body.challengeToken, code);

  assert.equal(out.status, 200);
  assert.equal(out.body.tokenType, ADMIN_TOKEN_TYPE);
  assert.equal(out.body.tokenType, 'admin-session');
  assert.equal(out.body.expiresIn, 3600);
  assert.equal(out.body.adminKey, 'admin1');
  assert.equal(out.body.sessionToken.split('.').length, 2);
  assert.ok(out.body.capabilities.length > 0);
  assert.equal('customToken' in out.body, false, 'no second token field may exist');
  for (const [field, value] of Object.entries(out.body)) assert.notEqual(value, null, `${field} must never be null`);
  assert.equal(JSON.stringify(out.body).includes('firebase-custom'), false);

  const sessions = await s.dbAdmin.get('/adminSessions');
  assert.equal(Object.keys(sessions).length, 1);
  const record = Object.values(sessions)[0];
  assert.equal(record.adminKey, 'admin1');
  assert.equal(record.uid, 'uid-allowed-1');
  assert.equal(record.revokedAt, null);
  assert.ok(record.ipHash && record.userAgentHash);
  assert.equal(record.ipHash.includes('203.0.113.7'), false, 'the IP is stored as a hash only');

  assert.ok(Object.values(await s.dbAdmin.get('/adminChallenges'))[0].consumedAt, 'the challenge is burned');
  const entries = Object.values(await s.dbAdmin.get('/auditLog'));
  const totpSuccess = entries.find((r) => r.action === 'admin.totp.success');
  const success = entries.find((r) => r.action === 'admin.auth.success');
  assert.ok(totpSuccess, 'the second factor is audited on its own');
  assert.equal(totpSuccess.meta.factor, 'totp');
  assert.ok(success, 'the session issuance is audited');
  assert.equal(success.meta.factor, 'totp');
  assert.equal(success.meta.sessionTtlSeconds, 3600);
  assert.equal(JSON.stringify(success).includes(code), false, 'the code must never be logged');
  assert.equal(JSON.stringify(entries).includes('__redacted'), false, 'no diagnostic meta key may be redacted');
});

test('F2 — capabilities are the documented default set and are expanded from wildcards', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const out = await doTotp(s, f1.body.challengeToken, totpAt(s.secret, s.base.now));
  assert.deepEqual(out.body.capabilities.sort(), [
    'ads:delete', 'ads:read', 'ads:write', 'analytics:read', 'apps:delete', 'apps:read', 'apps:write',
    'audit:read', 'export:read', 'reports:delete', 'reports:read', 'reports:write',
    'settings:read', 'settings:write', 'users:delete', 'users:read', 'users:write'
  ]);
  // D-13: unmasked analytics is NOT in the default set.
  assert.equal(out.body.capabilities.includes('analytics:read-unmasked'), false);
  assert.equal(out.body.capabilities.includes('analytics:write'), false);
  assert.equal(out.body.capabilities.includes('audit:write'), false);
});

test('F2 — an explicit capability list on the admin record is honoured and unknown entries dropped', async () => {
  const s = adminScenario({ capabilities: ['apps:read', 'analytics:read-unmasked', 'not-a-capability', 'users:*'] });
  const f1 = await doLogin(s);
  const out = await doTotp(s, f1.body.challengeToken, totpAt(s.secret, s.base.now));
  assert.deepEqual(out.body.capabilities.sort(), ['analytics:read-unmasked', 'apps:read', 'users:delete', 'users:read', 'users:write']);
});

test('F2 — nothing in the request can influence the token type', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const body = {
    challengeToken: f1.body.challengeToken,
    code: totpAt(s.secret, s.base.now),
    tokenMode: 'firebase-custom',
    client: 'android',
    platform: 'web',
    firebase: { apiKey: 'x' }
  };
  // The router rejects these with 422 unexpected-field before the service runs (validate.test.mjs);
  // this asserts the service ALSO cannot be steered if such a field ever reached it.
  const out = await adminAuth.totp(s.ctx({ method: 'POST', url: '/v1/admin/auth/totp', body, headers: { 'x-client': 'android', origin: 'https://evil.example' } }), body);
  assert.equal(out.body.tokenType, ADMIN_TOKEN_TYPE);
  assert.equal('customToken' in out.body, false);
  const dump = JSON.stringify(out.body);
  for (const forbidden of ['firebase-custom', 'android', 'evil.example']) assert.equal(dump.includes(forbidden), false);
});

test('F2 — a replayed TOTP step is refused with details.reason "replay"', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const code = totpAt(s.secret, s.base.now);
  await doTotp(s, f1.body.challengeToken, code);
  const f1b = await doLogin(s);
  const err = await capture(() => doTotp(s, f1b.body.challengeToken, code));
  assert.equal(err.status, 401);
  assert.equal(err.code, 'totp-invalid');
  assert.equal(err.details.reason, 'replay');
  assert.ok(Object.values(await s.dbAdmin.get('/auditLog')).some((r) => r.action === 'admin.totp.replay'));
});

test('F2 — the code of the previous 30 s step is still accepted once (window t-1)', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const previousStepCode = totpAt(s.secret, s.base.now - 30_000);
  const out = await doTotp(s, f1.body.challengeToken, previousStepCode, { now: s.base.now });
  assert.equal(out.status, 200);
});

test('F2 — five wrong codes burn the challenge; a sixth attempt is refused even with a valid code', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const valid = totpAt(s.secret, s.base.now);
  const wrong = valid === '000000' ? '000001' : '000000';
  for (let i = 0; i < 5; i += 1) {
    const err = await capture(() => doTotp(s, f1.body.challengeToken, wrong));
    assert.equal(err.code, 'totp-invalid');
  }
  const err = await capture(() => doTotp(s, f1.body.challengeToken, valid));
  assert.equal(err.status, 401);
  assert.equal(err.code, 'challenge-consumed');
  const record = Object.values(await s.dbAdmin.get('/adminChallenges'))[0];
  assert.equal(record.burnReason, 'attempts-exhausted');
  assert.equal(await s.dbAdmin.get('/adminSessions'), null);
});

test('F2 — supplying both code and recoveryCode, or neither, is a 422', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const both = await capture(() => adminAuth.totp(s.ctx({}), { challengeToken: f1.body.challengeToken, code: '123456', recoveryCode: 'abcd-efgh-1' }));
  assert.equal(both.status, 422);
  assert.equal(both.code, 'validation-failed');
  const f1b = await doLogin(s);
  const neither = await capture(() => adminAuth.totp(s.ctx({}), { challengeToken: f1b.body.challengeToken }));
  assert.equal(neither.status, 422);
});

test('F2 — a tampered, expired or consumed challenge is refused', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const [body] = f1.body.challengeToken.split('.');
  const tampered = await capture(() => doTotp(s, `${body}TAMPERED.000`, totpAt(s.secret, s.base.now)));
  assert.equal(tampered.status, 401);
  assert.equal(tampered.code, 'invalid-credentials');

  const expired = await capture(() => doTotp(s, f1.body.challengeToken, totpAt(s.secret, s.base.now + 301_000), { now: s.base.now + 301_000 }));
  assert.equal(expired.status, 401);
  assert.equal(expired.code, 'challenge-expired');

  const f1b = await doLogin(s);
  await doTotp(s, f1b.body.challengeToken, totpAt(s.secret, s.base.now));
  const consumed = await capture(() => doTotp(s, f1b.body.challengeToken, totpAt(s.secret, s.base.now + 31_000)));
  assert.equal(consumed.code, 'challenge-consumed');
});

test('F2 — a recovery code logs in once, forces re-enrolment and is audit-logged without the code', async () => {
  const s = adminScenario();
  const codes = generateRecoveryCodes();
  await s.dbAdmin.set('/adminTotp/admin1/recovery', hashRecoveryCodes(codes));
  const f1 = await doLogin(s);
  const out = await doTotp(s, f1.body.challengeToken, null, { recoveryCode: codes[3] });
  assert.equal(out.status, 200);
  assert.equal(out.body.reEnrollmentRequired, true);
  assert.equal(out.body.tokenType, ADMIN_TOKEN_TYPE);
  const used = Object.values(await s.dbAdmin.get('/adminTotp/admin1/recovery')).filter((r) => r.usedAt);
  assert.equal(used.length, 1, 'exactly one code consumed');

  const f1b = await doLogin(s);
  const err = await capture(() => doTotp(s, f1b.body.challengeToken, null, { recoveryCode: codes[3] }));
  assert.equal(err.code, 'totp-invalid');
  assert.equal(err.details.reason, 'recovery-invalid');

  const dump = JSON.stringify(await s.dbAdmin.get('/auditLog'));
  assert.ok(dump.includes('admin.totp.recovery-used'));
  assert.equal(dump.includes(codes[3]), false, 'a recovery code must never be logged');
});

test('F2 — a uid outside ADMIN_ALLOWED_UIDS is refused even with a valid challenge and code', async () => {
  const s = adminScenario({ env: { ADMIN_ALLOWED_UIDS: 'uid-someone-else' } });
  const f1 = await doLogin(s);
  const err = await capture(() => doTotp(s, f1.body.challengeToken, totpAt(s.secret, s.base.now)));
  assert.equal(err.status, 403);
  assert.equal(err.code, 'admin-uid-not-allowlisted');
  assert.equal(await s.dbAdmin.get('/adminSessions'), null, 'no session may be issued');
});

test('F2 — a pending bootstrap secret (break-glass script) activates here and returns the codes once', async () => {
  const s = adminScenario({ status: 'pending' });
  const f1 = await doLogin(s);
  const out = await doTotp(s, f1.body.challengeToken, totpAt(s.secret, s.base.now));
  assert.equal(out.body.totpActivated, true);
  assert.equal(out.body.recoveryCodes.length, 10);
  assert.equal((await s.dbAdmin.get('/adminTotp/admin1')).status, 'active');
  const stored = await s.dbAdmin.get('/adminTotp/admin1/recovery');
  assert.equal(Object.keys(stored).length, 10);
  assert.equal(JSON.stringify(stored).includes(out.body.recoveryCodes[0]), false, 'stored only as salted hashes');
  assert.ok(matchRecoveryCode(stored, out.body.recoveryCodes[0]), 'the returned code is the one that was stored');
});

test('F2 — a TOTP_MASTER_KEY mismatch is a 503, never a 401 (operator fault, not a credential fault)', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  // Same config everywhere EXCEPT the master key: a second `testConfig()` call would also change the
  // challenge and session signing keys and would therefore test the wrong thing.
  const otherConfig = { ...s.config, totp: { ...s.config.totp, masterKey: crypto.randomBytes(32).toString('base64') } };
  const ctx = s.ctx({});
  ctx.config = otherConfig; // same database, same signing keys, different TOTP master key
  const err = await capture(() => adminAuth.totp(ctx, { challengeToken: f1.body.challengeToken, code: totpAt(s.secret, s.base.now) }));
  assert.equal(err.status, 503);
  assert.equal(err.code, 'backend-unavailable');
  assert.equal(err.details.reason, 'totp-key-mismatch');
  assert.equal(await s.dbAdmin.get('/adminSessions'), null, 'no session may be issued');
});

// ---------------------------------------------------------------- F3 / authorization chain

test('F3 — the token is re-validated against adminSessions/<sid> on EVERY request; revocation is immediate', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const f2 = await doTotp(s, f1.body.challengeToken, totpAt(s.secret, s.base.now));
  const ctx = s.ctx({ headers: { authorization: `Bearer ${f2.body.sessionToken}` } });
  const admin = await resolveAdmin(ctx);
  assert.equal(admin.adminKey, 'admin1');
  assert.equal(admin.uid, 'uid-allowed-1');
  const out = await adminAuth.session(ctx, admin);
  assert.equal(out.status, 200);
  assert.equal(out.body.email, 'a***@***.test', 'F3 masks the admin email');
  assert.equal(out.body.tokenType, ADMIN_TOKEN_TYPE);
  assert.equal(out.body.totp.enrolled, true);
  assert.equal(out.body.sessionExpiresAt, admin.expiresAt);

  await s.dbAdmin.remove(`/adminSessions/${f2.session.sid}`);
  const err = await capture(() => resolveAdmin(s.ctx({ headers: { authorization: `Bearer ${f2.body.sessionToken}` } })));
  assert.equal(err.status, 401);
  assert.equal(err.code, 'token-revoked');
});

test('F3 — an expired, tampered or missing token is refused with the right code', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const f2 = await doTotp(s, f1.body.challengeToken, totpAt(s.secret, s.base.now));
  const expired = await capture(() => resolveAdmin(s.ctx({ now: s.base.now + 3_601_000, headers: { authorization: `Bearer ${f2.body.sessionToken}` } })));
  assert.equal(expired.code, 'token-expired');
  const [payload] = f2.body.sessionToken.split('.');
  const tampered = await capture(() => resolveAdmin(s.ctx({ headers: { authorization: `Bearer ${payload}.deadbeef` } })));
  assert.equal(tampered.code, 'unauthenticated');
  const missing = await capture(() => resolveAdmin(s.ctx({})));
  assert.equal(missing.status, 401);
  assert.equal(missing.details.reason, 'missing-token');
  assert.equal(missing.details.tokenType, ADMIN_TOKEN_TYPE);
  const wrongScheme = await capture(() => resolveAdmin(s.ctx({ headers: { authorization: `Basic ${payload}` } })));
  assert.equal(wrongScheme.details.reason, 'missing-token');
});

test('F3 — a revoked (revokedAt) session record is refused, not merely deleted', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const f2 = await doTotp(s, f1.body.challengeToken, totpAt(s.secret, s.base.now));
  await s.dbAdmin.update({ [`/adminSessions/${f2.session.sid}/revokedAt`]: s.base.now });
  const err = await capture(() => resolveAdmin(s.ctx({ headers: { authorization: `Bearer ${f2.body.sessionToken}` } })));
  assert.equal(err.code, 'token-revoked');
  assert.equal(err.details.reason, 'revoked');
});

test('F3 — a forged adminUids mapping is refused (403 not-admin) and audit-logged', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const f2 = await doTotp(s, f1.body.challengeToken, totpAt(s.secret, s.base.now));
  await s.dbAdmin.update({ '/adminUids/uid-allowed-1': 'another-admin' });
  const err = await capture(() => resolveAdmin(s.ctx({ headers: { authorization: `Bearer ${f2.body.sessionToken}` } })));
  assert.equal(err.status, 403);
  assert.equal(err.code, 'not-admin');
  const denials = Object.values(await s.dbAdmin.get('/auditLog')).filter((r) => r.action === 'admin.access.denied');
  assert.equal(denials.length, 1);
  assert.equal(denials[0].code, 'not-admin');
  assert.equal(denials[0].meta.reason, 'admin-uid-maps-to-another-admin');
  assert.equal(denials[0].target.path, '/adminUids/uid-allowed-1');
});

test('F3 — a DELETED adminUids mapping is refused and audited with its own reason', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const f2 = await doTotp(s, f1.body.challengeToken, totpAt(s.secret, s.base.now));
  await s.dbAdmin.remove('/adminUids');
  const err = await capture(() => resolveAdmin(s.ctx({ headers: { authorization: `Bearer ${f2.body.sessionToken}` } })));
  assert.equal(err.status, 403);
  assert.equal(err.code, 'not-admin');
  const denials = Object.values(await s.dbAdmin.get('/auditLog')).filter((r) => r.action === 'admin.access.denied');
  assert.equal(denials.length, 1);
  assert.equal(denials[0].meta.reason, 'admin-uid-not-mapped');
});

test('F3 — a blocked admin record is refused with a valid token and audited', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const f2 = await doTotp(s, f1.body.challengeToken, totpAt(s.secret, s.base.now));
  await s.dbAdmin.update({ '/admins/admin1/blocked': true });
  const err = await capture(() => resolveAdmin(s.ctx({ headers: { authorization: `Bearer ${f2.body.sessionToken}` } })));
  assert.equal(err.status, 403);
  assert.equal(err.code, 'account-blocked');
  const denials = Object.values(await s.dbAdmin.get('/auditLog')).filter((r) => r.action === 'admin.access.denied');
  assert.equal(denials[0].meta.reason, 'admin-record-blocked');
});

test('F3 — the object form {adminKey} of adminUids/<uid> is accepted (both shapes the panel wrote)', async () => {
  const s = adminScenario();
  await s.dbAdmin.update({ '/adminUids/uid-allowed-1': null });
  await s.dbAdmin.set('/adminUids/uid-allowed-1', { adminKey: 'admin1' });
  const f1 = await doLogin(s);
  const f2 = await doTotp(s, f1.body.challengeToken, totpAt(s.secret, s.base.now));
  const admin = await resolveAdmin(s.ctx({ headers: { authorization: `Bearer ${f2.body.sessionToken}` } }));
  assert.equal(admin.adminKey, 'admin1');
});

test('F3 — a blocked admin record is refused even with a valid, unrevoked session', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const f2 = await doTotp(s, f1.body.challengeToken, totpAt(s.secret, s.base.now));
  await s.dbAdmin.update({ '/admins/admin1/blocked': true });
  const err = await capture(() => resolveAdmin(s.ctx({ headers: { authorization: `Bearer ${f2.body.sessionToken}` } })));
  assert.equal(err.status, 403);
  assert.equal(err.code, 'account-blocked');
});

// ---------------------------------------------------------------- F4

test('F4 — logout deletes every session of that adminKey and returns 204 with no body', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const a = await doTotp(s, f1.body.challengeToken, totpAt(s.secret, s.base.now));
  const at2 = s.base.now + 31_000;
  const f1b = await doLogin(s, { now: at2 });
  const b = await doTotp(s, f1b.body.challengeToken, totpAt(s.secret, at2), { now: at2 });
  assert.equal(Object.keys(await s.dbAdmin.get('/adminSessions')).length, 2);

  const admin = await resolveAdmin(s.ctx({ headers: { authorization: `Bearer ${b.body.sessionToken}` } }));
  const out = await adminAuth.logout(s.ctx({}), admin, {});
  assert.equal(out.status, 204);
  assert.equal(out.body, null);
  assert.equal(await s.dbAdmin.get('/adminSessions'), null);
  for (const token of [a.body.sessionToken, b.body.sessionToken]) {
    const err = await capture(() => resolveAdmin(s.ctx({ headers: { authorization: `Bearer ${token}` } })));
    assert.equal(err.status, 401);
  }
  assert.ok(Object.values(await s.dbAdmin.get('/auditLog')).some((r) => r.action === 'admin.session.revoked' && r.meta.revokeAllDevices === true));
});

test('F4 — revokeAllDevices:false revokes only the calling session (the other device survives)', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const a = await doTotp(s, f1.body.challengeToken, totpAt(s.secret, s.base.now));
  const at2 = s.base.now + 31_000;
  const f1b = await doLogin(s, { now: at2 });
  const b = await doTotp(s, f1b.body.challengeToken, totpAt(s.secret, at2), { now: at2 });
  const admin = await resolveAdmin(s.ctx({ headers: { authorization: `Bearer ${b.body.sessionToken}` } }));
  const out = await adminAuth.logout(s.ctx({}), admin, { revokeAllDevices: false });
  assert.equal(out.status, 204);
  const remaining = await s.dbAdmin.get('/adminSessions');
  assert.equal(Object.keys(remaining).length, 1);
  assert.ok(remaining[a.session.sid], 'the first device keeps working');
  await resolveAdmin(s.ctx({ headers: { authorization: `Bearer ${a.body.sessionToken}` } }));
});

// ---------------------------------------------------------------- F5 / F6 / F7

test('F5 — enrol returns the secret, otpauth URL and inline SVG once; the secret is stored encrypted', async () => {
  const s = adminScenario({ status: 'pending' });
  const admin = plainAdmin(s);
  const out = await adminTotp.enroll(s.ctx({}), admin, { code: totpAt(s.secret, s.base.now) });
  assert.equal(out.status, 200);
  assert.match(out.body.secret, /^[A-Z2-7]+=*$/);
  assert.ok(out.body.otpauthUrl.startsWith('otpauth://totp/'));
  for (const expected of ['issuer=Sayem%20WebStore', 'algorithm=SHA1', 'digits=6', 'period=30', 'Webstore%20Admin%20Panel']) {
    assert.ok(out.body.otpauthUrl.includes(expected), `otpauth URL must carry ${expected}`);
  }
  assert.ok(out.body.qrSvg.startsWith('<svg'), 'inline SVG — no image service, no file storage');
  assert.equal(out.body.status, 'pending');
  assert.equal(out.body.expiresIn, 900);
  const stored = await s.dbAdmin.get('/adminTotp/admin1');
  assert.equal(stored.status, 'pending');
  assert.equal(stored.alg, 'aes-256-gcm');
  assert.equal(stored.v, 1);
  assert.equal(stored.lastAcceptedStep, 0);
  assert.equal(JSON.stringify(stored).includes(out.body.secret), false, 'the plaintext secret is never stored');
  assert.equal(decryptSecret(stored, s.config.totp.masterKey), out.body.secret);
  const auditDump = JSON.stringify(await s.dbAdmin.get('/auditLog'));
  assert.equal(auditDump.includes(out.body.secret), false, 'the secret is never logged');
});

test('F5 — an already-active secret cannot be re-rolled over HTTP (break-glass only)', async () => {
  const s = adminScenario();
  const err = await capture(() => adminTotp.enroll(s.ctx({}), plainAdmin(s), { code: totpAt(s.secret, s.base.now) }));
  assert.equal(err.status, 409);
  assert.equal(err.code, 'totp-already-enrolled');
  assert.equal(err.details.script, 'tools/admin-totp-reset.mjs');
});

test('F5 — step-up: pending re-enrol requires a fresh code from the pending secret', async () => {
  const s = adminScenario({ status: 'pending' });
  const admin = plainAdmin(s);
  const noCode = await capture(() => adminTotp.enroll(s.ctx({}), admin, {}));
  assert.equal(noCode.status, 401);
  assert.equal(noCode.details.reason, 'totp-code-required');
  const wrong = await capture(() => adminTotp.enroll(s.ctx({}), admin, { code: '000000' }));
  assert.equal(wrong.status, 401);
  assert.equal(wrong.details.reason, 'totp-invalid');
  assert.equal((await s.dbAdmin.get('/adminTotp/admin1')).status, 'pending', 'failed step-up changes nothing');
});

test('F5 — no existing factor: session alone cannot create the first factor over HTTP', async () => {
  const s = adminScenario();
  await s.dbAdmin.remove('/adminTotp/admin1');
  const err = await capture(() => adminTotp.enroll(s.ctx({}), plainAdmin(s), { code: '123456' }));
  assert.equal(err.status, 409);
  assert.equal(err.code, 'totp-enrollment-required');
  assert.equal(await s.dbAdmin.get('/adminTotp/admin1'), null);
});

test('F5 — concurrent enrol with the same code: exactly one wins (replay race)', async () => {
  const s = adminScenario({ status: 'pending' });
  const admin = plainAdmin(s);
  const code = totpAt(s.secret, s.base.now);
  const results = await Promise.allSettled([
    adminTotp.enroll(s.ctx({}), admin, { code }),
    adminTotp.enroll(s.ctx({}), admin, { code })
  ]);
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 1);
  assert.equal(results.filter((r) => r.status === 'rejected').length, 1);
});

test('F6 — totp-attempt limit is keyed by server-resolved admin identity, atomically', async () => {
  const s = adminScenario({ status: 'pending' });
  const rateCtx = { opId: 'F6', identities: { challenge: null, admin: 'admin-test-hash' } };
  const results = await Promise.allSettled(
    Array.from({ length: 10 }, () => s.store.enforce('totp-attempt', rateCtx, { phase: 'post' }))
  );
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 5);
  const rejected = results.filter((r) => r.status === 'rejected');
  assert.equal(rejected.length, 5);
  assert.ok(rejected.every((r) => r.reason.status === 429));
});

test('F6 — confirm flips pending → active and issues 10 single-use recovery codes once', async () => {
  const s = adminScenario({ status: 'pending' });
  const admin = plainAdmin(s);
  const wrong = await capture(() => adminTotp.confirm(s.ctx({}), admin, { code: '000000' }));
  assert.equal(wrong.status, 401);
  assert.equal(wrong.code, 'totp-invalid');
  assert.equal((await s.dbAdmin.get('/adminTotp/admin1')).status, 'pending', 'a failed confirm changes nothing');

  const out = await adminTotp.confirm(s.ctx({}), admin, { code: totpAt(s.secret, s.base.now) });
  assert.equal(out.status, 200);
  assert.equal(out.body.status, 'active');
  assert.equal(out.body.recoveryCodes.length, 10);
  assert.match(out.body.recoveryCodes[0], /^[a-z]{4}-[a-z]{4}-\d+$/);
  assert.equal((await s.dbAdmin.get('/adminTotp/admin1')).status, 'active');
  const stored = await s.dbAdmin.get('/adminTotp/admin1/recovery');
  assert.equal(Object.keys(stored).length, 10);
  assert.equal(JSON.stringify(stored).includes(out.body.recoveryCodes[0]), false);
  assert.ok(matchRecoveryCode(stored, out.body.recoveryCodes[0]));

  const twice = await capture(() => adminTotp.confirm(s.ctx({}), admin, { code: totpAt(s.secret, s.base.now + 31_000) }));
  assert.equal(twice.status, 409);
  assert.equal(twice.code, 'totp-already-active');
});

test('F6 — an expired pending enrolment (15 min) is deleted and reported', async () => {
  const s = adminScenario();
  const old = newEnrollment({ masterKey: s.config.totp.masterKey, issuer: s.config.totp.issuer, label: s.config.totp.label, accountName: 'admin@example.test', now: s.base.now - 16 * 60 * 1000 });
  await s.dbAdmin.set('/adminTotp/admin1', old.record);
  const state = await adminAuth.totpState(s.ctx({}), 'admin1');
  assert.equal(state.status, 'expired-pending');
  assert.equal(await s.dbAdmin.get('/adminTotp/admin1'), null, 'the expired pending secret is deleted');
  const err = await capture(() => adminTotp.confirm(s.ctx({}), plainAdmin(s), { code: '123456' }));
  assert.equal(err.status, 404);
  assert.equal(err.code, 'totp-not-enrolled');
  // F1 also refuses to issue a challenge once the pending secret has expired.
  const loginErr = await capture(() => doLogin(s));
  assert.equal(loginErr.details.reason, 'totp-enrollment-required');
});

test('F7 — regenerating recovery codes requires step-up and invalidates the whole old set', async () => {
  const s = adminScenario();
  const oldCodes = generateRecoveryCodes();
  await s.dbAdmin.set('/adminTotp/admin1/recovery', hashRecoveryCodes(oldCodes));
  const admin = plainAdmin(s);

  const noCode = await capture(() => adminTotp.regenerateRecovery(s.ctx({}), admin, {}));
  assert.equal(noCode.status, 401);
  assert.equal(noCode.code, 'reauth-required');
  assert.equal(noCode.details.reason, 'totp-code-required');

  const out = await adminTotp.regenerateRecovery(s.ctx({}), admin, { code: totpAt(s.secret, s.base.now) });
  assert.equal(out.status, 200);
  assert.equal(out.body.recoveryCodes.length, 10);
  assert.equal(out.body.invalidated, 10);
  const stored = await s.dbAdmin.get('/adminTotp/admin1/recovery');
  assert.equal(matchRecoveryCode(stored, oldCodes[0]), null, 'every old code is dead');
  assert.ok(matchRecoveryCode(stored, out.body.recoveryCodes[0]));

  const replay = await capture(() => adminTotp.regenerateRecovery(s.ctx({}), admin, { code: totpAt(s.secret, s.base.now) }));
  assert.equal(replay.status, 401);
  assert.equal(replay.details.reason, 'totp-replay');
});

test('step-up — a wrong current password is refused opaquely and audit-logged', async () => {
  const s = adminScenario();
  const admin = plainAdmin(s);
  const err = await capture(() => adminTotp.requireStepUp(s.ctx({}), admin, { password: 'wrong-password', code: totpAt(s.secret, s.base.now) }));
  assert.equal(err.status, 401);
  assert.equal(err.code, 'reauth-required');
  assert.ok(Object.values(await s.dbAdmin.get('/auditLog')).some((r) => r.action === 'admin.access.denied' && r.meta.factor === 'password'));
});

// ---------------------------------------------------------------- cross-cutting

test('admin auth — no password, code, secret, token or key material reaches the audit log', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  const code = totpAt(s.secret, s.base.now);
  const f2 = await doTotp(s, f1.body.challengeToken, code);
  const admin = await resolveAdmin(s.ctx({ headers: { authorization: `Bearer ${f2.body.sessionToken}` } }));
  await adminAuth.session(s.ctx({ headers: { authorization: `Bearer ${f2.body.sessionToken}` } }), admin);
  await adminAuth.logout(s.ctx({}), admin, {});

  const dump = JSON.stringify(await s.dbAdmin.get('/auditLog'));
  const forbidden = [TEST_PASSWORD, code, s.secret, f2.body.sessionToken, f1.body.challengeToken, s.config.totp.masterKey, s.config.admin.sessionSigningKey, s.config.admin.challengeHmacKey];
  for (const value of forbidden) assert.equal(dump.includes(value), false, `audit log leaked ${value.slice(0, 8)}…`);
  const actions = Object.values(await s.dbAdmin.get('/auditLog')).map((r) => r.action).sort();
  assert.deepEqual(actions, ['admin.auth.challenge', 'admin.auth.success', 'admin.session.revoked', 'admin.totp.success']);
  assert.equal(dump.includes('__redacted'), false, 'every diagnostic meta key survives redaction');
  for (const record of Object.values(await s.dbAdmin.get('/auditLog'))) {
    assert.ok(record.ipHash && !dump.includes('203.0.113.7'), 'IPs are hashed');
    assert.equal(record.source, 'backend');
  }
});

test('admin auth — every write goes through leaf paths only (no nested root update)', async () => {
  const s = adminScenario();
  const f1 = await doLogin(s);
  await doTotp(s, f1.body.challengeToken, totpAt(s.secret, s.base.now));
  const nested = s.dbAdmin.ops('update').filter((entry) => entry.value && typeof entry.value === 'object');
  assert.deepEqual(nested, [], 'a nested value in update() would REPLACE the subtree');
});
