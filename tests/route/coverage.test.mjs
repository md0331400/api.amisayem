/**
 * tests/route/coverage.test.mjs — the route table IS the contract: prove it is
 * complete and self-consistent, so API-CONTRACT.md (§2) can be generated from
 * it without drift. No network, no Firebase.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { OPERATIONS, NON_HTTP_ITEMS, requirementIds } from '../../lib/route-table.js';
import { validateRegistry, HANDLERS } from '../../lib/handlers/index.js';
import { RATE_CLASS_NAMES, IDEMPOTENCY_REQUIRED } from '../../lib/store.js';

test('coverage — the table holds exactly the 76 contracted HTTP operations', () => {
  assert.equal(OPERATIONS.length, 76);
  assert.equal(new Set(OPERATIONS.map((op) => op.handler)).size, 73, '73 distinct handlers');
  // 73 HTTP requirement ids + F8 (script) + G13 (client-side) = 75 requirement ids.
  assert.equal(requirementIds().length, 73);
  assert.equal(requirementIds().length + NON_HTTP_ITEMS.length, 75);
  assert.deepEqual(NON_HTTP_ITEMS.map((i) => i.id).sort(), ['F8', 'G13']);
});

test('coverage — every operation is routable, registered, and fully specified', () => {
  const seen = new Set();
  for (const op of OPERATIONS) {
    const key = `${op.method} ${op.path}`;
    assert.ok(!seen.has(key), `duplicate operation: ${key}`);
    seen.add(key);
    assert.ok(op.id && op.method && op.path && op.handler, `${op.id} must name id/method/path/handler`);
    assert.ok(op.access, `${op.id} must declare access`);
    assert.ok(op.rate, `${op.id} must declare a rate class`);
    assert.ok(RATE_CLASS_NAMES.includes(op.rate), `${op.id} rate class ${op.rate} must exist`);
    assert.ok(HANDLERS[op.handler], `${op.id} handler ${op.handler} must be registered`);
    if (op.idempotency === 'required') assert.ok(IDEMPOTENCY_REQUIRED.includes(op.id), `${op.id} must be in IDEMPOTENCY_REQUIRED`);
  }
  assert.deepEqual(validateRegistry(), { handlers: 73, operations: 76 });
});

test('coverage — method counts match the contract', () => {
  const byMethod = {};
  for (const op of OPERATIONS) byMethod[op.method] = (byMethod[op.method] || 0) + 1;
  assert.deepEqual(byMethod, { GET: 28, POST: 29, PATCH: 7, DELETE: 11, PUT: 1 });
  const byAccess = {};
  for (const op of OPERATIONS) byAccess[op.access] = (byAccess[op.access] || 0) + 1;
  // B1 is public (server-side signup, 2026-12-06 migration):
  // public 17 (A1–A8 + B1 + B2 + B8 + D2 + E1–E3), user 10.
  assert.deepEqual(byAccess, { public: 17, 'service-or-public': 1, user: 10, 'public-optional-user': 1, admin: 46, none: 1 });
});
