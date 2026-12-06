/**
 * tests/helpers/harness.js — a dependency-free test runner.
 *
 * No test framework is installed: the backend must stay installable with exactly two runtime
 * dependencies (`firebase-admin`, `qrcode-generator`) and the owner's Vercel project settings must
 * not change (C-2). `node --test` is used for discovery; these helpers keep assertions uniform.
 */
import assert from 'node:assert/strict';

export const results = { passed: 0, failed: 0, failures: [] };

export function check(name, condition, detail) {
  if (condition) {
    results.passed += 1;
    return true;
  }
  results.failed += 1;
  results.failures.push({ name, detail });
  assert.fail(`${name}${detail ? ` — ${detail}` : ''}`);
  return false;
}

export function equal(name, actual, expected) {
  return check(name, Object.is(actual, expected) || JSON.stringify(actual) === JSON.stringify(expected),
    `expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
}

export function includes(name, haystack, needle) {
  const ok = Array.isArray(haystack) ? haystack.includes(needle) : String(haystack).includes(String(needle));
  return check(name, ok, `${JSON.stringify(needle)} not found in ${JSON.stringify(haystack)}`);
}

/** Assert that `fn` rejects with an ApiError carrying the expected status and code. */
export async function rejects(name, fn, { status, code, details } = {}) {
  try {
    await fn();
  } catch (err) {
    const problems = [];
    if (status !== undefined && err.status !== status) problems.push(`status ${err.status} != ${status}`);
    if (code !== undefined && err.code !== code) problems.push(`code ${err.code} != ${code}`);
    if (details) {
      for (const [k, v] of Object.entries(details)) {
        if (JSON.stringify(err.details && err.details[k]) !== JSON.stringify(v)) {
          problems.push(`details.${k} ${JSON.stringify(err.details && err.details[k])} != ${JSON.stringify(v)}`);
        }
      }
    }
    if (problems.length) {
      results.failed += 1;
      results.failures.push({ name, detail: problems.join('; ') });
      assert.fail(`${name} — threw, but ${problems.join('; ')}`);
    }
    results.passed += 1;
    return err;
  }
  results.failed += 1;
  results.failures.push({ name, detail: 'did not throw' });
  assert.fail(`${name} — expected a rejection, got none`);
  return null;
}

export function summary(suite) {
  return { suite, passed: results.passed, failed: results.failed, failures: [...results.failures] };
}
