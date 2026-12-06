#!/usr/bin/env node
/**
 * tools/admin-credential-seed.mjs — the one-time, owner-approved seeding of the admin password
 * verifier (API-CONTRACT.md §8.1).
 *
 * Today the panel stores `admins/<key>.password` in PLAINTEXT and compares it in the browser
 * (`admin/index.html:1181`). F1 verifies a scrypt hash at `credentials/admin/<adminKey>` instead, so
 * that record has to exist before the panel can log in through the backend (transition phase B).
 *
 * This script:
 *   • reads `admins/<adminKey>` with the Admin SDK;
 *   • derives `scrypt$N$r$p$salt$hash` from the EXISTING plaintext password — it never invents one and
 *     never asks for a new one on the command line (a password in `argv` lands in shell history);
 *   • writes `credentials/admin/<adminKey>` with `{v, alg, N, r, p, keylen, salt, hash, username,
 *     email, status:"active", createdAt, updatedAt}`;
 *   • and DOES NOT delete or null the legacy `password` field. Clearing it is a separate destructive
 *     step gated by decisions D-3/D-7 and an independently verified backup.
 *
 * Nothing is printed except non-secret metadata. Dry run by default.
 *
 *   node tools/admin-credential-seed.mjs --admin-key admin1                     # dry run
 *   node tools/admin-credential-seed.mjs --admin-key admin1 --apply --i-understand-this-writes-a-verifier
 *   node tools/admin-credential-seed.mjs --admin-key admin1 --from-stdin --apply ...   # owner types a NEW password
 *
 * Status: WRITTEN, NOT EXECUTED. Per BL-5 no Firebase credential exists in this workspace and
 * production data must not be written from here, so this script has never been run against any
 * database. Seeding is an owner action performed on the owner's machine (phase B).
 */
import process from 'node:process';
import readline from 'node:readline';
import { getConfig } from '../lib/env.js';
import { createAdminSdkDb } from '../lib/db.js';
import { createVerifier, parseVerifier, passwordPolicyFailure } from '../lib/password.js';
import { writeAudit, AUDIT_ACTIONS } from '../lib/audit.js';

const CONFIRM_FLAG = '--i-understand-this-writes-a-verifier';

function usage(code) {
  process.stdout.write(`admin-credential-seed (one-time, owner-approved, non-HTTP)

Usage:
  node tools/admin-credential-seed.mjs --admin-key <adminKey> [--from-stdin] [--apply] [${CONFIRM_FLAG}]

Options:
  --admin-key <key>   the admins/<key> record to seed from (required)
  --from-stdin        read a NEW password from stdin instead of the stored legacy plaintext
  --apply             actually write; without it this is a dry run that only reports
  ${CONFIRM_FLAG}
                      required together with --apply

Never deletes or nulls admins/<key>.password (decisions D-3 / D-7 gate that separately).
`);
  process.exit(code);
}

function parseArgs(argv) {
  const out = { adminKey: null, apply: false, confirm: false, fromStdin: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--admin-key') { out.adminKey = argv[++i] || null; continue; }
    if (arg.startsWith('--admin-key=')) { out.adminKey = arg.slice('--admin-key='.length); continue; }
    if (arg === '--apply') { out.apply = true; continue; }
    if (arg === '--from-stdin') { out.fromStdin = true; continue; }
    if (arg === CONFIRM_FLAG) { out.confirm = true; continue; }
    if (arg === '--help' || arg === '-h') usage(0);
    process.stderr.write(`unknown argument: ${arg}\n`);
    usage(2);
  }
  return out;
}

async function readStdinPassword() {
  const rl = readline.createInterface({ input: process.stdin, output: undefined, terminal: false });
  for await (const line of rl) {
    rl.close();
    return line.replace(/\r?\n$/, '');
  }
  return '';
}

/** The stored record shape, split so a Buffer never reaches RTDB (it would serialize as byte keys). */
function verifierRecordFields(verifierString, { username, email }) {
  const parsed = parseVerifier(verifierString);
  const now = Date.now();
  return {
    v: 1,
    alg: 'scrypt',
    N: parsed.N,
    r: parsed.r,
    p: parsed.p,
    keylen: parsed.keylen,
    salt: Buffer.isBuffer(parsed.salt) ? parsed.salt.toString('base64') : String(parsed.salt),
    hash: Buffer.isBuffer(parsed.hash) ? parsed.hash.toString('base64') : String(parsed.hash),
    username: username || null,
    email: email || null,
    status: 'active',
    createdAt: now,
    updatedAt: now
  };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!args.adminKey) { process.stderr.write('--admin-key is required\n'); usage(2); }
  if (args.apply && !args.confirm) {
    process.stderr.write(`--apply also requires ${CONFIRM_FLAG}\n`);
    process.exit(2);
  }

  const config = getConfig();
  const db = createAdminSdkDb(config);
  const adminKey = String(args.adminKey);

  const [admin, existing] = await Promise.all([
    db.get(`/admins/${adminKey}`),
    db.get(`/credentials/admin/${adminKey}`)
  ]);
  if (!admin || typeof admin !== 'object') {
    process.stderr.write(`no admins/${adminKey} record — nothing to seed\n`);
    process.exit(1);
  }
  if (existing && typeof existing === 'object' && existing.hash) {
    process.stdout.write(`credentials/admin/${adminKey} ALREADY EXISTS (status ${existing.status || 'unknown'}).\n`);
    process.stdout.write('Refusing to overwrite a working verifier. Delete it in the console first if this is intentional.\n');
    process.exit(1);
  }

  let password = null;
  let source = null;
  if (args.fromStdin) {
    password = await readStdinPassword();
    source = 'stdin';
    const failure = passwordPolicyFailure(password);
    if (failure) { process.stderr.write(`the new password does not satisfy the policy: ${failure}\n`); process.exit(1); }
  } else {
    password = typeof admin.password === 'string' ? admin.password : null;
    source = 'legacy-plaintext';
    if (!password) {
      process.stderr.write(`admins/${adminKey}.password is absent — use --from-stdin to set a new password\n`);
      process.exit(1);
    }
  }

  const verifier = createVerifier(password);
  const record = verifierRecordFields(verifier, { username: admin.username || null, email: admin.email || null });

  process.stdout.write(`adminKey        : ${adminKey}\n`);
  process.stdout.write(`password source : ${source}\n`);
  process.stdout.write(`verifier        : ${record.alg} N=${record.N} r=${record.r} p=${record.p} keylen=${record.keylen}\n`);
  process.stdout.write(`salt            : ${record.salt.length} chars (base64)\n`);
  process.stdout.write(`target path     : /credentials/admin/${adminKey}\n`);
  process.stdout.write(`legacy password : left in place (D-3 / D-7 gate its removal)\n`);

  if (!args.apply) {
    process.stdout.write(`\nDRY RUN — nothing was written. Re-run with --apply ${CONFIRM_FLAG} to seed.\n`);
    process.exit(0);
  }

  await db.set(`/credentials/admin/${adminKey}`, record);
  await writeAudit(db, {
    ts: Date.now(),
    action: AUDIT_ACTIONS.ADMIN_CREDENTIAL_CHANGED,
    actor: { type: 'tool', tool: 'admin-credential-seed' },
    target: { path: `/credentials/admin/${adminKey}` },
    result: 'ok',
    meta: { kind: 'seed', passwordSource: source === 'stdin' ? 'stdin' : 'legacy', legacyPasswordCleared: false }
  });

  process.stdout.write('\nSEEDED. F1 will now verify this admin against credentials/admin/' + adminKey + '.\n');
  process.stdout.write('The legacy plaintext field is untouched; clearing it is a separate approved step (D-3 / D-7).\n');
  process.exit(0);
}

main().catch((err) => {
  process.stderr.write(`failed: ${(err && err.message) || 'unknown error'}\n`);
  process.exit(1);
});
