#!/usr/bin/env node
/**
 * tools/admin-totp-reset.mjs — F8, the break-glass TOTP reset.
 *
 * F8 is deliberately NOT an HTTP endpoint (ENDPOINT-INVENTORY.md counts it as one of the two
 * non-HTTP operations). An endpoint that resets the second factor would be exactly the thing an
 * attacker with a stolen session token needs, so the only way to perform it is shell access to a
 * machine that already holds the Admin SDK credential — which is a strictly stronger position than
 * any API caller can reach.
 *
 * What it does: deletes `adminTotp/<adminKey>` (the AES-256-GCM secret envelope, its recovery codes
 * and the replay guard) and every `adminSessions/<sid>` belonging to that admin, so the admin can
 * enrol again with the bootstrap script (`tools/admin-totp-bootstrap.mjs`) and no existing session
 * survives the reset.
 *
 * What it never does: prints a secret, writes a new secret, touches `credentials/admin/<adminKey>`,
 * or runs without an explicit `--apply`.
 *
 *   node tools/admin-totp-reset.mjs --admin-key admin1                # dry run (default)
 *   node tools/admin-totp-reset.mjs --admin-key admin1 --apply --i-understand-this-locks-out-totp
 *
 * Status: WRITTEN, NOT EXECUTED. Per BL-5 no Firebase credential exists in this workspace, so this
 * script has never been run against any database — not production, not staging, not the emulator.
 */
import process from 'node:process';
import { getConfig } from '../lib/env.js';
import { createAdminSdkDb } from '../lib/db.js';
import { writeAudit, AUDIT_ACTIONS } from '../lib/audit.js';

const CONFIRM_FLAG = '--i-understand-this-locks-out-totp';

function usage(code) {
  process.stdout.write(`admin-totp-reset (F8, break-glass, non-HTTP)

Usage:
  node tools/admin-totp-reset.mjs --admin-key <adminKey> [--apply] [${CONFIRM_FLAG}]

Options:
  --admin-key <key>   the admins/<key> record to reset (required)
  --apply             actually write; without it this is a dry run that only reports
  ${CONFIRM_FLAG}
                      required together with --apply

The dry run prints what WOULD be deleted and changes nothing.
`);
  process.exit(code);
}

function parseArgs(argv) {
  const out = { adminKey: null, apply: false, confirm: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--admin-key') { out.adminKey = argv[++i] || null; continue; }
    if (arg.startsWith('--admin-key=')) { out.adminKey = arg.slice('--admin-key='.length); continue; }
    if (arg === '--apply') { out.apply = true; continue; }
    if (arg === CONFIRM_FLAG) { out.confirm = true; continue; }
    if (arg === '--help' || arg === '-h') usage(0);
    process.stderr.write(`unknown argument: ${arg}\n`);
    usage(2);
  }
  return out;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!args.adminKey) { process.stderr.write('--admin-key is required\n'); usage(2); }
  if (args.apply && !args.confirm) {
    process.stderr.write(`--apply also requires ${CONFIRM_FLAG}\n`);
    process.exit(2);
  }

  // getConfig() validates every required variable and fails the process before any network call, so
  // a half-configured machine cannot perform a partial reset.
  const config = getConfig();
  const db = createAdminSdkDb(config);

  const adminKey = String(args.adminKey);
  const [totp, admins, sessions] = await Promise.all([
    db.get(`/adminTotp/${adminKey}`),
    db.get(`/admins/${adminKey}`),
    db.get('/adminSessions')
  ]);

  if (!admins || typeof admins !== 'object') {
    process.stderr.write(`no admins/${adminKey} record — nothing to reset\n`);
    process.exit(1);
  }

  const sessionIds = Object.entries(sessions && typeof sessions === 'object' ? sessions : {})
    .filter(([, record]) => record && String(record.adminKey) === adminKey)
    .map(([sid]) => sid);
  const state = totp && typeof totp === 'object' ? String(totp.status || 'unknown') : 'absent';
  const recoveryCount = totp && totp.recovery && typeof totp.recovery === 'object' ? Object.keys(totp.recovery).length : 0;

  process.stdout.write(`adminKey            : ${adminKey}\n`);
  process.stdout.write(`adminTotp state     : ${state}\n`);
  process.stdout.write(`recovery codes      : ${recoveryCount}\n`);
  process.stdout.write(`active sessions     : ${sessionIds.length}\n`);
  process.stdout.write(`would delete        : /adminTotp/${adminKey} and ${sessionIds.length} adminSessions entries\n`);

  if (!args.apply) {
    process.stdout.write('\nDRY RUN — nothing was written. Re-run with --apply ' + CONFIRM_FLAG + ' to perform the reset.\n');
    process.exit(0);
  }

  const updates = { [`/adminTotp/${adminKey}`]: null };
  for (const sid of sessionIds) updates[`/adminSessions/${sid}`] = null;
  await db.update(updates);

  // The reset itself is audited: an unrecorded break-glass action is indistinguishable from an
  // intruder covering their tracks.
  await writeAudit(db, {
    ts: Date.now(),
    action: AUDIT_ACTIONS.ADMIN_TOTP_ENROLL,
    actor: { type: 'tool', tool: 'admin-totp-reset' },
    target: { path: `/adminTotp/${adminKey}` },
    result: 'ok',
    meta: { kind: 'break-glass-reset', sessionsRevoked: sessionIds.length, previousState: state }
  });

  process.stdout.write('\nRESET COMPLETE. The admin must enrol again with the bootstrap script:\n  node tools/admin-totp-bootstrap.mjs --admin-key ' + adminKey + ' --apply --i-understand-this-prints-a-secret-once\n');
  process.stdout.write('No secret was printed and none was written by this tool.\n');
  process.exit(0);
}

main().catch((err) => {
  // Print the message, never the stack of a credential error (it can embed a path or a payload).
  process.stderr.write(`failed: ${(err && err.message) || 'unknown error'}\n`);
  process.exit(1);
});
