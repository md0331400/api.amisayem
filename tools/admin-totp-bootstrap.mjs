#!/usr/bin/env node
/**
 * tools/admin-totp-bootstrap.mjs — create a PENDING TOTP enrollment for a first-time or reset admin.
 *
 * This is the shell-only first-enrollment bootstrap. It is deliberately NOT an HTTP endpoint:
 * an endpoint that creates a second-factor secret would be exactly the thing an attacker needs,
 * so the only way to perform it is shell access to a machine that already holds the Admin SDK
 * credential and `TOTP_MASTER_KEY` — which is a strictly stronger position than any API caller
 * can reach. It is the missing half of the F8 → F2 path: F8 deletes a TOTP record, this script
 * creates the pending one, and the existing F2 flow (F1 challenge → F2 code) activates it and
 * returns the 10 recovery codes once.
 *
 * What it does: verifies the requested admin against the configured trusted admin identity
 * (email, username, or a uid in `ADMIN_ALLOWED_UIDS` — fail closed), refuses an `active` record
 * and refuses a valid (unexpired) `pending` record, then writes ONLY the encrypted pending
 * record (`adminTotp/<adminKey>`, AES-256-GCM via the existing `newEnrollment()`) and prints the
 * secret + otpauth URL ONCE, on screen only, after the write succeeds.
 *
 * What it never does: creates a session, deletes sessions or credentials, touches
 * `credentials/admin/<adminKey>`, overwrites an `active` or valid `pending` record, prints
 * `TOTP_MASTER_KEY`, the Firebase private key, a password, or recovery codes, writes a plaintext
 * secret anywhere, runs in CI or with piped (non-TTY) output, or runs without an explicit
 * `--apply` plus its confirm flag.
 *
 * The pending enrollment expires in 15 minutes. If it expires before the admin completes
 * F1 → F2, re-run this script (an expired pending is replaceable).
 *
 *   node tools/admin-totp-bootstrap.mjs --admin-key admin1                # dry run (default)
 *   node tools/admin-totp-bootstrap.mjs --admin-key admin1 --apply --i-understand-this-prints-a-secret-once
 *
 * Status: WRITTEN, NOT EXECUTED. Per BL-5 no Firebase credential exists in this workspace, so this
 * script has never been run against any database — not production, not staging, not the emulator.
 */
import process from 'node:process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { getConfig } from '../lib/env.js';
import { createAdminSdkDb } from '../lib/db.js';
import { bootstrapPendingEnrollment, validateAdminKey } from '../lib/services/admin-totp.js';

const CONFIRM_FLAG = '--i-understand-this-prints-a-secret-once';

/** CI markers that must abort the run — a secret must never land in a CI transcript or a log. */
const CI_ENV_VARS = ['CI', 'GITHUB_ACTIONS', 'GITLAB_CI', 'CIRCLECI', 'TRAVIS', 'BUILDKITE', 'TF_BUILD', 'JENKINS_URL', 'TEAMCITY_VERSION'];

function ciFlagSet(env, name) {
  const value = env ? env[name] : undefined;
  if (value === undefined || value === null) return false;
  const text = String(value).trim().toLowerCase();
  return text !== '' && text !== 'false' && text !== '0';
}

/**
 * True only when the process runs in an interactive terminal and NOT under CI. Exported (and
 * unit-tested) so the guard is a decision, not an accident of where it sits in main().
 * The service function itself stays unaware of TTY/CI — it only ever returns the secret after a
 * successful write, and this guard decides whether the CLI is allowed to print it.
 */
export function isInteractiveEnvironment({ env = process.env, stdout = process.stdout } = {}) {
  for (const name of CI_ENV_VARS) {
    if (ciFlagSet(env, name)) return false;
  }
  return Boolean(stdout && stdout.isTTY);
}

function usage(code) {
  process.stdout.write(`admin-totp-bootstrap (first-enrollment bootstrap, non-HTTP)

Usage:
  node tools/admin-totp-bootstrap.mjs --admin-key <adminKey> [--apply] [${CONFIRM_FLAG}]

Options:
  --admin-key <key>   the admins/<key> record to bootstrap (required)
  --apply             actually write; without it this is a dry run that only reports
  ${CONFIRM_FLAG}
                      required together with --apply

The dry run performs every check but writes nothing. With --apply the script creates a pending
TOTP enrollment and prints the secret + otpauth URL ONCE, on screen only. It refuses an active
enrollment and a valid pending enrollment, and it refuses to run in CI or with piped output.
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
  // Validate the key right after parsing — before config, before any network access, and
  // before the interactive guard — so a bad key fails fast with the validation rule.
  validateAdminKey(args.adminKey);
  if (args.apply && !args.confirm) {
    process.stderr.write(`--apply also requires ${CONFIRM_FLAG}\n`);
    process.exit(2);
  }

  // Guard FIRST, before any database read/write and before printing anything: a secret printed
  // into a pipe, a file, or a CI transcript is a secret leaked.
  if (!isInteractiveEnvironment()) {
    process.stderr.write('Refusing to run: this tool prints a TOTP secret exactly once, so it only runs in an interactive terminal (not CI, not piped output).\n');
    process.exit(1);
  }

  // getConfig() validates every required variable and fails the process before any network call, so
  // a half-configured machine cannot perform a partial bootstrap.
  const config = getConfig();
  const db = createAdminSdkDb(config);

  const adminKey = String(args.adminKey);
  const ctx = { dbAdmin: db, config, now: Date.now(), requestId: 'tool-bootstrap' };

  if (!args.apply) {
    const plan = await bootstrapPendingEnrollment(ctx, adminKey, { dryRun: true });
    process.stdout.write(`adminKey            : ${adminKey}\n`);
    process.stdout.write(`adminTotp state     : ${plan.currentState}\n`);
    if (plan.wouldReplaceExpired) {
      process.stdout.write('An expired pending enrollment exists — --apply would REPLACE it with a fresh pending enrollment.\n');
    }
    process.stdout.write('\nDRY RUN — nothing was written. This would create a pending TOTP enrollment for ' + adminKey + '.\n');
    process.stdout.write('Re-run with --apply ' + CONFIRM_FLAG + ' to create it (the secret is printed once, on screen only).\n');
    process.exit(0);
  }

  // Reached only after the record write succeeded: `bootstrapPendingEnrollment` returns the
  // secret only then, so a failed write can never print one.
  const out = await bootstrapPendingEnrollment(ctx, adminKey);

  process.stdout.write('\nBOOTSTRAP COMPLETE. A pending TOTP enrollment was created.\n');
  process.stdout.write('Scan the QR code below (or enter the secret manually) in your authenticator app NOW.\n');
  process.stdout.write('The secret is printed ONCE and is never stored in plaintext. Do NOT share it, paste it into chat, or save it to a file or a log.\n');
  process.stdout.write('The pending enrollment expires in 15 minutes. Then sign in: F1 with your password, then F2 with the authenticator code. F2 activates the enrollment and shows your 10 recovery codes once — save them somewhere safe.\n');
  process.stdout.write(`\nsecret     : ${out.secret}\n`);
  process.stdout.write(`otpauth URL: ${out.otpauthUrl}\n`);
  // The QR is the otpauth URL encoded: a terminal cannot scan raw SVG, so the URL is printed
  // instead — paste it into any QR generator, or enter the secret manually. The SVG itself is
  // returned by the service (F5's web response uses it) but is not dumped to the terminal.
  process.stdout.write(`expiresAt  : ${new Date(out.expiresAt).toISOString()}\n`);
  process.exit(0);
}

// Guarded so importing this module (e.g. to unit-test `isInteractiveEnvironment`) never runs it.
const isMain = Boolean(process.argv[1]) && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch((err) => {
    // Print the message, never the stack of a credential error (it can embed a path or a payload).
    // A validation error carries its fixed rule text in `details.reason` (never the rejected
    // value) — surface it so the operator sees the rule, not just the error code.
    const reason = err && err.details && typeof err.details.reason === 'string' ? err.details.reason : null;
    process.stderr.write(`failed: ${reason || (err && err.message) || 'unknown error'}\n`);
    process.exit(1);
  });
}
