# S3-21 — Generating the five backend secrets on Windows (PowerShell)

**Audience:** the owner, on a Windows PC, before the first Vercel deployment of `api.amisayem`.
**Goal:** produce five values, in the exact formats the backend source code expects, without any
secret ever appearing on screen, in terminal history, in a log file, or in this chat.

| | |
|---|---|
| **Prepared** | 2026-09-20 |
| **Companion script** | `docs/step3/generate-backend-env-keys.ps1` |
| **Packaged in** | `apiamisayem-s3-21.zip` — the backend ZIP plus these two files under `docs/step3/`. The original `apiamisayem.zip` is left untouched. |
| **Source inspected** | `/home/user/apiamisayem` — `lib/password.js`, `lib/env.js`, `lib/totp.js`, `lib/challenge.js`, `lib/admin-token.js`, `lib/services/phone.js`, `lib/services/admin-auth.js`, `lib/router.js`, `lib/ids.js`, `.env.example` |
| **Changes made to your project** | **None.** No source file edited, no GitHub push, no Vercel setting changed, no database written. This document and the `.ps1` are new files in `docs/step3/` (untracked, not committed). |
| **Script revision** | **r2** — owner-reported defect fixed: the `icacls` exit status was not checked, so a failed ACL lockdown could still print `[ok] written`. Now the file is created **empty**, its ACL is locked and **read back and asserted**, and only then are the values written; every failure path deletes the file. Also fixed: `node -v` and the verifier `node` call now have their exit codes checked, and cloud-synced output folders are refused. |
| **Verification status** | The Node/scrypt half was **executed and passed** here. The PowerShell half was **written but not executed** — this Linux sandbox has no PowerShell interpreter. See §10. |

---

## 1. What you are generating, and exactly where each value goes

These are **5 of the 13 required** environment variables (`lib/env.js:22-38` `REQUIRED_VARS`). If any
one of them is missing or malformed, the backend fails its cold-start validation and every request
returns `503 backend-unavailable` (`lib/env.js` → `ConfigError` → `lib/http.js:164`).

| # | Vercel variable name | What the backend does with it | Format you must paste | Source of truth |
|---|---|---|---|---|
| 1 | `ADMIN_PASSWORD_VERIFIER` | Break-glass admin password check (used when RTDB credentials are absent, and as the fallback path in credential precedence). G12 `PATCH /v1/admin/credentials` writes the primary copy into RTDB. | `scrypt$32768$8$1$<salt-base64>$<hash-base64>` — 86 characters, exactly 6 `$`-separated parts | `lib/password.js` — `SCRYPT_DEFAULTS`, `serializeVerifier`, `parseVerifier` |
| 2 | `ADMIN_CHALLENGE_HMAC_KEY` | HMAC-SHA256 over the step-up challenge body issued by F1 and checked by F4 | 44 characters, Base64 of **32 random bytes** | `lib/challenge.js:19` + `lib/ids.js:74-80` (`constantTimeEqual`) |
| 3 | `TOTP_MASTER_KEY` | AES-256-GCM key that encrypts the admin's TOTP secret at `adminTotp/<adminKey>` | 44 characters, Base64 of **exactly 32 bytes** — anything else is a hard failure | `lib/totp.js:97-101` (`masterKey()`) |
| 4 | `ADMIN_SESSION_SIGNING_KEY` | HMAC-SHA256 signing of the `admin-session` token (D-20), **and** the HKDF input that derives the phone-index pepper | 44 characters, Base64 of **exactly 32 bytes** | `lib/admin-token.js:19-24` (`signingKey()`), `lib/services/phone.js:70` |
| 5 | `SERVICE_API_TOKEN` | Compared against the `X-Service-Token` header on server-to-server calls. Wrong value ⇒ `401 invalid-service-token`. | 44 characters, Base64 of **32 random bytes** (any length is accepted by the code; 32 bytes is what we generate) | `lib/router.js:114/129/135` + `lib/ids.js:74-80` |

**The five values are generated independently.** Each key comes from its own 32-byte draw of the
Windows CSPRNG. None is derived from another, none is derived from your password, and the password is
never used as key material for anything except its own scrypt verifier.

> `SERVICE_API_TOKEN` is a **shared** secret: the same value must be set on the website project
> (`sayem.webstore`) for its server-side calls to the API. Set it in both places, or those calls
> return `401 invalid-service-token`.

---

## 2. The exact formats (read from the source, not guessed)

### 2.1 `ADMIN_PASSWORD_VERIFIER`

`lib/password.js` defines:

```js
SCRYPT_DEFAULTS = { N: 32768, r: 8, p: 1, keylen: 32, saltBytes: 16 }
```

`serializeVerifier()` joins them as `scrypt$N$r$p$salt$hash`, where `salt` is Base64 of 16 random
bytes and `hash` is Base64 of the scrypt output. `parseVerifier()` **requires exactly 6 parts** and
`parts[0] === 'scrypt'`, and the hash is recomputed as:

```js
crypto.scryptSync(Buffer.from(password, 'utf8'), salt, keylen, { N, r, p, maxmem: 256 * 1024 * 1024 })
```

So the value must look like this (masked — the real one is 86 characters):

```
scrypt$32768$8$1$AAAAAAAAAAAAAAAAAAAAAA==$HHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHH=
        |N| |r| |p| |-- 16-byte salt, Base64 --|  |------ 32-byte hash, Base64 ------|
        (A = Base64 salt placeholder, H = Base64 hash placeholder; real values differ)
```

The **only** correct way to build this is to call the project's own `createVerifier()`. Hand-rolling
scrypt in PowerShell risks a parameter or encoding mismatch that would silently lock you out of the
break-glass path. The script therefore calls `lib/password.js` and then **self-tests** the result with
`verifyPassword()` in both directions (correct password accepted, wrong password rejected) before
saving anything.

Password policy (`passwordPolicyFailure`): **6–128 characters**. Use a long passphrase you do not
reuse anywhere else — this value is the last-resort admin credential.

> Note: this env var is the **break-glass** copy. Per D-20 the primary credential lives at
> `credentials/admin/<adminKey>` in RTDB and is written by `tools/admin-credential-seed.mjs` (phase B,
> on your machine, dry run first). The env verifier is what the backend falls back to. Both should
> agree; the seed tool derives its record from the same password.

### 2.2 The four keys

`32 random bytes → Base64` always yields **44 characters ending in `=`**, using only
`A-Z a-z 0-9 + /`. That is safe to paste into a Vercel text field, into an HTTP header
(`X-Service-Token`), and into an HMAC constructor.

Two of them have hard length checks:

- `lib/totp.js:97-101` — `Buffer.from(material,'base64')` must be **exactly 32 bytes**, else
  `Error: TOTP_MASTER_KEY must decode to exactly 32 bytes`.
- `lib/admin-token.js:19-24` — Base64-decodes the value; if the result is not 32 bytes it falls back
  to `sha256(value)`; if that is not 32 bytes it throws. A clean 32-byte Base64 value takes the first
  branch, which is the intended one.

Every value in `lib/env.js` is `.trim()`ed, so surrounding whitespace is tolerated — but a value that
got a line break **inside** it during copy/paste is broken and must be re-pasted.

---

## 3. Before you start (two minutes)

1. **Node.js 20 or newer** must be installed on the PC. Check:
   ```powershell
   node -v
   ```
   (`package.json` declares `engines.node >= 20`.) If Node is missing, install the LTS build from
   nodejs.org, close and reopen PowerShell.

2. **Extract `apiamisayem.zip`** somewhere permanent, e.g. `C:\Users\<you>\Downloads\apiamisayem`.
   The folder must contain `lib\password.js`. You do **not** need to run `npm install` for this task —
   `lib/password.js` uses only Node's built-in `node:crypto`.

3. **PowerShell** — the built-in Windows PowerShell 5.1 is enough (it ships with Windows 10/11).
   PowerShell 7 also works. Open it from the Start menu.

4. **Get the script.** It is inside `apiamisayem-s3-21.zip` at `docs/step3/generate-backend-env-keys.ps1`.
   After extracting the ZIP, copy that one file up next to the backend folder, e.g.
   `C:\Users\<you>\Downloads\generate-backend-env-keys.ps1`.
   (The ZIP's own `docs/step3/S3-21-ENV-KEY-GENERATION-GUIDE.md` is this document.)

---

## 4. Option A (recommended): run the one script

### 4.1 Allow the script to run, once

Downloaded scripts carry a Windows "mark of the web". In your PowerShell window:

```powershell
Unblock-File "$HOME\Downloads\generate-backend-env-keys.ps1"
```

If you then see *"cannot be loaded because running scripts is disabled on this system"*, allow it for
the current user (this does **not** require Administrator):

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

### 4.2 Run it

```powershell
cd "$HOME\Downloads"
.\generate-backend-env-keys.ps1 -ProjectPath "$HOME\Downloads\apiamisayem"
```

Optional: choose where the values land (default `$HOME\backend-env-values.txt`). The script
**refuses** to write into a cloud-synced folder (OneDrive, Dropbox, Google Drive, iCloud), because a
sync client would upload your secrets. `$env:LOCALAPPDATA` is always safe and is never synced:

```powershell
.\generate-backend-env-keys.ps1 -ProjectPath "$HOME\Downloads\apiamisayem" -OutFile "$env:LOCALAPPDATA\backend-env-values.txt"
```

Or, with the default location:

```powershell
.\generate-backend-env-keys.ps1 -ProjectPath "$HOME\Downloads\apiamisayem" -OutFile "$HOME\Desktop\backend-env-values.txt"
```

### 4.3 What you will be asked

The script prompts **twice**, both times masked (dots, not characters):

```
Enter the new admin password
Repeat it to confirm
```

That password is used **only** to compute the scrypt verifier. It is never echoed, never written to
the output file, never passed as a command-line argument, and never stored in PowerShell history. If
the two entries differ, or the password is shorter than 6 characters, the script stops and writes
nothing.

### 4.4 What you will see

Only non-secret confirmation, ending with a fingerprint table:

```
  [ok] backend source found: C:\Users\you\Downloads\apiamisayem
  [ok] node v20.11.1
  [ok] 4 keys generated, all 44 chars, all decoding to exactly 32 bytes, all distinct
  [ok] verifier built by lib/password.js: scrypt N=32768 r=8 p=1, salt=16B, hash=32B, 86 chars
  [ok] self-test: verifies the correct password = True, rejects a wrong password = True
  [ok] ACL verified BEFORE any secret was written (inheritance off, no deny, 1 allow rule, your SID, read+write; via set-acl)
  [ok] written: C:\Users\you\backend-env-values.txt  (ACL re-verified after the write: inheritance off, only your account)

  Fingerprints (safe to keep - they cannot be reversed into the values):
    VARIABLE                       CHARS  SHA256[:8]
    ADMIN_PASSWORD_VERIFIER           86  4a91c0d2
    ADMIN_CHALLENGE_HMAC_KEY          44  7be3f190
    ...
```

A SHA-256 fingerprint is one-way: it lets you confirm later that the value in Vercel is the same one
the script made, without ever revealing it. **Fingerprints are the only thing safe to paste into a
chat or a bug report.**

### 4.5 The file it produces

```powershell
notepad "$HOME\backend-env-values.txt"
```

Five `NAME=VALUE` lines plus comments telling you which name goes where.

**How the file is protected (the ordering is the point):**

1. The file is created **empty** — an inherited ACL on an empty file leaks nothing.
2. Its DACL is replaced: inheritance **off**, inherited rules dropped, one rule added for **your
   account SID** (not your display name, which is ambiguous on domain / Entra ID accounts) granting
   `FullControl` so you can still delete it. `Set-Acl` is used first; if it throws, the script falls
   back to `icacls` **and checks `$LASTEXITCODE`**.
3. The ACL is then **read back from disk and asserted** — a zero exit code is not treated as evidence.
   It must be: inheritance disabled, **no Deny rules**, **exactly one** Allow rule, that rule
   resolving to **your SID**, granting **read and write**.
4. **Only now** are the five values written.
5. The ACL is verified a **second time** after the write.

If any of steps 1–5 fails, the script **deletes the file and exits 1**, and tells you whether a secret
was ever written. Because the values are written only after step 3 passes, a permissions failure means
the file was still empty — there is nothing secret left behind to clean up. If the delete itself fails
(file locked by antivirus, for example), the script says so loudly instead of pretending it succeeded.

### 4.6 If something goes wrong

| Message | Meaning | What to do |
|---|---|---|
| `lib\password.js not found under '...'` | `-ProjectPath` points at the wrong folder | Point it at the folder that directly contains `lib\` (the ZIP's contents, not the ZIP itself) |
| `Node.js was not found on PATH` / `is too old` | No Node, or Node < 20 | Install Node 20 LTS, reopen PowerShell |
| `Refusing to overwrite an existing file` | A previous run's file is still there | Delete it (`Remove-Item "$HOME\backend-env-values.txt"`) or pass a new `-OutFile` |
| `The two entries did not match` | Typo in the password prompt | Just run the script again |
| `password-policy:too-short` | Under 6 characters | Use a longer passphrase |
| `The verifier does not match the expected scrypt format` | A defensive check tripped | Stop and send me the message — do not edit the script |
| `Refusing to write secrets into a cloud-synced location: ...` | The output path is inside OneDrive / Dropbox / Google Drive / iCloud | Re-run with `-OutFile "$env:LOCALAPPDATA\backend-env-values.txt"` |
| `The folder for -OutFile does not exist: ...` | Typo in the output path | Create the folder, or use a different `-OutFile` |
| `ACL lockdown failed - both-methods-failed (...)` | Neither `Set-Acl` nor `icacls` could change the permissions (corporate policy, or a non-NTFS volume such as a FAT32 USB stick) | The empty file was deleted, nothing was written. Use a folder on an NTFS volume you own |
| `ACL lockdown did not verify: <reason>` | Permissions were applied but the read-back disagreed. The reason is literal: `inheritance-is-still-enabled`, `unexpected-deny-rules-N`, `expected-1-allow-rule-found-N`, `rule-belongs-to-sid-...-not-to-you`, `rule-does-not-grant-read`, `rule-does-not-grant-write`, `acl-could-not-be-read: ...` | The file was deleted, nothing was written. Send me that `<reason>` — it names the exact assertion that tripped |
| `The ACL check failed AFTER the write: <reason>` | Something loosened the ACL while writing | The file was deleted automatically. Re-run with a different `-OutFile` |
| `The output file could NOT be deleted: ...` | Antivirus or another process is holding the file | **Delete it yourself immediately** — at this point it may contain secrets |
| `node -v failed (exit code N, output '...')` | Node is on PATH but broken | Reinstall Node 20 LTS, reopen PowerShell |
| `node exited with code N while building the verifier` | The backend folder is incomplete | Check `lib\password.js` exists under `-ProjectPath` |
| Script blocked by execution policy | See §4.1 | `Unblock-File` + `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |

---

## 5. Option B: do it manually, step by step

Use this only if you would rather not run a script file. Same guarantees: nothing secret is printed.
Copy each block **whole**.

### B1 — the four random keys, straight into a file

```powershell
$out = Join-Path $HOME ('backend-keys-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.txt')
$keys = 1..4 | ForEach-Object {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $b = New-Object byte[] 32; $rng.GetBytes($b); [Convert]::ToBase64String($b) }
    finally { $rng.Dispose() }
}
[System.IO.File]::WriteAllLines($out, @(
    'ADMIN_CHALLENGE_HMAC_KEY='  + $keys[0],
    'TOTP_MASTER_KEY='           + $keys[1],
    'ADMIN_SESSION_SIGNING_KEY=' + $keys[2],
    'SERVICE_API_TOKEN='         + $keys[3]
), (New-Object System.Text.UTF8Encoding($false)))
$keys = $null
notepad $out
```

Each iteration creates its **own** RNG and its **own** 32 bytes — the four values are independent.
Nothing is written to the console; the only output is Notepad opening the file.

### B2 — the scrypt verifier, using the project's own `lib/password.js`

Set the first line to your extracted backend folder, then paste the whole block:

```powershell
$proj   = "$HOME\Downloads\apiamisayem"          # <-- EDIT THIS: folder containing lib\password.js
$helper = Join-Path $env:TEMP 'mk-verifier.mjs'

@'
import { pathToFileURL } from 'node:url';
const mod = await import(pathToFileURL(process.env.BK_PROJECT + '/lib/password.js').href);
let pw = '';
process.stdin.setEncoding('utf8');
for await (const chunk of process.stdin) pw += chunk;
pw = pw.replace(/[\r\n]+$/, '');
const policyFailure = mod.passwordPolicyFailure(pw);
if (policyFailure) {
  process.stdout.write(JSON.stringify({ ok: false, error: 'password-policy:' + policyFailure }));
  process.exit(0);
}
let verifier = null, verifies = false, rejectsWrong = false;
try {
  verifier = mod.createVerifier(pw, mod.SCRYPT_DEFAULTS);
  verifies = mod.verifyPassword(verifier, pw);
  rejectsWrong = !mod.verifyPassword(verifier, pw + 'X');
} finally { pw = ''; }
const parsed = mod.parseVerifier(verifier);
process.stdout.write(JSON.stringify({
  ok: Boolean(verifier) && verifies && rejectsWrong && Boolean(parsed),
  verifier,
  selfTest: { verifiesCorrectPassword: verifies, rejectsWrongPassword: rejectsWrong },
  format: parsed ? { N: parsed.N, r: parsed.r, p: parsed.p, saltBytes: parsed.salt.length, hashBytes: parsed.hash.length } : null
}));
'@ | ForEach-Object { [System.IO.File]::WriteAllText($helper, $_, (New-Object System.Text.UTF8Encoding($false))) }

$sec    = Read-Host 'Admin password (6-128 chars, masked)' -AsSecureString
$bstr   = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
$plain  = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
[System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)

$prev = $OutputEncoding
$OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$env:BK_PROJECT = $proj
$json = ($plain | node $helper | Out-String).Trim()
$OutputEncoding = $prev
$plain = $null
Remove-Item Env:\BK_PROJECT -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $helper -Force -ErrorAction SilentlyContinue

$res = $json | ConvertFrom-Json
if (-not $res.ok) {
    Write-Host "FAILED: $($res.error) - nothing was written." -ForegroundColor Red
} else {
    $vout = Join-Path $HOME 'backend-verifier.txt'
    [System.IO.File]::WriteAllLines($vout, @('ADMIN_PASSWORD_VERIFIER=' + $res.verifier),
        (New-Object System.Text.UTF8Encoding($false)))
    Write-Host ("[ok] scrypt N={0} r={1} p={2} salt={3}B hash={4}B" -f $res.format.N, $res.format.r, $res.format.p, $res.format.saltBytes, $res.format.hashBytes) -ForegroundColor Green
    Write-Host ("[ok] self-test: correct password = {0}, wrong password rejected = {1}" -f $res.selfTest.verifiesCorrectPassword, $res.selfTest.rejectsWrongPassword) -ForegroundColor Green
    Write-Host "[ok] written: $vout" -ForegroundColor Green
    notepad $vout
}
```

Why the password goes over STDIN and not as an argument: anything on a command line is visible in the
process list and in PowerShell history. Piped STDIN is neither. `$OutputEncoding` is forced to UTF-8
without a BOM so the bytes Node receives are exactly the bytes `lib/password.js` hashes.

### B3 — verify the shapes before you paste anything

```powershell
Get-Content "$HOME\backend-keys-*.txt", "$HOME\backend-verifier.txt" | ForEach-Object {
    $n, $v = $_ -split '=', 2
    [pscustomobject]@{
        Name  = $n
        Chars = $v.Length
        Shape = if ($n -eq 'ADMIN_PASSWORD_VERIFIER') {
                    if ($v -match '^scrypt\$32768\$8\$1\$[A-Za-z0-9+/]{22}==\$[A-Za-z0-9+/]{43}=$') { 'OK' } else { 'BAD' }
                } elseif ($v -match '^[A-Za-z0-9+/]{43}=$') { 'OK' } else { 'BAD' }
    }
}
```

This prints **names, lengths and OK/BAD only** — never a value. All five rows must say `OK`.

---

## 6. Putting the values into Vercel

I will not touch your Vercel project — this part is yours, in the dashboard.

1. Open **vercel.com → your team → project `api.amisayem` → Settings → Environment Variables**.
2. For each of the five lines in the output file, add one variable:
   - **Key** = the name, exactly: `ADMIN_PASSWORD_VERIFIER`, `ADMIN_CHALLENGE_HMAC_KEY`,
     `TOTP_MASTER_KEY`, `ADMIN_SESSION_SIGNING_KEY`, `SERVICE_API_TOKEN`.
   - **Value** = everything after the `=`. No quotes, no surrounding spaces, no line break inside.
   - Tick **Sensitive** if your plan offers it (Vercel then hides the value from everyone, including
     you, after saving — so keep the local file until all five are in).
   - **Environments:** at minimum **Production**. Add Preview/Development only if you intend to use them.
3. Repeat `SERVICE_API_TOKEN` on the **website** project (`sayem.webstore`) with the **same** value.
4. **Redeploy.** Environment variables are injected at build/startup; a deployment that already exists
   will not pick them up. Push to `main` (auto-promotes in ~5 s) or trigger a redeploy from the
   Deployments tab.

### The other variables

`.env.example` prints 22 assignment lines but its header says **20 variables**, because the two
`UPSTASH_*` lines must stay **UNSET** (D-1 forbids a primary/fallback pair). Of the 20 you actually
set, this guide generates **5**. The other **15** are not secrets you generate:

| Group | Variables | Where the value comes from |
|---|---|---|
| Firebase (8 required total, 4 here) | `FIREBASE_PROJECT_ID`, `FIREBASE_CLIENT_EMAIL`, `FIREBASE_PRIVATE_KEY`, `FIREBASE_DATABASE_URL` | A Firebase **service account** JSON. `FIREBASE_PRIVATE_KEY` *is* a secret — paste its `private_key` with literal `\n` escapes **or** Base64 (`lib/env.js decodeKey` accepts either), and drop the surrounding quotes the template shows. `FIREBASE_DATABASE_URL` must match `^https://[a-z0-9.-]+\.firebasedatabase\.(app|com)$`. |
| Admin identity (3) | `ADMIN_EMAIL`, `ADMIN_USERNAME`, `ADMIN_ALLOWED_UIDS` | Your choice / your Firebase Auth UIDs. `ADMIN_USERNAME` matters: for the env break-glass credential it **is** the admin key (D-20). `ADMIN_ALLOWED_UIDS` is a comma list — until `adminUids/<uid>` exists in RTDB and this list is populated, every admin request returns `403 not-admin` (BL-2). |
| Fixed constants (2) | `RATE_LIMIT_STORE=rtdb`, `ADMIN_TOKEN_MODE=backend-session` | Copy them **exactly**. Any other value fails the cold start (D-1, D-20). |
| TOTP display (1) | `TOTP_ISSUER=Sayem%20WebStore` | Already correct in the template. |
| Origins (1) | `ALLOWED_ORIGINS` | Comma-separated list of allowed browser origins. |
| Migration booleans (4) | `ADMIN_LEGACY_RTDB_FALLBACK=false`, `ALLOW_LEGACY_PASSWORD_CLEAR=false`, `LEGACY_SESSION_TOKENS_ENABLED=false`, `BACKEND_DOWNLOAD_COUNTING_REQUIRED=true` | Leave at these conservative defaults (D-3, D-6). |

**5 + 4 + 3 + 2 + 1 + 1 + 4 = 20.**

---

## 7. Verifying without exposing anything

**Locally, before pasting:** run the shape check in §5 B3 — five rows, all `OK`. Compare the file's
fingerprints against the script's table (Option A prints them for you):

```powershell
Get-Content "$HOME\backend-env-values.txt" | Where-Object { $_ -notmatch '^\s*#' -and $_ } | ForEach-Object {
    $n, $v = $_ -split '=', 2
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $h = (([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($v)))) -replace '-','').Substring(0,8).ToLowerInvariant()
    $sha.Dispose()
    '{0,-28} {1,6}  {2}' -f $n, $v.Length, $h
}
```

**After deployment** (read-only, no admin access needed):

```
GET https://api.amisayem.vercel.app/v1/apps
```

(`vercel.json` rewrites `/v1/*` → `/api/v1/*`; operation A1.)

> **Deployment protection caveat.** Project `api.amisayem` currently has
> `ssoProtection: all_except_custom_domains` and **no custom domain**, so its `.vercel.app` URLs may
> sit behind Vercel Authentication. In that case a plain request returns Vercel's login page, not JSON.
> Two consequences:
> - **For this check:** sign in to vercel.com in the same browser first — team members pass Deployment
>   Protection — then reload the URL. You should get the catalogue envelope.
> - **For cutover (not for today):** server-to-server calls from the website carry no Vercel SSO
>   cookie, so Deployment Protection would block them regardless of `SERVICE_API_TOKEN`. Whether to
>   disable protection, or add a custom domain, is **your decision to make** — I will not change any
>   Vercel project setting. Noted here so it does not surprise you at cutover.

| What comes back | What it means |
|---|---|
| A normal JSON catalogue envelope | The 13 required variables all parsed. Cold start is healthy. |
| `503 backend-unavailable` with `missingVariables` listing names | Those variables are absent or failed validation (`lib/http.js:164`). Fix the named ones and redeploy. |
| `503 backend-unavailable` with `reason: "totp-key-mismatch"` | `TOTP_MASTER_KEY` changed after a TOTP secret was already encrypted with the old one (`lib/services/admin-auth.js:271`). See §9. |
| `401 invalid-service-token` on a server-to-server call | `SERVICE_API_TOKEN` differs between the two projects. |

Admin login (F1 → F4/F5) is what actually exercises `ADMIN_PASSWORD_VERIFIER`,
`ADMIN_CHALLENGE_HMAC_KEY` and `TOTP_MASTER_KEY` together. That is Step 4 territory — **I will not run
it, and I will not change anything in production, until you confirm the deployment.**

---

## 8. Cleaning up (do this once Vercel has all five)

```powershell
Remove-Item -Force "$HOME\backend-env-values.txt"
Remove-Item -Force "$HOME\backend-keys-*.txt", "$HOME\backend-verifier.txt" -ErrorAction SilentlyContinue
Clear-RecycleBin -Force -ErrorAction SilentlyContinue
```

Then:

- **Never** paste a value into chat, email, a GitHub issue, a commit, or a screenshot.
- **Nothing secret was ever a command argument**, so PowerShell history stays clean. Confirm with:
  ```powershell
  notepad (Get-PSReadLineOption).HistorySavePath
  ```
  You should see only the commands from this guide, never a value.
- If you use `Start-Transcript`, the transcript contains only the fingerprints and `[ok]` lines — by
  design, no value ever reaches the console.
- Keep the **password** in your password manager. Keep the **fingerprints** in your notes; they are
  the only way to prove later which generation produced the value in Vercel.

---

## 9. Rotation rules — read before you ever change one of these

| Variable | Effect of rotating it | Recoverable? |
|---|---|---|
| `ADMIN_CHALLENGE_HMAC_KEY` | Only in-flight step-up challenges become invalid (they live 5 minutes). | Yes, trivially. Safe to rotate any time. |
| `SERVICE_API_TOKEN` | All server-to-server calls fail with `401 invalid-service-token` until the **other** project is updated too. | Yes — but change both projects together and redeploy both. |
| `ADMIN_PASSWORD_VERIFIER` | The old break-glass password stops working. Preferred route is G12 `PATCH /v1/admin/credentials`, which writes RTDB and returns `envUpdateRequired: true, envVariableName: 'ADMIN_PASSWORD_VERIFIER'`. | Yes. |
| `TOTP_MASTER_KEY` | The encrypted TOTP secret at `adminTotp/<adminKey>` becomes undecryptable ⇒ `503 backend-unavailable { reason: 'totp-key-mismatch' }`. You must re-enrol with `tools/admin-totp-reset.mjs` (F8) and re-scan the QR code. | Yes, but it needs the F8 tool and a re-enrolment. Rotate only deliberately. |
| `ADMIN_SESSION_SIGNING_KEY` | **Two effects.** (1) Every existing admin session token becomes invalid — all admins are logged out. (2) It is the HKDF input for the phone index (`lib/services/phone.js:70`, salt `sayem-webstore-phone-index-v1`, info `userPhones`), so the derived pepper changes and **existing `userPhones` entries stop resolving**. | **Treat as one-way.** Rotating it requires re-indexing phone lookups. Do not rotate casually. |

Generate all five **once**, before the first deployment. That is the cheapest moment — nothing is
signed, encrypted or indexed with them yet.

---

## 10. What was verified, and what was not

| Item | Status | How |
|---|---|---|
| scrypt format, parameters, self-test | **EXECUTED, PASSED** | The Node helper was extracted verbatim out of `generate-backend-env-keys.ps1` and run in this sandbox on Node v20.20.2 against the real `lib/password.js`. Result: `ok: true`, 86 characters, 6 `$`-parts, `N=32768 r=8 p=1`, salt 16 B, hash 32 B, `verifiesCorrectPassword: true`, `rejectsWrongPassword: true`. |
| Password-policy rejection path | **EXECUTED, PASSED** | Feeding a 3-character password returned `{"ok":false,"error":"password-policy:too-short"}` with no verifier produced. |
| CRLF handling on Windows STDIN | **EXECUTED, PASSED** | The password was piped with a trailing `\r\n`; the helper stripped it and still verified. |
| The `scrypt$…` shape regex used as the script's guard | **EXECUTED, PASSED** | Tested against the generated verifier: matches. |
| 32 random bytes → Base64 shape | **EXECUTED, PASSED** | 44 characters, decodes back to exactly 32 bytes, matches `^[A-Za-z0-9+/]{43}=$`; two independent draws differ. |
| All five names are in `REQUIRED_VARS` | **EXECUTED, PASSED** | Confirmed by importing `lib/env.js`. |
| `ConfigError` ⇒ `503 backend-unavailable` | **EXECUTED, PASSED** | Read from `lib/http.js:164`. |
| ACL lockdown is verified, not assumed | **STATICALLY VERIFIED** | 25 automated assertions over the script text: all 3 native calls (`icacls`, `node -v`, `node $tempScript`) capture `$LASTEXITCODE` and guard on non-zero; the order is `create-empty (line 440) < ACL read-back #1 (463) < write secrets (476) < ACL read-back #2 (486) < success message (494)`; all 6 failure paths call the delete helper and `exit 1`; the delete helper re-checks with `Test-Path`. |
| Cloud-synced output refused before any secret exists | **STATICALLY VERIFIED** | The refusal sits at line 236, before the first key generation (line 247) and before the first password prompt (line 275). |
| **The PowerShell script itself** | **WRITTEN, NOT EXECUTED** | **This sandbox is Linux with no PowerShell interpreter** (`command -v pwsh` and `powershell` both empty). The script uses only documented, long-stable APIs (`RandomNumberGenerator`, `SecureStringToBSTR`, `Convert::ToBase64String`, `Read-Host -AsSecureString`, `icacls`) and targets Windows PowerShell 5.1+. You will be the first to run it. If any line errors, send me the exact message and I will fix it — do not edit the crypto yourself. |
| Vercel / GitHub / production database | **UNTOUCHED** | Zero writes. No `update_project`, no env-var call, no deployment, no push, no RTDB write, no source edit. |
| Live behaviour of the deployed backend | **UNVERIFIED (BL-5)** | The first deployment is the first real execution of this code. Nothing here proves runtime behaviour against real Firebase. |

---

## 11. One-page summary

1. Install Node ≥ 20. Extract `apiamisayem.zip`. Copy `generate-backend-env-keys.ps1` next to it.
2. `Unblock-File` the script; if needed, `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.
3. `.\generate-backend-env-keys.ps1 -ProjectPath "$HOME\Downloads\apiamisayem"`
4. Type the admin password twice at the masked prompts.
5. Open `$HOME\backend-env-values.txt` (or wherever `-OutFile` pointed). Five lines, five Vercel
   variables, names on the left. The file only exists if its permissions were verified twice.
6. Add all five to `api.amisayem` → Settings → Environment Variables; add `SERVICE_API_TOKEN` to
   `sayem.webstore` too. Redeploy.
7. `GET https://api.amisayem.vercel.app/v1/apps` should return a catalogue envelope, not
   `503 backend-unavailable`.
8. `Remove-Item -Force "$HOME\backend-env-values.txt"`, empty the Recycle Bin, keep only the
   fingerprints and the password.
9. **Send me the deployment confirmation.** Until then I make no production change, start no Step 4
   work, and touch nothing in Vercel, GitHub or the database.
