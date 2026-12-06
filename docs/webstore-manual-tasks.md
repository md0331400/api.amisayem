# Sayem WebStore — Remaining Manual Tasks for Sayem (in order)

- **Date:** 2026-12-06
- **Rule:** Ei list-er kono item agent korte parbe na — shob tomar (Sayem) korte hobe: tomar credentials, tomar Vercel/Firebase access, tomar GitHub push. Ami commit/push/deploy kori nai.

## Step 1 — GitHub PAT rotation (tomar nijer task, age koro)
- [ ] Exposed PAT-ta revoke koro (SECURITY.md §7 — token ekta chat transcript-e expose hoyechilo).
- [ ] Notun fine-grained token banao, shudhu dorkari repo scope diye (`md0331400/api.amisayem`, `md0331400/Sayem-WebStore`).
- [ ] Purano token kothao use hochche kina check koro (local git remote, Vercel Git integration, CI).

## Step 2 — Deploy backend HEAD + smoke tests
- [ ] Working copy theke `backend/` folder push koro `md0331400/api.amisayem` repo-te (ZIP ekhono build hoy nai — ZIP hole shekhan thekeo nite parbe; tumi nije; `.env` / service-account JSON jeno commit-e na jay).
- [ ] Vercel-e **correct project**-e deploy koro — je project `apiamisayem.vercel.app` own kore.
- [ ] `API-CONTRACT.md` §11 curl smoke checklist-er 6 step chalaow — shob pass korte hobe frontend deploy-er age.
- [ ] Jodi step 1 404 dey ar step 3 source dey → correct project-e redeploy koro.

## Step 3 — Confirm env vars
- [ ] `webstore-vercel-env-checklist.md` diye backend-er 13 required var + 2 fixed constants tick dao (Production / Preview / Development).
- [ ] Optional `FIREBASE_WEB_API_KEY` set koro kina decide koro (set korle reset email server theke jabe).
- [ ] `ALLOWED_ORIGINS`-e `https://sayemwebstore.vercel.app` ache kina check koro.
- [ ] Env change-er por redeploy koro (env nije live hoy na).

## Step 4 — Confirm TOTP acceptance
- [ ] Confirm koro: admin second factor hishebe **TOTP authenticator app** acceptable (kono email/SMS code path nai — design decision).
- [ ] Jodi na hoy, janale alternative plan kora jabe — kintu ekhon code-e TOTP-i ache.

## Step 5 — Firebase Console access + trusted admins + adminUids mappings
- [ ] Firebase Console access confirm koro (project `samva-app-store`).
- [ ] Trusted admin-der list final koro (naam, email, Firebase uid).
- [ ] Prottek admin-er jonno `adminUids/<uid>` → `{adminKey}` mapping Console theke banao (`webstore-firebase-config.md` §5).
- [ ] `admins/<adminKey>` record check koro (username/email/capabilities, `blocked` jeno `true` na hoy).

## Step 6 — TOTP enrollment for admins (bootstrap script)
- [ ] Prothom admin-er TOTP enroll koro `tools/admin-totp-bootstrap.mjs` diye (shell-only, tomar PC theke, interactive terminal-e — CI ba piped output-e cholbe na):
  `node tools/admin-totp-bootstrap.mjs --admin-key admin1` (dry run, age eta chalao — kicu likhbe na) → tarpor
  `node tools/admin-totp-bootstrap.mjs --admin-key admin1 --apply --i-understand-this-prints-a-secret-once`
  Secret + otpauth URL ekbar-i screen-e dekhabe — share koro na, chat-e paste koro na, file/log-e save koro na. Pending enrollment 15 minute-e expire hoy — er moddhe F1 → F2 complete koro. Script ta active enrollment ba valid pending thakle refuse korbe (overwrite korbe na).
- [ ] F1 → F2 login test koro (password + authenticator code). F2 activation-e 10 recovery codes ekbar dekhabe.
- [ ] 10 recovery codes safe jaygay save koro (ekbar-i dekhabe).
- [ ] Baki admin-der enroll koro (F5/F6 — session thakle — ba bootstrap script).
- [ ] Recovery: authenticator harale recovery code diye login koro (F2 → `reEnrollmentRequired`), tarpor F5 diye abar enroll koro. Shob recovery code harale + session na thakle: F8 reset (`admin-totp-reset.mjs --apply --i-understand-this-locks-out-totp`) → tarpor abar bootstrap script chalao. Secret activation-er age harale (ba 15 min expire hole): abar bootstrap script chalao — expired pending replace kora jay.

## Step 7 — Live-data re-checks
- [ ] Legacy users / plaintext passwords: kon account-e akhono `password` field ache, B2-te kotota migrate holo. B2 clear fail korleo login 200 dey — failed clear thakle response-e `migration.plaintextPasswordRetained: true` ashe ar audit log-e `legacy-password-clear-failed` entry lekha hoy; ei record-gulo purge step-e dhorte hobe (CODE-02 fix, 2026-12-06).
- [ ] Phone-only legacy accounts list koro — tader manual remediation lagbe (email niye Auth user banao + `users/<key>.uid` + `userUids/<uid>` link koro).
- [ ] Apps-er `packageName` / `versionCode` coverage check koro — A4 update-check `found: true` dibe kina.
- [ ] `settings/apkDownloadLink` akhono ache kina check koro — thakle G7c cleanup chalaow.

## Step 8 — Deploy locked DB rules (shudhu Step 5–7-er por)
- [ ] Shob legacy user migrate / remediate hoyeche kina confirm koro.
- [ ] Shob trusted admin mapped kina confirm koro.
- [ ] **Backup niye** plaintext `password` field-gulo delete koro.
- [ ] `database.rules.proposed.json` Firebase Console → Rules-e publish koro.
- [ ] Publish-er por test koro: storefront login, admin TOTP login, download, review — shob kaj korte hobe. Legacy login ar kaj korbe na (expected).

## Step 9 — Storefront-login approach pick
- [ ] Pick koro: **(a)** Identity Toolkit REST `signInWithPassword` (plain `fetch`, kono SDK na) — recommended; **ba (b)** Firebase Auth client SDK rekhe dao shudhu login-er jonno.
- [ ] Pick-ta janale ami shei moto final touch dite parbo. Pick na howa porjonto current frontend SDK path-ei cholbe (login SDK diye, signup server-side B1 diye).

## Step 10 — Verify download / ad / review behavior live
- [ ] Guest download: D1 count bare, 60 s-er moddhe repeat click count bare na, 60 s por abar bare.
- [ ] Ad impression: E2 count bare (admin ad-stats-e dekho).
- [ ] Review submit (real Auth session): C1 201 + auto-report admin reports-e ashe; review delete korle auto-report thake (expected).
- [ ] Signup attribution: B1 payload-e source/campaign jacche (admin traffic-e dekho).
- [ ] Admin edit-er por storefront-e 60 s-er moddhe update ashe (cache bound).

## Step 11 — Deploy frontend
- [ ] Working copy theke `frontend/` folder push koro `md0331400/Sayem-WebStore` repo-te (ZIP ekhono build hoy nai — ZIP hole shekhan thekeo nite parbe).
- [ ] Vercel-e `sayemwebstore.vercel.app` project-e deploy koro.
- [ ] Website project-e `BACKEND_API_URL` + `SERVICE_API_TOKEN` set koro, redeploy koro.
- [ ] `webstore-frontend-migration-instructions.md` §7-er checklist diye verify koro.
- [ ] Old domain `sayemwebstore.site.je` untouched ache kina confirm koro.
