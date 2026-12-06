# Sayem WebStore — API Contract (Backend Migration, Option B)

- **Date:** 2026-12-06
- **Status:** DEFINITIVE for the frontend migration. Generated from the code, not from memory: the endpoint table in §2 matches `lib/route-table.js` (`OPERATIONS`, 76 rows) exactly, and `tests/route/coverage.test.mjs` proves the table, the handler registry and this count stay in sync. If this file and the code ever disagree, the code wins and this file must be fixed.
- **Backend repo:** `md0331400/api.amisayem` (private), HEAD `15cbed6` + the 2026-12-06 migration fixes. Working copy: `~/workspace/sayem-webstore/migration/backend/`.
- **Base URL:** `https://apiamisayem.vercel.app` — all paths below are relative to it. The public surface is `/v1/*`. `/api/v1/*` is the same surface. Routing: `vercel.json` rewrites every public path to the single-segment function `api/handler.js` by depth (`/v1/:a/:b` → `/api/handler?path=/v1/:a/:b`, one rule per depth, for `/v1/*` and for direct `/api/v1/*` calls); the handler reads the original path back out of the `path` query param, strips it, and dispatches through the shared router. The catch-all `api/[...path].js` stays for direct `/api/<one-segment>` requests only (notably `/api/__blocked`). Legacy `/api/app-update` is rewritten to `/api/handler?path=/v1/app-update`. (Routing fix 2026-12-06: the catch-all alone only matched single-segment `/api/*` paths at the Vercel edge, so every multi-segment operation 404'd — see §10 rows 1–2.)
- **Frontend:** `https://sayemwebstore.vercel.app` (canonical). Old `https://sayemwebstore.site.je` stays as-is, untouched, and never calls this API.
- **Data:** Firebase project `samva-app-store`; RTDB is the source of truth. The frontend must NEVER talk to Firebase RTDB directly after migration — no RTDB REST, no `firebase/database` SDK, no `databaseURL` in client code. The Firebase **Auth** client SDK and `firebaseConfig` (without `databaseURL`) are retained on purpose for sign-in, custom-token exchange and password reset (§8.1/§8.2; frontend migration doc §3); the admin panel has no Firebase SDK at all. Every data operation in §2 is the only way to read/write data.

## 1. Conventions

### 1.1 Envelope and errors

- Success: the endpoint's documented body, HTTP 200/201 as listed (204 with no body for beacons, deletes and F4 logout).
- Error (every failure, no exceptions): HTTP status + JSON body
  ```json
  { "error": { "code": "kebab-case-code", "message": "human-readable text", "requestId": "req_...", "details": { "...": "..." } } }
  ```
  `details` is present only when it adds a safe fact (field name, reason code). It never contains a password, token, secret, credential, or stack trace.
- Every response carries `X-Request-Id` (echoed from the client's `X-Request-Id` header when present, else generated), security headers (`nosniff`, `Referrer-Policy: no-referrer`, HSTS, CSP `default-src 'none'`, `X-Frame-Options: DENY`), and `Cache-Control` per endpoint.
- Status codes: 400 malformed request / bad package / bad version code; 401 missing/invalid/expired/revoked token, bad credentials, bad TOTP; 403 blocked account, missing capability, not allowlisted; 404 unknown path or record; 405 wrong method (with `Allow` header — never a misleading 404); 409 duplicate / idempotency conflict / state conflict; 410 unpublished app; 413 body too large; 422 validation / unknown field; 429 rate limited (with `Retry-After` and `X-RateLimit-*` headers); 500 internal; 501 documented not-supported (B10, G12 `email` field); 502 upstream Firebase error; 503 backend unavailable / not configured.
- Unknown JSON body fields and unknown query params are refused with `422 unexpected-field` (closed schemas) — EXCEPT the platform-injected `...path` query param, which is stripped before validation (see §1.6). Send exactly the documented fields.

### 1.2 Authentication

- **Storefront users:** `Authorization: Bearer <Firebase ID token>` (revocation-checked). The backend maps `uid` → profile via `userUids/<uid>`. Blocked users are refused everywhere with 403 `account-blocked`. B6 password change additionally requires the token's `auth_time` to be within the last 5 minutes, else 401 `reauth-required`.
- **Admins:** `Authorization: Bearer <backend-session token>` — HMAC-signed, 1 h TTL, issued only by F2 after password + TOTP. No Firebase token grants admin access. Every admin request re-validates the session record, the `adminUids` mapping, `ADMIN_ALLOWED_UIDS`, the blocked flag and capabilities. Capabilities are recomputed per request; the list returned by F2 is informational only.
- **Service token (optional):** `X-Service-Token: <SERVICE_API_TOKEN>` is accepted on public endpoints. Its only effect is the `service` rate class (1200/min) on A9; a presented-but-wrong token is 401 `invalid-service-token`, never silently downgraded.
- **Second factor (admins):** TOTP authenticator-app code (RFC 6238, 6 digits, 30 s, ±1 step, single-use with replay guard) or a single-use recovery code. There is NO email/SMS verification-code path for admin login. F1 returns a single-use challenge (5 min TTL), never a session; F2 exchanges challenge + code for the session.

### 1.3 Rate limits (per route group, RTDB-backed, fail-closed for auth/writes)

| Class | Window / limit | Applies to |
|---|---|---|
| `auth-attempt` | 10 / 15 min per identifier and per IP; 20 / h per IP | B1, B2, B6, B8, F1 |
| `totp-attempt` | 5 per challenge, then the challenge is burned | F2, F6 |
| `public-read` | 120 / min per IP | A1–A9, B4, C4, D2 |
| `user-write` | 20 / min per uid | B3, B5, B7, B9, C1–C3 |
| `download-resolve` | 120 / h per IP; 30 / h per app+IP; 60 / h per app+uid | D1 |
| `analytics-beacon` | E1 60 / h per IP; E2 600 / h per IP; E3 60 / h per IP | E1, E2, E3 |
| `admin-read` | 300 / min per admin | admin GETs |
| `admin-write` | 60 / min per admin | admin writes |
| `service` | 1200 / min per token | A9 with a valid service token |

Responses carry `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`. A 429 carries `Retry-After`. Admin login lockout: 10 failed F1/F2 attempts per admin and per IP in 15 min → 429.

### 1.4 Idempotency

Required on B1, C1, C3, D1, G2b, G3f, G6b; optional on B5, B6, B9. Send `Idempotency-Key` header (or `idempotencyKey` in the body; if both are present they must match). Keys are `[0-9a-fA-F-]{16,64}`. A replay returns the original response with header `Idempotency-Replayed: true` and performs no second write. A key reused with a different body is 409 `idempotency-conflict`. A key whose first attempt is still in progress is 409 `state-conflict` with `Retry-After: 2`. Lookups span today and yesterday's buckets, so a retry across midnight cannot double-count.

### 1.5 CORS

Only origins listed exactly in `ALLOWED_ORIGINS` are echoed (`Access-Control-Allow-Origin`, credentials `false`, `Vary: Origin`). `*` in `ALLOWED_ORIGINS` is rejected at cold start (`ConfigError`, fixed 2026-12-06, CODE-03) — it can never be set, so the `*` branch in the old CORS code is gone. Authorized origins: `https://sayemwebstore.vercel.app` and any localhost dev origin the owner lists (e.g. `http://localhost:5173`). Preview `*.vercel.app` origins and unlisted localhost origins are NOT echoed — add a preview origin to `ALLOWED_ORIGINS` explicitly if preview testing needs it.

### 1.6 Platform query params

Vercel's catch-all routing can append a `...path` query param to the request URL. The backend strips `...path` (and any `...`-prefixed param) before the closed query validation runs. Clients must never send it; any other unknown query param is still 422.

The per-depth rewrites (see the header) carry the original public path in a `path` query param (`/api/handler?path=/v1/apps`). `api/handler.js` removes that param — and any single-letter segment params (`a`–`e`) the platform may append from the rewrite source — before the router runs, so the closed query schema never sees them. The `path` value is DECODED (`decodeURIComponent`, fallback to raw on a malformed sequence): Vercel percent-encodes the substituted path when it builds the destination query, so the handler receives `path=%2Fv1%2Fapps` — proven live 2026-12-06, when the undecoded value made the router see one segment `"%2Fv1%2Fapps"` and answer `endpoint-not-found`. No operation declares a query field named `path`, `a`, `b`, `c`, `d` or `e` (verified against `lib/route-table.js`), so stripping them cannot hide a client field. A client that sends `?path=...` itself will have it stripped the same way; it is not an operation input.

### 1.7 Caching and conditional GET

Public reads are cached in-memory per function instance for ≤ 60 s (ads 30 s) and served with `Cache-Control: public, max-age=60` (ads: 30) plus an `ETag`; send `If-None-Match` for a 304. Admin reads are always `no-store, private` and never cached. Client: `api-client.js` keeps a minimal per-URL `{etag, body}` cache for unauthenticated GETs only and sends `If-None-Match` on repeat GETs; a 304 returns the cached body (frontend migration doc §1/§5). Note: a 304 is only reachable for endpoints whose body is deterministic — A1, A8 and A9 embed `meta.generatedAt` in every response, so their ETag changes on every request and a 304 never fires for them; dropping `generatedAt` from those bodies would be a response-shape change and is left for Sayem to decide (open item, 2026-12-06). An admin edit can take up to 60 s to appear on a warm public instance — that is the staleness bound the frontend must accept (see §6).

### 1.8 Validation, sanitization, logging

- Bodies are size-limited (32 KB default, 64 KB admin app/ad payloads, 2 KB visit beacon, 8 KB CSP report); oversize is 413, malformed JSON is 400 `invalid-json`.
- All request data is validated against closed schemas and sanitized server-side (URL host allowlists for downloads/images/ad scripts; ad code is parsed, never forwarded raw — see §4).
- The backend logs/audits actions in `auditLog` (append-only, never clearable via API). Audit entries never contain passwords, TOTP codes/secrets, recovery codes, tokens, verifiers, or private keys — those field names are redacted recursively before the write.

## 2. Endpoint table (76 operations — the source of truth)

`Access`: `public` = no token; `user` = Firebase ID token; `admin` = backend-session + capability; `service-or-public` = public, service token optional; `public-optional-user` = public, ID token accepted if present (an invalid one never breaks a guest request); `none` = permanent 501. `Idem`: `R` = required, `o` = optional.

| ID | Method | Path | Access / capability | Rate | Idem |
|---|---|---|---|---|---|
| A1 | GET | `/v1/apps` | public | public-read | – |
| A2 | GET | `/v1/apps/{appKey}` | public | public-read | – |
| A3 | GET | `/v1/apps/by-slug/{slug}` | public | public-read | – |
| A4 | GET | `/v1/app-update` | public | public-read | – |
| A5 | GET | `/v1/settings` | public | public-read | – |
| A6 | GET | `/v1/ads` | public | public-read | – |
| A7 | GET | `/v1/apps/{appKey}/reviews` | public | public-read | – |
| A8 | GET | `/v1/stats/public` | public | public-read | – |
| A9 | GET | `/v1/apps/index` | service-or-public | public-read / service | – |
| B1 | POST | `/v1/auth/signup` | public | auth-attempt | R |
| B2 | POST | `/v1/auth/legacy/login` | public | auth-attempt | – |
| B3 | POST | `/v1/auth/session` | user | user-write | – |
| B4 | GET | `/v1/me` | user | public-read | – |
| B5 | PATCH | `/v1/me` | user | user-write | o |
| B6 | POST | `/v1/me/password` | user | auth-attempt | o |
| B7 | POST | `/v1/auth/logout` | user | user-write | – |
| B8 | POST | `/v1/auth/password-reset` | public | auth-attempt | – |
| B9 | POST | `/v1/me/phone` | user | user-write | o |
| B10 | DELETE | `/v1/me` | none (permanent 501) | user-write | – |
| C1 | POST | `/v1/apps/{appKey}/reviews` | user | user-write | R |
| C2 | DELETE | `/v1/apps/{appKey}/reviews/{reviewId}` | user | user-write | – |
| C3 | POST | `/v1/reports` | user | user-write | R |
| C4 | GET | `/v1/me/reports` | user | public-read | – |
| D1 | POST | `/v1/downloads/resolve` | public-optional-user | download-resolve | R |
| D2 | GET | `/v1/apps/{appKey}/download-info` | public | public-read | – |
| E1 | POST | `/v1/analytics/visit` | public | analytics-beacon | – |
| E2 | POST | `/v1/analytics/ad-impression` | public | analytics-beacon | – |
| E3 | POST | `/v1/analytics/csp-report` | public | analytics-beacon | – |
| F1 | POST | `/v1/admin/auth/login` | public | auth-attempt | – |
| F2 | POST | `/v1/admin/auth/totp` | public | totp-attempt | – |
| F3 | GET | `/v1/admin/auth/session` | admin | admin-read | – |
| F4 | POST | `/v1/admin/auth/logout` | admin | admin-write | – |
| F5 | POST | `/v1/admin/auth/totp/enroll` | admin | admin-write | – |
| F6 | POST | `/v1/admin/auth/totp/confirm` | admin | totp-attempt | – |
| F7 | POST | `/v1/admin/auth/totp/recovery/regenerate` | admin | admin-write | – |
| G1 | GET | `/v1/admin/dashboard` | admin / `analytics:read` | admin-read | – |
| G2a | GET | `/v1/admin/apps` | admin / `apps:read` | admin-read | – |
| G2b | POST | `/v1/admin/apps` | admin / `apps:write` | admin-write | R |
| G2c | GET | `/v1/admin/apps/{key}` | admin / `apps:read` | admin-read | – |
| G2d | PATCH | `/v1/admin/apps/{key}` | admin / `apps:write` | admin-write | – |
| G2e | DELETE | `/v1/admin/apps/{key}` | admin / `apps:delete` | admin-write | – |
| G2f-publish | POST | `/v1/admin/apps/{key}/publish` | admin / `apps:write` | admin-write | – |
| G2f-unpublish | POST | `/v1/admin/apps/{key}/unpublish` | admin / `apps:write` | admin-write | – |
| G2f-feature | POST | `/v1/admin/apps/{key}/feature` | admin / `apps:write` | admin-write | – |
| G2f-unfeature | POST | `/v1/admin/apps/{key}/unfeature` | admin / `apps:write` | admin-write | – |
| G3a | GET | `/v1/admin/users` | admin / `users:read` | admin-read | – |
| G3f | POST | `/v1/admin/users` | admin / `users:write` | admin-write | R |
| G3b | GET | `/v1/admin/users/{key}` | admin / `users:read` | admin-read | – |
| G3c | PATCH | `/v1/admin/users/{key}` | admin / `users:write` | admin-write | – |
| G3d | DELETE | `/v1/admin/users/{key}` | admin / `users:delete` | admin-write | – |
| G3e | POST | `/v1/admin/users/{key}/password-reset` | admin / `users:write` | admin-write | – |
| G4a | GET | `/v1/admin/reviews` | admin / `reports:read` | admin-read | – |
| G4b | DELETE | `/v1/admin/reviews/{appKey}/{reviewId}` | admin / `reports:write` | admin-write | – |
| G5a | GET | `/v1/admin/reports` | admin / `reports:read` | admin-read | – |
| G5b | PATCH | `/v1/admin/reports/{key}` | admin / `reports:write` | admin-write | – |
| G5c | DELETE | `/v1/admin/reports/{key}` | admin / `reports:delete` | admin-write | – |
| G6a | GET | `/v1/admin/ads` | admin / `ads:read` | admin-read | – |
| G6b | POST | `/v1/admin/ads` | admin / `ads:write` | admin-write | R |
| G6c | PATCH | `/v1/admin/ads/{key}` | admin / `ads:write` | admin-write | – |
| G6d | POST | `/v1/admin/ads/{key}/toggle` | admin / `ads:write` | admin-write | – |
| G6e | DELETE | `/v1/admin/ads/{key}` | admin / `ads:delete` | admin-write | – |
| G6f | PUT | `/v1/admin/settings/ads-max-per-slot` | admin / `ads:write` | admin-write | – |
| G6g | GET | `/v1/admin/ad-stats` | admin / `analytics:read` | admin-read | – |
| G7a | GET | `/v1/admin/settings` | admin / `settings:read` | admin-read | – |
| G7b | PATCH | `/v1/admin/settings` | admin / `settings:write` | admin-write | – |
| G7c | POST | `/v1/admin/settings/cleanup-legacy-apk-link` | admin / `settings:write` | admin-write | – |
| G8a | GET | `/v1/admin/visitors` | admin / `analytics:read` | admin-read | – |
| G8e | DELETE | `/v1/admin/visitors` | admin / `analytics:write` | admin-write | – |
| G8b | GET | `/v1/admin/visitors/{key}` | admin / `analytics:read` | admin-read | – |
| G8d | DELETE | `/v1/admin/visitors/{key}` | admin / `analytics:write` | admin-write | – |
| G8c | DELETE | `/v1/admin/visitors/{key}/history` | admin / `analytics:write` | admin-write | – |
| G9a | GET | `/v1/admin/audit` | admin / `audit:read` | admin-read | – |
| G9b | DELETE | `/v1/admin/audit` | admin / `audit:write` | admin-write | – |
| G10 | GET | `/v1/admin/analytics/traffic` | admin / `analytics:read` | admin-read | – |
| G11 | GET | `/v1/admin/export` | admin / `export:read` | admin-read | – |
| G12 | PATCH | `/v1/admin/credentials` | admin / `settings:write` | admin-write | – |

Non-HTTP items (not endpoints): **F8** — break-glass TOTP reset, shell script `tools/admin-totp-reset.mjs` only, deliberately never HTTP (it would be a 2FA bypass). **Bootstrap** — first-enrollment TOTP bootstrap, shell script `tools/admin-totp-bootstrap.mjs` only, deliberately never HTTP (same reason as F8); it creates the pending record F2 activates. **G13** — campaign-link builder, pure client-side string building, no endpoint.

## 3. Request / response shapes

Closed schemas: send exactly the fields listed. Any other field is `422 unexpected-field`. Query params are strings unless noted; `limit`/`cursor` paginate every list (`meta: {count, total, limit, nextCursor}`).

### 3.1 Group A — public catalogue

- **A1 `GET /v1/apps?type=app|game&category=&q=&published=true|false|any&featured=true|false&sort=newest|oldest|downloads|name|rating&limit=1..200&cursor=`**
  → `{items: [AppPublic], meta: {count, total, limit, nextCursor, clamped, publishedRestricted?, generatedAt}}`. Public only ever returns published apps: `published=any|false` is narrowed to published-only and reported as `meta.publishedRestricted: true`. `AppPublic`: `{key, name, slug, type: "app"|"game", icon?, imageUrl?, category, description, downloadUrl? (only if the stored URL passes the GitHub host allowlist), downloadAllowed: bool, downloadBlockReason?, downloadType: "direct"|null, downloads, published, featured, developerName?, fileSize?, minAndroid?, changelog?, versionName?, versionCode?, packageName?, screenshots: [], rating: {average, count}, createdAt, updatedAt, path?}`. Never contains `firebaseConfig`, review author uids, or passwords.
- **A2 `GET /v1/apps/{appKey}?include=reviews`** → `AppPublic` (+ `reviews: [ReviewPublic]` (≤100) and `path` when `include=reviews`). Unknown key 404 `app-not-found`; unpublished 410 `app-unpublished`.
- **A3 `GET /v1/apps/by-slug/{slug}`** → `AppPublic`. Unknown slug 404 `slug-not-found`.
- **A4 `GET /v1/app-update?packageName=<pkg>&versionCode=<int>`** — byte-compatible with the website's old `/api/app-update`. Rule is versionCode-only: `latestVersionCode > installedVersionCode` → `updateAvailable: true`. Found: `{found: true, packageName, name, latestVersionName, latestVersionCode, installedVersionCode, updateAvailable, reason: "update"|"up-to-date"|"newer-installed"|"version-unavailable", downloadType: "direct"|null, downloadUrl: <stored GitHub URL>|null, appUrl}` — in exactly this field order. `downloadUrl` is `null` (and `downloadType` `null`) when the stored URL fails the server-side GitHub-only host allowlist. Not listed: `{found: false, updateAvailable: false, reason: "not-listed", packageName}` (exactly these four fields). Bad package / missing-or-invalid versionCode → 400 (`invalid-package` / `invalid-version-code`). `Cache-Control: no-store`.
- **A5 `GET /v1/settings`** → `{websiteName?, logoUrl?, adsInitialized: bool, adsMaxPerSlot: number (default 2)}`. Never contains `apkDownloadLink` or unknown keys.
- **A6 `GET /v1/ads?slot=<placement>`** → see §4 (structured sanitized ads). `slot` must be one of `home_top, home_mid, home_bottom, games_top, apps_top, detail_bottom, floating`.
- **A7 `GET /v1/apps/{appKey}/reviews?limit=1..100&cursor=`** → `{items: [ReviewPublic], meta: {count, nextCursor}, aggregate: {average, count}}`. `ReviewPublic`: `{reviewId, rating, comment, userName, date, source}` — never `userId`, never an email.
- **A8 `GET /v1/stats/public`** → `{totalApps, totalGames, totalDownloads, categories: [{name, count}], generatedAt}`.
- **A9 `GET /v1/apps/index?fields=`** → `{items: [{key, slug, type, updatedAt, published, name}], generatedAt, count}` — minimal projection for sitemap/shell bootstrap. `fields` restricts each item to the named fields. Optional `X-Service-Token` selects the service rate class only.

### 3.2 Group B — storefront auth/account

- **B1 `POST /v1/auth/signup`** — SERVER-SIDE creation (changed 2026-12-06; was: client-created account + ID token). Body: `{email* (must match the account), password* (6–128 chars, required for the server path), displayName|name*, phone|number?, gender?: male|female|other|"", sourceAnswer?, signupSource?, signupCampaign?, acquisition? (object ≤4 KB), idempotencyKey*}`. The backend creates the Firebase Auth user with the Admin SDK, creates the profile, and returns `201 {key, profile, migration: {performed: false, alreadyMigrated}, tokenType: "firebase-custom", customToken, expiresIn: 3600, authCreated}`. The client exchanges `customToken` for an ID token with the Firebase Auth client SDK's `signInWithCustomToken` (`app.js`, signup and legacy-login paths) — the Auth SDK is retained for this (see §8.1). Legacy path (back-compat during migration): present a bearer ID token and omit `password`; the profile is created for the token's account and no `customToken` is returned. Neither a password nor a token → 422. Duplicate email/phone → 409. `profile` (`UserProfile`): `{key, name, email?, number?, gender?, status, blocked, createdAt, uid?, authProvider?, acquisition?, signupSource?, signupCampaign?, updatedAt?}` — never a password field.
- **B2 `POST /v1/auth/legacy/login`** — body `{identifier* (email or phone), password*}`. Compares against the legacy plaintext `users/<key>.password` server-side (constant-time), then migrates: creates/finds the Firebase Auth user (random password, never stored/returned), mints a custom token, writes `uid`/`authProvider`/`userUids` mapping and a scrypt verifier to `credentials/<uid>`. → `200 {tokenType: "firebase-custom", customToken, sessionToken: null, expiresIn: 3600, profile, migration: {performed: true, authUid, authCreated, passwordFieldCleared, plaintextPasswordRetained}}`. The plaintext password is cleared on a successful migration — the clear runs only after the Auth user, custom token, uid mapping and scrypt verifier are written, and it is **retried once** if the write fails. If the clear still fails, the login still succeeds (200) — the account is migrated and usable — but the response says so (`migration.plaintextPasswordRetained: true`, `passwordFieldCleared: false`) and a dedicated audit entry is written (`action user.migration, result error, code legacy-password-clear-failed, meta.remediation manual-plaintext-purge-required`), so the manual plaintext-purge step catches the record. `plaintextPasswordRetained` is always present in the `migration` object (fixed 2026-12-06, CODE-02). A failed login leaves the password untouched so the account stays recoverable. The old `ALLOW_LEGACY_PASSWORD_CLEAR` flag is ignored. Wrong credentials and unknown identifiers are indistinguishable 401s; blocked accounts are refused before any password check. Phone-only legacy accounts (no email) CANNOT migrate: `503 backend-unavailable {reason: "account-not-representable-in-firebase-auth"}` — no legacy-session token is ever minted (that path was removed; it was accepted by no endpoint). Manual remediation: an admin asks the user for an email, creates the Firebase Auth user (G3f or Firebase Console), then links `users/<key>.uid` + `userUids/<uid>`.
- **B3 `POST /v1/auth/session`** (user) → `200 {profile, blocked: false, legacy: bool}` (no profile → 404 `user-not-found`).
- **B4 `GET /v1/me`** (user) → `200 {profile}`.
- **B5 `PATCH /v1/me`** (user) — body `{name?, gender?, phone|number?}` only; `uid/email/blocked/status/password/...` are refused. → `200 {profile}`.
- **B6 `POST /v1/me/password`** (user, fresh-auth 5 min) — body `{newPassword* (6–128), currentPassword?, idempotencyKey?}`. Updates Firebase Auth and `credentials/<uid>` when a verifier exists. → `200 {updated: true, uid}`.
- **B7 `POST /v1/auth/logout`** (user) — body `{revokeAllDevices?: bool}`. → `200 {revokedAllDevices}`.
- **B8 `POST /v1/auth/password-reset`** — body `{email*}`. ALWAYS `202 {accepted: true, emailDeliveredBy}` for a syntactically valid email, known or unknown — no enumeration. `emailDeliveredBy` is `"firebase-server"` when `FIREBASE_WEB_API_KEY` is configured (the backend sends the email via Identity Toolkit `sendOobCode`) and `"firebase-client"` otherwise (the client SDK still sends it). The value depends on configuration ONLY, never on whether the account exists. The reset link is never returned. Server-side sending fails safe: a send failure is audit-logged and the accepted response stands (changing it for existing accounts would leak existence).
- **B9 `POST /v1/me/phone`** (user) — body `{phone|number*, password?}`. → `200 {profile, normalized, indexWritten}`.
- **B10 `DELETE /v1/me`** — permanent `501 not-supported` (decision D-11). No self-service account deletion; admin delete is G3d.

### 3.3 Group C — reviews and reports

- **C1 `POST /v1/apps/{appKey}/reviews`** (user, idempotency required) — body `{rating* (1–5 int), comment? (≤2000), idempotencyKey*}`. Upsert by the caller's uid (an existing review is updated, `updated: true`). **The auto-report is a server-side side effect of this call** (kept, not dropped): the same request writes the review at `apps/{appKey}/reviews/{reviewId}` AND a `reports` record `{type: "auto_review", source: "review_section"}`. → `201 {reviewId, updated, autoReportKey, aggregate: {average, count}}`. `If-None-Match: *` requests create-only semantics → 409 `duplicate-review` when one exists.
- **C2 `DELETE /v1/apps/{appKey}/reviews/{reviewId}`** (user, owner only) → 204. The auto-report is NOT removed (admins triage it).
- **C3 `POST /v1/reports`** (user, idempotency required) — body `{subject* (≤200), message* (≤5000), appKey?, idempotencyKey*}`. Identity (`username/email/userId`) comes from the verified token/profile, never the body. → `201 {key}`.
- **C4 `GET /v1/me/reports?limit&cursor=`** (user) → `{items: [ReportAdmin-shaped own reports], meta}`.

### 3.4 Group D — downloads (the binding contract)

- **D1 `POST /v1/downloads/resolve`** (public, optional user token; idempotency key REQUIRED via header or body). Body `{appKey*, slug?, idempotencyKey*}`. Returns the STORED URL string only — the backend never proxies, streams, or fetches the APK. → `200 {url, counted: true, countedNow: bool, appKey}` with headers `X-Idempotency-Key`, `X-Download-Host`, `X-Download-Expires` (URL valid 10 min). Semantics: **count-on-click, owned by the backend**. The counter increments exactly once per idempotency key (replay: `counted: true, countedNow: false`, header `Idempotency-Replayed: true`). **Rapid-repeat guard (added 2026-12-06):** a second resolve for the SAME app by the SAME caller (signed-in uid, else IP hash — never the raw IP) within **60 s**, even with a fresh idempotency key, returns the first response with `countedNow: false` and header `X-Download-Deduped: true` and does NOT increment. A click after the 60 s window counts again. Unknown app 404 `app-not-found`; unpublished 410 `app-unpublished`; disallowed stored URL 422 `download-url-not-allowed` (the URL is never echoed). If the idempotency store is unreachable the request fails 503 rather than risk a duplicate count.
- **D2 `GET /v1/apps/{appKey}/download-info`** → `200 {appKey, downloadAllowed, host?, downloadType: "direct"|null, downloadBlockReason?, fileSize?, versionName?, downloads}` — button state WITHOUT the URL and WITHOUT counting.

### 3.5 Group E — analytics beacons (always 204, best-effort, aggregates only)

- **E1 `POST /v1/analytics/visit`** — body `{source?, sourceType?, medium?, campaign?, content?, term?, landing?, referrer?, tz?, acquisition?}` (≤2 KB). → 204, no body. Increments `analytics/daily/<day>/{visits, sources/<s>/visits, landing/<~path>/visits, campaigns/<s>/visits}`. The backend endpoint is POST-only; the website function `api/visit.js` intentionally accepts GET as well (pre-existing website-function legacy — older analytics beacons / image-pixel style calls send the visit as query parameters) and forwards it to E1 via POST. GET is a website-function compatibility path, not a backend operation.
- **E2 `POST /v1/analytics/ad-impression`** — body `{adKey*, slot*}`. → 204. Increments `adStats/{total, perAd/<k>, perSlot/<s>, daily/<day>}`. Impressions for unknown/deleted ads are dropped silently (never an error). No per-ad-per-user dedup server-side — the frontend keeps its once-per-load guard.
- **E3 `POST /v1/analytics/csp-report`** — body `{directive?, blockedUriHost?, count?, "csp-report"?}` (≤8 KB). → 204. Only the reduced aggregate (directive + blocked host + count) is stored; document URLs and user data are never stored.

### 3.6 Group F — admin auth (password + TOTP, always)

- **F1 `POST /v1/admin/auth/login`** — body `{identifier* (email/username/uid), password*}`. → `200 {challengeToken, expiresIn: 300, totpRequired: true, totpEnrolled: true}` — a single-use challenge, NEVER a session. Wrong credentials are an opaque 401. If TOTP is not enrolled: 403 `totp-enrollment-required` pointing at the break-glass script (F8). Credential order: `credentials/admin/<key>` scrypt record first, then the env break-glass verifier, then legacy plaintext only while `ADMIN_LEGACY_RTDB_FALLBACK=true`. A legacy-plaintext login is flagged `legacyCredentialUsed: true`.
- **F2 `POST /v1/admin/auth/totp`** — body `{challengeToken*, code? | recoveryCode?}` (exactly one of the two). → `200 {tokenType: "admin-session", sessionToken, expiresIn: 3600, adminKey, capabilities: [...], reEnrollmentRequired? (after a recovery code), totpActivated?, recoveryCodes? (shown ONCE, only on bootstrap activation)}`. 5 attempts per challenge, then the challenge is burned. TOTP replay is refused. The closed body schema rejects any extra field (`tokenMode`, etc.) with 422 before verification.
- **F3 `GET /v1/admin/auth/session`** (admin) → `200 {adminKey, email (masked), username, uid, tokenType: "admin-session", capabilities, totp: {enrolled, status, lastVerifiedAt}, issuedAt, sessionExpiresAt}`.
- **F4 `POST /v1/admin/auth/logout`** (admin) — body `{revokeAllDevices? (default true)}`. → 204. Revokes the admin's sessions immediately.
- **F5 `POST /v1/admin/auth/totp/enroll`** (admin) → `200 {secret, otpauthUrl, qrSvg}` ONCE; status stays `pending` until F6. An already-active secret cannot be re-rolled over HTTP (break-glass only).
- **F6 `POST /v1/admin/auth/totp/confirm`** (admin) — body `{code*}`. → `200 {recoveryCodes: [10 codes, shown once]}`; status becomes `active`.
- **F7 `POST /v1/admin/auth/totp/recovery/regenerate`** (admin, step-up: fresh TOTP code) — body `{code?, recoveryCode?}`. → `200 {recoveryCodes: [...]}`; the whole old set is invalidated.

### 3.7 Group G — admin operations (all admin + capability; lists are paginated, never full tables)

- **G1 `GET /v1/admin/dashboard?range=`** → `200 {counts: {users, apps, publishedApps, blockedUsers, reports, visitors, downloads, reviews}, ads: {total, perAd, perSlot, daily, maxPerSlot}, today: {day, visits, signups, downloads}, traffic: {range, label, attributed, legacy, inRangeCount}}` — COUNTS ONLY, never full tables (verified 2026-12-06).
- **G2a `GET /v1/admin/apps?q=&published=&type=&limit&cursor=`** → `{items: [AppAdmin], meta}` (includes unpublished; `firebaseConfig` never returned). **G2b `POST /v1/admin/apps`** (idempotency required) body = 19 writable app fields (`name, icon, imageUrl, category, description, link, downloadType, published, featured, developerName, fileSize, minAndroid, changelog, versionName, versionCode, packageName, screenshot1–5`) → 201. **G2c `GET /v1/admin/apps/{key}`** → `AppAdmin`. **G2d `PATCH …`** — same writable fields; `downloads/reviews/createdAt` are immutable (submitting `downloads` is 422 `unexpected-field`; a patch preserves counters and nested reviews). **G2e `DELETE …`** → 200. **G2f `POST …/publish|unpublish|feature|unfeature`** — body `{}` → `200 {changed, published|featured, ...}`; each writes one leaf and is audit-logged.
- **G3a `GET /v1/admin/users?q=&source=&campaign=&blocked=&from=&to=&limit&cursor=`** → `{items: [UserAdmin MASKED], meta: {…, masked: true}}` (masked email/phone/name). **G3b `GET /v1/admin/users/{key}`** → unmasked detail, `password` absent, every call audit-logged. **G3c `PATCH …`** body `{blocked*}` → `200 {key, blocked, status}` (status/updatedAt derived). **G3d `DELETE …?deleteAuthUser=true|false`** → `200 {deleted, key, authDeleted, deleteAuthUserRequested}` (the Firebase Auth user is deleted only with `deleteAuthUser=true`). **G3e `POST …/password-reset`** → `202 {accepted: true, emailDeliveredBy: "firebase-server"|"firebase", linkGenerated, emailSent}` (server-side send when `FIREBASE_WEB_API_KEY` is set, else the link is generated server-side and the client SDK sends it). **G3f `POST /v1/admin/users`** (idempotency required) body `{name*, email?, number?, blocked?, idempotencyKey*}` → `201 {key, uid, resetPath: "/v1/auth/password-reset"}`; creates the Auth user with a random password that is never stored or returned.
- **G4a `GET /v1/admin/reviews?appKey=&rating=&from=&to=&limit&cursor=`** → `{items, meta}`. **G4b `DELETE /v1/admin/reviews/{appKey}/{reviewId}`** → 204.
- **G5a `GET /v1/admin/reports?type=&status=open|resolved|spam&from=&to=&limit&cursor=`** → `{items, meta}`. **G5b `PATCH …`** body `{status*}` → 200. **G5c `DELETE …`** → 204.
- **G6a `GET /v1/admin/ads?limit&cursor=`** → `{items: [AdAdmin], meta}`. **G6b `POST /v1/admin/ads`** (idempotency required) body `{name*, code* (≤20000), placements* (≥1 of the 7 slots), idempotencyKey*}` → 201. **G6c `PATCH …`** body `{name?, code?, placements?, enabled?}`. **G6d `POST …/toggle`** body `{enabled*}`. **G6e `DELETE …`** → 204. **G6f `PUT /v1/admin/settings/ads-max-per-slot`** body `{value* (1–3)}` → `200 {adsMaxPerSlot}`. **G6g `GET /v1/admin/ad-stats?range=`** → `{total, leaders: [{adKey, name, impressions}], perSlot: [{slot, impressions}], daily: [{day, impressions}], range}`.
- **G7a `GET /v1/admin/settings`** → `SettingsAdmin` (public fields + `apkDownloadLink` when present). **G7b `PATCH …`** body `{websiteName? (≤60), logoUrl? (image-host allowlist; empty removes it)}` → `200 {changed, settings}`. **G7c `POST /v1/admin/settings/cleanup-legacy-apk-link`** → `200 {removed, existed}`.
- **G8a `GET /v1/admin/visitors?from=&to=&unmasked=&limit&cursor=`** → `{items: [VisitorAdmin, masked by default, never with visitHistory], meta: {…, unmasked}}`. `?unmasked=true` is honoured ONLY with capability `analytics:read-unmasked` (not in the default set) and every honoured read is audit-logged. **G8b `GET /v1/admin/visitors/{key}`** → detail incl. `visitHistory`. **G8c `DELETE …/history`** → 204. **G8d `DELETE …`** → 204. **G8e `DELETE /v1/admin/visitors?confirm=all`** → `200 {deleted}` (requires `analytics:write`, not in the default set; `confirm=all` is required).
- **G9a `GET /v1/admin/audit?from=&to=&actor=&action=&limit&cursor=`** → `{items: [{key, source: "auditLog"|"adminActivity", ts, action, actor, …}], meta}` (newest first). **G9b `DELETE /v1/admin/audit?confirm=all`** → `200 {deleted, auditLogCleared: false}` — clears ONLY the legacy `adminActivity` node; `auditLog` is append-only and can never be cleared through the API (requires `audit:write`, not in the default set).
- **G10 `GET /v1/admin/analytics/traffic?range=&from=&to=`** → `{range, label, from, to, signups: {inRangeCount, attributed, legacy, bySource, byType, byCampaign, byAnswer}, visits: {total, bySource, byLanding, downloads, downloadsBySource}, conversion: [{source, visits, signups, rate}]}` — server-aggregated, never the whole `analytics` tree.
- **G11 `GET /v1/admin/export`** → attachment `sayem-backup-<date>.json`, `200 {exportedAt, schemaVersion: 3, unmasked, excludedNodes: ["credentials","adminTotp","adminSessions","adminChallenges","rateLimits","idempotency","downloadIdempotency"], nodes: {apps, users (password stripped), settings (apkDownloadLink stripped), ads, reports, analytics, adStats, appStats, visitors, admins (password stripped), adminActivity, auditLog}}`, headers `Content-Disposition: attachment; …` and `X-Export-Unmasked`. Unmasked export requires `analytics:read-unmasked` and is audit-logged.
- **G12 `PATCH /v1/admin/credentials`** (step-up: current password + fresh TOTP code) — body `{username? (3–60, alnum/dot/dash/underscore), currentPassword?, newPassword? (6–128), code?, email?}`. Submitting `email` → `501 field-not-supported` (email change is not supported). On password change the new scrypt verifier is written to `credentials/admin/<adminKey>` AND **`envVerifierRevokedAt` is stamped on that record, which immediately stops the old env break-glass password from authenticating** (changed 2026-12-06 — before, the old env password kept working until the owner rotated the env var). → `200 {usernameChanged, passwordChanged, sessionsRevoked, envVerifierRevoked, envUpdateRequired: false, envVariableName: "ADMIN_PASSWORD_VERIFIER"|null}`. Rotating `ADMIN_PASSWORD_VERIFIER` in Vercel is still recommended as defence in depth. Re-enabling break-glass afterwards needs the rotation AND deleting `credentials/admin/<adminKey>/envVerifierRevokedAt` in the Firebase Console. Success revokes every OTHER session of that admin.

## 4. Ads — exact response shape the frontend renderer must consume

`GET /v1/ads` returns structured sanitized data, NEVER raw ad HTML:

```json
{
  "slot": "home_top",
  "adsMaxPerSlot": 2,
  "adsInitialized": true,
  "items": [
    {
      "key": "-Ad000000000000000001",
      "name": "Ad one",
      "scripts": [{ "src": "https://pl30953956.effectivecpmnetwork.com/x.js", "attrs": { "async": "" } }],
      "droppedReasons": ["non-script-markup"],
      "droppedCount": 1,
      "length": 123
    }
  ]
}
```

Rules for the renderer (frontend migration agent — implement exactly this):

1. For each item, create real `<script>` elements with `document.createElement('script')`, set `src` and each allowlisted attribute from `attrs` (`async, defer, type, id, class, charset, crossorigin, referrerpolicy`), and append them to the slot container. **Never use `innerHTML` / `insertAdjacentHTML` with ad content, and never inject the stored `code`** — the response does not contain it.
2. Only `src` URLs on the allowlist host `effectivecpmnetwork.com` (and subdomains) ever appear; inline script bodies, `script` tags without `src`, unsafe attributes and non-script markup are dropped and listed in `droppedReasons` (`inline-script-body`, `script-without-src`, `script-host-not-allowlisted`, `unsafe-attr:<name>`, `non-script-markup`, `no-script-tags`, `ad-code-too-long`, `too-many-scripts`, `script-src-rejected:<reason>`).
3. An ad whose `scripts` array is empty is filtered out server-side — it never appears in `items`. If `items` is empty, render nothing for that slot (do not fall back to any stored code).
4. At most `adsMaxPerSlot` items are returned per slot (default 2, admin-settable 1–3 via G6f).
5. Impressions: call `POST /v1/analytics/ad-impression {adKey, slot}` once per ad+slot per page load (keep the frontend's existing once-per-load guard); the endpoint always answers 204.
6. Admin ads endpoints (G6a–G6e) work with the raw stored `code` (admin-only); the public shape above is the only thing the storefront ever sees.

## 5. Live updates — the replacement for `onValue` listeners

Decision (2026-12-06): **one-shot fetches + manual refresh / polling. No SSE, no WebSocket, no push channel.** The backend is a single Vercel Hobby serverless function; a persistent push channel does not fit that runtime, and the backend has no `onValue` equivalent.

- Storefront: poll `GET /v1/apps`, `GET /v1/settings`, `GET /v1/ads` on navigation and on a timer. Implemented intervals (frontend migration doc §5): storefront apps + settings + ads every **5 min** while visible (plus on navigation, on `visibilitychange` return, and manual refresh); admin dashboard (G1) every **60 s** while visible. The server cache TTLs are 60 s (ads 30 s), so polling faster than that cannot return fresher data — the 5-minute storefront interval trades freshness for fewer requests; the staleness bound below still applies. Send `If-None-Match` with the previous `ETag` to get cheap 304s. Add a manual refresh (pull-to-refresh / refresh button) on the apps list. Keep the existing `localStorage` cache as the offline fallback; treat it as stale, never as authoritative.
- Admin panel: refetch the current panel's endpoint on navigation and after every mutation that changes it (the backend never pushes). Dashboard (G1) on entry + every 60 s while visible + manual refresh; lists on entry + after create/patch/delete.
- Staleness bound: a public read can lag an admin write by up to 60 s per warm function instance (30 s for ads). Do not build UI that assumes an admin edit is instantly visible to the storefront.

## 6. Download counting — semantics (binding)

Count-on-click, backend-owned, exactly-once per idempotency key, plus the 60 s rapid-repeat guard (§3.4/D1). The old frontend flow was fire-and-forget (`void increment…; location.assign(url)`) and could lose increments when the tab navigated away. The migrated flow must be: `D2` for button state (no counting) → on click, `POST D1` with a fresh idempotency key → only on a 200 response (or a replay/deduped 200) navigate to the returned `url`. Do NOT increment client-side, do NOT write `apps/<key>/downloads` from the browser. A 503 from D1 means "not counted — retry with the SAME idempotency key"; a new key after a failure may double-count if the first attempt actually landed, so retries reuse the key.

## 7. Review auto-report — decision

**Kept as a server-side side effect of C1** (not dropped). Every review submission writes the review and the `auto_review` report atomically in one request, so they can never diverge and a client cannot skip the report. The response returns `autoReportKey`. Admins triage/delete reports via G5; deleting a review (C2/G4b) does NOT delete its auto-report.

## 8. Auth flows (summary for the frontend agent)

### 8.1 Storefront user

1. Signup: `POST B1 {email, password, displayName, …}` (+ `Idempotency-Key`) → `customToken` → exchange it for an ID token via the Firebase Auth client SDK `signInWithCustomToken` (`app.js`) → use the ID token as the bearer token for B3/B4/B5/B6/B7/B9/C1–C4.
2. Login (existing account): the backend has no email/password login endpoint for storefront users — sign in with the ID token obtained via Identity Toolkit REST `signInWithPassword` (plain `fetch`, no SDK), or keep the Firebase Auth client SDK for this step only (the current frontend uses the SDK path). Sayem to confirm which; the backend accepts any valid Firebase ID token either way.
3. Legacy migration: `POST B2 {identifier, password}` → `customToken` → same exchange as (1). The plaintext password is cleared server-side on success (retried once; if the clear still fails the login still succeeds but flags `migration.plaintextPasswordRetained: true` — see B2). Phone-only accounts get 503 (see B2).
4. Password reset: `POST B8 {email}` → always 202; the email arrives from the server (key configured) or the client SDK (key not configured).
5. Password change: `POST B6` needs a token whose `auth_time` is < 5 min old — re-authenticate (sign in again) first if needed.

### 8.2 Admin

1. `POST F1 {identifier, password}` → `challengeToken` (5 min).
2. `POST F2 {challengeToken, code}` (TOTP from the authenticator app, or a recovery code) → `sessionToken` (1 h) + capabilities. Store the session token; send it as the bearer on every `/v1/admin/*` call. Refresh by repeating F1→F2 (there is no refresh token).
3. Step-up (F7, G12): pass a FRESH TOTP `code` in the same request body; codes are single-use, so never verify the same code twice.
4. Logout: `POST F4` (revokes all sessions by default).
5. TOTP enrolment: the FIRST enrolment is via the bootstrap script (`tools/admin-totp-bootstrap.mjs`, shell-only, interactive terminal only — it refuses CI/piped output). It verifies the admin against the configured trusted identity (email, username, or a uid in `ADMIN_ALLOWED_UIDS`), refuses an `active` record and a valid `pending` record, and creates the pending record (15-min TTL). Then F1 (password) → F2 (authenticator code) activates it and returns the 10 recovery codes once. Afterwards F5/F6 rotate/confirm (F5 needs a session). An already-active secret can only be replaced by an F8 reset followed by the bootstrap script. Recovery codes are shown once — the admin must store them.

### 8.3 Legacy plaintext passwords — sequencing risk (owner action, unchanged)

The backend cannot fix this alone. Until the owner (1) runs the credential seed, (2) lets users migrate through B2 (which now clears each plaintext on success), (3) hand-maps trusted admins into `adminUids`, and (4) deploys locked RTDB rules, the legacy plaintext passwords remain readable under the current open rules. **Deploy the locked rules only after migration** — deploying early breaks legacy login and locks out admins. The backend's part is done: B2 clears on success, F1's legacy fallback is off by default, and no endpoint ever returns or logs a password value.

## 9. Environment variables

Required (cold start fails closed with 503 `backend-unavailable`, no values ever logged or returned):

| Variable | Purpose |
|---|---|
| `FIREBASE_PROJECT_ID` | Firebase project `samva-app-store` |
| `FIREBASE_CLIENT_EMAIL` | Service-account client email |
| `FIREBASE_PRIVATE_KEY` | Service-account private key (literal `\n` escapes or base64) |
| `FIREBASE_DATABASE_URL` | `https://samva-app-store-default-rtdb.asia-southeast1.firebasedatabase.app` |
| `ADMIN_EMAIL` | Bootstrap admin email (break-glass identity) |
| `ADMIN_USERNAME` | Bootstrap admin username = `admins/<key>` (e.g. `admin1`) |
| `ADMIN_PASSWORD_VERIFIER` | scrypt verifier `scrypt$N$r$p$salt$hash` (break-glass; rotate after any G12 change — see §3.7/G12) |
| `ADMIN_ALLOWED_UIDS` | Comma-separated Firebase uids allowed as admins (decisive even over RTDB) |
| `ADMIN_CHALLENGE_HMAC_KEY` | HMAC key for F1 challenges (base64, 32 bytes) |
| `TOTP_MASTER_KEY` | AES-256-GCM key for TOTP secret envelopes (base64, 32 bytes) |
| `ADMIN_SESSION_SIGNING_KEY` | HMAC key for backend-session tokens (base64, 32 bytes) |
| `SERVICE_API_TOKEN` | Shared secret for `X-Service-Token` |
| `ALLOWED_ORIGINS` | Comma-separated exact origins, e.g. `https://sayemwebstore.vercel.app,http://localhost:5173` |

Optional: `TOTP_ISSUER` (default `Sayem%20WebStore`); `FIREBASE_WEB_API_KEY` (new 2026-12-06 — enables server-side password-reset emails for B8/G3e; unset = client SDK sends them). Fixed constants (any other value fails cold start): `ADMIN_TOKEN_MODE=backend-session`, `RATE_LIMIT_STORE=rtdb`. Flags: `ADMIN_LEGACY_RTDB_FALLBACK=false` (legacy plaintext admin login); `BACKEND_DOWNLOAD_COUNTING_REQUIRED=true`. Deprecated/ignored: `ALLOW_LEGACY_PASSWORD_CLEAR`, `LEGACY_SESSION_TOKENS_ENABLED`. Forbidden: `UPSTASH_REDIS_REST_URL`, `UPSTASH_REDIS_REST_TOKEN` — setting either fails the cold start with `ConfigError` (fixed 2026-12-06, CODE-05); single RTDB store, decision D-1. `.env.example` contains placeholders only — never real values.

Admin SDK init happens once per instance (singleton); init failure is cached and every request fails closed with 503 `backend-unavailable` and no internals leaked.

## 10. Changes vs the 2026-12-06 audit (before → after)

| # | Area | Before (audit) | After (this contract) |
|---|---|---|---|
| 1 | Source exposure | `/lib/*`, `/tools/*`, `/docs/*`, `package.json` served publicly (confirmed live) | `package.json`, `package-lock.json`, `vercel.json` are excluded from the deployment by `.vercelignore` (the actual block — Vercel gives the filesystem precedence over rewrites for a path that exists as a static file, so a rewrite alone can never protect a deployed file); the `/lib/*`, `/tools/*`, `/docs/*` etc. → `/api/__blocked` rewrites remain as a second layer for paths with no static file. `lib/` is deliberately NOT excluded: the functions load it from `/var/task` at runtime, and excluding it broke every function live 2026-12-06 (`Cannot find module '../lib/context.js'` + HTTP 500), so `/lib/*.js` is served as static again — accepted trade-off, no secrets live in `lib/`. Hiding it for real needs a bundling build step (future work). See §11 step 3. |
| 2 | Routing | `/v1/*` rewrite only; nested `/api/*` 404s reported live; no `...path` handling | Per-depth rewrites to the single-segment function `api/handler.js` (`/v1/:a/:b` → `/api/handler?path=/v1/:a/:b`, depths 1–5, for `/v1/*` and direct `/api/v1/*`); the handler reads the path back out of `?path=`, strips it (plus any appended `a`–`e` segment params) and delegates to the shared router; `...path` query param stripped before validation; `/api/app-update` aliased to the handler with `?path=/v1/app-update`. The catch-all `api/[...path].js` stays for direct `/api/<one-segment>` requests. Total functions: 2 (Hobby limit is 12). The old `/v1/:path*` → `/api/v1/:path*` rule is gone: its destination was multi-segment, which the catch-all never matched at the edge (live finding 2026-12-06). |
| 3 | G12 rotation | Old env password kept working after a password change (`envUpdateRequired: true`, manual step only) | G12 stamps `envVerifierRevokedAt` on `credentials/admin/<key>`; the env verifier stops authenticating immediately. Response: `envVerifierRevoked: true, envUpdateRequired: false` |
| 4 | Legacy passwords | B2 left the plaintext in place unless `ALLOW_LEGACY_PASSWORD_CLEAR=true` | B2 clears the plaintext on successful migration (retried once; reported in `migration.passwordFieldCleared` / `migration.plaintextPasswordRetained`); on a persistent clear failure the login still succeeds with 200 but flags the retained plaintext + writes an audit entry, and the manual plaintext purge stays mandatory; flag deprecated |
| 5 | Legacy sessions | B2 minted `legacy-session` tokens accepted by no endpoint (dead end) | Minting removed. Phone-only accounts get an honest 503 + documented manual remediation |
| 6 | B1 signup | Required the Firebase Auth client SDK (client created the account, backend only took the ID token) | Server-side: backend creates the Auth user (Admin SDK) and returns a `firebase-custom` token; client exchanges it via the Auth SDK `signInWithCustomToken` (SDK retained for Auth only — no RTDB use). Bearer path kept for back-compat. B1 access changed `user` → `public` |
| 7 | B8 / G3e reset | Returned 202 without sending email (`emailDeliveredBy: "firebase-client"`) | Server-side send via Identity Toolkit `sendOobCode` when `FIREBASE_WEB_API_KEY` is set (`"firebase-server"`); otherwise the documented client fallback. Value is config-determined, never existence-determined (no enumeration) |
| 8 | Ads | Structured data existed; renderer contract undocumented | §4 documents the exact response shape and renderer rules |
| 9 | Live listeners | No push replacement documented | §5: one-shot fetches + polling (storefront 5 min, admin dashboard 60 s) + manual refresh; no SSE/WebSocket; ETag/304 supported (client-side ETag cache in `api-client.js`, unauthenticated GETs only; 304 unreachable for A1/A8/A9 — see §1.7) |
| 10 | Downloads | Count-on-click per idempotency key; a fresh key per click still counted each click | Added a 60 s per-caller rapid-repeat dedupe (`countedNow: false`, `X-Download-Deduped: true`); new RTDB node `downloadDedupe/<day>/<sha256>` |
| 11 | Auto-report | Server-side side effect existed; choice undocumented | §7: kept as a server-side side effect of C1 |
| 12 | Admin counts | Dashboard returned counts; other lists unverified | Verified: G1 returns counts only; G2a/G3a/G4a/G5a/G6a/G8a/G9a return paginated items + `meta` (counts/totals), never full tables; G10 returns server aggregates |
| 13 | Env vars | 13 required vars | + optional `FIREBASE_WEB_API_KEY`; init failure still fails closed (503, no leak) |
| 14 | CORS | Any `*.vercel.app` preview and any localhost origin echoed | Only exact `ALLOWED_ORIGINS` entries are echoed |

Everything else matches the audit's 76-operation table unchanged: same paths, methods, handlers, capabilities, rate classes, idempotency requirements, error envelope, TOTP flow, and RTDB node map — plus one new node (`downloadDedupe`) and one new field (`credentials/admin/<key>.envVerifierRevokedAt`).

## 11. Deployment verification (for Sayem, after deploy — do not skip)

After deploying this HEAD to the project that owns `apiamisayem.vercel.app`, verify from a terminal (replace nothing — these are read-only except the login attempts, which use a wrong password on purpose). Steps 1–2 go through the new `api/handler.js` via the per-depth rewrites; step 3 checks the `.vercelignore` source-exposure fix:

```bash
# 1. API is alive (expect 200 with items)
curl -s https://apiamisayem.vercel.app/v1/apps | head -c 300; echo
curl -s https://apiamisayem.vercel.app/v1/app-update?packageName=com.example.app\&versionCode=1; echo
# 2. Nested routes reach the function (expect 200, not a Vercel 404 page)
curl -s -o /dev/null -w "%{http_code}\n" https://apiamisayem.vercel.app/v1/apps/index
curl -s -o /dev/null -w "%{http_code}\n" https://apiamisayem.vercel.app/api/v1/settings
# 3. Source files are blocked (expect 404 JSON {"error":{"code":"endpoint-not-found",...}}, NEVER source code)
curl -s https://apiamisayem.vercel.app/lib/router.js; echo
curl -s https://apiamisayem.vercel.app/tools/gen-routes.mjs; echo
curl -s https://apiamisayem.vercel.app/package.json; echo
curl -s https://apiamisayem.vercel.app/docs/step3/S3-21-ENV-KEY-GENERATION-GUIDE.md | head -c 200; echo
# 4. Unknown query param still 422, ...path stripped (expect 422 then 200)
curl -s "https://apiamisayem.vercel.app/v1/apps?secret=1"; echo
curl -s -o /dev/null -w "%{http_code}\n" "https://apiamisayem.vercel.app/v1/apps?...path=v1/apps&limit=5"
# 5. CORS: canonical origin echoed, preview not echoed
curl -s -I https://apiamisayem.vercel.app/v1/apps -H "Origin: https://sayemwebstore.vercel.app" | grep -i access-control-allow-origin
curl -s -I https://apiamisayem.vercel.app/v1/apps -H "Origin: https://evil-preview.vercel.app" | grep -i access-control-allow-origin || echo "preview correctly NOT echoed"
# 6. Wrong admin password is a JSON 401 (expect 401 invalid-credentials, not HTML)
curl -s -X POST https://apiamisayem.vercel.app/v1/admin/auth/login -H "Content-Type: application/json" -d '{"identifier":"admin@example.test","password":"wrong"}'; echo
```

If step 1 still 404s, the per-depth rewrites did not take effect — check `vercel.json` in the deployed project and that the deployment is this HEAD. Step 3 (`/lib/router.js`) returning source is EXPECTED and accepted: `lib/` must stay deployed because the functions load it at runtime (excluding it caused a live 500 on 2026-12-06, `Cannot find module '../lib/context.js'`). `/package.json` and `/vercel.json` must still return the 404 JSON envelope — if they return source, the `.vercelignore` change did not take effect; check the deployed file list.

## 12. What is NOT in this API

- No bot SSR (`/app/:slug` pages) and no sitemap: the website's `api/app-page.js` and `api/sitemap.js` stay on the website deployment (swap their unauthenticated REST reads for the backend/Admin SDK, or keep them reading via A9/A2). No endpoint for them exists here.
- No update banner/modal UI: the website shows none; the native Android app owns the dialog (A4 serves it).
- No self-service account deletion (B10 is a permanent 501).
- No email/SMS second-factor for admin login (TOTP only) and no second factor for storefront users.
- No server-sent events / WebSocket / push channel (§5).
- No Firebase Auth client SDK calls from the backend; the backend never renders HTML/XML and never proxies APKs.
