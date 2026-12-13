# RTDB Rules Recommendation (Phase A — NOT applied)

Status: recommendation only. Do not paste into Firebase Console until the
unknown-client checks below are done and a preview/staging verification passes.

## Evidence from available source

- Customer website (`Sayem-WebStore`): Firebase Auth client SDK only
  (`firebase-app`, `firebase-auth`). No `firebase-database` SDK, no RTDB REST.
  All data flows through `https://apiamisayem.vercel.app`.
- Admin Panel (`web-Store-Admin-`): no Firebase SDK at all. All data flows
  through the central backend API.
- Backend (`api.amisayem`): Firebase Admin SDK + RTDB REST with a
  service-account access token. Admin SDK access bypasses RTDB security rules.
- No `database.rules.json` or rules configuration exists in the backend repo.

## Unknown clients (must confirm before locking)

- Old website `sayemwebstore.site.je` — historically direct RTDB. Locking
  rules will break its direct reads/writes. Owner must explicitly accept that.
- Android Admin App (`com.amisayem.adminsamvau`) — transport unknown
  (API vs direct RTDB). Confirm before locking.
- Any other app/script using the November service-account key `9884733...`
  is unaffected by rules (Admin SDK bypasses them), but direct client SDK
  users would break.

## Proposed rules (backend-only access)

```json
{
  "rules": {
    ".read": false,
    ".write": false
  }
}
```

Rationale: every known client reaches data through the backend, and the
backend's Admin SDK bypasses rules, so no client path needs read/write.
This closes direct unauthenticated RTDB access entirely, including
`admins`, `adminTotp`, `credentials`, `adminSessions`, `users`, and
rate-limit/idempotency nodes.

Do NOT use the earlier proposed ruleset with open
`apps/$key/downloads` writes — it re-opens download-count inflation
(audit R-05).

## Rollout checklist (separate approval required)

1. Confirm old site.je breakage is accepted or retire it first.
2. Confirm Android Admin App transport.
3. Take a fresh Firebase Console RTDB export and verify it.
4. Apply rules in Firebase Console.
5. Immediately verify: customer site loads apps, Admin Panel login works,
   `/v1/apps` and `/v1/settings` return 200, direct unauthenticated RTDB
   REST read is denied.
6. Rollback: restore previous rules from Console history if verification fails.
