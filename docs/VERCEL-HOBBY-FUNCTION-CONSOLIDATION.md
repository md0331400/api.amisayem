# Vercel Hobby function consolidation

## Deployment layout

The API exposes 76 HTTP operations described by `lib/route-table.js`. The former deployment layout
generated 60 files under `api/v1/**`, which Vercel counted as 60 Serverless Functions and rejected on
the Hobby plan (12-function deployment limit).

The current layout has exactly two API entry points (Hobby limit is 12):

- `api/[...path].js` — generated Vercel catch-all function for direct `/api/<one-segment>`
  requests (notably `/api/__blocked`, the destination of the source-exposure block
  rewrites). It does NOT serve the multi-segment public surface: live on 2026-12-06 the
  catch-all only matched single-segment `/api/*` paths at the Vercel edge, so every
  multi-segment operation 404'd.
- `api/handler.js` — hand-written (not generated) single-segment function for every
  multi-segment public path. `vercel.json` rewrites each public path to it by depth
  (`/v1/:a/:b` → `/api/handler?path=/v1/:a/:b`, one rule per depth, depths 1–5, for
  `/v1/*` and for direct `/api/v1/*` calls); the handler reads the original path back
  out of the `path` query param, strips it, and dispatches through the shared router.
- `lib/router.js` — resolves the method and path against the existing operation table and runs the
  same validation, CORS, security headers, rate limiting, authentication, authorization,
  idempotency, service dispatch, and response envelope pipeline.

The `file` property on operation rows is retained only as legacy inventory grouping metadata. It no
longer selects a deployed function. Do not recreate per-operation files under `api/v1/`.

## Regenerate and verify

```sh
node tools/gen-routes.mjs
node tools/gen-routes.mjs --check
```

The generator removes the old generated `api/v1/` tree and writes the single catch-all entry point.
`--check` fails if the catch-all differs or if obsolete files remain.

## Compatibility notes

- Public endpoint paths and HTTP methods remain in `lib/route-table.js`.
- The public rewrites are per-depth rules to `/api/handler?path=…` (see above); the old
  `/v1/:path*` → `/api/v1/:path*` rule is gone — its destination was multi-segment,
  which the catch-all never matched at the edge.
- The catch-all passes `req.url` to the router, and the handler passes the resolved URL
  (the `path` query param, with the client's remaining query preserved). The router
  already normalizes `/api` before matching, so `/api/v1/...` requests resolve against
  the existing `/v1/...` operation paths.
- No Firebase schema, credentials, RTDB data, security rules, or production settings are changed.
- This is a deployment-layout change only; it must still be verified by a successful Vercel deployment
  and endpoint smoke tests before any production data operation.

## Rollback

If the catch-all deployment has a runtime issue, restore the prior known-good commit/deployment in
Git/Vercel. Do not restore the 60-function layout on Hobby, because it will again exceed the plan
limit. A rollback to the old layout requires a plan that permits the function count or a separately
reviewed alternative deployment design.
