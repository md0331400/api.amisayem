#!/usr/bin/env node
/**
 * tools/gen-routes.mjs — generates ONE Vercel catch-all function for the API.
 *
 * Vercel Hobby allows at most 12 Serverless Functions per deployment. The API contract has
 * 76 HTTP operations, so deploying one function per route is not viable on Hobby.
 *
 * This generator writes api/[...path].js, which serves direct /api/<one-segment> requests
 * (notably /api/__blocked, the destination of the source-exposure block rewrites).
 *
 * The multi-segment public surface (/v1/*, /api/v1/*) does NOT go through the catch-all:
 * live on 2026-12-06 the catch-all only matched single-segment /api/* paths at the edge,
 * so every multi-segment operation 404'd. Those paths are rewritten per depth in
 * vercel.json to the hand-written api/handler.js (NOT generated — do not let this tool
 * overwrite it), which reads the original path back out of a `path` query param and
 * dispatches through the same shared router and route table.
 *
 *   node tools/gen-routes.mjs         write the catch-all and remove obsolete generated api/v1 files
 *   node tools/gen-routes.mjs --check verify the catch-all and ensure no obsolete route files remain
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { OPERATIONS } from '../lib/route-table.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const API_DIR = path.join(ROOT, 'api');
const CATCH_ALL = path.join(API_DIR, '[...path].js');
const LEGACY_DIR = path.join(API_DIR, 'v1');
const CHECK = process.argv.includes('--check');
const LIST = process.argv.includes('--list');

const body = `/**
 * GENERATED FILE — DO NOT EDIT BY HAND.
 * One Vercel Serverless Function handles all API operations to stay within Hobby plan limits.
 * The route table remains the source of truth for methods, paths, schemas, auth, rate limits,
 * capabilities, idempotency and handler dispatch.
 */
import { createContext } from '../lib/context.js';
import { handle } from '../lib/router.js';
import { sendError, toApiError } from '../lib/http.js';

export default async function handler(req, res) {
  let instance;
  try {
    instance = createContext();
  } catch (err) {
    sendError(res, toApiError(err), String((req.headers && req.headers['x-request-id']) || ''));
    return;
  }
  await handle(req, res, { path: req.url, instance });
}
`;

function listFiles(dir) {
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    return entry.isDirectory() ? listFiles(full) : [full];
  });
}

function main() {
  if (LIST) {
    console.log(`${OPERATIONS.length} HTTP operations`);
    console.log('1 generated Vercel function: api/[...path].js');
    return 0;
  }

  const current = fs.existsSync(CATCH_ALL) ? fs.readFileSync(CATCH_ALL, 'utf8') : null;
  const legacyFiles = listFiles(LEGACY_DIR);
  if (CHECK) {
    const errors = [];
    if (current !== body) errors.push('api/[...path].js is missing or out of date');
    if (legacyFiles.length) errors.push(`${legacyFiles.length} obsolete generated files remain under api/v1`);
    if (errors.length) {
      for (const error of errors) console.error(error);
      console.error('run: node tools/gen-routes.mjs');
      return 1;
    }
    console.log(`generated API function up to date: 1 file · ${OPERATIONS.length} operations`);
    return 0;
  }

  fs.mkdirSync(API_DIR, { recursive: true });
  fs.writeFileSync(CATCH_ALL, body);
  if (fs.existsSync(LEGACY_DIR)) fs.rmSync(LEGACY_DIR, { recursive: true, force: true });
  console.log(`api/ generated: 1 catch-all function · ${OPERATIONS.length} operations · ${legacyFiles.length} obsolete files removed`);
  return 0;
}

process.exit(main());
