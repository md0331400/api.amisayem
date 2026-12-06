/**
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
