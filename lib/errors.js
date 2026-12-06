/**
 * lib/errors.js — the single error model of API-CONTRACT.md §1.4.
 * Every response, success or failure, is produced through lib/http.js using these codes.
 * A code is stable, machine-readable, kebab-case and never localised.
 */

export class ApiError extends Error {
  /**
   * @param {number} status HTTP status
   * @param {string} code stable machine-readable code (§1.4 catalogue)
   * @param {string} [message] safe, human-readable text
   * @param {object} [details] optional; NEVER credentials, tokens, internals or stack traces
   */
  constructor(status, code, message, details) {
    super(message || code);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details && Object.keys(details).length ? details : undefined;
  }
}

/** The catalogue of §1.4, keyed by HTTP status. */
export const ERROR_CODES = Object.freeze({
  400: ['invalid-request', 'invalid-json', 'body-too-large', 'invalid-package', 'invalid-version-code', 'confirm-required'],
  401: ['unauthenticated', 'token-expired', 'token-revoked', 'reauth-required', 'invalid-credentials', 'totp-invalid', 'challenge-expired', 'challenge-consumed', 'invalid-service-token'],
  403: ['forbidden', 'not-admin', 'account-blocked', 'not-owner', 'admin-uid-not-allowlisted', 'admin-blocked'],
  404: ['app-not-found', 'user-not-found', 'review-not-found', 'report-not-found', 'ad-not-found', 'slug-not-found', 'visitor-not-found', 'not-found'],
  405: ['method-not-allowed'],
  409: ['duplicate-email', 'duplicate-phone', 'duplicate-review', 'duplicate-package', 'phone-ambiguous', 'idempotency-conflict', 'immutable-field', 'state-conflict', 'totp-already-active'],
  410: ['app-unpublished', 'account-deleted', 'enrollment-expired'],
  413: ['body-too-large'],
  422: ['validation-failed', 'unexpected-field', 'download-url-not-allowed', 'image-url-not-allowed', 'ad-code-rejected', 'ad-code-too-long', 'no-script-tags', 'out-of-range'],
  429: ['rate-limited'],
  500: ['internal-error'],
  501: ['not-supported', 'field-not-supported'],
  502: ['upstream-firebase-error'],
  503: ['backend-unavailable', 'rate-limit-store-unavailable']
});

const DEFAULT_MESSAGE = {
  'invalid-request': 'The request could not be processed.',
  'invalid-json': 'The request body is not valid JSON.',
  'body-too-large': 'The request body exceeds the permitted size.',
  'method-not-allowed': 'This HTTP method is not supported on this path.',
  unauthenticated: 'Authentication is required.',
  'token-expired': 'The presented token has expired.',
  'token-revoked': 'The presented session has been revoked.',
  'reauth-required': 'Re-authenticate to perform this action.',
  'invalid-credentials': 'The identifier or password is not correct.',
  'totp-invalid': 'The verification code is not valid.',
  'challenge-expired': 'The login challenge has expired. Sign in again.',
  'challenge-consumed': 'The login challenge has already been used. Sign in again.',
  'invalid-service-token': 'The service token is not valid.',
  forbidden: 'This action is not permitted.',
  'not-admin': 'Administrator privileges are required.',
  'account-blocked': 'This account is blocked.',
  'not-owner': 'Only the owner of this record may perform that action.',
  'admin-uid-not-allowlisted': 'This administrator identity is not on the server allowlist.',
  'app-not-found': 'No app record matches that key.',
  'user-not-found': 'No user record matches that key.',
  'review-not-found': 'No review matches that id.',
  'report-not-found': 'No report matches that key.',
  'ad-not-found': 'No advertisement matches that key.',
  'slug-not-found': 'No app matches that slug.',
  'visitor-not-found': 'No visitor record matches that key.',
  'not-found': 'Nothing exists at that path.',
  'duplicate-email': 'An account with that email already exists.',
  'duplicate-phone': 'An account with that phone number already exists.',
  'duplicate-review': 'A review already exists for this app and account.',
  'duplicate-package': 'An app with that package name already exists.',
  'phone-ambiguous': 'That phone number matches more than one account.',
  'idempotency-conflict': 'That idempotency key was already used with a different request body.',
  'immutable-field': 'That field cannot be changed after creation.',
  'state-conflict': 'The record is not in a state that allows this operation.',
  'totp-already-active': 'Two-factor authentication is already active.',
  'app-unpublished': 'That app is not published.',
  'account-deleted': 'That account no longer exists.',
  'enrollment-expired': 'The pending enrolment has expired. Start enrolment again.',
  'validation-failed': 'One or more fields failed validation.',
  'unexpected-field': 'The request contains a field this endpoint does not accept.',
  'download-url-not-allowed': 'The stored download URL is not on the approved host list.',
  'image-url-not-allowed': 'The image URL is not on the approved host list.',
  'ad-code-rejected': 'The advertisement code was rejected by the sanitizer.',
  'ad-code-too-long': 'The advertisement code is longer than the permitted maximum.',
  'no-script-tags': 'The advertisement code contains no script tag.',
  'out-of-range': 'That value is outside the permitted range.',
  'rate-limited': 'Too many requests. Retry later.',
  'internal-error': 'An internal error occurred.',
  'not-supported': 'That operation is not supported in v1.',
  'field-not-supported': 'That field is not supported by this operation.',
  'upstream-firebase-error': 'The database did not answer correctly.',
  'backend-unavailable': 'The backend is not configured correctly.',
  'rate-limit-store-unavailable': 'The rate-limit store is unavailable; the request was refused to stay safe.',
  'confirm-required': 'This destructive operation requires confirm=all.'
};

export function messageFor(code) {
  return DEFAULT_MESSAGE[code] || code;
}

/** Convenience constructors used by handlers. */
export const e = {
  invalidRequest: (d) => new ApiError(400, 'invalid-request', undefined, d),
  invalidJson: () => new ApiError(400, 'invalid-json'),
  bodyTooLarge: (d) => new ApiError(413, 'body-too-large', undefined, d),
  methodNotAllowed: (d) => new ApiError(405, 'method-not-allowed', undefined, d),
  unauthenticated: (d) => new ApiError(401, 'unauthenticated', undefined, d),
  tokenExpired: () => new ApiError(401, 'token-expired'),
  tokenRevoked: (d) => new ApiError(401, 'token-revoked', undefined, d),
  reauthRequired: (d) => new ApiError(401, 'reauth-required', undefined, d),
  invalidCredentials: () => new ApiError(401, 'invalid-credentials'),
  totpInvalid: (d) => new ApiError(401, 'totp-invalid', undefined, d),
  challengeExpired: () => new ApiError(401, 'challenge-expired'),
  challengeConsumed: () => new ApiError(401, 'challenge-consumed'),
  forbidden: (d) => new ApiError(403, 'forbidden', undefined, d),
  notAdmin: () => new ApiError(403, 'not-admin'),
  accountBlocked: () => new ApiError(403, 'account-blocked'),
  notOwner: () => new ApiError(403, 'not-owner'),
  notAllowlisted: (d) => new ApiError(403, 'admin-uid-not-allowlisted', undefined, d),
  notFound: (code = 'not-found', d) => new ApiError(404, code, undefined, d),
  conflict: (code, d) => new ApiError(409, code, undefined, d),
  gone: (code, d) => new ApiError(410, code, undefined, d),
  validation: (fields, extra) =>
    new ApiError(422, 'validation-failed', undefined, { fields, ...(extra || {}) }),
  unexpectedField: (fields) =>
    new ApiError(422, 'unexpected-field', 'The request contains a field this endpoint does not accept.', { fields }),
  rateLimited: (retryAfterSeconds, d) => {
    const err = new ApiError(429, 'rate-limited', undefined, d);
    err.retryAfter = Math.max(1, Math.ceil(retryAfterSeconds));
    return err;
  },
  internal: () => new ApiError(500, 'internal-error'),
  notSupported: (d) => new ApiError(501, 'not-supported', undefined, d),
  fieldNotSupported: (d) => new ApiError(501, 'field-not-supported', undefined, d),
  upstream: () => new ApiError(502, 'upstream-firebase-error'),
  backendUnavailable: (d) => new ApiError(503, 'backend-unavailable', undefined, d),
  storeUnavailable: (d) => new ApiError(503, 'rate-limit-store-unavailable', undefined, d)
};
