// Clean reference agent CLI + API + DB module (passes the audited controls with 0 findings).
import crypto from 'node:crypto';
import { createAgentTypes, buildTrackAPoolOptions } from '../../lib/pg.mjs';
import { signCursor, verifyCursor, hashFilterParams } from '../../lib/cursor.mjs';
import { buildRateLimitHeaders } from '../../lib/ratelimit.mjs';
import { redactSecrets, spotlightUntrustedData } from '../../lib/scrubber.mjs';
import { createProblemDetails, PROBLEM_CONTENT_TYPE } from '../../lib/errors.mjs';
import { clampPageSize } from '../../lib/compact.mjs';

export function createPoolConfig(pgTypes) {
  return {
    max: 5,
    types: createAgentTypes(pgTypes),
    options: buildTrackAPoolOptions(),
  };
}

export function verifyDigest(actualBuf, expectedBuf) {
  return actualBuf.length === expectedBuf.length && crypto.timingSafeEqual(actualBuf, expectedBuf);
}

// C36 clean: every outbound fetch() carries an AbortSignal timeout bound.
export async function fetchRemote(url, bearerHeader) {
  return fetch(url, {
    method: 'GET',
    redirect: 'error',
    signal: AbortSignal.timeout(5000),
    headers: { Authorization: bearerHeader, Accept: 'application/json' },
  });
}

export function respondAuthDenied(res) {
  res.writeHead(401, { 'Content-Type': PROBLEM_CONTENT_TYPE, 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(createProblemDetails({ status: 401, errorCode: 'INVALID_TOKEN', title: 'Authentication failed' })));
}

export function respondRateLimited(res) {
  const headers = buildRateLimitHeaders({ policyName: 'agk-ro', quota: 60, remaining: 0, windowSec: 60, retryAfterSec: 15 });
  res.writeHead(429, { 'Content-Type': PROBLEM_CONTENT_TYPE, 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(createProblemDetails({ status: 429, errorCode: 'QUOTA_EXCEEDED', title: 'Rate limit exceeded', retryable: true, retryAfterSec: 15 })));
}

export function issueNewKey(res, payload) {
  res.writeHead(201, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(payload));
}

export function formatOptInNote(raw) {
  return spotlightUntrustedData(raw, { label: 'NOTE_DATA' }).text;
}

export function logSafe(logger, event) {
  logger.info(redactSecrets(JSON.stringify(event)).text);
}

// C34 clean: bounded default page size (50) with an explicit upper cap (100).
export function defaultPageSize(requested) {
  return clampPageSize(requested, { defaultSize: 50, maxSize: 100 });
}

// C35 clean: cursor following is capped by maxPages; remaining cursor is reported.
export async function fetchBoundedPages(fetchPage, { maxPages = 5 } = {}) {
  const rows = [];
  let cursor = null;
  for (let page = 0; page < maxPages; page++) {
    const result = await fetchPage(cursor);
    rows.push(...result.items);
    cursor = result.next_cursor;
    if (!cursor) break;
  }
  return { rows, truncated: Boolean(cursor) };
}

export { signCursor, verifyCursor, hashFilterParams };
