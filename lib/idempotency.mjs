// Opt-in helpers for draft-ietf-httpapi-idempotency-key-header-09 (rev 09).
// Library/example helpers only: this toolkit never opens a write surface
// (SAFE_METHODS stays GET/HEAD; C02 is unchanged).
import crypto from 'node:crypto';
import { canonicalizeJson } from './cursor.mjs';
import { EXIT_CODES, createProblemDetails } from './errors.mjs';

// RFC 9651 Structured Field String item: `"..."` with ASCII 0x20-0x7E content,
// backslash-escaped `\` and `"`, inner length 1..255.
export function validateIdempotencyKeyValue(value) {
  if (typeof value !== 'string' || value.length < 2 || value.length > 512) {
    return { ok: false, code: 'IDEMPOTENCY_KEY_SYNTAX' };
  }
  if (!value.startsWith('"') || !value.endsWith('"')) return { ok: false, code: 'IDEMPOTENCY_KEY_SYNTAX' };
  const inner = value.slice(1, -1);
  if (inner.length < 1 || inner.length > 255) return { ok: false, code: 'IDEMPOTENCY_KEY_LENGTH' };
  let unescaped = '';
  for (let i = 0; i < inner.length; i++) {
    const code = inner.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) return { ok: false, code: 'IDEMPOTENCY_KEY_SYNTAX' };
    if (inner[i] === '\\') {
      const next = inner[i + 1];
      if (next !== '\\' && next !== '"') return { ok: false, code: 'IDEMPOTENCY_KEY_SYNTAX' };
      unescaped += next;
      i++;
    } else if (inner[i] === '"') {
      return { ok: false, code: 'IDEMPOTENCY_KEY_SYNTAX' };
    } else {
      unescaped += inner[i];
    }
  }
  return { ok: true, value: unescaped };
}

// Request fingerprint over method + target URI + JCS-canonical body. The draft
// recommends storing this beside the key so a reused key with a different
// payload is rejected with 422.
export function requestFingerprint({ method = 'POST', targetUri, body = null } = {}) {
  if (typeof targetUri !== 'string' || targetUri.length === 0) throw new TypeError('targetUri is required');
  const canonical = canonicalizeJson({ method: String(method).toUpperCase(), target_uri: targetUri, body });
  return 'sha256:' + crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

const IDEMPOTENCY_PROBLEMS = Object.freeze({
  missing: { status: 400, errorCode: 'IDEMPOTENCY_KEY_REQUIRED', title: 'Idempotency-Key header missing', exitCode: EXIT_CODES.DATAERR, retryable: false },
  key_reused: { status: 422, errorCode: 'IDEMPOTENCY_KEY_REUSED', title: 'Idempotency-Key reused with a different payload', exitCode: EXIT_CODES.DATAERR, retryable: false },
  concurrent: { status: 409, errorCode: 'IDEMPOTENCY_REQUEST_IN_PROGRESS', title: 'A request with this Idempotency-Key is still in progress', exitCode: EXIT_CODES.TEMPFAIL, retryable: true },
});

export function createIdempotencyProblem(kind) {
  const spec = IDEMPOTENCY_PROBLEMS[kind];
  if (!spec) throw new RangeError(`unknown idempotency problem kind: ${kind}`);
  return createProblemDetails({
    status: spec.status, errorCode: spec.errorCode, title: spec.title,
    detail: spec.title + '.', exitCode: spec.exitCode, retryable: spec.retryable,
  });
}

// --- B2: Retry-safety contract (LIMBO arXiv:2609.29095, Retry Safety arXiv:2612.22975) ---
// LIMBO measured duplicate writes of 56%/74% on non-resolved failures when the
// key was attached only on retry or only aggregates were read. The safe pattern
// is: look up the record first (not a count), attach a fingerprint-bound
// Idempotency-Key on the FIRST write, and re-look-up after timeout/5xx/409.
export const RETRY_SAFETY_CONTRACT_SCHEMA = 'agent-cli-kit/retry-safety/v1';

function retryIdempotencyProblem(errorCode, title, detail, exitCode, retryable) {
  return createProblemDetails({ status: 400, errorCode, title, detail, exitCode, retryable });
}

export function buildRetrySafetyContract({
  method = 'POST',
  targetUri,
  lookupPath,
  idempotencyKeyHeader = 'Idempotency-Key',
} = {}) {
  if (typeof targetUri !== 'string' || targetUri.length === 0 || targetUri.length > 2048) {
    throw new TypeError('targetUri must be a non-empty string (<= 2048)');
  }
  if (typeof lookupPath !== 'string' || !lookupPath.startsWith('/') || lookupPath.length > 1024) {
    throw new TypeError('lookupPath must be an absolute path starting with /');
  }
  if (typeof idempotencyKeyHeader !== 'string' || !/^[A-Za-z][A-Za-z0-9-]{0,63}$/.test(idempotencyKeyHeader)) {
    throw new TypeError('idempotencyKeyHeader must be a valid HTTP header name');
  }
  const upper = String(method).toUpperCase();
  if (!/^[A-Z]{3,10}$/.test(upper)) throw new TypeError('method must be an HTTP method token');
  return {
    schema: RETRY_SAFETY_CONTRACT_SCHEMA,
    method: upper,
    target_uri: targetUri,
    lookup: {
      method: 'GET',
      path: lookupPath,
      before_write: true,
      returns: 'record',
      aggregates_allowed: false,
    },
    write: {
      method: upper,
      target_uri: targetUri,
      idempotency_key_header: idempotencyKeyHeader,
      attach_on: 'first_write',
      required_on_retry: true,
      fingerprint: 'requestFingerprint({ method, targetUri, body })',
    },
    conflict: {
      statuses: [409, 422],
      problems: {
        409: createIdempotencyProblem('concurrent'),
        422: createIdempotencyProblem('key_reused'),
      },
      on_conflict: 'lookup_record_then_decide',
    },
    problems: {
      missing_key: createIdempotencyProblem('missing'),
    },
    steps: [
      'GET ' + lookupPath + ' and require a record (not an aggregate count)',
      'If a record already exists, return it and do not write',
      'Attach ' + idempotencyKeyHeader + ' on the FIRST ' + upper + ' ' + targetUri + ' using requestFingerprint()',
      'On timeout or 5xx, re-run the lookup before any resend',
      'On 409, wait and re-run the lookup; on 422, stop (key reused with a different payload)',
    ],
  };
}

// Deterministic retry guidance for a single write outcome.
export function describeRetryPlan({ outcome } = {}) {
  switch (outcome) {
    case 'success':
      return { outcome, action: 'done', lookup: false, retry: false, same_key: false, stop: true, problem: null };
    case 'timeout':
    case '5xx':
      return {
        outcome, action: 'lookup_then_maybe_retry', lookup: true, retry: 'after_lookup_miss',
        same_key: true, stop: false, problem: null,
        detail: 'Re-query the record before resending; resend only if the record is absent, with the same Idempotency-Key.',
      };
    case '409':
      return {
        outcome, action: 'wait_then_lookup', lookup: true, retry: 'after_lookup_miss',
        same_key: true, stop: false, problem: createIdempotencyProblem('concurrent'),
        detail: 'A request with this key is in progress; wait, look up the record, and resend the same key only if still absent.',
      };
    case '422':
      return {
        outcome, action: 'stop', lookup: false, retry: false, same_key: false, stop: true,
        problem: createIdempotencyProblem('key_reused'),
        detail: 'The Idempotency-Key was reused with a different payload; do not retry with this key.',
      };
    default:
      throw new RangeError(`unknown retry outcome: ${outcome}`);
  }
}

// Build the Idempotency-Key header for a write attempt. A key MUST accompany
// the first write; attaching it only on a retry is rejected as unsafe
// (LIMBO: retry-only keys gave no duplicate-write reduction).
export function idempotencyHeadersForAttempt(contract, { attempt = 1, keyValue } = {}) {
  if (!contract || typeof contract !== 'object' || contract.schema !== RETRY_SAFETY_CONTRACT_SCHEMA) {
    throw new TypeError('contract must come from buildRetrySafetyContract()');
  }
  if (!Number.isInteger(attempt) || attempt < 1) throw new RangeError('attempt must be a positive integer');
  if (keyValue === undefined || keyValue === null) {
    const problem = attempt === 1
      ? retryIdempotencyProblem('IDEMPOTENCY_KEY_REQUIRED', 'First write requires an Idempotency-Key',
          'Attach the Idempotency-Key on the first write, not only on a retry.', EXIT_CODES.DATAERR, false)
      : retryIdempotencyProblem('RETRY_WITHOUT_FIRST_WRITE_KEY', 'Retry is missing the first-write Idempotency-Key',
          'A retry must reuse the exact Idempotency-Key sent with the first write.', EXIT_CODES.DATAERR, false);
    const err = new Error(problem.detail);
    err.problem = problem;
    throw err;
  }
  const check = validateIdempotencyKeyValue(keyValue);
  if (!check.ok) {
    const problem = retryIdempotencyProblem(check.code, 'Invalid Idempotency-Key value',
      'Use an RFC 9651 Structured Field String value (quoted, 1..255 ASCII inner chars).', EXIT_CODES.DATAERR, false);
    const err = new Error(problem.detail);
    err.problem = problem;
    throw err;
  }
  return { [contract.write.idempotency_key_header]: keyValue };
}
