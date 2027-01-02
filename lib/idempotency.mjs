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

// --- v0.14.0 B1: NextRxiv two-phase dry_run -> digest -> confirm + optimistic concurrency + explicit timezone ---
export const DRY_RUN_CONFIRM_SCHEMA = 'agent-cli-kit/dry-run-confirm/v1';

const EXPLICIT_TZ_ISO_RE = /^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/;

// NextRxiv contract: never guess a timezone on ambiguous wall-clock timestamps.
// Accepts ISO-8601 timestamps with explicit `Z` or `±HH:MM` offset and normalizes to UTC ISO string.
export function assertExplicitTimezone(value, { field = 'timestamp' } = {}) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 64 || !EXPLICIT_TZ_ISO_RE.test(value.trim())) {
    const problem = createProblemDetails({
      status: 400,
      errorCode: 'TIMEZONE_REQUIRED',
      title: `Explicit timezone required for ${field}`,
      detail: `Timestamp for "${field}" must be ISO-8601 with explicit Z or ±HH:MM offset; naive local times are refused.`,
      exitCode: EXIT_CODES.USAGE,
      retryable: false,
    });
    const err = new Error(problem.detail);
    err.problem = problem;
    throw err;
  }
  const trimmed = value.trim();
  const ms = Date.parse(trimmed);
  if (!Number.isFinite(ms)) {
    const problem = createProblemDetails({
      status: 400,
      errorCode: 'INVALID_TIMESTAMP',
      title: `Invalid timestamp for ${field}`,
      detail: `Timestamp "${trimmed}" is not a valid calendar instant.`,
      exitCode: EXIT_CODES.USAGE,
      retryable: false,
    });
    const err = new Error(problem.detail);
    err.problem = problem;
    throw err;
  }
  // Reject overflowed calendar dates like 2027-02-31T00:00:00Z that JS Date.parse rolls forward.
  const [y, m, d] = trimmed.slice(0, 10).split('-').map(Number);
  const checkDate = new Date(Date.UTC(y, m - 1, d));
  if (checkDate.getUTCFullYear() !== y || checkDate.getUTCMonth() !== m - 1 || checkDate.getUTCDate() !== d) {
    const problem = createProblemDetails({
      status: 400,
      errorCode: 'INVALID_TIMESTAMP',
      title: `Invalid calendar date for ${field}`,
      detail: `Timestamp "${trimmed}" contains a non-existent calendar date.`,
      exitCode: EXIT_CODES.USAGE,
      retryable: false,
    });
    const err = new Error(problem.detail);
    err.problem = problem;
    throw err;
  }
  return {
    ok: true,
    original: trimmed,
    utc: new Date(ms).toISOString(),
    epoch_ms: ms,
  };
}

// Builds a JCS+SHA-256 preview digest for two-phase dry_run -> confirm execution
// (NextRxiv /publish & /mint-doi pattern) with optional base_version optimistic locking
// and v0.15.0 pre-execution rejection/fix hints ("When a Second Look Helps Tool-Using
// Agents", arXiv:2612.48948: showing exact environment rejection reasons before the
// first error drives recovery gains).
export function buildDryRunConfirmContract(payload, {
  resource,
  action = 'publish',
  baseVersion = null,
  expiresAt = null,
  rejectionReasons = null,
  fixHints = null,
  now = Date.now(),
} = {}) {
  if (typeof resource !== 'string' || resource.trim().length === 0 || resource.length > 256) {
    throw new TypeError('resource must be a non-empty string (<= 256)');
  }
  if (typeof action !== 'string' || !/^[a-z][a-z0-9._-]{0,63}$/i.test(action)) {
    throw new TypeError('action must match /^[a-z][a-z0-9._-]{0,63}$/i');
  }
  if (baseVersion !== null && (!Number.isSafeInteger(baseVersion) || baseVersion < 0)) {
    throw new RangeError('baseVersion must be null or a non-negative integer');
  }
  let expiresIso = null;
  if (expiresAt !== null) {
    expiresIso = typeof expiresAt === 'number' && Number.isFinite(expiresAt)
      ? new Date(expiresAt).toISOString()
      : assertExplicitTimezone(expiresAt, { field: 'expiresAt' }).utc;
  }
  const canonical = canonicalizeJson({
    resource: resource.trim(),
    action,
    ...(baseVersion !== null ? { base_version: baseVersion } : {}),
    payload,
  });
  const digest = 'sha256:' + crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
  const hasPreCheck = Array.isArray(rejectionReasons) || Array.isArray(fixHints);
  const cleanReasons = Array.isArray(rejectionReasons)
    ? rejectionReasons.filter((r) => typeof r === 'string' && r.trim()).slice(0, 32).map((r) => r.trim().slice(0, 256))
    : [];
  const cleanHints = Array.isArray(fixHints)
    ? fixHints.filter((h) => typeof h === 'string' && h.trim()).slice(0, 32).map((h) => h.trim().slice(0, 256))
    : [];
  return {
    schema: DRY_RUN_CONFIRM_SCHEMA,
    dry_run: true,
    resource: resource.trim(),
    action,
    base_version: baseVersion,
    digest,
    created_at: new Date(now).toISOString(),
    expires_at: expiresIso,
    ...(hasPreCheck
      ? {
          pre_execution_check: {
            ok: cleanReasons.length === 0,
            confirm_allowed: cleanReasons.length === 0,
            rejection_reasons: cleanReasons,
            fix_hints: cleanHints,
          },
        }
      : {}),
  };
}

// Verifies the confirm phase against the preview digest and optional base_version.
// Fails closed with 409 STATE_CHANGED_SINCE_DRY_RUN, 409 VERSION_CONFLICT, or 410 DRY_RUN_EXPIRED.
export function verifyConfirmDigest(currentPayload, expectedDigest, {
  resource,
  action = 'publish',
  expectedBaseVersion = null,
  currentBaseVersion = null,
  expiresAt = null,
  now = Date.now(),
} = {}) {
  if (typeof expectedDigest !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(expectedDigest)) {
    const problem = createProblemDetails({
      status: 400,
      errorCode: 'CONFIRM_DIGEST_MALFORMED',
      title: 'Confirm digest malformed',
      detail: 'expectedDigest must be "sha256:<64 lowercase hex>".',
      exitCode: EXIT_CODES.DATAERR,
      retryable: false,
    });
    return { ok: false, code: problem.error_code, problem };
  }
  if (expiresAt !== null) {
    let expMs;
    if (typeof expiresAt === 'number') {
      expMs = expiresAt;
    } else if (typeof expiresAt === 'string') {
      try {
        expMs = assertExplicitTimezone(expiresAt, { field: 'expiresAt' }).epoch_ms;
      } catch (err) {
        const problem = err?.problem ?? createProblemDetails({
          status: 400,
          errorCode: 'INVALID_TIMESTAMP',
          title: 'Invalid expiresAt timestamp',
          detail: 'expiresAt must be an ISO-8601 timestamp with explicit timezone.',
          exitCode: EXIT_CODES.USAGE,
          retryable: false,
        });
        return { ok: false, code: problem.error_code, problem };
      }
    } else {
      const problem = createProblemDetails({
        status: 400,
        errorCode: 'INVALID_TIMESTAMP',
        title: 'Invalid expiresAt timestamp',
        detail: 'expiresAt must be epoch milliseconds or an ISO-8601 timestamp with explicit timezone.',
        exitCode: EXIT_CODES.USAGE,
        retryable: false,
      });
      return { ok: false, code: problem.error_code, problem };
    }
    if (!Number.isFinite(expMs) || now > expMs) {
      const problem = createProblemDetails({
        status: 410,
        errorCode: 'DRY_RUN_EXPIRED',
        title: 'Dry-run preview expired',
        detail: 'Re-run dry_run to compute a fresh confirm digest.',
        exitCode: EXIT_CODES.TEMPFAIL,
        retryable: true,
      });
      return { ok: false, code: problem.error_code, problem };
    }
  }
  if (expectedBaseVersion !== null && (currentBaseVersion === null || currentBaseVersion === undefined || expectedBaseVersion !== currentBaseVersion)) {
    const problem = createProblemDetails({
      status: 409,
      errorCode: 'VERSION_CONFLICT',
      title: 'Optimistic concurrency version conflict',
      detail: currentBaseVersion === null || currentBaseVersion === undefined
        ? `Expected base_version ${expectedBaseVersion}, but current version was omitted.`
        : `Expected base_version ${expectedBaseVersion}, but current version is ${currentBaseVersion}.`,
      exitCode: EXIT_CODES.TEMPFAIL,
      retryable: false,
      extensions: { expected_base_version: expectedBaseVersion, current_base_version: currentBaseVersion ?? null },
    });
    return { ok: false, code: problem.error_code, problem };
  }
  const recomputed = buildDryRunConfirmContract(currentPayload, {
    resource,
    action,
    baseVersion: expectedBaseVersion,
    now,
  });
  const a = Buffer.from(recomputed.digest, 'utf8');
  const b = Buffer.from(expectedDigest, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    const problem = createProblemDetails({
      status: 409,
      errorCode: 'STATE_CHANGED_SINCE_DRY_RUN',
      title: 'Target state changed after dry_run preview',
      detail: 'Confirm digest does not match current canonical state; re-run dry_run before confirming.',
      exitCode: EXIT_CODES.DATAERR,
      retryable: false,
      extensions: { expected_digest: expectedDigest, actual_digest: recomputed.digest },
    });
    return { ok: false, code: problem.error_code, actual_digest: recomputed.digest, problem };
  }
  return { ok: true, code: null, digest: recomputed.digest, problem: null };
}
