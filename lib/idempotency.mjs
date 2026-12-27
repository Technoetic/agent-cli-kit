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
