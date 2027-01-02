// sysexits-aligned CLI exit codes (POSIX 0..125 & PowerShell $LASTEXITCODE compatible)
// and RFC 9457 (application/problem+json) error envelope helpers.

export const EXIT_CODES = Object.freeze({
  OK: 0,
  INTERNAL: 1,
  USAGE: 64,       // Invalid CLI syntax, unknown flag, extra positional arg, forbidden --api-key flag
  DATAERR: 65,     // Validation error, disallowed field, tampered/expired cursor, result too large
  UNAVAILABLE: 69, // Upstream service unavailable or TLS verification failure
  TEMPFAIL: 75,    // Rate limit (429), timeout (408/504), transient gateway error (502/503)
  NOPERM: 77,      // Authentication failure (401), scope/policy denial (403), method not allowed (405)
  CONFIG: 78,      // Missing local credential, unavailable keyring/DPAPI, blocked insecure HTTP, proxy unreachable
});

export const PROBLEM_CONTENT_TYPE = 'application/problem+json';
const PROBLEM_TYPE_BASE = 'https://agent-cli-kit.dev/problems';

export function httpStatusToExitCode(status) {
  if (status >= 200 && status < 300) return EXIT_CODES.OK;
  if (status === 401 || status === 403 || status === 405) return EXIT_CODES.NOPERM;
  if (status === 400 || status === 404 || status === 410 || status === 413 || status === 416 || status === 422) {
    return EXIT_CODES.DATAERR;
  }
  if (status === 408 || status === 429 || status === 502 || status === 503 || status === 504 || status === 529) {
    return EXIT_CODES.TEMPFAIL;
  }
  return EXIT_CODES.INTERNAL;
}

export function createProblemDetails({
  status = 400,
  errorCode,
  title,
  detail,
  instance = null,
  retryable = false,
  retryAfterSec = null,
  requestId = null,
  fix = null,
  exitCode = null,
  extensions = null,
}) {
  if (!errorCode || typeof errorCode !== 'string') {
    throw new TypeError('errorCode must be a non-empty string');
  }
  const slug = errorCode.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
  const problem = {
    ok: false,
    type: `${PROBLEM_TYPE_BASE}/${slug || 'error'}`,
    title: title || errorCode,
    status,
    detail: detail || title || errorCode,
    error_code: errorCode,
    retryable: Boolean(retryable),
    exit_code: exitCode ?? httpStatusToExitCode(status),
  };
  if (instance) problem.instance = instance;
  if (requestId) problem.request_id = requestId;
  if (retryAfterSec !== null && retryAfterSec !== undefined) {
    problem.retry_after_sec = retryAfterSec;
  }
  if (fix) problem.fix = fix;
  // Opt-in, backwards-compatible extension fields (e.g. partial-failure class
  // evidence, quota/refund state, RFC 9728 auth metadata).
  if (extensions && typeof extensions === 'object' && !Array.isArray(extensions)) {
    for (const [key, value] of Object.entries(extensions)) {
      if (value !== undefined && !Object.hasOwn(problem, key)) problem[key] = value;
    }
  }
  return problem;
}

export class CliError extends Error {
  constructor(problem) {
    super(problem.detail || problem.title || problem.error_code);
    this.name = 'CliError';
    this.problem = problem;
    this.exitCode = problem.exit_code ?? EXIT_CODES.INTERNAL;
  }
}

// Truncate a string to at most maxBytes UTF-8 bytes without splitting a code point.
function truncateUtf8(text, maxBytes) {
  if (typeof text !== 'string') return '';
  if (Buffer.byteLength(text, 'utf8') <= maxBytes) return text;
  if (maxBytes <= 1) return '';
  let out = '';
  let used = 0;
  for (const ch of text) {
    const size = Buffer.byteLength(ch, 'utf8');
    if (used + size > maxBytes - 1) break;
    out += ch;
    used += size;
  }
  return out + '…';
}

// Opt-in bounded CLI error formatter (C43 / arXiv:2612.25155): converts any
// thrown value into a short RFC 9457 problem object whose JSON stays within
// maxBytes, with a one-line hint instead of a raw stack trace or traceback.
// Default CLI behavior is unchanged; callers opt in when formatting uncaught
// errors for agent stdout/stderr.
export function formatCliError(err, { maxBytes = 1024, hint = null, requestId = null } = {}) {
  if (!Number.isInteger(maxBytes) || maxBytes < 64 || maxBytes > 65536) {
    throw new RangeError('maxBytes must be an integer in 64..65536');
  }
  let problem;
  if (err && typeof err === 'object' && err.problem && typeof err.problem === 'object' &&
      typeof err.problem.error_code === 'string') {
    problem = { ...err.problem };
  } else if (err && typeof err === 'object' && !(err instanceof Error) && typeof err.error_code === 'string') {
    problem = { ...err };
  } else {
    problem = createProblemDetails({
      status: 500,
      errorCode: 'INTERNAL_ERROR',
      title: 'Command failed',
      detail: 'The command failed before producing a structured result.',
      exitCode: EXIT_CODES.INTERNAL,
      fix: 'Re-run with valid arguments and check the documented flags.',
    });
  }
  // Raw stack traces / tracebacks must never reach agent-facing output.
  for (const key of ['stack', 'traceback', 'trace', 'cause']) delete problem[key];
  const hintText = hint ?? problem.fix ?? null;
  if (typeof hintText === 'string' && hintText.trim().length > 0) {
    problem.hint = hintText.trim().split(/\r?\n/)[0].slice(0, 200);
  }
  delete problem.fix;
  if (requestId && typeof requestId === 'string') problem.request_id = requestId;
  const size = () => Buffer.byteLength(JSON.stringify(problem), 'utf8');
  if (size() > maxBytes) { problem.detail = truncateUtf8(String(problem.detail ?? ''), Math.max(8, Math.floor(maxBytes / 2))); }
  if (size() > maxBytes) { problem.title = truncateUtf8(String(problem.title ?? ''), 48); }
  if (size() > maxBytes && problem.hint) { problem.hint = truncateUtf8(problem.hint, 48); }
  if (size() > maxBytes) {
    const keep = new Set(['ok', 'type', 'title', 'status', 'detail', 'error_code', 'retryable', 'exit_code', 'instance', 'request_id', 'hint']);
    for (const key of Object.keys(problem)) {
      if (!keep.has(key)) delete problem[key];
    }
  }
  if (size() > maxBytes) { problem.detail = truncateUtf8(String(problem.detail ?? ''), 16); }
  if (size() > maxBytes) { problem.title = truncateUtf8(String(problem.title ?? ''), 8); }
  if (size() > maxBytes) { problem.detail = ''; problem.title = 'ERR'; problem.hint = ''; }
  return problem;
}
