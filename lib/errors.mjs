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
  if (status === 400 || status === 404 || status === 413 || status === 422) return EXIT_CODES.DATAERR;
  if (status === 408 || status === 429 || status === 502 || status === 503 || status === 504) {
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
