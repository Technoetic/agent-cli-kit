// RFC 10095 (BCP 249) & RFC 9700 (BCP 240) transport, URL, CLI flag, and identifier guards.

import { CliError, EXIT_CODES, createProblemDetails } from './errors.mjs';

const FORBIDDEN_QUERY_PARAMS = new Set([
  'api_key',
  'apikey',
  'token',
  'access_token',
  'auth',
  'key',
  'secret',
  'bearer',
]);

const FORBIDDEN_CLI_FLAGS = new Set([
  '--api-key',
  '--apikey',
  '--token',
  '--access-token',
  '--bearer',
  '--secret',
  '--password',
]);

const LOCALHOST_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);
const SAFE_METHODS = new Set(['GET', 'HEAD']);

export function validateEndpointUrl(
  rawUrl,
  { allowedHosts = null, allowInsecureLocalhost = false } = {},
) {
  let url;
  try {
    url = new URL(String(rawUrl));
  } catch {
    throw new CliError(createProblemDetails({
      status: 400,
      errorCode: 'INVALID_ENDPOINT_URL',
      title: 'Invalid endpoint URL',
      detail: `Endpoint URL could not be parsed: ${String(rawUrl)}`,
      exitCode: EXIT_CODES.CONFIG,
    }));
  }

  if (url.username || url.password) {
    throw new CliError(createProblemDetails({
      status: 400,
      errorCode: 'URL_USERINFO_FORBIDDEN',
      title: 'Credentials in URL are forbidden',
      detail: 'URLs containing username/password userinfo violate RFC 9700 / RFC 10095.',
      exitCode: EXIT_CODES.CONFIG,
    }));
  }

  const hostLower = url.hostname.toLowerCase();
  if (url.protocol !== 'https:') {
    const isAllowedLocalHttp =
      allowInsecureLocalhost &&
      url.protocol === 'http:' &&
      LOCALHOST_HOSTS.has(hostLower);
    if (!isAllowedLocalHttp) {
      throw new CliError(createProblemDetails({
        status: 400,
        errorCode: 'INSECURE_HTTP_BLOCKED',
        title: 'Plaintext or non-HTTPS scheme blocked',
        detail: `Scheme "${url.protocol}" is blocked by RFC 10095 policy. Use https:// (or pass --allow-insecure-localhost for local development only).`,
        exitCode: EXIT_CODES.CONFIG,
      }));
    }
  }

  for (const [k] of url.searchParams) {
    if (FORBIDDEN_QUERY_PARAMS.has(k.toLowerCase())) {
      throw new CliError(createProblemDetails({
        status: 400,
        errorCode: 'QUERY_TOKEN_FORBIDDEN',
        title: 'Credential query parameter forbidden',
        detail: `Query parameter "${k}" is forbidden by RFC 9700 MUST NOT rules. Pass credentials via Authorization header or Tier-1 proxy.`,
        exitCode: EXIT_CODES.USAGE,
      }));
    }
  }

  if (Array.isArray(allowedHosts) && allowedHosts.length > 0) {
    const normalizedAllowed = new Set(allowedHosts.map((h) => String(h).toLowerCase()));
    if (!normalizedAllowed.has(hostLower)) {
      throw new CliError(createProblemDetails({
        status: 403,
        errorCode: 'ENDPOINT_HOST_NOT_ALLOWED',
        title: 'Endpoint host not in allowlist',
        detail: `Host "${hostLower}" is not in allowedHosts.`,
        exitCode: EXIT_CODES.CONFIG,
      }));
    }
  }

  return url;
}

export function validateResourceId(id, { maxLength = 128, field = 'id' } = {}) {
  if (typeof id !== 'string' || id.length === 0 || id.length > maxLength) {
    throw new CliError(createProblemDetails({
      status: 400,
      errorCode: 'INVALID_ID_CHARS',
      title: `Invalid ${field}`,
      detail: `${field} must be a non-empty string of at most ${maxLength} characters.`,
      exitCode: EXIT_CODES.USAGE,
    }));
  }
  // Reject control chars (<0x20, 0x7F), whitespace, path traversal ('.', '..'), and URL meta chars
  if (/[\u0000-\u0020\u007F/?#%@\\]/.test(id) || id === '.' || id.includes('..')) {
    throw new CliError(createProblemDetails({
      status: 400,
      errorCode: 'INVALID_ID_CHARS',
      title: `Unsafe characters in ${field}`,
      detail: `${field} contains forbidden control, traversal, whitespace, or URL meta characters.`,
      exitCode: EXIT_CODES.USAGE,
    }));
  }
  return id;
}

export function assertNoForbiddenCliFlags(argv) {
  for (const raw of argv) {
    const token = String(raw);
    const flag = token.includes('=') ? token.slice(0, token.indexOf('=')) : token;
    if (FORBIDDEN_CLI_FLAGS.has(flag.toLowerCase())) {
      throw new CliError(createProblemDetails({
        status: 400,
        errorCode: 'FORBIDDEN_API_KEY_FLAG',
        title: 'Passing secrets on CLI command line is forbidden',
        detail: `Flag "${flag}" exposes credentials via OS process tables (/proc, WMI, ps) and shell history. Use a Tier-1 credential-injecting proxy, OS keyring/DPAPI broker, or stdin/fd handoff.`,
        exitCode: EXIT_CODES.USAGE,
      }));
    }
  }
}

export function buildSafeFetchOptions({ method = 'GET', headers = {}, signal = undefined } = {}) {
  const upper = String(method).toUpperCase();
  if (!SAFE_METHODS.has(upper)) {
    throw new CliError(createProblemDetails({
      status: 405,
      errorCode: 'METHOD_NOT_ALLOWED',
      title: 'Mutating HTTP method blocked',
      detail: `Read-only agent client allows only GET and HEAD; rejected "${upper}".`,
      exitCode: EXIT_CODES.NOPERM,
    }));
  }
  return {
    method: upper,
    redirect: 'error', // RFC 10095 / RFC 9700: never follow 3xx redirects with credentials
    headers: {
      Accept: 'application/json',
      ...headers,
    },
    ...(signal ? { signal } : {}),
  };
}
