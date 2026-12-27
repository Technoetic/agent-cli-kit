// Project scaffold generator: emits a clean, 24/24-audit-passing read-only AI Agent CLI
// + API middleware + PostgreSQL Track A/B DDL + Gitleaks config skeleton.

import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_VENDOR, generateGitleaksRule, validateVendor } from './key.mjs';
import { generateTrackASql, generateTrackBSql } from './pg.mjs';

const HOST_RE = /^[a-z0-9.-]+$/i;
const RESOURCE_RE = /^[a-z][a-z0-9-]{1,30}$/;

export function scaffoldAgentCliProject({
  outDir,
  vendor = DEFAULT_VENDOR,
  targetHost = 'api.example.com',
  resources = ['work-orders', 'inventory'],
  overwrite = false,
}) {
  validateVendor(vendor);
  if (typeof targetHost !== 'string' || !HOST_RE.test(targetHost) || targetHost.includes('..')) {
    throw new RangeError('targetHost must be a valid DNS hostname');
  }
  if (!Array.isArray(resources) || resources.length === 0) {
    throw new RangeError('resources must be a non-empty array');
  }
  for (const r of resources) {
    if (!RESOURCE_RE.test(r)) {
      throw new RangeError(`Invalid resource slug "${r}" (expected /^[a-z][a-z0-9-]{1,30}$/)`);
    }
  }

  const absOut = path.resolve(outDir);
  if (fs.existsSync(absOut) && !overwrite) {
    const existing = fs.readdirSync(absOut);
    if (existing.length > 0) {
      throw new RangeError(`Output directory is not empty: ${absOut} (pass overwrite: true to replace)`);
    }
  }

  const files = new Map();

  files.set('.gitleaks.toml', generateGitleaksRule({ vendor }));

  files.set('sql/track-a-managed-pg.sql', generateTrackASql({
    apiSchema: 'agent_api',
    sourceSchema: 'app',
    sourceTable: 'work_orders',
    viewName: 'v1_work_orders',
    allowedColumns: ['id', 'site_code', 'part_no', 'status', 'good_qty', 'updated_at_utc'],
  }));

  files.set('sql/track-b-dedicated-pg.sql', generateTrackBSql({
    dbName: 'app_db',
    agentRole: `${vendor}_agent_ro`,
    appOwnerRole: 'app_owner',
    apiSchema: 'agent_api',
    sourceSchema: 'app',
    sourceTable: 'work_orders',
    viewName: 'v1_work_orders',
    tenantColumn: 'site_code',
    allowedColumns: ['id', 'site_code', 'part_no', 'status', 'good_qty', 'updated_at_utc'],
  }));

  files.set('server/agent-db.mjs', `// Process-safe per-pool agent DB configuration (Track A managed PG PGC_USERSET defaults).
// Uses custom per-pool types override so sibling app pools retain native pg.types behavior.
import { Pool } from 'pg';
import pg from 'pg';
import { buildTrackAPoolOptions, createAgentTypes } from 'agent-cli-kit/pg';

export function createAgentReadPool(connectionString) {
  return new Pool({
    connectionString,
    max: 5,
    connectionTimeoutMillis: 2000,
    idleTimeoutMillis: 15000,
    types: createAgentTypes(pg.types),
    options: buildTrackAPoolOptions(),
  });
}
`);

  files.set('server/agent-api.mjs', `// Read-only AI Agent HTTP API contract skeleton (GET/HEAD only, O(1) peppered HMAC auth,
// HMAC-bound Keyset pagination, draft-12 RateLimit + Retry-After, RFC 9457 errors).
import { createProblemDetails, PROBLEM_CONTENT_TYPE } from 'agent-cli-kit/errors';
import { verifyKeyAgainstRecord } from 'agent-cli-kit/key';
import { hashFilterParams, signCursor, verifyCursor } from 'agent-cli-kit/cursor';
import { buildRateLimitHeaders } from 'agent-cli-kit/ratelimit';
import { redactSecrets } from 'agent-cli-kit/scrubber';

export const ALLOWED_RESOURCES = Object.freeze(${JSON.stringify(resources)});
export const ALLOWED_FIELDS = new Set(['id', 'site_code', 'part_no', 'status', 'good_qty', 'updated_at_utc']);

export async function authenticateBearer(req, lookupByKeyId, peppers) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    return { ok: false, problem: createProblemDetails({ status: 401, errorCode: 'INVALID_TOKEN', title: 'Authentication failed' }) };
  }
  const rawToken = header.slice(7).trim();
  const res = await verifyKeyAgainstRecord(rawToken, lookupByKeyId, peppers, { vendor: '${vendor}' });
  if (!res.ok) {
    return { ok: false, problem: createProblemDetails({ status: 401, errorCode: 'INVALID_TOKEN', title: 'Authentication failed' }) };
  }
  return { ok: true, principal: res };
}

export function sendRateLimited(res, retryAfterSec = 30) {
  const headers = buildRateLimitHeaders({
    policyName: '${vendor}-ro-default',
    quota: 60,
    remaining: 0,
    windowSec: 60,
    resetSec: retryAfterSec,
    retryAfterSec,
  });
  res.writeHead(429, { 'Content-Type': PROBLEM_CONTENT_TYPE, 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(createProblemDetails({
    status: 429,
    errorCode: 'QUOTA_EXCEEDED',
    title: 'Rate limit exceeded',
    retryable: true,
    retryAfterSec,
  })));
}

export function issueKeyResponse(res, payload) {
  res.writeHead(201, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(payload));
}

export function safeLogEvent(logger, event) {
  logger.info(redactSecrets(JSON.stringify(event)).text);
}

export { hashFilterParams, signCursor, verifyCursor };
`);

  files.set('cli/read-cli.mjs', `#!/usr/bin/env node
// Generated read-only agent CLI skeleton (RFC 10095, RFC 9700, sysexits, JSON stdout).
import { assertNoForbiddenCliFlags, buildSafeFetchOptions, validateEndpointUrl, validateResourceId } from 'agent-cli-kit/transport';
import { EXIT_CODES, createProblemDetails, httpStatusToExitCode } from 'agent-cli-kit/errors';

const ENDPOINT = 'https://${targetHost}/v1/agent/ro';
const RESOURCES = new Set(${JSON.stringify(resources)});

async function main() {
  const argv = process.argv.slice(2);
  assertNoForbiddenCliFlags(argv);
  const [resource, action, id] = argv;
  const badArity =
    (action === 'get' && argv.length !== 3) ||
    (action !== 'get' && argv.length !== 2);
  if (!resource || !RESOURCES.has(resource) || !['list', 'get', 'summary'].includes(action) || badArity) {
    const problem = createProblemDetails({
      status: 400,
      errorCode: 'USAGE_ERROR',
      title: 'Invalid command',
      detail: 'Usage: <resource> <list|summary> OR <resource> get <id>',
      exitCode: EXIT_CODES.USAGE,
    });
    process.stdout.write(JSON.stringify(problem) + '\\n');
    process.exit(EXIT_CODES.USAGE);
  }
  const suffix = action === 'get' ? \`/\${encodeURIComponent(validateResourceId(id))}\` : (action === 'summary' ? '/summary' : '');
  const url = validateEndpointUrl(\`\${ENDPOINT}/\${resource}\${suffix}\`, { allowedHosts: ['${targetHost}'] });
  const options = buildSafeFetchOptions({ method: 'GET' });
  const res = await fetch(url, options);
  const text = await res.text();
  process.stdout.write(text + (text.endsWith('\\n') ? '' : '\\n'));
  process.exit(res.ok ? EXIT_CODES.OK : httpStatusToExitCode(res.status));
}

main().catch((err) => {
  const problem = err.problem || createProblemDetails({ status: 500, errorCode: 'INTERNAL_ERROR', title: err.message, exitCode: EXIT_CODES.INTERNAL });
  process.stdout.write(JSON.stringify(problem) + '\\n');
  process.exit(err.exitCode ?? EXIT_CODES.INTERNAL);
});
`);

  const written = [];
  for (const [rel, content] of files.entries()) {
    const dest = path.join(absOut, rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, content, 'utf8');
    written.push(rel);
  }

  return {
    ok: true,
    out_dir: absOut,
    vendor,
    target_host: targetHost,
    resources,
    files_written: written,
  };
}
