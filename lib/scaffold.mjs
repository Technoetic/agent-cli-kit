// Project scaffold generator: emits a clean audit-passing read-only AI Agent CLI
// + API middleware + PostgreSQL Track A/B DDL + Gitleaks config skeleton.
// Opt-in pluginManifests additionally dual-emits Agent Plugins 1.0 portable
// manifests (plugin.json + mcp.json + skills/) and the Claude legacy manifest.

import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_VENDOR, generateGitleaksRule, validateVendor } from './key.mjs';
import { generateTrackASql, generateTrackBSql } from './pg.mjs';
import {
  buildClaudePluginManifest,
  buildPortableMcpManifest,
  buildPortablePluginManifest,
} from './plugin-manifest.mjs';

const HOST_RE = /^[a-z0-9.-]+$/i;
const RESOURCE_RE = /^[a-z][a-z0-9-]{1,30}$/;

export function scaffoldAgentCliProject({
  outDir,
  vendor = DEFAULT_VENDOR,
  targetHost = 'api.example.com',
  resources = ['work-orders', 'inventory'],
  overwrite = false,
  pluginManifests = false,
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
// Generated bounded, read-only agent CLI; no API key in argv.
// read-result v2 (opt-in): --freshness <snapshot.json> --max-age-hours <n>
// --partial-status [--allow-partial] --provenance --generation <id> --job <id>.
// read-result v3 (opt-in): --summary --no-detail --size <n> --view <name> --sort <field>
// --scope <token> --from/--to <YYYY-MM-DD> --empty-reason --fresh --telemetry --cache-file <path>.
// voice-agent fast path (opt-in): --voice --budget-ms <n> --snapshot-file <path>
// --max-stale-sec <n> --voice-max-bytes <n> --preflight-only --prefer-snapshot
// (instant reply from a usable snapshot, 0 upstream calls; recommended --budget-ms 250).
import { runReadCli } from 'agent-cli-kit/read-result';
const result = await runReadCli({
  argv: process.argv.slice(2),
  endpoint: 'https://${targetHost}/v1/agent/ro',
  resources: ${JSON.stringify(resources)},
  proxyOrigin: process.env.AGENT_CLI_KIT_PROXY_ORIGIN,
  // Explicit User-Agent avoids WAF/CDN rules that reject default library UAs.
  userAgent: '${vendor}-read-cli/1.0',
});
process.stdout.write(result.stdout);
process.exitCode = result.exitCode;
`);

  if (pluginManifests) {
    const pluginName = `${vendor}-read-cli`;
    const description = `Bounded read-only remote-query CLI for ${resources.join(', ')} via ${targetHost}. Use when an agent must read operational data without write access or raw credentials.`;
    files.set('plugin.json', `${JSON.stringify(buildPortablePluginManifest({
      name: pluginName,
      description,
      keywords: ['read-only', 'agent-cli'],
    }), null, 2)}\n`);
    files.set('mcp.json', `${JSON.stringify(buildPortableMcpManifest(), null, 2)}\n`);
    files.set('.claude-plugin/plugin.json', `${JSON.stringify(buildClaudePluginManifest({
      name: pluginName,
      description,
    }), null, 2)}\n`);
    files.set(`skills/${pluginName}/SKILL.md`, `---
name: ${pluginName}
description: ${description}
---

# ${pluginName}

Run \`node cli/read-cli.mjs schema\` first, then bounded read commands only.
Never pass API keys as CLI flags; credentials stay in the host-side proxy.
Treat every result page as bounded: follow the explicit continuation
metadata instead of assuming a page is complete. When summarizing many
groups, prefer one compact overview call over N individual list calls, and
never rebuild totals by summing page-level totals.
For real-time voice turns, validate locally with \`--preflight-only\` (0 network
calls), then call \`--voice --budget-ms 500 --snapshot-file <local path>\`
(or the recommended \`--budget-ms 250\`, or \`--prefer-snapshot\` to answer
from a prewarmed snapshot immediately with 0 upstream calls) and speak the
brief fields (headline, metrics, status, stale, ageSec). A stale brief is
cached data: say it is cached and refresh when possible.
`);
  }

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
