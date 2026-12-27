import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { executeCli } from '../bin/agent-cli-kit.mjs';
import {
  TOOL_PIN_SCHEMA,
  classifyToolCapabilities,
  parseToolsSnapshot,
  signToolSnapshot,
  toolFingerprint,
  validateToolPin,
  verifyToolSnapshot,
} from '../lib/mcp-pin.mjs';
import { fingerprintManifest, verifyManifestPin } from '../lib/plugin-manifest.mjs';
import {
  contentDigest,
  createSignatureReplayCache,
  signRequest,
  verifyRequest,
} from '../lib/http-message-signature.mjs';
import {
  createIdempotencyProblem,
  requestFingerprint,
  validateIdempotencyKeyValue,
} from '../lib/idempotency.mjs';
import { buildSafeFetchOptions } from '../lib/transport.mjs';
import { SEARCH_PATH_AUDIT_SQL, generateAuditProvenanceMigrationSql, generateTrackBSql } from '../lib/pg.mjs';
import { EXIT_CODES } from '../lib/errors.mjs';

const TOOLS = [
  { name: 'read_orders', description: 'Read orders list', inputSchema: { type: 'object', properties: { id: { type: 'string' } } }, annotations: { readOnlyHint: true } },
  { name: 'write_file', description: 'Write a file to the filesystem', inputSchema: { type: 'object', properties: { path: { type: 'string' }, content: { type: 'string' } } } },
  { name: 'http_fetch', description: 'Fetch a URL over HTTP', annotations: { openWorldHint: true } },
];

test('mcp-pin: JCS fingerprints are key-order independent and detect annotation/schema drift', () => {
  const a = { name: 'read_orders', description: 'Read orders', inputSchema: { type: 'object', properties: { a: { type: 'string' }, b: { type: 'number' } } }, annotations: { readOnlyHint: true } };
  const b = { annotations: { readOnlyHint: true }, inputSchema: { properties: { b: { type: 'number' }, a: { type: 'string' } }, type: 'object' }, description: 'Read orders', name: 'read_orders' };
  assert.equal(toolFingerprint(a).sha256, toolFingerprint(b).sha256);
  assert.notEqual(toolFingerprint(a).sha256, toolFingerprint({ ...a, annotations: { readOnlyHint: false } }).sha256);
  assert.notEqual(toolFingerprint(a).sha256, toolFingerprint({ ...a, description: 'Read orders (changed)' }).sha256);
  assert.throws(() => toolFingerprint({ description: 'no name' }), TypeError);
  assert.equal(parseToolsSnapshot({ result: { tools: TOOLS } }).length, 3);
  assert.throws(() => parseToolsSnapshot({ nope: [] }), TypeError);
  assert.throws(() => parseToolsSnapshot([{ name: 'x' }, { name: 'x' }]), /duplicate/);
});

test('mcp-pin sign/verify reports unchanged, added, changed and removed tools; pin schema validated', () => {
  const pin = signToolSnapshot(TOOLS, { server: 'demo', now: Date.parse('2026-12-27T15:00:00Z') });
  assert.equal(pin.schema, TOOL_PIN_SCHEMA);
  assert.equal(pin.server, 'demo');
  assert.equal(pin.tools.read_orders.pinned_at, '2026-12-27T15:00:00.000Z');
  validateToolPin(pin);

  const same = verifyToolSnapshot(pin, TOOLS);
  assert.equal(same.ok, true);
  assert.deepEqual(same.unchanged, ['http_fetch', 'read_orders', 'write_file']);
  assert.deepEqual([same.added, same.changed, same.removed], [[], [], []]);

  const drifted = verifyToolSnapshot(pin, [
    { ...TOOLS[0], annotations: { readOnlyHint: false } },
    TOOLS[1],
    { name: 'new_tool', description: 'brand new' },
  ]);
  assert.equal(drifted.ok, false);
  assert.deepEqual(drifted.changed.map((c) => [c.name, c.code]), [['read_orders', 'TOOL_CHANGED']]);
  assert.deepEqual(drifted.added.map((a) => [a.name, a.code]), [['new_tool', 'TOOL_UNPINNED']]);
  assert.deepEqual(drifted.removed.map((r) => [r.name, r.code]), [['http_fetch', 'TOOL_REMOVED']]);
  assert.deepEqual(drifted.unchanged, ['write_file']);

  assert.throws(() => validateToolPin({ ...pin, schema: 'wrong' }), TypeError);
  assert.throws(() => validateToolPin({ ...pin, tools: { x: { sha256: 'abc' } } }), TypeError);
  assert.throws(() => verifyToolSnapshot({ ...pin, server: '' }, TOOLS), TypeError);
});

test('mcp-pin capability classification uses a closed enum and allowlist', () => {
  const result = classifyToolCapabilities(TOOLS);
  const byName = Object.fromEntries(result.tools.map((t) => [t.name, t.capabilities]));
  assert.ok(byName.read_orders.includes('fs_read'));
  assert.equal(byName.read_orders.includes('fs_write'), false, 'readOnlyHint removes fs_write');
  assert.ok(byName.write_file.includes('fs_write'));
  assert.ok(byName.http_fetch.includes('network'));
  assert.equal(result.ok, false);

  const allowed = classifyToolCapabilities(TOOLS, { allow: ['fs_read', 'network'] });
  assert.equal(allowed.ok, false);
  assert.deepEqual(allowed.over_privileged.map((t) => t.name).sort(), ['write_file']);
  const narrow = classifyToolCapabilities([{ name: 'list_items', description: 'List and read items' }], { allow: ['fs_read'] });
  assert.equal(narrow.ok, true);
  const unknown = classifyToolCapabilities([{ name: 'zorp', description: 'does zorp' }]);
  assert.deepEqual(unknown.tools[0].capabilities, ['unknown']);
  assert.throws(() => classifyToolCapabilities(TOOLS, { allow: ['not_a_cap'] }), RangeError);
});

test('mcp-pin CLI sign/verify/capabilities work offline on files and stdin', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agk-mcp-pin-'));
  try {
    const toolsFile = path.join(dir, 'tools.json');
    const pinFile = path.join(dir, 'pin.json');
    fs.writeFileSync(toolsFile, JSON.stringify({ tools: TOOLS }), 'utf8');
    const run = async (args, stdinText = '') => {
      let out = '';
      const status = await executeCli(args, { writeStdout: (c) => { out += c; }, readStdin: () => stdinText });
      return { status, out, json: JSON.parse(out) };
    };
    const signed = await run(['mcp-pin', 'sign', '--tools', toolsFile, '--server', 'demo']);
    assert.equal(signed.status, EXIT_CODES.OK);
    assert.equal(signed.json.schema, TOOL_PIN_SCHEMA);
    fs.writeFileSync(pinFile, JSON.stringify(signed.json), 'utf8');

    const verified = await run(['mcp-pin', 'verify', '--pin', pinFile, '--tools', toolsFile]);
    assert.equal(verified.status, EXIT_CODES.OK);
    assert.equal(verified.json.ok, true);

    const fromStdin = await run(['mcp-pin', 'verify', '--pin', pinFile, '--params-stdin'], JSON.stringify({ tools: [TOOLS[0]] }));
    assert.equal(fromStdin.status, EXIT_CODES.DATAERR);
    assert.equal(fromStdin.json.ok, false);
    assert.equal(fromStdin.json.removed.length, 2);

    const caps = await run(['mcp-pin', 'capabilities', '--tools', toolsFile, '--allow-capability', 'fs_read']);
    assert.equal(caps.status, EXIT_CODES.DATAERR);
    assert.ok(caps.json.over_privileged.length >= 1);

    const badJson = await run(['mcp-pin', 'sign', '--params-stdin'], '{not json');
    assert.equal(badJson.status, EXIT_CODES.DATAERR);
    assert.equal(badJson.json.error_code, 'TOOLS_JSON_INVALID');
    const missingTools = await run(['mcp-pin', 'sign']);
    assert.equal(missingTools.status, EXIT_CODES.USAGE);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('manifest digest pin helpers detect content swaps independent of key order', () => {
  const manifest = { $schema: 'https://agent-plugins.org/schemas/1.0.0/mcp.schema.json', mcpServers: { a: { type: 'stdio', command: './bin/server' } } };
  const reordered = { mcpServers: { a: { command: './bin/server', type: 'stdio' } }, $schema: manifest.$schema };
  const digest = fingerprintManifest(manifest);
  assert.equal(digest, fingerprintManifest(reordered));
  assert.equal(verifyManifestPin(digest, reordered).ok, true);
  assert.equal(verifyManifestPin({ sha256: digest }, reordered).ok, true);
  const swapped = verifyManifestPin(digest, { ...manifest, mcpServers: { a: { type: 'stdio', command: './bin/other' } } });
  assert.equal(swapped.ok, false);
  assert.equal(swapped.expected, digest);
  assert.throws(() => verifyManifestPin('short', manifest), TypeError);
  assert.throws(() => fingerprintManifest([]), TypeError);
});

test('RFC 9421 Ed25519 signatures + RFC 9530 Content-Digest verify, reject tamper/expiry/replay, bounded cache', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const body = JSON.stringify({ query: 'orders' });
  const request = { method: 'POST', targetUri: 'https://api.example.com/v1/orders', headers: { 'content-type': 'application/json' }, body };
  assert.equal(contentDigest(body), `sha-256=:${crypto.createHash('sha256').update(body).digest('base64')}:`);

  const signed = signRequest(request, { privateKey, keyId: 'key-1', created: 1800000000, nonce: 'nonce-1', expires: 1800000300 });
  assert.ok(signed.headers['Signature-Input'].startsWith('agent-cli-kit=("@method" "@target-uri" "content-digest")'));
  assert.equal(signed.headers['Content-Digest'], contentDigest(body));

  const verifyHeaders = { ...request.headers, ...signed.headers };
  const ok = verifyRequest({ ...request, headers: verifyHeaders }, { publicKey, keyId: 'key-1', now: 1800000010 });
  assert.equal(ok.ok, true, JSON.stringify(ok));
  assert.equal(ok.key_id, 'key-1');

  const tampered = verifyRequest({ ...request, body: JSON.stringify({ query: 'admins' }), headers: verifyHeaders }, { publicKey, keyId: 'key-1', now: 1800000010 });
  assert.equal(tampered.code, 'CONTENT_DIGEST_MISMATCH');
  const wrongMethod = verifyRequest({ ...request, method: 'PUT', headers: verifyHeaders }, { publicKey, keyId: 'key-1', now: 1800000010 });
  assert.equal(wrongMethod.code, 'SIGNATURE_INVALID');
  const wrongKey = verifyRequest({ ...request, headers: verifyHeaders }, { publicKey, keyId: 'key-2', now: 1800000010 });
  assert.equal(wrongKey.code, 'SIGNATURE_KEY_ID_MISMATCH');
  const expired = verifyRequest({ ...request, headers: verifyHeaders }, { publicKey, keyId: 'key-1', now: 1800000400 });
  assert.equal(expired.code, 'SIGNATURE_EXPIRED');
  const future = verifyRequest({ ...request, headers: verifyHeaders }, { publicKey, keyId: 'key-1', now: 1799999000 });
  assert.equal(future.code, 'SIGNATURE_FUTURE');

  const cache = createSignatureReplayCache({ ttlMs: 60_000, maxEntries: 2, nowFn: () => 1_800_000_000_000 });
  assert.equal(verifyRequest({ ...request, headers: verifyHeaders }, { publicKey, keyId: 'key-1', now: 1800000010, replayCache: cache }).ok, true);
  const replay = verifyRequest({ ...request, headers: verifyHeaders }, { publicKey, keyId: 'key-1', now: 1800000011, replayCache: cache });
  assert.equal(replay.code, 'SIGNATURE_REPLAY');
  const bound = createSignatureReplayCache({ ttlMs: 60_000, maxEntries: 2, nowFn: () => 1_800_000_000_000 });
  assert.equal(bound.checkAndRecord('a', 1_800_000_000_000), true);
  assert.equal(bound.checkAndRecord('b', 1_800_000_000_000), true);
  assert.equal(bound.checkAndRecord('c', 1_800_000_000_000), true);
  assert.equal(bound.size(1_800_000_000_000), 2, 'bounded maxEntries');
  assert.equal(bound.checkAndRecord('a', 1_800_000_000_000), true, 'oldest entry evicted, not unbounded growth');
  assert.equal(bound.checkAndRecord('b', 1_800_000_000_000), true, 'next-oldest evicted');
  assert.equal(bound.checkAndRecord('a', 1_800_000_000_000), false, 'still-resident entry is a replay');
  assert.throws(() => createSignatureReplayCache({ ttlMs: 300_001 }), RangeError);

  // Bodyless GET signing (no content-digest component).
  const getSigned = signRequest({ method: 'GET', targetUri: 'https://api.example.com/v1/orders', headers: {} }, { privateKey, keyId: 'key-1', created: 1800000000 });
  assert.equal(getSigned.headers['Content-Digest'], undefined);
  assert.equal(verifyRequest({ method: 'GET', targetUri: 'https://api.example.com/v1/orders', headers: getSigned.headers }, { publicKey, keyId: 'key-1', now: 1800000005 }).ok, true);
});

test('Idempotency-Key helpers validate Structured Field strings, fingerprints and 400/422/409 problems', () => {
  assert.deepEqual(validateIdempotencyKeyValue('"9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"'), { ok: true, value: '9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d' });
  assert.deepEqual(validateIdempotencyKeyValue('"a\\"b\\\\c"'), { ok: true, value: 'a"b\\c' });
  assert.equal(validateIdempotencyKeyValue('unquoted').ok, false);
  assert.equal(validateIdempotencyKeyValue('"bad\u0001char"').ok, false);
  assert.equal(validateIdempotencyKeyValue(`"${'x'.repeat(256)}"`).code, 'IDEMPOTENCY_KEY_LENGTH');
  assert.equal(validateIdempotencyKeyValue('"unterminated').ok, false);

  const fp1 = requestFingerprint({ method: 'post', targetUri: 'https://api.example.com/v1/orders?x=1', body: { b: 2, a: 1 } });
  const fp2 = requestFingerprint({ method: 'POST', targetUri: 'https://api.example.com/v1/orders?x=1', body: { a: 1, b: 2 } });
  assert.equal(fp1, fp2);
  assert.notEqual(fp1, requestFingerprint({ method: 'POST', targetUri: 'https://api.example.com/v1/orders?x=1', body: { a: 1, b: 3 } }));
  assert.match(fp1, /^sha256:[a-f0-9]{64}$/);

  const missing = createIdempotencyProblem('missing');
  assert.equal(missing.status, 400);
  assert.equal(missing.exit_code, EXIT_CODES.DATAERR);
  const reused = createIdempotencyProblem('key_reused');
  assert.equal(reused.status, 422);
  const concurrent = createIdempotencyProblem('concurrent');
  assert.equal(concurrent.status, 409);
  assert.equal(concurrent.retryable, true);
  assert.throws(() => createIdempotencyProblem('other'), RangeError);
  // No write surface opened: POST/PATCH remain blocked.
  assert.throws(() => buildSafeFetchOptions({ method: 'POST' }));
  assert.throws(() => buildSafeFetchOptions({ method: 'PATCH' }));
});

test('pg v0.4.0 additions: SEARCH_PATH_AUDIT_SQL and opt-in provenance migration', () => {
  assert.match(SEARCH_PATH_AUDIT_SQL, /p\.prosecdef/);
  assert.match(SEARCH_PATH_AUDIT_SQL, /pg_temp/);
  const migration = generateAuditProvenanceMigrationSql({ roles: ['agent_ro'] });
  assert.match(migration, /ADD COLUMN IF NOT EXISTS snapshot_id TEXT/);
  assert.match(migration, /ADD COLUMN IF NOT EXISTS provenance JSONB/);
  assert.match(migration, /REVOKE UPDATE, DELETE ON agent_audit\.access_log FROM PUBLIC, agent_ro/);
  assert.throws(() => generateAuditProvenanceMigrationSql({ schema: 'Bad-Schema' }), RangeError);
  assert.throws(() => generateAuditProvenanceMigrationSql({ roles: ['Agent'] }), RangeError);
  assert.match(generateTrackBSql(), /SEARCH_PATH_AUDIT_SQL/);
});

test('CLI pg-sql exposes search_path_audit_sql and proxy schema advertises opt-in flags', async () => {
  const runOut = async (args, env = process.env) => {
    let out = '';
    const status = await executeCli(args, { writeStdout: (c) => { out += c; }, env });
    return { status, json: JSON.parse(out) };
  };
  const pgB = await runOut(['pg-sql', '--track', 'b']);
  assert.equal(pgB.status, EXIT_CODES.OK);
  assert.match(pgB.json.search_path_audit_sql, /pg_temp/);

  const schema = await runOut(['schema', 'proxy']);
  assert.ok(schema.json.schema.flags.includes('--audit-log'));
  assert.ok(schema.json.schema.flags.includes('--ssrf-guard'));

  // Proxy client sentinel + audit log via CLI validation paths.
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agk-proxy-cli-'));
  try {
    const tokenEnv = { ...process.env, AGENT_CLI_KIT_PROXY_TOKEN: 'dummy-token' };
    const badTarget = await runOut(['proxy', '--target', 'https://api.example.com', '--allow-prefix', '/v1/ro/', '--listen', '0.0.0.0:0'], tokenEnv);
    assert.equal(badTarget.status, EXIT_CODES.USAGE);
    // Missing --audit-log path directory fails with CONFIG before listening.
    const badLog = await runOut(['proxy', '--target', 'https://api.example.com', '--allow-prefix', '/v1/ro/', '--listen', '127.0.0.1:0', '--audit-log', path.join(tmp, 'missing-dir', 'a.jsonl')], tokenEnv);
    assert.equal(badLog.status, EXIT_CODES.CONFIG);
    assert.equal(badLog.json.error_code, 'AUDIT_LOG_UNAVAILABLE');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
