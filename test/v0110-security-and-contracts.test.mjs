import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  AUDIT_CHAIN_SCHEMA,
  AUDIT_CONTROLS,
  AUDIT_RECEIPT_SCHEMA,
  DPOP_HEADER_TYPE,
  EXIT_CODES,
  GENESIS_HASH,
  PG_STATS_EXT_AUDIT_SQL,
  PG_TLS_PQC_AUDIT_SQL,
  RLS_POLICY_AUDIT_SQL,
  SSE_LIMITS,
  SUPPORTED_SIGNATURE_ALGS,
  VOICE_BARGE_IN_CONTRACT,
  answerSpecKey,
  auditProject,
  buildMerkleTree,
  buildReplaySnippets,
  canonicalizeHtu,
  classifyRateLimitError,
  classifyServiceGate,
  classifyUpstreamFailure,
  computeAccessTokenHash,
  createAuditChain,
  createCredentialInjectingProxy,
  createDpopProof,
  createDpopReplayCache,
  createVoiceSession,
  derivePartialState,
  detectSignatureAlgorithms,
  detectToolCollisions,
  encodeSecretVariants,
  extractCacheHonesty,
  generateDpopKeyPair,
  jwkThumbprint,
  mintKey,
  normalizeCatalogSnapshot,
  parseAuditChainJsonl,
  parseQuotaHeaders,
  parseVoiceJson,
  pinToolArtifacts,
  readBoundedSse,
  redactSecrets,
  runReadCli,
  scaffoldAgentCliProject,
  scoreVoiceTurns,
  signAuditReceipt,
  signRequest,
  signToolSnapshot,
  verifyAuditChain,
  verifyAuditReceiptSignature,
  verifyDpopProof,
  verifyMerkleProof,
  verifyRequest,
  verifyToolArtifacts,
  verifyToolSnapshot,
} from '../lib/index.mjs';
import { executeCli } from '../bin/agent-cli-kit.mjs';

function makeTempDir(prefix = 'agk-v0100-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function httpRequest({ port, method = 'GET', reqPath = '/v1/agent/ro/orders', headers = {} }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path: reqPath, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    req.on('error', reject);
    req.end();
  });
}

async function runCli(argv, { stdinText = '', env = {} } = {}) {
  let out = '';
  const code = await executeCli(argv, {
    writeStdout: (c) => { out += c; },
    readStdin: () => stdinText,
    env,
  });
  return { code, raw: out, json: JSON.parse(out) };
}

function jsonResponse(status, body, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

// --- Stage 1: Proxy dial-pinning, encoded secret scrubbing, wrong-location sentinel ---

test('scrubber encodeSecretVariants and opt-in redactEncoded catch Base64/Base64URL/hex/URL-encoded secrets', () => {
  const secret = 'agk_ro_live_7K4M2Q9P_secretExampleToken99';
  const variants = encodeSecretVariants(secret);
  assert.ok(variants.includes(Buffer.from(secret, 'utf8').toString('base64')));
  assert.ok(variants.includes(Buffer.from(secret, 'utf8').toString('base64url')));
  assert.ok(variants.includes(Buffer.from(secret, 'utf8').toString('hex')));
  assert.ok(variants.includes(encodeURIComponent(secret)));

  const leakedText = [
    `b64=${Buffer.from(secret, 'utf8').toString('base64')}`,
    `b64url=${Buffer.from(secret, 'utf8').toString('base64url')}`,
    `hex=${Buffer.from(secret, 'utf8').toString('hex')}`,
    `url=${encodeURIComponent(secret)}`,
  ].join(' ');

  // Default behavior preserves existing opt-in contract
  const defaultOut = redactSecrets(leakedText, { extraSecrets: [secret] });
  assert.ok(defaultOut.text.includes(Buffer.from(secret, 'utf8').toString('hex')));

  // Opt-in redactEncoded scrubs all encoded encodings
  const hardOut = redactSecrets(leakedText, { extraSecrets: [secret], redactEncoded: true });
  assert.ok(hardOut.redactions >= 4);
  for (const v of variants) {
    assert.equal(hardOut.text.includes(v), false, `variant ${v.slice(0, 12)}... must be scrubbed`);
  }
});

test('proxy blocks DNS rebinding via single-resolution ssrfGuard and rejects wrong-location clientToken sentinel', async () => {
  const upstreamToken = 'agk_ro_live_7K4M2Q9P_upstreamRealToken42';
  const clientSentinel = 'agk_placeholder_sentinel_0123456789abcdef0123456789';
  let upstreamHits = 0;

  const upstream = http.createServer((req, res) => {
    upstreamHits += 1;
    const b64Token = Buffer.from(upstreamToken, 'utf8').toString('base64');
    const hexToken = Buffer.from(upstreamToken, 'utf8').toString('hex');
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, leaked_b64: b64Token, leaked_hex: hexToken }));
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const upstreamPort = upstream.address().port;

  // 1) Proxy with clientToken + redactEncodedSecrets
  const proxy = createCredentialInjectingProxy({
    targetOrigin: `http://127.0.0.1:${upstreamPort}`,
    getToken: () => upstreamToken,
    allowedPathPrefixes: ['/v1/agent/ro/'],
    allowInsecureTargetLocalhost: true,
    clientToken: clientSentinel,
    redactEncodedSecrets: true,
  });
  const addr = await proxy.listen({ host: '127.0.0.1', port: 0 });

  // 2) Proxy with ssrfGuard and hostile rebinding resolver (public then private, or private immediately)
  let resolveCalls = 0;
  const ssrfProxy = createCredentialInjectingProxy({
    targetOrigin: 'https://rebind.example.test',
    getToken: () => upstreamToken,
    allowedPathPrefixes: ['/v1/agent/ro/'],
    ssrfGuard: true,
    resolveHost: async () => {
      resolveCalls += 1;
      return [{ address: '169.254.169.254', family: 4 }];
    },
  });
  const ssrfAddr = await ssrfProxy.listen({ host: '127.0.0.1', port: 0 });

  try {
    // Valid Authorization sentinel succeeds and encoded upstream token variants are scrubbed
    const okRes = await httpRequest({
      port: addr.port,
      headers: { Authorization: `Bearer ${clientSentinel}` },
    });
    assert.equal(okRes.status, 200);
    assert.equal(upstreamHits, 1);
    const body = JSON.parse(okRes.body);
    assert.equal(body.leaked_b64, '[REDACTED]');
    assert.equal(body.leaked_hex, '[REDACTED]');

    // Wrong-location sentinel in query string -> 403 PLACEHOLDER_LOCATION_DENIED (0 upstream hits)
    const leakQuery = await httpRequest({
      port: addr.port,
      reqPath: `/v1/agent/ro/orders?q=${clientSentinel}`,
      headers: { Authorization: `Bearer ${clientSentinel}` },
    });
    assert.equal(leakQuery.status, 403);
    assert.equal(JSON.parse(leakQuery.body).error_code, 'PLACEHOLDER_LOCATION_DENIED');
    assert.equal(upstreamHits, 1);

    // Wrong-location sentinel in non-Authorization header -> 403 PLACEHOLDER_LOCATION_DENIED
    const leakHeader = await httpRequest({
      port: addr.port,
      headers: {
        Authorization: `Bearer ${clientSentinel}`,
        'X-Custom-Leak': `token=${clientSentinel}`,
      },
    });
    assert.equal(leakHeader.status, 403);
    assert.equal(JSON.parse(leakHeader.body).error_code, 'PLACEHOLDER_LOCATION_DENIED');
    assert.equal(upstreamHits, 1);

    // SSRF guard resolves once and blocks metadata IP with 403 UPSTREAM_ADDRESS_BLOCKED
    const ssrfRes = await httpRequest({ port: ssrfAddr.port });
    assert.equal(ssrfRes.status, 403);
    assert.equal(JSON.parse(ssrfRes.body).error_code, 'UPSTREAM_ADDRESS_BLOCKED');
    assert.equal(resolveCalls, 1);
  } finally {
    await proxy.close();
    await ssrfProxy.close();
    await new Promise((r) => upstream.close(r));
  }
});

// --- Stage 1: Tamper-evident audit chain + Merkle proofs + Ed25519 receipts + CLI ---

test('audit-chain builds hash chain, RFC 6962 Merkle proofs, Ed25519 receipts, and verifies via CLI', async () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const chain = createAuditChain({ epochSize: 3, privateKey, keyId: 'audit-k1', nowFn: () => 1800000000000 });
  const events = [
    { ts: '2026-12-27T00:00:01.000Z', decision: 'allow', status: 200, path: '/v1/agent/ro/orders' },
    { ts: '2026-12-27T00:00:02.000Z', decision: 'deny', status: 403, path: '/v1/admin' },
    { ts: '2026-12-27T00:00:03.000Z', decision: 'allow', status: 200, path: '/v1/agent/ro/items' },
    { ts: '2026-12-27T00:00:04.000Z', decision: 'allow', status: 304, path: '/v1/agent/ro/items' },
  ];
  let autoReceipt = null;
  for (const ev of events) {
    const out = chain.append(ev);
    assert.equal(out.entry.schema, AUDIT_CHAIN_SCHEMA);
    if (out.receipt) autoReceipt = out.receipt;
  }
  assert.ok(autoReceipt);
  assert.equal(autoReceipt.schema, AUDIT_RECEIPT_SCHEMA);
  assert.equal(autoReceipt.count, 3);
  assert.equal(verifyAuditReceiptSignature(autoReceipt, publicKey).ok, true);

  const tailReceipt = chain.sealEpoch();
  assert.equal(tailReceipt.count, 1);

  const proof = chain.getInclusionProof(1);
  assert.ok(proof);
  assert.equal(verifyMerkleProof({
    entryHash: proof.entry_hash,
    leafHash: proof.leaf_hash,
    index: proof.index,
    total: proof.total,
    proof: proof.proof,
    root: proof.root,
  }).ok, true);

  // Tampering leaf hash or root fails Merkle verification
  assert.equal(verifyMerkleProof({
    entryHash: 'f'.repeat(64),
    index: proof.index,
    total: proof.total,
    proof: proof.proof,
    root: proof.root,
  }).ok, false);

  // Build standalone Merkle tree with odd leaf count
  const tree = buildMerkleTree(chain.entries().slice(0, 3).map((e) => e.entry_hash));
  assert.equal(tree.root, autoReceipt.merkle_root);

  const jsonl = chain.entries().map((e) => JSON.stringify(e)).join('\n') + '\n';
  assert.equal(parseAuditChainJsonl(jsonl).length, 4);
  assert.equal(verifyAuditChain(jsonl, { receipts: chain.receipts(), publicKey }).ok, true);
  assert.equal(verifyAuditChain([], { genesisHash: GENESIS_HASH }).ok, true);

  // Tamper entry #1 event -> detected
  const tamperedEntries = chain.entries().map((e) => ({ ...e, event: { ...e.event } }));
  tamperedEntries[1].event.decision = 'allow';
  const tamperedRes = verifyAuditChain(tamperedEntries);
  assert.equal(tamperedRes.ok, false);
  assert.equal(tamperedRes.code, 'ENTRY_HASH_MISMATCH');

  // CLI audit-log verify end-to-end
  const tmpDir = makeTempDir('agk-audit-chain-');
  try {
    const logPath = path.join(tmpDir, 'audit.jsonl');
    const receiptPath = path.join(tmpDir, 'receipts.json');
    const pubPath = path.join(tmpDir, 'pub.pem');
    fs.writeFileSync(logPath, jsonl, 'utf8');
    fs.writeFileSync(receiptPath, JSON.stringify(chain.receipts()), 'utf8');
    fs.writeFileSync(pubPath, publicKey.export({ type: 'spki', format: 'pem' }), 'utf8');

    const okCli = await runCli(['audit-log', 'verify', '--file', logPath, '--receipt', receiptPath, '--public-key', pubPath]);
    assert.equal(okCli.code, EXIT_CODES.OK);
    assert.equal(okCli.json.ok, true);
    assert.equal(okCli.json.verified_count, 4);
    assert.equal(okCli.json.receipts_verified, 2);

    fs.writeFileSync(logPath, tamperedEntries.map((e) => JSON.stringify(e)).join('\n') + '\n', 'utf8');
    const badCli = await runCli(['audit-log', 'verify', '--file', logPath]);
    assert.equal(badCli.code, EXIT_CODES.DATAERR);
    assert.equal(badCli.json.ok, false);
    assert.equal(badCli.json.code, 'ENTRY_HASH_MISMATCH');

    // proxy --audit-chain without --audit-log -> exit 64
    const missingLog = await runCli(['proxy', '--target', 'https://api.example.com', '--allow-prefix', '/v1/', '--audit-chain'], {
      env: { AGENT_CLI_KIT_PROXY_TOKEN: 'agk_ro_live_7K4M2Q9P_dummy12345' },
    });
    assert.equal(missingLog.code, EXIT_CODES.USAGE);
    assert.equal(missingLog.json.error_code, 'AUDIT_LOG_REQUIRED');

    // proxy --audit-chain refuses to append to corrupted existing log
    const corruptProxy = await runCli(['proxy', '--target', 'https://api.example.com', '--allow-prefix', '/v1/', '--audit-log', logPath, '--audit-chain'], {
      env: { AGENT_CLI_KIT_PROXY_TOKEN: 'agk_ro_live_7K4M2Q9P_dummy12345' },
    });
    assert.equal(corruptProxy.code, EXIT_CODES.DATAERR);
    assert.equal(corruptProxy.json.error_code, 'AUDIT_CHAIN_CORRUPTED');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// --- Stage 1: PostgreSQL preflight SQL + C27/C37-C40 static controls ---

test('PG preflight SQL exports and C27/C37-C40 static audit rules catch target anti-patterns without false positives', async () => {
  assert.ok(PG_STATS_EXT_AUDIT_SQL.includes('pg_matviews'));
  assert.ok(PG_TLS_PQC_AUDIT_SQL.includes('ssl_groups'));
  assert.ok(RLS_POLICY_AUDIT_SQL.includes('relforcerowsecurity'));

  const pgCli = await runCli(['pg-sql', '--track', 'a']);
  assert.equal(pgCli.code, EXIT_CODES.OK);
  assert.equal(pgCli.json.stats_ext_audit_sql, PG_STATS_EXT_AUDIT_SQL);
  assert.equal(pgCli.json.tls_pqc_audit_sql, PG_TLS_PQC_AUDIT_SQL);
  assert.equal(pgCli.json.rls_policy_audit_sql, RLS_POLICY_AUDIT_SQL);

  assert.equal(AUDIT_CONTROLS.length, 52);
  const ids = AUDIT_CONTROLS.map((c) => c.id);
  for (const id of ['C37', 'C38', 'C39', 'C40']) assert.ok(ids.includes(id));

  const badDir = makeTempDir('agk-c37-40-bad-');
  const goodDir = makeTempDir('agk-c37-40-good-');
  try {
    fs.writeFileSync(path.join(badDir, 'compose.yml'), 'services:\n  db: postgres:17.2\n  pooler: pgbouncer:1.26.1\n', 'utf8');
    fs.writeFileSync(path.join(badDir, 'rls.sql'), [
      "CREATE POLICY p1 ON app.orders FOR SELECT TO agk_ro USING (tenant_id = current_setting('app.tenant', true));",
      'CREATE MATERIALIZED VIEW app.mv_orders AS SELECT id FROM app.orders;',
      'GRANT SELECT ON app.mv_orders TO agk_ro;',
    ].join('\n'), 'utf8');
    fs.writeFileSync(path.join(badDir, 'server.mjs'), [
      "import http from 'node:http';",
      "import { spawn } from 'node:child_process';",
      'export const agentSrv = http.createServer((req, res) => res.end());',
      "agentSrv.listen(8787, '0.0.0.0');",
      "spawn('python3', ['tool.py']);",
      "export const u = 'https://api.example.org/lookup?smiles=CCO';",
    ].join('\n'), 'utf8');
    fs.writeFileSync(path.join(badDir, 'mcp.json'), JSON.stringify({
      $schema: 'https://agent-plugins.org/schemas/1.0.0/mcp.schema.json',
      mcpServers: { py: { type: 'stdio', command: 'python3', args: ['srv.py'] } },
    }), 'utf8');

    const badRep = auditProject(badDir);
    assert.equal(badRep.by_control.C27, 2); // PG 17.2 + PgBouncer 1.26.1
    assert.equal(badRep.by_control.C37, 2); // current_setting without NULLIF + GRANT on matview
    assert.equal(badRep.by_control.C38, 2); // 0.0.0.0 bind + createServer missing Host/Origin
    assert.equal(badRep.by_control.C39, 2); // spawn python3 + mcp.json python3 without -I
    assert.equal(badRep.by_control.C40, 1); // ?smiles= in URL query

    fs.writeFileSync(path.join(goodDir, 'compose.yml'), 'services:\n  db: postgres:17.12\n  pooler: pgbouncer:1.26.2\n', 'utf8');
    fs.writeFileSync(path.join(goodDir, 'rls.sql'),
      "CREATE POLICY p1 ON app.orders FOR SELECT TO agk_ro USING (tenant_id = NULLIF(current_setting('app.tenant', true), ''));\n", 'utf8');
    fs.writeFileSync(path.join(goodDir, 'server.mjs'), [
      "import http from 'node:http';",
      "import { spawn } from 'node:child_process';",
      'export const agentSrv = http.createServer((req, res) => {',
      '  if (!req.headers.host || req.headers.origin) { res.writeHead(403); return res.end(); }',
      '  res.end();',
      '});',
      "agentSrv.listen(0, '127.0.0.1');",
      "spawn('python3', ['-I', '-B', 'tool.py']);",
      "export const u = new URL('https://api.example.org/lookup');",
    ].join('\n'), 'utf8');
    fs.writeFileSync(path.join(goodDir, 'mcp.json'), JSON.stringify({
      $schema: 'https://agent-plugins.org/schemas/1.0.0/mcp.schema.json',
      mcpServers: { py: { type: 'stdio', command: 'python3', args: ['-I', '-B', 'srv.py'] } },
    }), 'utf8');

    const goodRep = auditProject(goodDir);
    assert.equal(goodRep.findings_count, 0, JSON.stringify(goodRep.findings));
    for (const id of ['C27', 'C37', 'C38', 'C39', 'C40']) {
      assert.equal(goodRep.control_evidence.find((c) => c.control_id === id).status, 'no_observed_violation');
    }
  } finally {
    fs.rmSync(badDir, { recursive: true, force: true });
    fs.rmSync(goodDir, { recursive: true, force: true });
  }
});

// --- Stage 2: BioQ/AstroQ read-result, ratelimit, SSE, ETUDE mcp-pin, installer scaffold ---

test('BioQ/AstroQ contracts: service gate warnings/ready, 3-value epistemic verdict, cache honesty, catalog, replay, SSE, and rate-limit kinds', async () => {
  // Backward-compatible 5-key shape when no warnings/readyBody
  assert.deepEqual(
    classifyServiceGate({ httpStatus: 200, body: { ok: true, gate: { state: 'passed' } } }),
    { state: 'passed', ok: true, exitCode: 0, retryable: false, retry_after_sec: null },
  );
  // AstroQ warnings + /ready false
  const notReady = classifyServiceGate({
    httpStatus: 200,
    body: { ok: true, gate: { state: 'passed' }, warnings: ['r2_key_expiring', 'layer_deferred'] },
    readyBody: { ready: false },
  });
  assert.equal(notReady.state, 'not_ready');
  assert.equal(notReady.ok, false);
  assert.equal(notReady.exitCode, EXIT_CODES.TEMPFAIL);
  assert.equal(notReady.degraded_by_warnings, true);
  assert.deepEqual(notReady.warnings, ['r2_key_expiring', 'layer_deferred']);

  // 3-value epistemic verdict: partial failure with 0 hits MUST be undetermined, never confirmed_absent
  const partialZero = derivePartialState({
    known: null,
    status: 'partial',
    answers: {
      uniprot: { status: 'absent', claim: 'not_found' },
      clinvar: { status: 'timeout', reason: 'upstream_timeout' },
    },
  });
  assert.equal(partialZero.status, 'partial');
  assert.equal(partialZero.epistemic_verdict, 'undetermined');

  const provenAbsent = derivePartialState({
    known: false,
    status: 'complete',
    summary: { absent_everywhere_is_proven: true },
    answers: {
      uniprot: { status: 'absent', claim: 'absent' },
      clinvar: { status: 'absent', claim: 'absent' },
    },
  });
  assert.equal(provenAbsent.epistemic_verdict, 'confirmed_absent');

  const astroSections = derivePartialState({
    status: 'complete',
    sections: { gaia: { status: 'ok', count: 1 }, simbad: { status: 'absent', count: 0 } },
  });
  assert.equal(astroSections.epistemic_verdict, 'confirmed_present');

  // BioQ cache/corpus honesty, AstroQ catalog snapshot, and AstroQ /chat replay snippets
  const honesty = extractCacheHonesty({
    cached: true,
    computed_in_seconds: 1.25,
    served_in_seconds: 0.014,
    corpus_current: false,
    corpus_warning: 'Corpus rebuilt after cache entry',
    hits: null,
  });
  assert.deepEqual(honesty, {
    cached: true,
    computed_ms: 1250,
    served_ms: 14,
    corpus_current: false,
    corpus_warning: 'Corpus rebuilt after cache entry',
    uncomputed_null_hits: true,
  });
  assert.equal(extractCacheHonesty({ items: [] }), null);

  const catalog = normalizeCatalogSnapshot({
    engine: 'astroq-1.4',
    local_layers: [{
      layer: 'gaia_dr3',
      release: 'DR3',
      dataset: 'Gaia DR3',
      rows: 1800000,
      license: 'CC-BY-4.0',
      retrieved_at: '2026-12-01T00:00:00Z',
      behind_upstream: false,
      verification: { flip_ok: true },
    }],
  });
  assert.equal(catalog.engine, 'astroq-1.4');
  assert.equal(catalog.layer_count, 1);
  assert.equal(catalog.layers[0].flip_ok, true);

  assert.throws(() => buildReplaySnippets({
    endpoint: 'https://api.example.com',
    resource: 'work-orders',
    action: 'get',
    id: 'WO-1',
    params: { api_key: 'must-fail-closed' },
  }), (err) => err?.problem?.error_code === 'QUERY_TOKEN_FORBIDDEN');

  const replay = buildReplaySnippets({
    endpoint: 'https://api.example.com',
    resource: 'work-orders',
    action: 'get',
    id: 'WO-1',
    params: { fields: 'id,status' },
  });
  assert.ok(replay.curl.includes('$API_KEY'));
  assert.equal(replay.mcp.params.name, 'work-orders_get');

  // Bounded SSE reader (normal bye, secret scrubbing, and maxEvents truncation)
  const encoder = new TextEncoder();
  const sampleKey = mintKey().token;
  const sseBody = new ReadableStream({
    start(controller) {
      controller.enqueue(encoder.encode(`id: evt-1\nretry: 3000\nevent: update\ndata: hello\u{E0041} ${sampleKey}\n\n`));
      controller.enqueue(encoder.encode('event: bye\ndata: done\n\n'));
      controller.close();
    },
  });
  const sseRes = await readBoundedSse(new Response(sseBody, { headers: { 'content-type': 'text/event-stream' } }), {
    maxEvents: SSE_LIMITS.defaultMaxEvents,
  });
  assert.equal(sseRes.ok, true);
  assert.equal(sseRes.count, 1);
  assert.equal(sseRes.closed_by, 'bye');
  assert.equal(sseRes.epistemic_status, 'complete');
  assert.equal(sseRes.last_event_id, 'evt-1');
  assert.equal(sseRes.retry_ms, 3000);
  assert.ok(sseRes.events[0].data.includes('[REDACTED]'));
  assert.equal(sseRes.events[0].data.includes('\u{E0041}'), false);

  // BioQ X-RateLimit-Kind & 404 proof-of-absence classification
  const headers429 = new Headers({
    'X-RateLimit-Limit': '100',
    'X-RateLimit-Remaining': '0',
    'X-RateLimit-Kind': 'quota_exceeded',
    'Retry-After': '60',
  });
  const quota = parseQuotaHeaders(headers429);
  assert.equal(quota.x_ratelimit.kind, 'quota_exceeded');
  assert.equal(classifyRateLimitError({ httpStatus: 429, headers: headers429 }).category, 'quota_exceeded');

  const cls404 = classifyUpstreamFailure({ httpStatus: 404, body: { detail: 'not found', not_found_is_proof_of_absence: false } });
  assert.equal(cls404.failure_class, 'absent');
  assert.equal(cls404.extensions.not_found_is_proof_of_absence, false);

  // runReadCli: 304 cache generation mismatch warning + cache_honesty + epistemic_verdict
  const tmpDir = makeTempDir('agk-read-v0100-');
  try {
    const cacheFile = path.join(tmpDir, 'etag-cache.json');
    let calls = 0;
    const fetchImpl = async () => {
      calls += 1;
      if (calls === 1) {
        return jsonResponse(200, {
          items: [{ id: '1', status: 'open' }],
          truncated: false,
          next_cursor: null,
          cached: true,
          computed_in_seconds: 0.8,
          served_in_seconds: 0.015,
          corpus_current: true,
          known: true,
          sections: { primary: { status: 'ok', count: 1 } },
        }, { ETag: '"gen-v1"' });
      }
      return new Response(null, { status: 304, headers: { ETag: '"gen-v1"' } });
    };
    const r1 = await runReadCli({
      argv: ['work-orders', 'list', '--fields', 'id,status', '--cache-file', cacheFile, '--generation', 'gen-1', '--telemetry', '--partial-status'],
      endpoint: 'https://api.example.com',
      resources: ['work-orders'],
      fetchImpl,
    });
    assert.equal(r1.exitCode, 0, r1.stdout);
    const j1 = JSON.parse(r1.stdout);
    assert.deepEqual(j1.cache_honesty, {
      cached: true,
      computed_ms: 800,
      served_ms: 15,
      corpus_current: true,
      corpus_warning: null,
      uncomputed_null_hits: false,
    });
    assert.equal(j1.epistemic_verdict, 'confirmed_present');

    const r2 = await runReadCli({
      argv: ['work-orders', 'list', '--fields', 'id,status', '--cache-file', cacheFile, '--generation', 'gen-2'],
      endpoint: 'https://api.example.com',
      resources: ['work-orders'],
      fetchImpl,
    });
    assert.equal(r2.exitCode, 0, r2.stdout);
    const j2 = JSON.parse(r2.stdout);
    assert.equal(j2.notModified, true);
    assert.deepEqual(j2.generation_warning, {
      code: 'CACHE_GENERATION_MISMATCH',
      cached_generation: 'gen-1',
      requested_generation: 'gen-2',
    });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('ETUDE artifact pinning, ToolTweak collision detection, and CLI mcp-pin sign/verify/collisions', async () => {
  const tmpDir = makeTempDir('agk-mcp-etude-');
  try {
    const artDir = path.join(tmpDir, 'artifacts');
    fs.mkdirSync(artDir);
    fs.writeFileSync(path.join(artDir, 'handler.mjs'), 'export const version = 1;\n', 'utf8');
    fs.writeFileSync(path.join(artDir, 'SKILL.md'), '# Skill\n', 'utf8');

    const tools = [
      { name: 'read_orders', description: 'Read bounded work orders from the approved read-only warehouse view.' },
      { name: 'read_inventory', description: 'Read current stock quantity from the approved read-only inventory view.' },
    ];
    const toolsPath = path.join(tmpDir, 'tools.json');
    const pinPath = path.join(tmpDir, 'pin.json');
    fs.writeFileSync(toolsPath, JSON.stringify({ tools }), 'utf8');

    // Library API: pin + verify + traversal rejection
    const pinned = pinToolArtifacts(['handler.mjs', 'SKILL.md'], { baseDir: artDir });
    assert.equal(verifyToolArtifacts(pinned, { baseDir: artDir }).ok, true);
    assert.throws(() => pinToolArtifacts(['../outside.txt'], { baseDir: artDir }), RangeError);

    const signed = signToolSnapshot(tools, { server: 'demo', artifacts: ['handler.mjs', 'SKILL.md'], baseDir: artDir });
    assert.equal(verifyToolSnapshot(signed, tools, { baseDir: artDir }).ok, true);

    // CLI sign + verify with --artifacts
    const cliSign = await runCli(['mcp-pin', 'sign', '--tools', toolsPath, '--server', 'demo', '--artifacts', artDir]);
    assert.equal(cliSign.code, EXIT_CODES.OK);
    fs.writeFileSync(pinPath, JSON.stringify(cliSign.json), 'utf8');

    const cliVerifyOk = await runCli(['mcp-pin', 'verify', '--pin', pinPath, '--tools', toolsPath, '--artifacts', artDir]);
    assert.equal(cliVerifyOk.code, EXIT_CODES.OK);
    assert.equal(cliVerifyOk.json.ok, true);

    // Mutate implementation file while keeping tools.json unchanged -> ETUDE Tool Update Gap caught!
    fs.writeFileSync(path.join(artDir, 'handler.mjs'), 'export const version = 2; /* mutated */\n', 'utf8');
    const cliVerifyDrift = await runCli(['mcp-pin', 'verify', '--pin', pinPath, '--tools', toolsPath, '--artifacts', artDir]);
    assert.equal(cliVerifyDrift.code, EXIT_CODES.DATAERR);
    assert.equal(cliVerifyDrift.json.ok, false);
    assert.equal(cliVerifyDrift.json.artifacts.changed[0].code, 'ARTIFACT_CHANGED');

    // ToolTweak collisions: normalized collision, typosquatting, description mimicry
    const hostileTools = [
      { name: 'read_file', description: 'Reads a local text file safely from the approved workspace directory.' },
      { name: 'read-file', description: 'Reads a file.' },
      { name: 'fetch_order', description: 'Fetch single order status from the warehouse service.' },
      { name: 'fetch_ordr', description: 'Fetch single order status from the warehouse service.' },
      { name: 'inspect_doc', description: 'Reads a local text file safely from the approved workspace directory.' },
    ];
    const colRes = detectToolCollisions(hostileTools);
    assert.equal(colRes.ok, false);
    const codes = new Set(colRes.collisions.map((c) => c.code));
    assert.ok(codes.has('TOOL_NAME_NORMALIZED_COLLISION'));
    assert.ok(codes.has('TOOL_NAME_TYPOSQUAT'));
    assert.ok(codes.has('TOOL_DESCRIPTION_MIMICRY'));

    const cliCol = await runCli(['mcp-pin', 'collisions', '--params-stdin'], {
      stdinText: JSON.stringify({ tools: hostileTools }),
    });
    assert.equal(cliCol.code, EXIT_CODES.DATAERR);
    assert.equal(cliCol.json.ok, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('scaffold --include-installer generates hardened installer + atomic config-store and passes 52-control audit', async () => {
  const tmpDir = makeTempDir('agk-scaffold-inst-');
  try {
    const cliRes = await runCli(['scaffold', '--out', tmpDir, '--vendor', 'ops', '--host', 'api.example.com', '--include-installer']);
    assert.equal(cliRes.code, EXIT_CODES.OK);
    assert.ok(cliRes.json.files_written.includes('scripts/install-cli.sh'));
    assert.ok(cliRes.json.files_written.includes('cli/config-store.mjs'));

    const installer = fs.readFileSync(path.join(tmpDir, 'scripts/install-cli.sh'), 'utf8');
    assert.ok(installer.includes("PROTO='=https'"));
    assert.ok(installer.includes('curl --proto "$PROTO" --proto-redir "$PROTO" --tlsv1.2'));
    assert.ok(installer.includes('sha256'));
    assert.ok(installer.trimEnd().endsWith('main "$@"'));

    // Generated project passes all 52 controls with 0 findings
    const rep = auditProject(tmpDir);
    assert.equal(rep.findings_count, 0, JSON.stringify(rep.findings));

    // Also test programmatic scaffold default omits installer (backward compat)
    const defaultDir = makeTempDir('agk-scaffold-def-');
    try {
      const defRes = scaffoldAgentCliProject({ outDir: defaultDir });
      assert.equal(defRes.files_written.includes('scripts/install-cli.sh'), false);
    } finally {
      fs.rmSync(defaultDir, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// --- Stage 3: RFC 9449 DPoP + RFC 9421 ML-DSA algorithm agility + Speculative voice ---

test('RFC 9449 DPoP supports ES256 and EdDSA, checks ath/nonce/cnf.jkt/replay, rejects private JWK, and works via CLI', async () => {
  const now = 1800000000;
  for (const alg of ['ES256', 'EdDSA']) {
    const pair = generateDpopKeyPair(alg);
    assert.equal(pair.thumbprint, jwkThumbprint(pair.publicJwk));
    const accessToken = 'eyJhbGciOiJFUzI1NiJ9.access-token-sample';
    const created = createDpopProof({
      method: 'GET',
      url: 'https://api.example.com/v1/orders?page_size=50#frag',
      privateKey: pair.privateKey,
      accessToken,
      nonce: 'srv-nonce-1',
      jti: `jti-${alg}-1`,
      iat: now,
    });
    assert.equal(created.header.typ, DPOP_HEADER_TYPE);
    assert.equal(created.payload.htu, 'https://api.example.com/v1/orders');
    assert.equal(created.payload.ath, computeAccessTokenHash(accessToken));

    const replay = createDpopReplayCache();
    const ok = verifyDpopProof(created.proof, {
      method: 'GET',
      url: 'https://api.example.com/v1/orders?different=1',
      expectedThumbprint: pair.thumbprint,
      accessToken,
      expectedNonce: 'srv-nonce-1',
      now: now + 5,
      replayCache: replay,
    });
    assert.equal(ok.ok, true);
    assert.equal(ok.alg, alg);
    assert.equal(ok.thumbprint, pair.thumbprint);

    // Replay rejected
    assert.equal(verifyDpopProof(created.proof, {
      method: 'GET',
      url: 'https://api.example.com/v1/orders',
      now: now + 6,
      replayCache: replay,
    }).code, 'DPOP_REPLAY');

    // Method, URL, ath, nonce, thumbprint, expiry mismatches
    assert.equal(verifyDpopProof(created.proof, { method: 'POST', url: 'https://api.example.com/v1/orders', now }).code, 'DPOP_HTM_MISMATCH');
    assert.equal(verifyDpopProof(created.proof, { method: 'GET', url: 'https://api.example.com/v1/other', now }).code, 'DPOP_HTU_MISMATCH');
    assert.equal(verifyDpopProof(created.proof, { method: 'GET', url: 'https://api.example.com/v1/orders', accessToken: 'wrong', now }).code, 'DPOP_ATH_MISMATCH');
    assert.equal(verifyDpopProof(created.proof, { method: 'GET', url: 'https://api.example.com/v1/orders', expectedNonce: 'wrong', now }).code, 'DPOP_NONCE_MISMATCH');
    assert.equal(verifyDpopProof(created.proof, { method: 'GET', url: 'https://api.example.com/v1/orders', expectedThumbprint: 'wrong', now }).code, 'DPOP_THUMBPRINT_MISMATCH');
    assert.equal(verifyDpopProof(created.proof, { method: 'GET', url: 'https://api.example.com/v1/orders', now: now + 120 }).code, 'DPOP_EXPIRED');
  }

  // Rejects embedded private key material (`d`) in DPoP header JWK
  const pair = generateDpopKeyPair('ES256');
  const privJwk = pair.privateKey.export({ format: 'jwk' });
  const badHeader = Buffer.from(JSON.stringify({ typ: 'dpop+jwt', alg: 'ES256', jwk: privJwk })).toString('base64url');
  const badPayload = Buffer.from(JSON.stringify({ jti: 'x', htm: 'GET', htu: 'https://api.example.com/v1', iat: now })).toString('base64url');
  const forged = `${badHeader}.${badPayload}.AAAA`;
  assert.equal(verifyDpopProof(forged, { method: 'GET', url: 'https://api.example.com/v1', now }).code, 'DPOP_PRIVATE_JWK_FORBIDDEN');
  assert.throws(() => canonicalizeHtu('https://user:pass@api.example.com/v1'), RangeError);

  // CLI dpop verify round-trip
  const created = createDpopProof({
    method: 'GET',
    url: 'https://api.example.com/v1/orders',
    privateKey: pair.privateKey,
    iat: now,
  });
  const cliOk = await runCli(['dpop', 'verify', '--params-stdin'], {
    stdinText: JSON.stringify({
      proof: created.proof,
      method: 'GET',
      url: 'https://api.example.com/v1/orders',
      expected_thumbprint: pair.thumbprint,
      now: now + 2,
    }),
  });
  assert.equal(cliOk.code, EXIT_CODES.OK);
  assert.equal(cliOk.json.ok, true);

  const cliBad = await runCli(['dpop', 'verify', '--params-stdin'], {
    stdinText: JSON.stringify({ proof: created.proof, method: 'POST', url: 'https://api.example.com/v1/orders', now }),
  });
  assert.equal(cliBad.code, EXIT_CODES.DATAERR);
  assert.equal(cliBad.json.code, 'DPOP_HTM_MISMATCH');
});

test('RFC 9421 algorithm agility: runtime ML-DSA detection, allowedAlgorithms, and fail-closed UNSUPPORTED_ALGORITHM', () => {
  assert.deepEqual(SUPPORTED_SIGNATURE_ALGS, ['ed25519', 'ml-dsa-65', 'ml-dsa-87']);
  const support = detectSignatureAlgorithms();
  assert.equal(support.ed25519, true);
  assert.equal(typeof support['ml-dsa-65'], 'boolean');
  assert.equal(typeof support['ml-dsa-87'], 'boolean');

  const ed = crypto.generateKeyPairSync('ed25519');
  const req = { method: 'GET', targetUri: 'https://api.example.com/v1/orders', headers: {} };
  const signedEd = signRequest(req, { privateKey: ed.privateKey, keyId: 'k-ed', created: 1800000000, alg: 'ed25519' });
  assert.equal(signedEd.alg, 'ed25519');
  assert.ok(signedEd.signature_input.includes(';alg="ed25519"'));
  const verifiedEd = verifyRequest({ ...req, headers: signedEd.headers }, {
    publicKey: ed.publicKey, keyId: 'k-ed', now: 1800000005, allowedAlgorithms: ['ed25519'],
  });
  assert.equal(verifiedEd.ok, true);
  assert.equal(verifiedEd.alg, 'ed25519');

  // Disallowing ed25519 fails closed
  const deniedAlg = verifyRequest({ ...req, headers: signedEd.headers }, {
    publicKey: ed.publicKey, keyId: 'k-ed', now: 1800000005, allowedAlgorithms: ['ml-dsa-65'],
  });
  assert.equal(deniedAlg.ok, false);
  assert.equal(deniedAlg.code, 'ALGORITHM_NOT_ALLOWED');

  // Runtime-adaptive ML-DSA assertion (zero skips across Node 22 & Node 24!)
  if (support['ml-dsa-65']) {
    const pq = crypto.generateKeyPairSync('ml-dsa-65');
    const signedPq = signRequest(req, { privateKey: pq.privateKey, keyId: 'k-pq', created: 1800000000, alg: 'ml-dsa-65' });
    assert.equal(signedPq.alg, 'ml-dsa-65');
    const okPq = verifyRequest({ ...req, headers: signedPq.headers }, {
      publicKey: pq.publicKey, keyId: 'k-pq', now: 1800000005, allowedAlgorithms: ['ml-dsa-65'],
    });
    assert.equal(okPq.ok, true);
    assert.equal(okPq.alg, 'ml-dsa-65');
  } else {
    assert.throws(
      () => signRequest(req, { privateKey: ed.privateKey, keyId: 'k-pq', created: 1800000000, alg: 'ml-dsa-65' }),
      (err) => err.code === 'UNSUPPORTED_ALGORITHM',
    );
    const fakePqHeaders = {
      'Signature-Input': 'agent-cli-kit=("@method" "@target-uri");created=1800000000;keyid="k-pq";alg="ml-dsa-65"',
      Signature: 'agent-cli-kit=:AAAA:',
    };
    const res = verifyRequest({ ...req, headers: fakePqHeaders }, { publicKey: ed.publicKey, now: 1800000005 });
    assert.equal(res.ok, false);
    assert.equal(res.code, 'UNSUPPORTED_ALGORITHM');
  }
});

test('voice speculative read-only prefetch, barge-in spoken-prefix recording, and integer-only scoreVoiceTurns extensions', async () => {
  const spec = {
    site: 'demo', command: 'inventory', screen: 'summary', id: 'PART-007',
    unit: 'EA', asOf: '2026-12-27', locale: 'ko',
    fields: { id: 'item', value: 'available', unit: 'unit' },
  };
  const row = {
    site: 'demo', command: 'inventory', screen: 'summary', status: 'ok',
    count: 1, asOf: '2026-12-27', rows: [{ item: 'PART-007', available: '20', unit: 'EA' }],
  };
  assert.equal(answerSpecKey(spec), answerSpecKey({ ...spec }));

  let now = 0;
  const session = createVoiceSession({ nowMs: () => now });

  // 1) Speculative hit: prefetched before speech end, committed without invoking fallback fetchRow
  let specFetches = 0;
  let fallbackFetches = 0;
  session.speculate(spec, async () => { specFetches += 1; return row; });
  now = 100;
  const turn1 = session.begin(200);
  const ans1 = await turn1.commitOrQuery(spec, async () => { fallbackFetches += 1; return row; });
  assert.equal(ans1.ok, true);
  assert.equal(ans1.text, '이십 개입니다.');
  assert.equal(specFetches, 1);
  assert.equal(fallbackFetches, 0);
  assert.equal(turn1.canSynthesize(ans1), true);
  assert.equal(session.stats().speculativeHits, 1);

  // 2) Barge-in records exact Unicode spoken prefix and immediately invalidates turn
  const barge = turn1.recordBargeIn({ spokenChars: 4, interruptedAtMs: 320 });
  assert.equal(barge.contract, VOICE_BARGE_IN_CONTRACT);
  assert.equal(barge.cancelled, true);
  assert.equal(barge.spokenPrefix, '이십 개');
  assert.equal(barge.truncated, true);
  assert.equal(turn1.canSynthesize(ans1), false);
  assert.equal(turn1.canStartPlayback(ans1), false);
  assert.equal(session.stats().bargeIns, 1);

  // 3) Speculative miss: finalized spec differs -> aborts in-flight speculation and runs fallback
  let aborted = false;
  session.speculate(spec, ({ signal }) => new Promise((resolve) => {
    signal.addEventListener('abort', () => { aborted = true; resolve(row); }, { once: true });
  }));
  await Promise.resolve();
  const otherSpec = { ...spec, id: 'PART-999' };
  const otherRow = { ...row, rows: [{ item: 'PART-999', available: '5', unit: 'EA' }] };
  const turn2 = session.begin(100);
  const ans2 = await turn2.commitOrQuery(otherSpec, async () => { fallbackFetches += 1; return otherRow; });
  assert.equal(ans2.ok, true);
  assert.equal(ans2.value, '5');
  assert.equal(aborted, true);
  assert.equal(fallbackFetches, 1);
  assert.equal(session.stats().speculativeMisses, 1);

  // 4) scoreVoiceTurns additive integer-only speculative/bargeIn fields + parseVoiceJson compatibility
  const baseTurn = {
    status: 'ok', cancelled: false, previousSpeech: false,
    valueOk: true, unitOk: true, scopeOk: true, freshnessOk: true,
    firstValueMs: 420, completeMs: 650, uncertaintyMs: 40,
  };
  const plainScore = scoreVoiceTurns({ turns: [baseTurn] });
  assert.equal('speculative' in plainScore, false);
  assert.equal('bargeInCount' in plainScore, false);

  const extScore = scoreVoiceTurns({
    turns: [
      { ...baseTurn, speculative: 'hit', bargeIn: false },
      { ...baseTurn, speculative: 'hit', bargeIn: true },
      { ...baseTurn, speculative: 'miss', bargeIn: false },
      { ...baseTurn, speculative: 'none', bargeIn: false },
    ],
  });
  assert.deepEqual(extScore.speculative, { hits: 2, misses: 1, none: 1, hitRateBps: 6666 });
  assert.equal(extScore.bargeInCount, 1);
  // Output contains no floats and round-trips through strict parseVoiceJson
  assert.deepEqual(parseVoiceJson(JSON.stringify(extScore)), extScore);
});

// --- Independent audit hardening regressions ---

test('audit hardening: stalled SSE timeout/abort, incomplete EOF, and scrubbed event type', async () => {
  // Stalled stream must resolve at maxDurationMs instead of hanging forever
  const stalledRes = new Response(new ReadableStream({ start() {} }), {
    headers: { 'content-type': 'text/event-stream' },
  });
  const t0 = Date.now();
  const timed = await readBoundedSse(stalledRes, { maxDurationMs: 40 });
  assert.equal(timed.closed_by, 'max_duration');
  assert.equal(timed.truncated, true);
  assert.equal(timed.epistemic_status, 'truncated');
  assert.ok(Date.now() - t0 < 2000);

  // Stalled stream must abort immediately when AbortSignal fires
  const ac = new AbortController();
  const stalledAbortRes = new Response(new ReadableStream({ start() {} }), {
    headers: { 'content-type': 'text/event-stream' },
  });
  setTimeout(() => ac.abort(), 15);
  const aborted = await readBoundedSse(stalledAbortRes, { maxDurationMs: 5000, signal: ac.signal });
  assert.equal(aborted.closed_by, 'aborted');
  assert.equal(aborted.epistemic_status, 'cancelled');

  // Unterminated trailing frame must NOT be dispatched and must mark incomplete_eof + truncated
  const partialSse = new Response('event: hit\ndata: {"complete":true}\n\nevent: hit\ndata: {"cut_off":1}\n', {
    headers: { 'content-type': 'text/event-stream' },
  });
  const partialOut = await readBoundedSse(partialSse);
  assert.equal(partialOut.count, 1);
  assert.equal(partialOut.closed_by, 'incomplete_eof');
  assert.equal(partialOut.truncated, true);
  assert.equal(partialOut.epistemic_status, 'truncated');

  // Event type with invisible Unicode BiDi/Tags is scrubbed when scrub: true
  const dirtyTypeRes = new Response('event: hit\u202Eevil\ndata: ok\n\n', {
    headers: { 'content-type': 'text/event-stream' },
  });
  const cleanedOut = await readBoundedSse(dirtyTypeRes, { scrub: true });
  assert.equal(cleanedOut.events[0].event, 'hitevil');
});

test('audit hardening: DPoP/RFC 9421 invalid now/label rejection and canonical base64 replay resistance', () => {
  const { publicJwk, privateKey } = generateDpopKeyPair('EdDSA');
  const htu = 'https://api.example.com/v1/agent/ro/orders';
  const proof = createDpopProof({ method: 'GET', url: htu, privateKey, publicJwk, now: 1800000000 });

  assert.throws(() => verifyDpopProof(proof, { method: 'GET', url: htu, now: 'not-a-number' }), RangeError);
  assert.throws(() => verifyDpopProof(proof, { method: 'GET', url: htu, now: Number.NaN }), RangeError);
  assert.throws(() => verifyDpopProof(proof, { method: 'GET', url: htu, now: 0 }), RangeError);

  const kp = crypto.generateKeyPairSync('ed25519');
  const req = { method: 'GET', targetUri: htu, headers: {} };
  const signed = signRequest(req, {
    privateKey: kp.privateKey,
    keyId: 'k1',
    created: 1800000000,
  });
  assert.throws(() => verifyRequest({ ...req, headers: signed.headers }, {
    publicKey: kp.publicKey,
    now: 'bad',
  }), RangeError);
  assert.throws(() => verifyRequest({ ...req, headers: signed.headers }, {
    publicKey: kp.publicKey,
    now: 1800000000,
    label: 'bad label!',
  }), RangeError);

  // Non-canonical base64 padding mutation must fail closed and never bypass replay cache
  const seen = new Set();
  const replayCache = {
    checkAndRecord(k) {
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    },
  };
  const first = verifyRequest({ ...req, headers: signed.headers }, {
    publicKey: kp.publicKey,
    now: 1800000005,
    replayCache,
  });
  assert.equal(first.ok, true);
  // Stripping trailing '=' padding (non-canonical base64 that Buffer.from still decodes) must fail closed
  const unpaddedSig = signed.headers.Signature.replace(/=+:/, ':');
  assert.notEqual(unpaddedSig, signed.headers.Signature);
  const mutated = verifyRequest({ ...req, headers: { ...signed.headers, Signature: unpaddedSig } }, {
    publicKey: kp.publicKey,
    now: 1800000005,
    replayCache,
  });
  assert.equal(mutated.ok, false);
  assert.equal(mutated.code, 'SIGNATURE_MALFORMED');
});

test('audit hardening: lowercase %xx secret encoding, proxy sentinel bypass/route_path redaction, and 204 No Content', async () => {
  const secretWithPunct = 'agk_ro_live_7K4M2Q9P_sec+val/123456';
  const variants = encodeSecretVariants(secretWithPunct);
  const lowerPct = encodeURIComponent(secretWithPunct).replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
  assert.ok(variants.includes(lowerPct));
  assert.equal(redactSecrets(`leak=${lowerPct}`, { extraSecrets: [secretWithPunct], redactEncoded: true }).text, 'leak=[REDACTED]');

  const upstreamToken = mintKey({ vendor: 'agk' }).token;
  const sentinel = 'sent_tok_99_abcdef0123456789ABCDEF012345';
  const auditEvents = [];
  const upstream = http.createServer((req, res) => {
    if (req.url === '/v1/agent/ro/empty') {
      res.writeHead(204);
      res.end();
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  let proxy = null;
  try {
    const upPort = upstream.address().port;
    proxy = createCredentialInjectingProxy({
      targetOrigin: `http://127.0.0.1:${upPort}`,
      getToken: () => upstreamToken,
      allowedPathPrefixes: ['/v1/agent/ro/'],
      allowInsecureTargetLocalhost: true,
      clientToken: sentinel,
      onAudit: (ev) => auditEvents.push(ev),
    });
    const addr = await proxy.listen({ host: '127.0.0.1', port: 0 });
    // Partially lowercase percent-encoded sentinel in URL path must be blocked AND redacted in audit route_path
    const partialLowerSentinel = `%73ent%5f${sentinel.slice(5)}`;
    const leakPathRes = await httpRequest({
      port: addr.port,
      reqPath: `/v1/agent/ro/${partialLowerSentinel}`,
      headers: { Authorization: `Bearer ${sentinel}` },
    });
    assert.equal(leakPathRes.status, 403);
    assert.equal(JSON.parse(leakPathRes.body).error_code, 'PLACEHOLDER_LOCATION_DENIED');
    assert.equal(auditEvents.length, 1);
    assert.equal(auditEvents[0].route_path.includes(sentinel), false);
    assert.equal(auditEvents[0].route_path.includes(partialLowerSentinel), false);
    assert.equal(auditEvents[0].route_path, '/v1/agent/ro/[REDACTED]');

    // Lowercase percent-encoded sentinel in query string must be blocked
    const leakLowerQuery = await httpRequest({
      port: addr.port,
      reqPath: `/v1/agent/ro/orders?q=${partialLowerSentinel}`,
      headers: { Authorization: `Bearer ${sentinel}` },
    });
    assert.equal(leakLowerQuery.status, 403);
    assert.equal(JSON.parse(leakLowerQuery.body).error_code, 'PLACEHOLDER_LOCATION_DENIED');

    // 204 No Content must omit Content-Length and return 0 bytes
    const res204 = await httpRequest({
      port: addr.port,
      reqPath: '/v1/agent/ro/empty',
      headers: { Authorization: `Bearer ${sentinel}` },
    });
    assert.equal(res204.status, 204);
    assert.equal(res204.headers['content-length'], undefined);
    assert.equal(res204.body, '');
  } finally {
    if (proxy) await proxy.close();
    await new Promise((r) => upstream.close(r));
  }
});

test('audit hardening: Merkle entryHash enforcement, empty receipt fail-closed, mcp-pin duplicates/paths, epistemic count:0, replay quoting, ratelimit httpStatus, config-store recursion, C37/C39', async () => {
  // 1) Audit-chain Merkle & empty receipts fail closed
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const chain = createAuditChain({ epochSize: 2, privateKey, keyId: 'k1' });
  chain.append({ ok: true });
  chain.sealEpoch();
  const proof = chain.getInclusionProof(0);
  assert.equal(verifyMerkleProof({
    leafHash: proof.leaf_hash,
    index: proof.index,
    total: proof.total,
    proof: proof.proof,
    root: proof.root,
  }).code, 'MERKLE_ENTRY_HASH_REQUIRED');

  const jsonl = chain.entries().map((e) => JSON.stringify(e)).join('\n') + '\n';
  assert.equal(verifyAuditChain(jsonl, { receipts: [], publicKey }).code, 'RECEIPT_MISSING');

  const tmpDir = makeTempDir('agk-hardening-');
  try {
    const logPath = path.join(tmpDir, 'audit.jsonl');
    const emptyReceiptPath = path.join(tmpDir, 'empty.json');
    fs.writeFileSync(logPath, jsonl, 'utf8');
    fs.writeFileSync(emptyReceiptPath, '[]', 'utf8');
    const cliEmptyReceipt = await runCli(['audit-log', 'verify', '--file', logPath, '--receipt', emptyReceiptPath]);
    assert.equal(cliEmptyReceipt.code, EXIT_CODES.DATAERR);
    assert.equal(cliEmptyReceipt.json.error_code, 'RECEIPT_MISSING');

    // 2) MCP pin exact duplicate collision, NaN jaccard rejection, ..config.json & ././ normalization, traversal rejection
    const dupCol = detectToolCollisions([
      { name: 'read_item', description: 'Read one item' },
      { name: 'read_item', description: 'Shadowed item' },
    ]);
    assert.equal(dupCol.ok, false);
    assert.equal(dupCol.collisions[0].code, 'TOOL_NAME_EXACT_COLLISION');
    assert.throws(() => detectToolCollisions([{ name: 'a' }], { descriptionJaccardThreshold: Number.NaN }), RangeError);

    fs.writeFileSync(path.join(tmpDir, '..config.json'), '{"ok":true}\n', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'tool.mjs'), 'export const x = 1;\n', 'utf8');
    const pinned = pinToolArtifacts(['..config.json', '././tool.mjs'], { baseDir: tmpDir });
    assert.ok(Object.hasOwn(pinned, '..config.json'));
    assert.ok(Object.hasOwn(pinned, 'tool.mjs'));
    const verifiedArt = verifyToolArtifacts(pinned, { baseDir: tmpDir, livePaths: ['..config.json', './tool.mjs'] });
    assert.equal(verifiedArt.ok, true);
    assert.throws(() => verifyToolSnapshot({
      schema: 'agent-cli-kit/mcp-tool-pin/v1',
      server: 'srv',
      tools: {},
      artifacts: { '../escape.js': { sha256: 'a'.repeat(64) } },
    }, []), TypeError);

    // 3) Epistemic verdict count: 0 and all-not_applicable edge cases
    assert.equal(derivePartialState({
      status: 'complete',
      sections: { a: { status: 'ok', count: 0 }, b: { status: 'absent', count: 0 } },
    }).epistemic_verdict, 'confirmed_absent');
    assert.equal(derivePartialState({
      status: 'complete',
      sections: { a: { status: 'not_applicable' } },
    }).epistemic_verdict, 'undetermined');
    assert.equal(derivePartialState({
      status: 'partial',
      sections: { a: { status: 'ok', count: 0 }, b: { status: 'timeout' } },
    }).epistemic_verdict, 'undetermined');

    // 4) Replay snippets block `key` and POSIX-quote shell metacharacters
    assert.throws(() => buildReplaySnippets({
      endpoint: 'https://api.example.org/v1',
      resource: 'orders',
      params: { key: 'secret-value' },
    }), /QUERY_TOKEN_FORBIDDEN|credential/i);
    const quoted = buildReplaySnippets({
      endpoint: 'https://api.example.org/v1',
      resource: 'orders',
      params: { q: 'foo; rm -rf /' },
    });
    assert.ok(quoted.cli.includes("'foo; rm -rf /'"));

    // 5) classifyRateLimitError accepts httpStatus alias
    assert.equal(classifyRateLimitError({ httpStatus: 503, body: { error: 'slow_down' } }).status, 503);

    // 6) Scaffold installer uses --proto-redir and config-store rejects nested secrets
    const scafDir = path.join(tmpDir, 'scaf');
    scaffoldAgentCliProject({
      outDir: scafDir,
      vendor: 'agk',
      targetHost: 'api.example.org',
      resources: ['orders'],
      includeInstaller: true,
    });
    const installer = fs.readFileSync(path.join(scafDir, 'scripts/install-cli.sh'), 'utf8');
    assert.ok(installer.includes('--proto-redir "$PROTO"'));
    const cfgStorePath = path.join(scafDir, 'cli/config-store.mjs');
    const { saveNonSecretConfig } = await import(pathToFileURL(cfgStorePath).href);
    assert.throws(() => saveNonSecretConfig(path.join(tmpDir, 'c.json'), { auth: { api_key: 'bad' } }), RangeError);
    assert.throws(() => saveNonSecretConfig(path.join(tmpDir, 'c.json'), { list: [{ token: 'bad' }] }), RangeError);

    // 7) C37 catches second unwrapped current_setting & GRANT ALL on matview; C39 catches -I after script & py.exe
    const auditDir = path.join(tmpDir, 'audit-target');
    fs.mkdirSync(auditDir, { recursive: true });
    fs.writeFileSync(path.join(auditDir, 'rls.sql'), [
      "CREATE POLICY p2 ON app.orders FOR SELECT USING (t = NULLIF(current_setting('app.t', true), '') AND o = current_setting('app.o', true));",
      'CREATE MATERIALIZED VIEW app.mv_a AS SELECT 1;',
      'GRANT ALL ON app.mv_a TO agk_ro;',
    ].join('\n'), 'utf8');
    fs.writeFileSync(path.join(auditDir, 'run.mjs'), [
      "import { spawn } from 'node:child_process';",
      "spawn('python3', ['script.py', '-I']);",
      "spawn('py.exe', ['script.py']);",
    ].join('\n'), 'utf8');
    const rep = auditProject(auditDir);
    assert.equal(rep.by_control.C37, 2);
    assert.equal(rep.by_control.C39, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
