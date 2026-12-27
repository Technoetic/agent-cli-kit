import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PG_OIDS,
  buildTrackAPoolOptions,
  buildTrackASetLocalStatements,
  createAgentTypes,
  createListenRevocationCache,
  generateTrackASql,
  generateTrackBSql,
  normalizePgTimestamptz,
} from '../lib/pg.mjs';

test('normalizePgTimestamptz preserves microseconds and handles boundary formats', () => {
  assert.equal(normalizePgTimestamptz('2026-12-27 03:18:44.918204+00'), '2026-12-27T03:18:44.918204Z');
  assert.equal(normalizePgTimestamptz('2026-12-27 03:18:44+00:00'), '2026-12-27T03:18:44Z');
  assert.equal(normalizePgTimestamptz('2026-12-27 03:18:44-00'), '2026-12-27T03:18:44Z');
  assert.equal(normalizePgTimestamptz('2026-12-27 03:18:44+00:00:00'), '2026-12-27T03:18:44Z');
  assert.equal(normalizePgTimestamptz('2026-12-27 12:18:44.123456+09'), '2026-12-27T12:18:44.123456+09:00');
  assert.equal(normalizePgTimestamptz('infinity'), 'infinity');
  assert.equal(normalizePgTimestamptz('-infinity'), '-infinity');
  assert.equal(normalizePgTimestamptz('0044-03-15 00:00:00+00 BC'), '0044-03-15 00:00:00+00 BC');
  assert.equal(normalizePgTimestamptz(null), null);
});

test('createAgentTypes isolates per-pool overrides and respects default omitted format', () => {
  let globalMutated = false;
  const mockBaseTypes = {
    setTypeParser() {
      globalMutated = true;
    },
    getTypeParser(oid) {
      return (v) => `base:${oid}:${v}`;
    },
  };

  const agentTypes = createAgentTypes(mockBaseTypes);
  assert.equal(globalMutated, false);

  // Explicit 'text' and omitted format (undefined) both return custom parsers
  assert.equal(agentTypes.getTypeParser(PG_OIDS.DATE, 'text')('2026-12-27'), '2026-12-27');
  assert.equal(agentTypes.getTypeParser(PG_OIDS.DATE)('2026-12-27'), '2026-12-27');
  assert.equal(
    agentTypes.getTypeParser(PG_OIDS.TIMESTAMPTZ)('2026-12-27 03:18:44.918204+00'),
    '2026-12-27T03:18:44.918204Z',
  );
  assert.equal(agentTypes.getTypeParser(PG_OIDS.INT8)('9007199254740995'), '9007199254740995');

  // Binary format delegates to base pg types
  assert.equal(agentTypes.getTypeParser(PG_OIDS.DATE, 'binary')('bin'), 'base:1082:bin');
  // Non-overridden OID delegates to base pg types
  assert.equal(agentTypes.getTypeParser(23, 'text')('42'), 'base:23:42');
});

test('Track A options use only 7 PGC_USERSET params and reject PGC_SUSET temp_file_limit', () => {
  const opts = buildTrackAPoolOptions();
  assert.ok(opts.includes('-c default_transaction_read_only=on'));
  assert.ok(opts.includes('-c statement_timeout=3000ms'));
  assert.ok(opts.includes('-c work_mem=4MB'));
  assert.ok(opts.includes('-c max_parallel_workers_per_gather=0'));
  assert.equal(opts.includes('temp_file_limit'), false);

  assert.throws(() => buildTrackAPoolOptions({ temp_file_limit: '32MB' }), /PGC_SUSET/);
  assert.throws(() => buildTrackAPoolOptions({ shared_buffers: '1GB' }), /PGC_POSTMASTER/);
  assert.throws(() => buildTrackASetLocalStatements({ temp_file_limit: '32MB' }), /PGC_SUSET/);
  assert.throws(() => generateTrackBSql({ workMem: "4MB'; DROP TABLE x; --" }), RangeError);
  assert.throws(() => generateTrackBSql({ allowedColumns: [] }), RangeError);

  const stmts = buildTrackASetLocalStatements();
  assert.equal(stmts[0], 'BEGIN TRANSACTION READ ONLY;');
  assert.ok(stmts.includes("SET LOCAL work_mem = '4MB';"));
});

test('Track A and Track B SQL generators satisfy RLS, column GRANT, trigger, and audit invariants', () => {
  const sqlA = generateTrackASql();
  assert.equal(/^\s*CREATE\s+ROLE\b/im.test(sqlA), false);
  assert.ok(sqlA.includes('AFTER UPDATE OR DELETE ON agent_auth.api_keys'));
  assert.ok(sqlA.includes('prev_hash           BYTEA NOT NULL CHECK (octet_length(prev_hash) = 32)'));

  const sqlB = generateTrackBSql({ agentRole: 'ops_ro', appOwnerRole: 'ops_owner' });
  assert.ok(sqlB.includes('CREATE ROLE ops_ro LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS'));
  assert.ok(sqlB.includes('FOR ALL TO ops_owner USING (true) WITH CHECK (true);'));
  assert.ok(sqlB.includes('GRANT SELECT (id, site_code, part_no, status, good_qty, updated_at_utc) ON app.work_orders TO ops_ro;'));
  assert.ok(sqlB.includes('WITH (security_invoker = true, security_barrier = true)'));
  assert.ok(sqlB.includes('AFTER UPDATE OR DELETE ON agent_auth.api_keys'));
  assert.ok(sqlB.includes('PGC_SUSET'));
});

test('Track A immutable allowlist / bounded timeout / read-only options', () => {
  for (const override of [
    { default_transaction_read_only: 'off' },
    { default_transaction_read_only: false },
    { statement_timeout: '0' }, { statement_timeout: '3001ms' },
    { statement_timeout: '3s' }, { lock_timeout: '0ms' },
    { idle_in_transaction_session_timeout: '-1' },
  ]) {
    assert.throws(() => buildTrackAPoolOptions(override), RangeError);
    assert.throws(() => buildTrackASetLocalStatements(override), RangeError);
  }
  assert.ok(buildTrackAPoolOptions({ statement_timeout: '1500ms' }).includes('statement_timeout=1500ms'));
  assert.throws(() => generateTrackBSql({ statementTimeout: '0ms' }), RangeError);
  assert.throws(() => generateTrackBSql({ agentRole: 'app_owner' }), RangeError);
});

test('Track B trusted role scopes and no GUC authority', () => {
  const sql = generateTrackBSql();
  assert.ok(sql.includes('PASSWORD NULL'));
  assert.ok(sql.includes('agent_api.agent_role_scopes'));
  assert.ok(sql.includes('scope.login_role = session_user'));
  assert.ok(sql.includes('scope.scope_value = work_orders.site_code::text'));
  assert.ok(sql.includes('AS RESTRICTIVE FOR SELECT TO agent_ro'));
  assert.ok(sql.includes('REVOKE ALL ON agent_api.agent_role_scopes FROM PUBLIC, agent_ro'));
  assert.equal(sql.includes('app.allowed_scopes'), false);
  assert.equal(sql.includes('current_setting('), false);
  assert.equal(sql.includes('REVOKE ALL ON DATABASE'), false);
  assert.equal(sql.includes('REVOKE ALL ON SCHEMA public'), false);
  assert.ok(sql.includes("NEW.principal_id IS DISTINCT FROM OLD.principal_id"));
});

test('revocation cache requires confirmed LISTEN, authoritative expiry and fresh ticket; disconnect is immediate', () => {
  let t = 1000;
  const cache = createListenRevocationCache({ nowFn: () => t });
  const id = '7K4M2Q9P';
  assert.equal(cache.beginLookup(id), null);
  assert.equal(cache.set(id, { active: true }), false);
  assert.equal(cache.get(id), null);
  cache.onListenerReconnect();
  const insert = (id, expiresAt = t + 30_000) => cache.set(id, { active: true }, {
    expiresAt, ticket: cache.beginLookup(id),
  });
  assert.equal(insert(id, t), false);
  assert.equal(insert(id, t + 10), true);
  assert.deepEqual(cache.get(id), { active: true });
  t += 10;
  assert.equal(cache.get(id), null);
  assert.equal(insert(id), true);
  const stale = cache.beginLookup(id);
  cache.onNotify(id);
  assert.equal(cache.get(id), null);
  assert.equal(cache.set(id, { active: true }, { expiresAt: t + 30_000, ticket: stale }), false);
  assert.equal(insert(id), true);
  const pending = cache.beginLookup(id);
  cache.onListenerDisconnect();
  assert.equal(cache.get(id), null);
  assert.equal(cache.size(), 0);
  assert.equal(insert(id), false);
  cache.onListenerReconnect();
  assert.equal(cache.set(id, { active: true }, { expiresAt: t + 30_000, ticket: pending }), false);
  assert.equal(insert(id), true);
  const snapshot = cache.get(id);
  snapshot.active = false;
  assert.equal(cache.get(id).active, true);
  t += 15000;
  assert.equal(cache.get(id), null);
  assert.throws(() => createListenRevocationCache({ disconnectFailClosedMs: 1 }), RangeError);
  assert.throws(() => createListenRevocationCache({ ttlMs: 15001 }), RangeError);
  assert.equal(insert(id), true);
  assert.equal(cache.beginLookup(id + ' '), null);
  cache.onNotify('malformed'); // unexpected notification invalidates the entire cache
  assert.equal(cache.get(id), null);
  assert.equal(insert(id), true);
  t -= 1; // wall clock rollback invalidates cache until healthy reconnection/time recovers
  assert.equal(cache.get(id), null);
  assert.equal(cache.beginLookup(id), null);
});
