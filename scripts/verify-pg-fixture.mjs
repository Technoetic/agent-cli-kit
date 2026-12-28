#!/usr/bin/env node
// Opt-in, disposable loopback-only PostgreSQL 17/18 service fixture.
// Invokes actual CLI-generated Track B DDL, then authenticates each synthetic login.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const env = process.env;
assert.equal(env.AGENT_CLI_KIT_PG_FIXTURE, '1', 'Explicit disposable-service fixture opt-in required');
assert.equal(env.PGHOST, '127.0.0.1', 'Loopback-only fixture');
assert.equal(env.PGDATABASE, 'app_db', 'Disposable app_db database required');
assert.equal(env.PGUSER, 'postgres', 'Disposable fixture admin required');
const childEnv = Object.fromEntries(Object.entries(env).filter(([k]) => !k.startsWith('PG')));
Object.assign(childEnv, { PGHOST: '127.0.0.1', PGPORT: env.PGPORT || '5432',
  PGDATABASE: 'app_db', PGUSER: 'postgres', PGPASSWORD: env.PGPASSWORD ?? '', PGCONNECT_TIMEOUT: '5' });
function sql(statement, { user = 'postgres', password = childEnv.PGPASSWORD, denied = false, label } = {}) {
  const res = spawnSync('psql', ['-X', '-A', '-t', '-q', '-v', 'ON_ERROR_STOP=1'], {
    input: statement, encoding: 'utf8', timeout: 20_000,
    env: { ...childEnv, PGUSER: user, PGPASSWORD: password },
  });
  assert.equal(res.error, undefined, label ?? 'psql execution failed');
  if (denied) {
    assert.notEqual(res.status, 0, label);
    assert.match(res.stderr, /permission denied|violates row-level security|read-only transaction/i, label);
    return '';
  }
  if (res.status !== 0) throw new Error(label ?? 'fixture SQL setup failed');
  return res.stdout.trim();
}
const cli = spawnSync(process.execPath, ['bin/agent-cli-kit.mjs', 'pg-sql', '--track', 'b'],
  { cwd: root, encoding: 'utf8', timeout: 20_000 });
assert.equal(cli.status, 0, 'actual CLI SQL generation');
const generated = JSON.parse(cli.stdout);
assert.equal(generated.ok, true);
assert.match(generated.sql, /session_user/);
const version = Number(sql('SHOW server_version_num;'));
assert.ok(version >= 170000 && version < 190000, 'PostgreSQL 17/18 only');
assert.equal(sql("SELECT count(*) FROM pg_roles WHERE rolname IN ('agent_ro','app_owner','agent_fixture_b');"), '0');
assert.equal(sql("SELECT count(*) FROM pg_namespace WHERE nspname IN ('app','agent_api','agent_auth','agent_audit');"), '0');

const passwordA = randomBytes(24).toString('hex');
const passwordB = randomBytes(24).toString('hex');
const ownerPassword = randomBytes(24).toString('hex');
const owner = { user: 'app_owner', password: ownerPassword };
sql(`CREATE ROLE app_owner LOGIN PASSWORD '${ownerPassword}';
CREATE SCHEMA app AUTHORIZATION app_owner;
CREATE TABLE app.work_orders (
  id integer PRIMARY KEY, site_code text NOT NULL, part_no text,
  status text, good_qty integer, updated_at_utc timestamptz, private_note text
);
ALTER TABLE app.work_orders OWNER TO app_owner;
INSERT INTO app.work_orders VALUES
 (1,'A','part-a','ready',1,now(),'private-a'),
 (2,'B','part-b','ready',2,now(),'private-b');`, { label: 'fixture source setup' });
assert.equal(sql('SELECT count(*) FROM app.work_orders;', owner), '2');
sql(generated.sql, { label: 'generated Track B DDL execution' });
assert.equal(sql('SELECT count(*) FROM app.work_orders;', owner), '2');
sql(`ALTER ROLE agent_ro PASSWORD '${passwordA}';
CREATE ROLE agent_fixture_b LOGIN IN ROLE agent_ro PASSWORD '${passwordB}';
ALTER ROLE agent_fixture_b SET default_transaction_read_only=on;`, { label: 'synthetic login setup' });
const a = { user: 'agent_ro', password: passwordA };
const b = { user: 'agent_fixture_b', password: passwordB };
assert.equal(sql('SELECT session_user;', a), 'agent_ro');
assert.equal(sql('SELECT session_user;', b), 'agent_fixture_b');
assert.equal(sql('SELECT count(*) FROM agent_api.v1_work_orders;', a), '0');
sql("INSERT INTO agent_api.agent_role_scopes VALUES ('agent_ro','A'),('agent_fixture_b','B');");
assert.equal(sql('SELECT site_code FROM agent_api.v1_work_orders;', a), 'A');
assert.equal(sql('SELECT site_code FROM agent_api.v1_work_orders;', b), 'B');
assert.equal(sql("SET app.allowed_scopes='A,B'; SELECT site_code FROM app.work_orders;", a), 'A');
assert.equal(sql("SET ROLE agent_ro; SET app.allowed_scopes='A,B'; SELECT site_code FROM agent_api.v1_work_orders;", b), 'B');
assert.equal(sql('SELECT scope_value FROM agent_api.agent_role_scopes;', a), 'A');
sql('SELECT private_note FROM app.work_orders;', { ...a, denied: true, label: 'private column blocked' });
sql("SET default_transaction_read_only=off; INSERT INTO agent_api.agent_role_scopes VALUES ('agent_ro','B');",
  { ...a, denied: true, label: 'role map write blocked even after changing read-only default' });
sql("SET default_transaction_read_only=off; UPDATE app.work_orders SET status='changed';",
  { ...a, denied: true, label: 'source write blocked even after changing read-only default' });
assert.equal(sql("CREATE POLICY fixture_public ON app.work_orders FOR SELECT TO PUBLIC USING (true); SELECT count(*) FROM app.work_orders;"), '2');
assert.equal(sql('SELECT site_code FROM agent_api.v1_work_orders;', a), 'A');
assert.equal(sql('SELECT session_user;', owner), 'app_owner');
assert.equal(sql('SELECT count(*) FROM app.work_orders;', owner), '2');
sql("DELETE FROM agent_api.agent_role_scopes WHERE login_role='agent_ro';");
assert.equal(sql('SELECT count(*) FROM agent_api.v1_work_orders;', a), '0');
assert.ok(typeof generated.privilege_audit_sql === 'string' && generated.privilege_audit_sql.includes('pg_read_server_files'));
const privAuditOut = sql(generated.privilege_audit_sql, { label: 'PG_PRIVILEGE_AUDIT_SQL execution' });
assert.ok(!privAuditOut.split(/\r?\n/).some((line) => line.startsWith('agent_ro|')), 'agent_ro must not appear in over-privileged role audit');
console.log(`PASS: PostgreSQL ${version} generated Track B DDL + authenticated login/tenant/privilege controls.`);
