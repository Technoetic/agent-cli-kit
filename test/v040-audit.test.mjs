import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AUDIT_CONTROLS, auditProject } from '../lib/audit.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function auditTemp(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agk-v040-audit-'));
  try {
    for (const [name, content] of Object.entries(files)) {
      fs.writeFileSync(path.join(dir, name), content, 'utf8');
    }
    return auditProject(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('C32 flags SECURITY DEFINER functions without search_path ending in pg_temp', () => {
  assert.equal(AUDIT_CONTROLS.length, 40);
  assert.ok(AUDIT_CONTROLS.some((c) => c.id === 'C32' && c.category === 'postgresql'));
  assert.ok(AUDIT_CONTROLS.some((c) => c.id === 'C33' && c.category === 'packaging'));

  const good = auditTemp({
    'good.sql': `CREATE OR REPLACE FUNCTION app.ok() RETURNS void
  LANGUAGE sql
  SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$ SELECT 1; $$;
CREATE OR REPLACE FUNCTION app.dollar_body() RETURNS text
  LANGUAGE plpgsql SECURITY DEFINER SET search_path TO "$user", public, pg_temp
AS $body$
BEGIN
  -- SECURITY DEFINER mention inside the body is not the header
  RETURN 'x';
END;
$body$;`,
  });
  assert.equal(good.findings_count, 0, JSON.stringify(good.findings));
  assert.equal(good.control_evidence.find((c) => c.control_id === 'C32').status, 'no_observed_violation');

  const bad = auditTemp({
    'bad.sql': `CREATE OR REPLACE FUNCTION app.only_catalog() RETURNS void
  LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog
AS $$ SELECT 1; $$;
CREATE OR REPLACE FUNCTION app.empty_path() RETURNS void
  LANGUAGE sql SECURITY DEFINER SET search_path = ''
AS $$ SELECT 1; $$;
CREATE OR REPLACE FUNCTION app.no_set() RETURNS void
  LANGUAGE sql SECURITY DEFINER
AS $$ SELECT 1; $$;
CREATE OR REPLACE FUNCTION app.not_last() RETURNS void
  LANGUAGE sql SECURITY DEFINER SET search_path = pg_temp, public
AS $$ SELECT 1; $$;`,
  });
  assert.equal(bad.by_control.C32, 4);
  assert.equal(bad.by_control.C28 || 0, 0, 'function-header SET is not session SET');
  for (const finding of bad.findings) assert.equal(finding.file, 'bad.sql');
});

test('C32 pairs standalone ALTER FUNCTION ... SET search_path by function name', () => {
  const goodAlter = auditTemp({
    'alter-good.sql': `CREATE FUNCTION app.f() RETURNS void LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;
ALTER FUNCTION app.f() SET search_path = pg_catalog, pg_temp;`,
  });
  assert.equal(goodAlter.by_control.C32 || 0, 0);

  const badAlter = auditTemp({
    'alter-bad.sql': `CREATE FUNCTION app.f() RETURNS void LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;
ALTER FUNCTION app.f() SET search_path = pg_catalog;`,
  });
  assert.equal(badAlter.by_control.C32, 1);

  const unrelated = auditTemp({
    'unrelated.sql': `CREATE FUNCTION app.f() RETURNS void LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;
ALTER FUNCTION app.other() SET search_path = pg_catalog, pg_temp;`,
  });
  assert.equal(unrelated.by_control.C32, 1);
});

test('C33 flags mutable MCP package runners without exact version pins', () => {
  const manifest = (command, args) => JSON.stringify({
    $schema: 'https://agent-plugins.org/schemas/1.0.0/mcp.schema.json',
    mcpServers: { srv: { type: 'stdio', command, ...(args ? { args } : {}) } },
  });
  const cases = [
    ['npx', ['-y', 'some-mcp-server'], 1],
    ['npx', ['-y', 'some-mcp-server@1.2.3'], 0],
    ['npx', ['-y', '@scope/pkg@1.2.3'], 0],
    ['npx', ['-y', '@scope/pkg'], 1],
    ['npx', ['-y', 'pkg@latest'], 1],
    ['npx', ['-y', 'pkg@^1.2.3'], 1],
    ['npx', ['-y', 'git+https://github.com/example/mcp.git'], 1],
    ['npx', ['-p', 'pkg@1.2.3', 'run-cmd'], 0],
    ['npx', ['-p', 'pkg', 'run-cmd'], 1],
    ['uvx', ['some-mcp'], 1],
    ['uvx', ['some-mcp==1.2.3'], 0],
    ['uvx', ['--from', 'pkg==1.0.0', 'pkg'], 0],
    ['pnpm', ['dlx', 'some-mcp'], 1],
    ['pnpm', ['dlx', 'some-mcp@1.2.3'], 0],
    ['bunx', ['some-mcp@latest'], 1],
    ['bunx', ['some-mcp@1.2.3'], 0],
    ['pipx', ['run', 'some-mcp==1.0.0'], 0],
    ['pipx', ['run', 'some-mcp'], 1],
    ['./bin/server', ['${PLUGIN_ROOT}/config.json'], 0],
  ];
  for (const [command, args, expected] of cases) {
    const report = auditTemp({ 'mcp.json': manifest(command, args) });
    assert.equal(report.by_control.C33 || 0, expected, `${command} ${args.join(' ')}`);
    assert.equal(report.by_control.C25 || 0, 0, `${command} ${args.join(' ')} should remain schema-valid`);
  }
});

test('v0.4.0 fixtures: good-service measures C32/C33 clean, bad-service triggers all 40', () => {
  const good = auditProject(path.join(root, 'examples/good-service'));
  assert.equal(good.findings_count, 0, JSON.stringify(good.findings));
  assert.equal(good.controls_total, 40);
  assert.equal(good.control_evidence.find((c) => c.control_id === 'C32').status, 'no_observed_violation');
  assert.equal(good.control_evidence.find((c) => c.control_id === 'C33').status, 'no_observed_violation');

  const bad = auditProject(path.join(root, 'examples/bad-service'));
  const missing = AUDIT_CONTROLS.map((c) => c.id).filter((id) => (bad.by_control[id] || 0) < 1);
  assert.deepEqual(missing, []);
  assert.ok((bad.by_control.C32 || 0) >= 2);
  assert.ok((bad.by_control.C33 || 0) >= 1);
});
