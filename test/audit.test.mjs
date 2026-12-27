import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AUDIT_CONTROLS, auditProject } from '../lib/audit.mjs';
import { scaffoldAgentCliProject } from '../lib/scaffold.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('examples/good-service passes all 24 controls with 0 findings', () => {
  const report = auditProject(path.join(root, 'examples/good-service'));
  assert.equal(report.ok, true);
  assert.equal(report.controls_total, 24);
  assert.equal(report.scanned_files, 2);
  assert.equal(report.findings_count, 0);
});

test('examples/bad-service triggers all 24/24 controls (zero dead audit rules)', () => {
  const report = auditProject(path.join(root, 'examples/bad-service'));
  assert.equal(report.ok, false);
  const missing = AUDIT_CONTROLS.map((c) => c.id).filter((id) => (report.by_control[id] || 0) < 1);
  assert.deepEqual(missing, []);
});

test('scaffolded starter project passes 24/24 audit controls with 0 findings', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agk-scaffold-'));
  try {
    const res = scaffoldAgentCliProject({
      outDir: tmpDir,
      vendor: 'ops',
      targetHost: 'api.example.com',
      resources: ['work-orders', 'inventory'],
    });
    assert.equal(res.ok, true);
    assert.ok(res.files_written.includes('.gitleaks.toml'));
    assert.ok(res.files_written.includes('sql/track-a-managed-pg.sql'));
    assert.ok(res.files_written.includes('sql/track-b-dedicated-pg.sql'));

    const audit = auditProject(tmpDir);
    assert.equal(audit.ok, true, `Scaffold had unexpected findings: ${JSON.stringify(audit.findings)}`);
    assert.equal(audit.findings_count, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('auditor ignores block comments, supports custom view schemas for C17, and catches multi-line C18/C22/C06(!==)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agk-audit-edge-'));
  try {
    // Clean file with block comment mentioning risky patterns + custom API view schema
    fs.writeFileSync(
      path.join(tmpDir, 'clean.mjs'),
      `/* Do not use http://bad.example.org or pg.types.setTypeParser(1184, v => v) */\nexport const endpoint = 'https://api.example.com/v1/ro';\n`,
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmpDir, 'custom-schema.sql'),
      [
        'GRANT SELECT (id, status) ON app.orders TO ro_user;',
        'CREATE VIEW custom_ro.v1_orders WITH (security_invoker = true, security_barrier = true) AS SELECT id, status FROM app.orders;',
        'GRANT SELECT ON custom_ro.v1_orders TO ro_user;',
      ].join('\n'),
      'utf8',
    );
    const cleanAudit = auditProject(tmpDir);
    assert.equal(cleanAudit.findings_count, 0, JSON.stringify(cleanAudit.findings));

    // Multi-line C18 trigger + multi-line C22 + C06 !==
    fs.writeFileSync(
      path.join(tmpDir, 'multiline-bad.sql'),
      'CREATE TRIGGER t\n  AFTER\n  UPDATE ON agent_auth.api_keys\n  FOR EACH ROW EXECUTE FUNCTION fn();\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmpDir, 'multiline-bad.mjs'),
      'export function check(req, res, expectedDigest, actual) {\n  if (expectedDigest !== actual) {\n    return false;\n  }\n  if (!req.authorized) {\n    res.status(200).json([]);\n  }\n}\n',
      'utf8',
    );
    const badAudit = auditProject(tmpDir);
    assert.ok((badAudit.by_control.C18 || 0) >= 1, 'Expected multi-line C18 match');
    assert.ok((badAudit.by_control.C22 || 0) >= 1, 'Expected multi-line C22 match');
    assert.ok((badAudit.by_control.C06 || 0) >= 1, 'Expected !== C06 match');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
