import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { AUDIT_CONTROLS, auditProject } from '../lib/audit.mjs';
import { EXIT_CODES } from '../lib/errors.mjs';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
function temporary(fn) {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'agk-audit-evidence-'));
  try { fn(folder); }
  finally { fs.rmSync(folder, { recursive: true, force: true }); }
}
function run(args) {
  const p = spawnSync(process.execPath, [path.join(root, 'bin/agent-cli-kit.mjs'), ...args], { encoding: 'utf8' });
  return { status: p.status, stdout: p.stdout, json: JSON.parse(p.stdout) };
}
function controls(report) {
  assert.equal(report.report_schema, 'agent-cli-kit/audit/v2');
  assert.deepEqual(report.control_evidence.map(r => r.control_id), AUDIT_CONTROLS.map(r => r.id));
  assert.equal(report.runtime_verification, 'not_run');
  for (const row of report.control_evidence) {
    assert.ok(['observed_violation', 'no_observed_violation', 'unmeasured'].includes(row.status));
    assert.ok(Number.isSafeInteger(row.examined_files) && row.examined_files >= 0);
    assert.equal(row.findings_count, report.by_control[row.control_id] || 0);
    assert.equal(row.examined_files === 0, row.status === 'unmeasured');
  }
}
test('empty, comment-only, configuration-only, oversized-only and malformed UTF-8 cannot be a clean verdict', () => {
  for (const file of [null, ['empty.mjs', ''], ['comment.mjs', '// fetch()'],
    ['flags.json', '{"token":"hidden"}'], ['oversize.js', Buffer.alloc(1024 * 1024 + 1)],
    ['invalid.mjs', Buffer.from([0xff, 0xfe])]]) {
    temporary(folder => {
      if (file) fs.writeFileSync(path.join(folder, file[0]), file[1]);
      const r = auditProject(folder);
      controls(r);
      assert.equal(r.ok, false);
      assert.equal(r.verdict, 'incomplete');
      assert.equal(r.incomplete, true);
      assert.equal(r.unmeasured_controls.length, 36);
      assert.equal(r.scanned_files, file && /empty|comment|flags/.test(file[0]) ? 1 : 0);
      const check = run(['audit', '--project', folder, '--fail-on-incomplete']);
      assert.equal(check.status, EXIT_CODES.TEMPFAIL);
      assert.equal(check.json.verdict, 'incomplete');
    });
  }
});
test('candidate scope is measured per control, not all 36 simply because a file was read', () => temporary(folder => {
  fs.writeFileSync(path.join(folder, 'client.mjs'), 'export const url = "https://example.invalid";\n');
  const r = auditProject(folder);
  controls(r);
  assert.equal(r.ok, true); // legacy compatibility only
  assert.equal(r.verdict, 'incomplete');
  assert.equal(r.control_evidence.find(c => c.control_id === 'C10').status, 'no_observed_violation');
  assert.equal(r.control_evidence.find(c => c.control_id === 'C16').status, 'unmeasured');
  assert.equal(r.scanned_files, 1);
}));
test('observed finding and incomplete scope coexist, source text not exposed', () => temporary(folder => {
  const sensitive = 'synthetic-secret-marker-12345';
  fs.writeFileSync(path.join(folder, 'client.mjs'), 'const u = "http://example.invalid/?token=' + sensitive + '";\n');
  fs.writeFileSync(path.join(folder, 'invalid.sql'), Buffer.from([0xff]));
  const r = run(['audit', '--project', folder, '--fail-on-finding', '--fail-on-incomplete']);
  controls(r.json);
  assert.equal(r.status, EXIT_CODES.DATAERR);
  assert.equal(r.json.verdict, 'findings');
  assert.equal(r.json.incomplete, true);
  assert.equal(r.json.scanned_files, 1);
  assert.ok(r.json.incomplete_reasons.includes('incomplete_file_scan'));
  assert.ok(r.json.findings.some(f => f.control_id === 'C11' && f.line === 1));
  assert.equal(r.stdout.includes(sensitive), false);
  assert.equal(r.stdout.includes(folder), false);
}));
