import assert from 'node:assert/strict';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { AUDIT_CONTROLS, auditProject } from '../lib/audit.mjs';
import { buildSarifReport, findingFingerprint } from '../lib/sarif.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const badReport = () => auditProject(path.join(root, 'examples/bad-service'));

test('SARIF 2.1.0 shape: rules for every control, fingerprinted results', () => {
  const report = badReport();
  const sarif = buildSarifReport(report, { version: '0.3.0' });
  assert.equal(sarif.version, '2.1.0');
  const run = sarif.runs[0];
  assert.equal(run.tool.driver.rules.length, AUDIT_CONTROLS.length);
  assert.equal(run.tool.driver.informationUri, 'https://github.com/Technoetic/cli-kit');
  assert.equal(run.results.length, report.findings_count);
  for (const result of run.results) {
    assert.match(result.partialFingerprints['agentCliKit/v1'], /^[0-9a-f]{64}$/);
    assert.ok(result.locations[0].physicalLocation.region.startLine >= 1);
    assert.equal(result.baselineState, undefined);
  }
  assert.equal(run.properties.runtime_verification, 'not_run');
});

test('baseline marks unchanged/new/absent without dropping results', () => {
  const report = badReport();
  const baseline = buildSarifReport(report, { version: '0.3.0' });
  const same = buildSarifReport(report, { baseline, version: '0.3.0' });
  assert.ok(same.runs[0].results.every((r) => r.baselineState === 'unchanged'));

  const trimmed = { ...report, findings: report.findings.slice(1), findings_count: report.findings_count - 1 };
  const diff = buildSarifReport(trimmed, { baseline, version: '0.3.0' });
  const states = diff.runs[0].results.map((r) => r.baselineState);
  assert.equal(states.filter((s) => s === 'absent').length, 1);
  assert.equal(states.filter((s) => s === 'unchanged').length, trimmed.findings.length);

  const fresh = buildSarifReport(report, {
    baseline: { runs: [{ results: [] }] },
    version: '0.3.0',
  });
  assert.ok(fresh.runs[0].results.every((r) => r.baselineState === 'new'));
});

test('suppressions require justification + expiry; expired ones do not suppress', () => {
  const report = badReport();
  const fp = findingFingerprint(report.findings[0], 0);
  const now = Date.parse('2026-12-27T00:00:00Z');
  const active = buildSarifReport(report, {
    suppressions: [{ fingerprint: fp, justification: 'accepted fixture risk', expiresAt: '2027-01-27T00:00:00Z' }],
    now,
    version: '0.3.0',
  });
  const suppressed = active.runs[0].results.filter((r) => r.suppressions);
  assert.equal(suppressed.length, 1);
  assert.equal(suppressed[0].suppressions[0].kind, 'external');

  const expired = buildSarifReport(report, {
    suppressions: [{ fingerprint: fp, justification: 'old', expiresAt: '2026-12-01T00:00:00Z' }],
    now,
    version: '0.3.0',
  });
  assert.equal(expired.runs[0].results.filter((r) => r.suppressions).length, 0);
  assert.ok(expired.runs[0].results.some((r) => r.properties?.suppressionExpired));

  assert.throws(() => buildSarifReport(report, {
    suppressions: [{ fingerprint: fp, expiresAt: '2027-01-01T00:00:00Z' }], now,
  }), /justification/);
  assert.throws(() => buildSarifReport(report, {
    suppressions: [{ fingerprint: fp, justification: 'x' }], now,
  }), /expiresAt/);
});
