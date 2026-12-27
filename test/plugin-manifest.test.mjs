import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { auditProject } from '../lib/audit.mjs';
import {
  buildPortableMcpManifest,
  buildPortablePluginManifest,
  validatePortableMcpManifest,
  validatePortablePluginManifest,
  validateSkillMarkdown,
} from '../lib/plugin-manifest.mjs';
import { scaffoldAgentCliProject } from '../lib/scaffold.mjs';

test('portable plugin/mcp manifests validate; closed-schema violations fail', () => {
  const plugin = buildPortablePluginManifest({ name: 'agk-read-cli', description: 'Read only.' });
  assert.deepEqual(validatePortablePluginManifest(plugin), []);
  assert.ok(validatePortablePluginManifest({ ...plugin, displayName: 'x' }).length > 0);
  assert.ok(validatePortablePluginManifest({ ...plugin, name: 'Bad--Name' }).length > 0);
  assert.deepEqual(validatePortableMcpManifest(buildPortableMcpManifest()), []);
  assert.ok(validatePortableMcpManifest(buildPortableMcpManifest({
    remote: { type: 'streamable-http', url: 'http://example.com/mcp' },
  })).length > 0);
  assert.ok(validatePortableMcpManifest(buildPortableMcpManifest({
    local: { type: 'stdio', command: '../escape' },
  })).length > 0);
  assert.deepEqual(validatePortableMcpManifest(buildPortableMcpManifest({
    local: { type: 'stdio', command: './bin/server', args: ['${PLUGIN_ROOT}/config.json'] },
  })), []);
});

test('Agent Skills constraints: name, description, directory, body lines', () => {
  const good = '---\nname: my-skill\ndescription: Does a thing. Use when needed.\n---\n\n# My Skill\n';
  assert.deepEqual(validateSkillMarkdown(good, 'my-skill'), []);
  assert.ok(validateSkillMarkdown(good, 'other-dir').length > 0);
  assert.ok(validateSkillMarkdown(good.replace('my-skill', 'My_Skill'), 'My_Skill').length > 0);
  const longDesc = `---\nname: my-skill\ndescription: ${'x'.repeat(1025)}\n---\nbody\n`;
  assert.ok(validateSkillMarkdown(longDesc, 'my-skill').some((i) => i.includes('1024')));
  const longBody = `---\nname: my-skill\ndescription: ok\n---\n${'line\n'.repeat(501)}`;
  assert.ok(validateSkillMarkdown(longBody, 'my-skill').some((i) => i.includes('500 lines')));
  assert.ok(validateSkillMarkdown('# no frontmatter\n', 'my-skill').length > 0);
});

test('scaffold --plugin-manifests dual-emits portable + Claude manifests, audit-clean', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agk-plugin-'));
  try {
    const res = scaffoldAgentCliProject({ outDir: tmpDir, pluginManifests: true });
    for (const rel of ['plugin.json', 'mcp.json', '.claude-plugin/plugin.json', 'skills/agk-read-cli/SKILL.md']) {
      assert.ok(res.files_written.includes(rel), `missing ${rel}`);
      assert.ok(fs.existsSync(path.join(tmpDir, rel)), `not on disk ${rel}`);
    }
    const report = auditProject(tmpDir);
    assert.equal(report.findings_count, 0, JSON.stringify(report.by_control));
    const c25 = report.control_evidence.find((c) => c.control_id === 'C25');
    const c26 = report.control_evidence.find((c) => c.control_id === 'C26');
    assert.equal(c25.status, 'no_observed_violation');
    assert.equal(c26.status, 'no_observed_violation');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('scaffold default output is unchanged (no plugin manifests)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agk-plain-'));
  try {
    const res = scaffoldAgentCliProject({ outDir: tmpDir });
    assert.ok(!res.files_written.includes('plugin.json'));
    assert.ok(!fs.existsSync(path.join(tmpDir, 'plugin.json')));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
