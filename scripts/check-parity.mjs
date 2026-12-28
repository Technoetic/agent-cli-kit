#!/usr/bin/env node
// Doc-code parity, manifest alignment, SVG/key integrity, and generic public-repo hygiene gate.
// Optional organization-specific blocklist regexes can be supplied externally via
// AGENT_CLI_KIT_PRIVACY_BLOCKLIST_FILE (one regex per line, outside this public repository).

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AUDIT_CONTROLS, auditProject } from '../lib/audit.mjs';
import { EXIT_CODES } from '../lib/errors.mjs';
import { parseAndVerifyKey } from '../lib/key.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const errors = [];

function check(cond, msg) {
  if (!cond) errors.push(msg);
}

function readJson(rel) {
  return JSON.parse(fs.readFileSync(path.join(root, rel), 'utf8'));
}

// 1. Version & metadata sync across package.json and all 3 host plugin manifests
const pkg = readJson('package.json');
const agy = readJson('plugin.json');
const claude = readJson('.claude-plugin/plugin.json');
const claudeMkt = readJson('.claude-plugin/marketplace.json');
const codex = readJson('.codex-plugin/plugin.json');
const codexMkt = readJson('.agents/plugins/marketplace.json');

for (const [label, ver] of [
  ['plugin.json', agy.version],
  ['.claude-plugin/plugin.json', claude.version],
  ['.claude-plugin/marketplace.json', claudeMkt.plugins?.[0]?.version],
  ['.codex-plugin/plugin.json', codex.version],
]) {
  check(ver === pkg.version, `Version mismatch: ${label} (${ver}) !== package.json (${pkg.version})`);
}
// Display labels can change without renaming the installed command or plugins.
const command = 'agent-cli-kit';
const product = 'CLI Kit';
const slug = 'Technoetic/cli-kit';
const homepage = 'https://github.com/' + slug;
check(pkg.homepage === homepage && pkg.repository?.url === homepage + '.git', 'Package repository URL mismatch');
for (const manifest of [agy, claude, codex]) {
  check(manifest.homepage === homepage && manifest.repository === homepage, 'Plugin repository URL mismatch');
}
const releaseWorkflow = fs.readFileSync(path.join(root, '.github/workflows/release.yml'), 'utf8');
check(releaseWorkflow.includes("github.repository == '" + slug + "'"), 'Release repository guard mismatch');
for (const manifest of [pkg, agy, claude, codex, claudeMkt.plugins?.[0], codexMkt.plugins?.[0]]) {
  check(manifest?.name === command, 'Package, plugin and marketplace IDs must remain agent-cli-kit');
}
check(pkg.bin?.[command] === './bin/agent-cli-kit.mjs', 'Unexpected CLI entry point');
for (const listing of [agy, codex.interface, codexMkt.interface]) {
  check(listing?.displayName === product, 'Plugin display name must be CLI Kit');
}
for (const file of ['README.md', 'README.en.md', 'llms.txt', 'skills/agent-cli-kit/SKILL.md']) {
  const body = fs.readFileSync(path.join(root, file), 'utf8');
  const title = body.match(/^# .+$/m)?.[0];
  if (file.startsWith('README')) {
    check(body.replaceAll('\r\n', '\n').includes('git clone ' + homepage + '.git\ncd cli-kit\n'), file + ' clone steps mismatch');
  }
  check(title === '# ' + product, file + ' needs the CLI Kit title');
}
const notes = fs.readFileSync(path.join(root, 'docs/releases/v' + pkg.version + '.md'), 'utf8');
check(notes.split(/\r?\n/, 1)[0] === '# ' + product + ' v' + pkg.version, 'Release notes title mismatch');

const ALLOWED_AGY_KEYS = new Set([
  'name', 'displayName', 'version', 'description', 'logo', 'suggestedPrompts', 'author', 'homepage', 'repository', 'disabled',
]);
for (const k of Object.keys(agy)) {
  check(ALLOWED_AGY_KEYS.has(k), `Unexpected top-level key in plugin.json: "${k}"`);
}
check(Array.isArray(agy.suggestedPrompts) && agy.suggestedPrompts.length <= 3, 'plugin.json suggestedPrompts should have <= 3 items');
check(fs.existsSync(path.join(root, agy.logo)), `plugin.json logo missing: ${agy.logo}`);
check(!pkg.dependencies || Object.keys(pkg.dependencies).length === 0, 'package.json must have 0 runtime dependencies');

// 2. Control parity (lib/audit.mjs <-> docs/controls.md)
const controlsDoc = fs.readFileSync(path.join(root, 'docs/controls.md'), 'utf8');
check(AUDIT_CONTROLS.length === 42, `Expected 42 audit controls, got ${AUDIT_CONTROLS.length}`);
for (const c of AUDIT_CONTROLS) {
  check(controlsDoc.includes(`\`${c.id}\``), `docs/controls.md missing control ${c.id}`);
}

// 3. Exit code parity (lib/errors.mjs <-> docs/exit-codes.md)
const exitDoc = fs.readFileSync(path.join(root, 'docs/exit-codes.md'), 'utf8');
for (const [name, code] of Object.entries(EXIT_CODES)) {
  check(exitDoc.includes(`\`${code}\``) && exitDoc.includes(`\`${name}\``), `docs/exit-codes.md missing ${name} (${code})`);
}

// 4. Verify documentation example key CRC32 in README.md and docs/architecture.svg
const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
const archSvg = fs.readFileSync(path.join(root, 'docs/architecture.svg'), 'utf8');
const logoSvg = fs.readFileSync(path.join(root, 'assets/logo.svg'), 'utf8');
const docKeyMatch = /agk_ro_live_[0-9A-HJKMNP-TV-Z]{8}_[0-9A-Za-z]{49}/.exec(readme);
check(Boolean(docKeyMatch), 'README.md missing 70-byte example key');
if (docKeyMatch) {
  const verified = parseAndVerifyKey(docKeyMatch[0], { vendor: 'agk', expectedEnv: 'live' });
  check(verified.ok, `README.md example key failed CRC32 verification: ${verified.reason}`);
  check(archSvg.includes(verified.checksum), `docs/architecture.svg checksum does not match verified README example key (${verified.checksum})`);
}
check(logoSvg.includes('<svg') && logoSvg.includes('</svg>'), 'assets/logo.svg invalid');
check(archSvg.includes('<svg') && archSvg.includes('</svg>'), 'docs/architecture.svg invalid');

// 5. Verify local markdown links in README.md
for (const m of readme.matchAll(/\]\((?!https?:\/\/|#)([^)]+)\)/g)) {
  const target = m[1].split('#')[0];
  check(fs.existsSync(path.join(root, target)), `Broken README.md link: ${target}`);
}

// 6. Verify good/bad fixtures
const goodRes = auditProject(path.join(root, 'examples/good-service'));
check(goodRes.findings_count === 0, `examples/good-service had ${goodRes.findings_count} unexpected findings`);
const badRes = auditProject(path.join(root, 'examples/bad-service'));
for (const c of AUDIT_CONTROLS) {
  check((badRes.by_control[c.id] || 0) >= 1, `examples/bad-service failed to trigger control ${c.id}`);
}

// 7. Generic public-repo secret & workstation path hygiene gate (zero org-specific strings committed)
const HYGIENE_PATTERNS = [
  /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/,
  /[A-Z]:\\Users\\[A-Za-z0-9._-]+\\/,
  /\/Users\/[A-Za-z0-9._-]+\/(?:\.ssh|\.aws|\.config)/,
];

const externalBlocklistPath = process.env.AGENT_CLI_KIT_PRIVACY_BLOCKLIST_FILE;
if (externalBlocklistPath && fs.existsSync(externalBlocklistPath)) {
  for (const line of fs.readFileSync(externalBlocklistPath, 'utf8').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    HYGIENE_PATTERNS.push(new RegExp(trimmed, 'i'));
  }
}

function walkAllText(dir) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    if (ent.name === '.git' || ent.name === 'node_modules') continue;
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      walkAllText(full);
    } else if (ent.isFile()) {
      const rel = path.relative(root, full).replace(/\\/g, '/');
      if (rel === 'scripts/check-parity.mjs') continue;
      const content = fs.readFileSync(full, 'utf8');
      for (const re of HYGIENE_PATTERNS) {
        if (re.test(content)) {
          errors.push(`Hygiene violation in ${rel}: matched ${re}`);
        }
      }
    }
  }
}
walkAllText(root);

if (errors.length > 0) {
  for (const e of errors) console.error(`FAIL: ${e}`);
  process.exit(1);
}

console.log(
  `PASS: parity OK (v${pkg.version}, 3 host manifests synced, ${AUDIT_CONTROLS.length}/42 controls, good=0 observed findings, bad=42/42 triggered controls, 0 hygiene violations).`,
);
