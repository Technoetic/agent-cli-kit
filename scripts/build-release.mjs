// Produce a deterministic release archive of the verified Git commit, not the worktree.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dest = process.argv[2];
if (!dest) throw new Error('Usage: node scripts/build-release.mjs OUTPUT_DIR');
const out = path.resolve(dest);
const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim();
const sha = git('rev-parse', 'HEAD');
const {version} = JSON.parse(git('show', sha + ':package.json'));
if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error('Invalid release version');
const base = 'agent-cli-kit-' + version;
const file = base + '.zip';
const notes = git('show', sha + ':docs/releases/v' + version + '.md');
if (!notes.startsWith('# Agent CLI Kit v' + version + '\n')) throw new Error('Release notes version mismatch');
fs.mkdirSync(out, {recursive: true});
if (fs.readdirSync(out).length) throw new Error('Output directory must be empty');
execFileSync('git', ['archive', '--format=zip', '-0', '--prefix=' + base + '/', '--output=' + path.join(out,file), sha], {cwd: root});
const digest = createHash('sha256').update(fs.readFileSync(path.join(out,file))).digest('hex');
fs.writeFileSync(path.join(out,'SHA256SUMS'), digest + '  ' + file + '\n');
console.log(JSON.stringify({version,commit:sha,file,sha256:digest}));
