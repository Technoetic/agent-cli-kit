#!/usr/bin/env node
// Anti-silent-skip test runner: discovers all test/*.test.mjs files, executes node --test,
// and fails if any test fails, is skipped, is cancelled, or if 0 tests executed.

import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const testDir = path.join(root, 'test');

const testFiles = fs.readdirSync(testDir)
  .filter((f) => f.endsWith('.test.mjs'))
  .sort()
  .map((f) => path.join('test', f));

if (testFiles.length === 0) {
  console.error('FAIL: No test/*.test.mjs files found.');
  process.exit(1);
}

const res = spawnSync(process.execPath, ['--test', '--test-reporter=tap', ...testFiles], {
  cwd: root,
  encoding: 'utf8',
});

const output = `${res.stdout || ''}${res.stderr || ''}`;
process.stdout.write(output);

const testsMatch = /^# tests (\d+)$/m.exec(output);
const passMatch = /^# pass (\d+)$/m.exec(output);
const failMatch = /^# fail (\d+)$/m.exec(output);
const skipMatch = /^# skipped (\d+)$/m.exec(output);
const cancelledMatch = /^# cancelled (\d+)$/m.exec(output);

const total = testsMatch ? Number(testsMatch[1]) : 0;
const passed = passMatch ? Number(passMatch[1]) : 0;
const failed = failMatch ? Number(failMatch[1]) : 0;
const skipped = skipMatch ? Number(skipMatch[1]) : 0;
const cancelled = cancelledMatch ? Number(cancelledMatch[1]) : 0;

if (res.status !== 0 || total === 0 || failed > 0 || skipped > 0 || cancelled > 0 || passed !== total) {
  console.error(
    `FAIL: manifest gate rejected run (exit=${res.status}, total=${total}, pass=${passed}, fail=${failed}, skipped=${skipped}, cancelled=${cancelled})`,
  );
  process.exit(1);
}

console.log(`PASS: ${testFiles.length} test files, ${passed}/${total} tests passed, 0 skipped, 0 cancelled.`);
