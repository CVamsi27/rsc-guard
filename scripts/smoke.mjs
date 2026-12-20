#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const projectRoot = path.resolve(fileURLToPath(new URL('..', import.meta.url)));
const vulnFixture = path.join(projectRoot, 'test', 'fixtures', 'nextjs-app');
const cleanFixture = path.join(projectRoot, 'test', 'fixtures', 'nextjs-clean');
const base = realpathSync(mkdtempSync(path.join(os.tmpdir(), 'rsc-guard-smoke-')));

try {
  const packOut = run('npm', ['pack', '--json', '--pack-destination', base], projectRoot, 120_000);
  const pack = JSON.parse(packOut.stdout)[0];
  const tarball = path.join(base, pack.filename);
  const files = pack.files.map((f) => f.path);
  for (const required of ['dist/cli/main.js', 'README.md', 'LICENSE', 'docs/spec.md', 'package.json']) {
    assert(files.includes(required), `tarball is missing ${required}`);
  }
  for (const file of files) {
    assert(!file.startsWith('src/') && !file.startsWith('test/') && !file.startsWith('scripts/'), `tarball unexpectedly contains ${file}`);
  }
  assert(existsSync(tarball), 'tarball missing');
  console.log(`Tarball ${pack.filename}: ${files.length} files, ${Math.round(pack.size / 1024)} kB`);

  const consumer = path.join(base, 'consumer');
  mkdirSync(consumer, { recursive: true });
  writeFileSync(path.join(consumer, 'package.json'), JSON.stringify({ name: 'smoke-consumer', private: true }));
  run('npm', ['install', '--no-audit', '--no-fund', '--silent', tarball], consumer, 120_000);

  const verRes = run('npx', ['rsc-guard', '--version'], consumer, 60_000);
  console.log(`$ npx rsc-guard --version → ${verRes.stdout.trim()}`);

  const rulesRes = run('npx', ['rsc-guard', 'rules'], consumer, 60_000);
  assert(rulesRes.stdout.includes('rsc/prop-over-serialization'), 'rules output missing rsc/prop-over-serialization');
  console.log('$ npx rsc-guard rules → exit 0');

  const vulnRes = spawnSync('npx', ['rsc-guard', 'scan', vulnFixture, '--format', 'sarif'], {
    cwd: consumer,
    encoding: 'utf8',
    timeout: 60_000,
  });
  assert(vulnRes.status === 1, `expected exit 1 on vulnerable fixture, got ${String(vulnRes.status)}\n${vulnRes.stderr}`);
  const sarif = JSON.parse(vulnRes.stdout);
  assert(sarif.version === '2.1.0', 'SARIF version mismatch');
  assert(Array.isArray(sarif.runs?.[0]?.results) && sarif.runs[0].results.length >= 6, 'expected >= 6 SARIF results');
  console.log(`$ npx rsc-guard scan (vulnerable, sarif) → exit 1, ${sarif.runs[0].results.length} results`);

  const cleanRes = spawnSync('npx', ['rsc-guard', 'scan', cleanFixture, '--fail-on', 'warning'], {
    cwd: consumer,
    encoding: 'utf8',
    timeout: 60_000,
  });
  assert(cleanRes.status === 0, `expected exit 0 on clean fixture, got ${String(cleanRes.status)}\n${cleanRes.stdout}\n${cleanRes.stderr}`);
  console.log('$ npx rsc-guard scan (clean) → exit 0');

  console.log('rsc-guard smoke test passed.');
} finally {
  rmSync(base, { recursive: true, force: true });
}

function run(cmd, args, cwd, timeout) {
  const res = spawnSync(cmd, args, { cwd, encoding: 'utf8', timeout, stdio: ['ignore', 'pipe', 'pipe'] });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(`${cmd} ${args.join(' ')} failed (${String(res.status)}):\n${res.stdout}\n${res.stderr}`);
  }
  return res;
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}
