import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const repoRoot = path.resolve(fileURLToPath(new URL('../..', import.meta.url)));
const cliBin = path.join(repoRoot, 'dist/cli/main.js');
const vulnFixture = path.join(repoRoot, 'test/fixtures/nextjs-app');
const cleanFixture = path.join(repoRoot, 'test/fixtures/nextjs-clean');

describe('rsc-guard CLI integration', () => {
  it('detects all expected issues across terminal, json, sarif, and markdown formats and honors --fail-on', () => {
    const jsonRun = spawnSync(process.execPath, [cliBin, 'scan', vulnFixture, '--format', 'json'], {
      encoding: 'utf8',
    });
    expect(jsonRun.status).toBe(1);
    const parsed = JSON.parse(jsonRun.stdout) as {
      schemaVersion: number;
      result: { findings: Array<{ ruleId: string }> };
    };
    expect(parsed.schemaVersion).toBe(1);
    const ruleIds = new Set(parsed.result.findings.map((f) => f.ruleId));
    expect(ruleIds.has('rsc/prop-over-serialization')).toBe(true);
    expect(ruleIds.has('action/missing-auth')).toBe(true);
    expect(ruleIds.has('action/missing-input-validation')).toBe(true);
    expect(ruleIds.has('route/missing-auth')).toBe(true);
    expect(ruleIds.has('boundary/public-env-secret')).toBe(true);
    expect(ruleIds.has('config/source-maps')).toBe(true);

    const sarifRun = spawnSync(
      process.execPath,
      [cliBin, 'scan', vulnFixture, '--format', 'sarif', '--fail-on', 'none'],
      { encoding: 'utf8' },
    );
    expect(sarifRun.status).toBe(0);
    const sarif = JSON.parse(sarifRun.stdout) as {
      version: string;
      runs: Array<{ tool: { driver: { rules: unknown[] } }; results: unknown[] }>;
    };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]?.tool.driver.rules.length).toBe(8);
    expect(sarif.runs[0]?.results.length).toBeGreaterThanOrEqual(6);

    const mdRun = spawnSync(process.execPath, [cliBin, 'scan', vulnFixture, '--format', 'markdown'], {
      encoding: 'utf8',
    });
    expect(mdRun.status).toBe(1);
    expect(mdRun.stdout).toContain('## rsc-guard: FAIL');

    const termRun = spawnSync(process.execPath, [cliBin, 'scan', vulnFixture], { encoding: 'utf8' });
    expect(termRun.status).toBe(1);
    expect(termRun.stdout).toContain('rsc/prop-over-serialization');
  });

  it('passes cleanly with 0 findings on hardened Next.js fixture', () => {
    const cleanRun = spawnSync(
      process.execPath,
      [cliBin, 'scan', cleanFixture, '--fail-on', 'warning', '--format', 'json'],
      { encoding: 'utf8' },
    );
    expect(cleanRun.status).toBe(0);
    const parsed = JSON.parse(cleanRun.stdout) as { result: { findings: unknown[]; ok: boolean } };
    expect(parsed.result.findings).toEqual([]);
    expect(parsed.result.ok).toBe(true);
  });
});

it('can reject empty scans even in advisory mode', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'rsc-guard-empty-'));
  try {
    const run = (target: string, ...flags: string[]) => spawnSync(process.execPath,
      [cliBin, 'scan', target, '--fail-on=none', ...flags], { encoding: 'utf8' });
    expect(run(dir).status).toBe(0);
    const empty = run(dir, '--require-files');
    expect(empty.status).toBe(2);
    expect(empty.stdout).toBe('');
    expect(empty.stderr).toContain('No source files were scanned');
    expect(run(cleanFixture, '--require-files').status).toBe(0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
