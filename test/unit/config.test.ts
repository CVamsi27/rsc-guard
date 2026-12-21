import { afterEach, describe, expect, it } from 'vitest';
import ts from 'typescript';
import { isSuppressed, matchesGlob } from '../../src/core/config.js';
import { scanProject } from '../../src/rules/index.js';
import { makeTempProject } from './helpers.js';

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length > 0) cleanups.pop()!();
});

describe('config and inline suppressions', () => {
  it('distinguishes JSX text from JSX comments and trailing comments', () => {
    const source = ts.createSourceFile('page.tsx', [
      'const text = <div>// rsc-guard-ignore all</div>;',
      'const block = <div>/* rsc-guard-ignore all */</div>;',
      'const comment = <div>{/* rsc-guard-ignore all */}</div>;',
      'const x = 1; // rsc-guard-ignore all',
    ].join('\n'), ts.ScriptTarget.ESNext, true);
    expect([1, 2, 3, 4].map(line => isSuppressed(source, line, 'config/source-maps')))
      .toEqual([false, false, true, true]);
  });

  it('respects a leading suppression after a license and blank lines', () => {
    const project = makeTempProject({
      'next.config.ts': [
        '/* License */', '',
        '// rsc-guard-ignore-next-line config/source-maps',
        'export default { productionBrowserSourceMaps: true };',
      ].join('\r\n'),
    });
    cleanups.push(project.cleanup);
    expect(scanProject(project.root).stats.suppressedCount).toBe(1);
  });

  it('keeps findings when a string literal contains a directive', () => {
    const project = makeTempProject({
      'next.config.ts': 'export default { label: "// rsc-guard-ignore config/source-maps", productionBrowserSourceMaps: true };',
    });
    cleanups.push(project.cleanup);
    const result = scanProject(project.root);
    expect(result.findings.map(f => f.ruleId)).toEqual(['config/source-maps']);
    expect(result.stats.suppressedCount).toBe(0);
  });

  it('matches trailing slashes on wildcard directory exclusions', () => {
    const project = makeTempProject({
      'rsc-guard.config.json': JSON.stringify({ exclude: ['**/generated/'] }),
      'generated/root.ts': 'export {};',
      'src/generated/data.ts': 'export {};',
      'src/generated-extra/keep.ts': 'export {};',
    });
    cleanups.push(project.cleanup);
    expect(scanProject(project.root).stats.filesScanned).toBe(1);
  });

  it('supports rsc-guard.config.json rule overrides and inline ignore comments including JSX', () => {
    const proj = makeTempProject({
      'rsc-guard.config.json': JSON.stringify({
        authFunctions: ['customTenantGuard'],
        rules: {
          'action/missing-input-validation': 'off',
        },
      }),
      'lib/db.ts': 'export const db = { post: { delete: async (_args: any) => ({}) } };\n',
      'lib/guard.ts': 'export async function customTenantGuard() { return true; }\n',
      'app/actions.ts': `"use server";
import { db } from "@/lib/db";
import { customTenantGuard } from "@/lib/guard";

export async function allowedByConfig(id: string) {
  await customTenantGuard();
  await db.post.delete({ where: { id } });
}

// rsc-guard-ignore-next-line action/missing-auth: intentionally public webhook cleanup
export async function suppressedAction(id: string) {
  await db.post.delete({ where: { id } });
}
`,
      'components/Card.tsx': `"use client";
export function Card({ user }: { user: { id: string } }) {
  return <div>{user.id}</div>;
}
`,
      'app/page.tsx': `import { Card } from "@/components/Card";
interface FullUser { id: string; passwordHash: string; }
export default function Page({ user }: { user: FullUser }) {
  return (
    <div>
      {/* rsc-guard-ignore-next-line rsc/prop-over-serialization: test suppression */}
      <Card user={user} />
    </div>
  );
}
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    expect(res.findings).toEqual([]);
    expect(res.stats.suppressedCount).toBe(2);
    expect(res.ok).toBe(true);
  });

  it('matches leading **/ globs against root-level and nested paths', () => {
    expect(matchesGlob('app/page.tsx', '**/app/**')).toBe(true);
    expect(matchesGlob('app', '**/app/**')).toBe(true);
    expect(matchesGlob('src/app/page.tsx', '**/app/**')).toBe(true);
    expect(matchesGlob('apps/web/app/foo/bar.ts', '**/app/**')).toBe(true);
    expect(matchesGlob('next.config.js', '**/*.js')).toBe(true);
    expect(matchesGlob('lib/foo.js', '**/*.js')).toBe(true);
    expect(matchesGlob('legacy/a.ts', 'legacy/**')).toBe(true);
    expect(matchesGlob('lib/app.ts', '**/app/**')).toBe(false);
    expect(matchesGlob('lib/foo.ts', '**/*.js')).toBe(false);
    expect(matchesGlob('app/a.ts', 'app/?.ts')).toBe(true);
    expect(matchesGlob('app/ab.ts', 'app/?.ts')).toBe(false);
    expect(matchesGlob('app/a/b.ts', 'app/?.ts')).toBe(false);

    const proj = makeTempProject({
      'rsc-guard.config.json': JSON.stringify({
        exclude: ['**/app/**'],
      }),
      'app/page.tsx': 'export default function RootPage() { return null; }\n',
      'nested/app/page.tsx': 'export default function NestedPage() { return null; }\n',
      'lib/keep.ts': 'export const keep = 1;\n',
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    expect(res.stats.filesScanned).toBe(1);
  });
});

describe('configuration and module coverage', () => {
  it.each([
    [{ rules: { 'config/source-maps': 'warn' } }, 'config/source-maps'],
    [{ rules: { 'config/source-map': 'off' } }, 'config/source-map'],
    [{ rules: [] }, 'rules'],
    [{ exclude: '**/*.ts' }, 'exclude'],
    [{ sensitiveFields: ['field', 42] }, 'sensitiveFields'],
    [{ includeTests: 'false' }, 'includeTests'],
    [{ excludes: ['legacy/**'] }, 'excludes'],
  ] as const)('rejects invalid settings %j before scanning', (config, key) => {
    const proj = makeTempProject({
      'rsc-guard.config.json': JSON.stringify(config),
      'next.config.ts': 'export default { productionBrowserSourceMaps: true };',
    });
    cleanups.push(proj.cleanup);
    expect(() => scanProject(proj.root)).toThrow(key);
  });

  it('discovers .mts and .cts sources, excludes declarations and honors test opt-in', () => {
    const proj = makeTempProject({
      'next.config.mts': 'export default { productionBrowserSourceMaps: true };',
      'lib/format.cts': 'export const format = 1;',
      'lib/format.test.cts': 'export {};',
      'lib/other.spec.mts': 'export {};',
      'lib/schema.d.mts': 'export declare const a: string;',
      'lib/types.d.cts': 'export declare const b: string;',
    });
    cleanups.push(proj.cleanup);
    const result = scanProject(proj.root);
    expect(result.stats.filesScanned).toBe(2);
    expect(result.findings.map(f => f.ruleId)).toEqual(['config/source-maps']);
    expect(scanProject(proj.root, { configOverrides: { includeTests: true } }).stats.filesScanned).toBe(4);
  });

  it('applies directory exclusions to files explicitly included by tsconfig.json', () => {
    const proj = makeTempProject({
      'tsconfig.json': JSON.stringify({
        compilerOptions: { target: 'ES2022', module: 'ESNext' },
        include: ['src/**/*'],
      }),
      'rsc-guard.config.json': JSON.stringify({
        exclude: ['**/generated'],
      }),
      'src/generated/client.ts': 'export const gen = 1;\n',
      'src/app/page.tsx': 'export default function Page() { return null; }\n',
    });
    cleanups.push(proj.cleanup);
    const result = scanProject(proj.root);
    expect(result.stats.filesScanned).toBe(1);
  });
});
