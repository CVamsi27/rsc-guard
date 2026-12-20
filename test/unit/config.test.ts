import { afterEach, describe, expect, it } from 'vitest';
import { scanProject } from '../../src/rules/index.js';
import { makeTempProject } from './helpers.js';

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length > 0) cleanups.pop()!();
});

describe('config and inline suppressions', () => {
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
});
