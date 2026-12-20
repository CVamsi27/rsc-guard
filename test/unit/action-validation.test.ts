import { afterEach, describe, expect, it } from 'vitest';
import { scanProject } from '../../src/rules/index.js';
import { makeTempProject } from './helpers.js';

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length > 0) cleanups.pop()!();
});

describe('action/missing-input-validation', () => {
  it('warns on unvalidated parameterized mutations and accepts Zod safeParse / next-safe-action .schema()', () => {
    const proj = makeTempProject({
      'lib/db.ts': `export const db = { post: { create: async (_a: any) => {} } };\n`,
      'lib/auth.ts': `export async function auth() { return { userId: "1" }; }\n`,
      'lib/zod.ts': `export const schema = { safeParse: (v: any) => ({ success: true, data: v }) };\n`,
      'lib/safe.ts': `export const authActionClient = { schema: (_s: any) => ({ action: (fn: any) => fn }) };\n`,
      'app/actions.ts': `"use server";
import { db } from "@/lib/db";
import { auth } from "@/lib/auth";
import { schema } from "@/lib/zod";
import { authActionClient } from "@/lib/safe";

export async function unvalidated(title: string) {
  await auth();
  await db.post.create({ data: { title } });
}

export async function validatedZod(title: string) {
  await auth();
  const parsed = schema.safeParse(title);
  await db.post.create({ data: parsed.data });
}

export const validatedSafeAction = authActionClient.schema(schema).action(async (input: { title: string }) => {
  await db.post.create({ data: input });
});
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    const warns = res.findings.filter((f) => f.ruleId === 'action/missing-input-validation');
    expect(warns.length).toBe(1);
    expect(warns[0]?.severity).toBe('warning');
    expect(warns[0]?.message).toContain('unvalidated');
  });

  it('does not treat .input() calls inside an action body as a schema wrapper', () => {
    const proj = makeTempProject({
      'lib/db.ts': `export const db = { post: { create: async (_a: any) => {} } };\n`,
      'lib/auth.ts': `export async function auth() { return { userId: "1" }; }\n`,
      'lib/helper.ts': `export const wrap = (fn: any) => fn;\nexport const builder = { input: (x: any) => x };\n`,
      'app/actions.ts': `"use server";
import { db } from "@/lib/db";
import { auth } from "@/lib/auth";
import { wrap, builder } from "@/lib/helper";

export const sneaky = wrap(async (title: string) => {
  await auth();
  const payload = builder.input(title);
  await db.post.create({ data: { title: payload } });
});
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    const warns = res.findings.filter((f) => f.ruleId === 'action/missing-input-validation');
    expect(warns.length).toBe(1);
    expect(warns[0]?.message).toContain('sneaky');
  });
});
