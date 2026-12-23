import { afterEach, describe, expect, it } from 'vitest';
import { scanProject } from '../../src/rules/index.js';
import { makeTempProject } from './helpers.js';

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length > 0) cleanups.pop()!();
});

describe('boundary/server-module-in-client', () => {
  it('traces transitive value imports from "use client" to server-only, pg, and non-public env vars', () => {
    const proj = makeTempProject({
      'components/Client.tsx': `"use client";
import { format } from "@/lib/utils";
export function Client() {
  return <div>{format()}</div>;
}
`,
      'lib/utils.ts': `import { queryDb } from "@/lib/db";
export function format() { return String(queryDb()); }
`,
      'lib/db.ts': `import "server-only";
import pg from "pg";
export function queryDb() {
  return [pg, process.env.DATABASE_URL];
}
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    const hits = res.findings.filter((f) => f.ruleId === 'boundary/server-module-in-client');
    expect(hits.length).toBe(3);
    expect(hits.every((h) => h.chain?.join(' -> ') === 'components/Client.tsx -> lib/utils.ts -> lib/db.ts')).toBe(true);
  });

  it('ignores type-only imports, unused value-position type imports, "use server" RPC boundaries, NODE_ENV, and NEXT_PUBLIC_*', () => {
    const proj = makeTempProject({
      'components/Client.tsx': `"use client";
import type { PrismaClient } from "@prisma/client";
import { User } from "@prisma/client";
import { serverMutation } from "@/app/actions";

export function Client({ u }: { u: User; _p?: PrismaClient }) {
  const env = process.env.NODE_ENV;
  const pub = process.env.NEXT_PUBLIC_APP_URL;
  return <button onClick={() => serverMutation()}>{u.toString()}{env}{pub}</button>;
}
`,
      'app/actions.ts': `"use server";
import "server-only";
import pg from "pg";
export async function serverMutation() {
  return [pg, process.env.DATABASE_URL];
}
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    expect(res.findings.filter((f) => f.ruleId === 'boundary/server-module-in-client')).toEqual([]);
  });

  it('ignores @t3-oss/env-nextjs createEnv runtimeEnv declarations and VERCEL_PROJECT_PRODUCTION_URL', () => {
    const proj = makeTempProject({
      'env.mjs': `import { createEnv } from "@t3-oss/env-nextjs";
export const env = createEnv({
  server: { DATABASE_URL: {} },
  client: { NEXT_PUBLIC_APP_URL: {} },
  runtimeEnv: {
    DATABASE_URL: process.env.DATABASE_URL,
    NEXT_PUBLIC_APP_URL: process.env.NEXT_PUBLIC_APP_URL,
  },
});
`,
      'lib/utils.ts': `import { env } from "@/env.mjs";
export const baseUrl = process.env.VERCEL_PROJECT_PRODUCTION_URL || env.NEXT_PUBLIC_APP_URL;
`,
      'components/Label.tsx': `"use client";
import { baseUrl } from "@/lib/utils";
export function Label() {
  return <span>{baseUrl}</span>;
}
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    expect(res.findings.filter((f) => f.ruleId === 'boundary/server-module-in-client')).toEqual([]);
  });

  it('detects destructured non-public process.env vars while honoring safe vars and window guards', () => {
    const proj = makeTempProject({
      'components/Client.tsx': `"use client";
export function Client() {
  const { DATABASE_URL, API_SECRET: secret, NODE_ENV, NEXT_PUBLIC_URL } = process.env;
  let guarded = '';
  if (typeof window === 'undefined') {
    const { INTERNAL_TOKEN } = process.env;
    guarded = INTERNAL_TOKEN ?? '';
  }
  return <div>{DATABASE_URL}{secret}{NODE_ENV}{NEXT_PUBLIC_URL}{guarded}</div>;
}
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    const hits = res.findings.filter((f) => f.ruleId === 'boundary/server-module-in-client');
    expect(hits.map((h) => h.evidence).sort()).toEqual([
      'process.env.API_SECRET',
      'process.env.DATABASE_URL',
    ]);
  });
});
