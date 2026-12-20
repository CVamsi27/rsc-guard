import { afterEach, describe, expect, it } from 'vitest';
import { scanProject } from '../../src/rules/index.js';
import { makeTempProject } from './helpers.js';

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length > 0) cleanups.pop()!();
});

describe('boundary/public-env-secret', () => {
  it('flags secret-like NEXT_PUBLIC_* and VITE_* names without leaking values, and allows safe public identifiers', () => {
    const proj = makeTempProject({
      '.env.example': `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=super-secret-value-never-print
NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_123
NEXT_PUBLIC_SUPABASE_ANON_KEY=anon_123
NEXT_PUBLIC_APP_URL=https://example.com
`,
      'lib/env.ts': `export const a = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;
export const b = process.env.NEXT_PUBLIC_DATABASE_URL;
export const c = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY;
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    const hits = res.findings.filter((f) => f.ruleId === 'boundary/public-env-secret');
    expect(hits.length).toBe(3);
    const serialized = JSON.stringify(hits);
    expect(serialized).not.toContain('super-secret-value-never-print');
    expect(hits.some((f) => f.message.includes('NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY'))).toBe(true);
    expect(hits.some((f) => f.message.includes('NEXT_PUBLIC_STRIPE_SECRET_KEY'))).toBe(true);
    expect(hits.some((f) => f.message.includes('NEXT_PUBLIC_DATABASE_URL'))).toBe(true);
  });

  it('flags destructured secret-like NEXT_PUBLIC_* and VITE_* variables', () => {
    const proj = makeTempProject({
      'lib/env.ts': `const { NEXT_PUBLIC_API_SECRET: sec, NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY } = process.env;
const { VITE_PRIVATE_KEY } = import.meta.env;
export const vals = [sec, NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY, VITE_PRIVATE_KEY];
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    const hits = res.findings.filter((f) => f.ruleId === 'boundary/public-env-secret');
    expect(hits.map((h) => h.evidence).sort()).toEqual([
      'import.meta.env.VITE_PRIVATE_KEY',
      'process.env.NEXT_PUBLIC_API_SECRET',
    ]);
  });
});
