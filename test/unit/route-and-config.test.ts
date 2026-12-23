import { afterEach, describe, expect, it } from 'vitest';
import { scanProject } from '../../src/rules/index.js';
import { makeTempProject } from './helpers.js';

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length > 0) cleanups.pop()!();
});

describe('route/missing-auth & config/source-maps', () => {
  it('flags unauthenticated mutating route.ts and productionBrowserSourceMaps: true, while allowing webhooks and /api/auth/*', () => {
    const proj = makeTempProject({
      'lib/db.ts': `export const db = { item: { create: async (_a: any) => {} } };\n`,
      'lib/stripe.ts': `export const stripe = { webhooks: { constructEvent: (_b: any, _s: any, _k: any) => ({}) } };\n`,
      'app/api/items/route.ts': `import { db } from "@/lib/db";
export async function POST(req: Request) {
  const data = await req.json();
  await db.item.create({ data });
  return Response.json({ ok: true });
}
`,
      'app/api/webhooks/stripe/route.ts': `import { db } from "@/lib/db";
import { stripe } from "@/lib/stripe";
export async function POST(req: Request) {
  const sig = req.headers.get("stripe-signature");
  const event = stripe.webhooks.constructEvent(await req.text(), sig, "whsec");
  await db.item.create({ data: event });
  return Response.json({ ok: true });
}
`,
      'app/api/auth/login/route.ts': `import { db } from "@/lib/db";
export async function POST(req: Request) {
  await db.item.create({ data: await req.json() });
  return Response.json({ ok: true });
}
`,
      'next.config.mjs': `export default { productionBrowserSourceMaps: true };\n`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    const routeHits = res.findings.filter((f) => f.ruleId === 'route/missing-auth');
    const cfgHits = res.findings.filter((f) => f.ruleId === 'config/source-maps');
    expect(routeHits.length).toBe(1);
    expect(routeHits[0]?.location.file).toBe('app/api/items/route.ts');
    expect(cfgHits.length).toBe(1);
    expect(cfgHits[0]?.severity).toBe('warning');
  });

  it('flags re-exported mutating route handlers (export { POST } and export { fn as DELETE })', () => {
    const proj = makeTempProject({
      'lib/db.ts': `export const db = { item: { create: async (_a: any) => {}, delete: async (_a: any) => {} } };\n`,
      'app/api/reexp/route.ts': `import { db } from "@/lib/db";
async function POST(req: Request) {
  await db.item.create({ data: await req.json() });
  return Response.json({ ok: true });
}
const remove = async () => {
  await db.item.delete({});
  return Response.json({ ok: true });
};
export { POST, remove as DELETE };
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    const routeHits = res.findings.filter((f) => f.ruleId === 'route/missing-auth');
    expect(routeHits.map((f) => f.message).sort()).toEqual([
      expect.stringContaining('"DELETE"'),
      expect.stringContaining('"POST"'),
    ]);
  });
});
