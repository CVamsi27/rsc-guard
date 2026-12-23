import { afterEach, describe, expect, it } from 'vitest';
import { scanProject } from '../../src/rules/index.js';
import { makeTempProject } from './helpers.js';

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length > 0) cleanups.pop()!();
});

describe('action/missing-auth & action/supabase-get-session', () => {
  it('catches unauthenticated exported/inline server actions and Supabase auth.getSession()', () => {
    const proj = makeTempProject({
      'lib/db.ts': `export const db = { post: { delete: async (_a: any) => {}, create: async (_a: any) => {}, findMany: async () => [] } };\n`,
      'lib/supabase.ts': `export const supabase = { auth: { getSession: async () => ({}), getUser: async () => ({}) } };\n`,
      'app/actions.ts': `"use server";
import { db } from "@/lib/db";
import { supabase } from "@/lib/supabase";

export async function deletePost(id: string) {
  await db.post.delete({ where: { id } });
}

export async function unsafeSupabaseAction() {
  const { data } = await supabase.auth.getSession();
  await db.post.create({ data });
}
`,
      'app/page.tsx': `import { db } from "@/lib/db";
export default function Page() {
  async function inlineCreate() {
    "use server";
    await db.post.create({ data: { title: "hi" } });
  }
  return <form action={inlineCreate} />;
}
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    const missingAuth = res.findings.filter((f) => f.ruleId === 'action/missing-auth');
    const supa = res.findings.filter((f) => f.ruleId === 'action/supabase-get-session');
    expect(missingAuth.map((f) => f.location.file).sort()).toEqual([
      'app/actions.ts',
      'app/actions.ts',
      'app/page.tsx',
    ]);
    expect(supa.length).toBe(1);
    expect(supa[0]?.location.file).toBe('app/actions.ts');
  });

  it('recognizes NextAuth, Clerk, depth-3 custom auth helpers, safe-action factories, public actions, and read-only actions', () => {
    const proj = makeTempProject({
      'lib/db.ts': `export const db = { post: { delete: async (_a: any) => {}, findMany: async () => [] } };\n`,
      'lib/nextauth.ts': `export async function auth() { return { user: { id: "1" } }; }\n`,
      'lib/clerk.ts': `export async function currentUser() { return { id: "1" }; }\n`,
      'lib/safe-action.ts': `export const authActionClient = { schema: (_s: any) => ({ action: (fn: any) => fn }) };\n`,
      'lib/auth-helpers.ts': `import { auth } from "@/lib/nextauth";
export async function getSession() { return auth(); }
export async function requireAdmin() { return getSession(); }
`,
      'app/actions.ts': `"use server";
import { db } from "@/lib/db";
import { auth } from "@/lib/nextauth";
import { currentUser } from "@/lib/clerk";
import { requireAdmin } from "@/lib/auth-helpers";
import { authActionClient } from "@/lib/safe-action";

export async function deleteWithNextAuth() {
  await auth();
  await db.post.delete({});
}

export async function deleteWithClerk() {
  await currentUser();
  await db.post.delete({});
}

export async function deleteWithHelper() {
  await requireAdmin();
  await db.post.delete({});
}

export const deleteSafe = authActionClient.schema({}).action(async () => {
  await db.post.delete({});
});

export async function signIn() {
  await db.post.delete({});
}

export async function listPosts() {
  return db.post.findMany();
}
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    expect(res.findings.filter((f) => f.ruleId === 'action/missing-auth')).toEqual([]);
  });

  it('recognizes domain-scoped requireStoreAccess and resolves monorepo nested tsconfig.json call graphs', () => {
    const proj = makeTempProject({
      'apps/web/tsconfig.json': JSON.stringify({
        compilerOptions: {
          target: 'ES2022',
          module: 'ESNext',
          moduleResolution: 'Bundler',
          jsx: 'preserve',
          paths: { '@/*': ['./src/*'] },
        },
        include: ['src/**/*'],
      }),
      'apps/web/src/lib/db.ts': `export const db = { store: { create: async (_a: any) => {}, delete: async (_a: any) => {} } };\n`,
      'apps/web/src/lib/auth.ts': `export async function auth() { return { userId: "u1" }; }\n`,
      'apps/web/src/lib/store-access.ts': `import { auth } from "@/lib/auth";
export async function findStoreAccess(_slug: string, _scope: string) {
  return auth();
}
export async function requireStoreAccess(_slug: string, _scope: string) {
  return { id: "s1" };
}
`,
      'apps/web/src/lib/payments-owner.ts': `import { findStoreAccess } from "@/lib/store-access";
export async function getPaymentsStore(slug: string) {
  return findStoreAccess(slug, "payments");
}
`,
      'apps/web/src/app/actions.ts': `"use server";
import { db } from "@/lib/db";
import { requireStoreAccess } from "@/lib/store-access";

export async function removeDiscount(slug: string) {
  await requireStoreAccess(slug, "discounts");
  await db.store.delete({ where: { slug } });
}
`,
      'apps/web/src/app/api/pay/route.ts': `import { db } from "@/lib/db";
import { getPaymentsStore } from "@/lib/payments-owner";

export async function POST() {
  const owner = await getPaymentsStore("shop");
  if (!owner) return new Response(null, { status: 404 });
  await db.store.create({ data: {} });
  return Response.json({ ok: true });
}
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    expect(res.findings.filter((f) => f.ruleId === 'action/missing-auth')).toEqual([]);
    expect(res.findings.filter((f) => f.ruleId === 'route/missing-auth')).toEqual([]);
  });

  it('ignores RegExp.exec() and response.destroy() as non-mutating APIs', () => {
    const proj = makeTempProject({
      'app/actions.ts': `"use server";
const slugPattern = /^[a-z0-9-]+$/;
export async function checkSlug(slug: string, response: { destroy: () => void }) {
  const m = slugPattern.exec(slug);
  if (!m) response.destroy();
  return Boolean(m);
}
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    expect(res.findings).toEqual([]);
  });

  it('detects default-exported, re-exported, and cookies().set() server actions', () => {
    const proj = makeTempProject({
      'lib/db.ts': `export const db = { post: { delete: async (_a: any) => {} } };\n`,
      'lib/cookies.ts': `export function cookies() { return { set: (_k: string, _v: string) => {} }; }\n`,
      'app/default-anon.ts': `"use server";
import { db } from "@/lib/db";
export default async function (id: string) {
  await db.post.delete({ where: { id } });
}
`,
      'app/default-named.ts': `"use server";
import { db } from "@/lib/db";
async function removeOne(id: string) {
  await db.post.delete({ where: { id } });
}
export default removeOne;
`,
      'app/reexported.ts': `"use server";
import { cookies } from "@/lib/cookies";
async function setSessionCookie() {
  cookies().set("sid", "123");
}
export { setSessionCookie as updateCookie };
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    const missingAuth = res.findings.filter((f) => f.ruleId === 'action/missing-auth');
    expect(missingAuth.map((f) => f.location.file).sort()).toEqual([
      'app/default-anon.ts',
      'app/default-named.ts',
      'app/reexported.ts',
    ]);
  });
});

describe('action/supabase-get-session server reachability', () => {
  const supabaseModule = `export const supabase = { auth: { getSession: async () => ({}), getUser: async () => ({}) } };\n`;

  it('still flags a route handler that calls auth.getSession()', () => {
    const proj = makeTempProject({
      'lib/supabase.ts': supabaseModule,
      'app/api/session/route.ts': `import { supabase } from "@/lib/supabase";
export async function GET() {
  const { data } = await supabase.auth.getSession();
  return Response.json({ id: data.session?.user.id });
}
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    const supa = res.findings.filter((f) => f.ruleId === 'action/supabase-get-session');
    expect(supa.length).toBe(1);
    expect(supa[0]?.location.file).toBe('app/api/session/route.ts');
  });

  it('does not flag a shared client-only module that has no "use client" directive', () => {
    const proj = makeTempProject({
      'lib/supabase.ts': supabaseModule,
      'lib/auth-store.ts': `import { supabase } from "@/lib/supabase";
export function useAuth() {
  return supabase.auth.getSession();
}
`,
      'components/auth-button.tsx': `"use client";
import { useAuth } from "@/lib/auth-store";
export function AuthButton() {
  const session = useAuth();
  return <button>{String(session)}</button>;
}
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    expect(res.findings.filter((f) => f.ruleId === 'action/supabase-get-session')).toEqual([]);
  });

  it('still flags a shared module that a route handler reaches, even when client code imports it too', () => {
    const proj = makeTempProject({
      'lib/supabase.ts': supabaseModule,
      'lib/session.ts': `import { supabase } from "@/lib/supabase";
export async function readSession() {
  const { data } = await supabase.auth.getSession();
  return data.session;
}
`,
      'components/user-badge.tsx': `"use client";
import { readSession } from "@/lib/session";
export function UserBadge() {
  return <span>{String(readSession)}</span>;
}
`,
      'app/api/session/route.ts': `import { readSession } from "@/lib/session";
export async function GET() {
  const session = await readSession();
  return Response.json({ id: session?.user.id });
}
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    const supa = res.findings.filter((f) => f.ruleId === 'action/supabase-get-session');
    expect(supa.length).toBe(1);
    expect(supa[0]?.location.file).toBe('lib/session.ts');
  });

  it('keeps the getUser()/getClaims() exemption for server-reachable code', () => {
    const proj = makeTempProject({
      'lib/supabase.ts': supabaseModule,
      'app/api/session/route.ts': `import { supabase } from "@/lib/supabase";
export async function GET() {
  const { data } = await supabase.auth.getSession();
  const { data: claims } = await supabase.auth.getClaims();
  return Response.json({ id: data.session?.user.id, claims });
}
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    expect(res.findings.filter((f) => f.ruleId === 'action/supabase-get-session')).toEqual([]);
  });

  it('still flags server actions that client code reaches (RPC proxy) with action/missing-auth', () => {
    const proj = makeTempProject({
      'lib/db.ts': `export const db = { post: { delete: async (_a: any) => {} } };\n`,
      'lib/shared-actions.tsx': `import { db } from "@/lib/db";
export function SharedWidget() {
  async function removePost(id: string) {
    "use server";
    await db.post.delete({ where: { id } });
  }
  return <button onClick={() => removePost("1")}>remove</button>;
}
`,
      'lib/server-actions.ts': `"use server";
import { db } from "@/lib/db";
export async function deletePost(id: string) {
  await db.post.delete({ where: { id } });
}
`,
      'components/widget.tsx': `"use client";
import { SharedWidget } from "@/lib/shared-actions";
import { deletePost } from "@/lib/server-actions";
export function Widget() {
  return <SharedWidget onDelete={() => deletePost("1")} />;
}
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    const missingAuth = res.findings.filter((f) => f.ruleId === 'action/missing-auth');
    expect(missingAuth.map((f) => f.location.file).sort()).toEqual([
      'lib/server-actions.ts',
      'lib/shared-actions.tsx',
    ]);
  });
});
