import { afterEach, describe, expect, it } from 'vitest';
import { scanProject } from '../../src/rules/index.js';
import { makeTempProject } from './helpers.js';

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length > 0) cleanups.pop()!();
});

describe('rsc/prop-over-serialization', () => {
  it('catches full User with passwordHash, nested token, arrays, JSX spread, and Promise<User> even when child prop is narrowed', () => {
    const proj = makeTempProject({
      'components/ClientCard.tsx': `"use client";
export function ClientCard(props: { id?: string; name?: string; user?: { id: string; name: string }; users?: Array<{ id: string }>; order?: { customer: { name: string } }; userPromise?: Promise<{ id: string }> }) {
  return <div>{props.name}</div>;
}
`,
      'components/index.ts': `export { ClientCard } from "./ClientCard";\n`,
      'app/page.tsx': `import { ClientCard } from "@/components";
interface User { id: string; name: string; passwordHash: string; }
interface Order { customer: { name: string; accessToken: string }; }
export default function Page({
  user,
  users,
  order,
  userPromise,
}: {
  user: User;
  users: User[];
  order: Order;
  userPromise: Promise<User>;
}) {
  return (
    <main>
      <ClientCard user={user} />
      <ClientCard users={users} />
      <ClientCard order={order} />
      <ClientCard {...user} />
      <ClientCard userPromise={userPromise} />
    </main>
  );
}
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    const hits = res.findings.filter((f) => f.ruleId === 'rsc/prop-over-serialization');
    expect(hits.length).toBe(5);
    expect(hits.some((f) => f.message.includes('user.passwordHash'))).toBe(true);
    expect(hits.some((f) => f.message.includes('users[].passwordHash'))).toBe(true);
    expect(hits.some((f) => f.message.includes('order.customer.accessToken'))).toBe(true);
    expect(hits.some((f) => f.message.includes('userPromise.passwordHash'))).toBe(true);
  });

  it('produces zero findings for DTO projections, destructuring, undefined overwrite, boolean flags, and Server-to-Server props', () => {
    const proj = makeTempProject({
      'components/ClientCard.tsx': `"use client";
export function ClientCard(_props: { user: { id: string; name: string; hasPassword?: boolean } }) {
  return <div />;
}
`,
      'components/ServerCard.tsx': `export function ServerCard(_props: { user: { id: string; passwordHash: string } }) {
  return <div />;
}
`,
      'app/page.tsx': `import { ClientCard } from "@/components/ClientCard";
import { ServerCard } from "@/components/ServerCard";
interface User { id: string; name: string; passwordHash: string; hasPassword: boolean; passwordUpdatedAt: Date; }
export default function Page({ user }: { user: User }) {
  const { passwordHash: _pw, ...safe } = user;
  const dto = { id: user.id, name: user.name, hasPassword: user.hasPassword, passwordUpdatedAt: user.passwordUpdatedAt };
  const stripped = { ...user, passwordHash: undefined as undefined };
  return (
    <main>
      <ClientCard user={dto} />
      <ClientCard user={safe} />
      <ClientCard user={stripped} />
      <ServerCard user={user} />
    </main>
  );
}
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    expect(res.findings).toEqual([]);
  });

  it('ignores i18n message dictionaries passed to client components or MessagesProvider', () => {
    const proj = makeTempProject({
      'components/AuthMessagesProvider.tsx': `"use client";
export function AuthMessagesProvider(_props: { messages: { password: string } }) {
  return <div />;
}
`,
      'components/Form.tsx': `"use client";
export function Form(_props: { labels: { password: string } }) {
  return <form />;
}
`,
      'app/page.tsx': `import { AuthMessagesProvider } from "@/components/AuthMessagesProvider";
import { Form } from "@/components/Form";
export default function Page() {
  return (
    <main>
      <AuthMessagesProvider messages={{ password: "Password" }} />
      <Form labels={{ password: "Enter password" }} />
    </main>
  );
}
`,
    });
    cleanups.push(proj.cleanup);

    const res = scanProject(proj.root);
    expect(res.findings).toEqual([]);
  });
});
