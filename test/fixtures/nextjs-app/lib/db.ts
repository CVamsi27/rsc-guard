import 'server-only';
export const db = {
  user: {
    findFirst: async () => ({ id: '1', name: 'Ada', passwordHash: 'hash', email: 'ada@example.com' }),
  },
  post: {
    create: async (_args: unknown) => ({ id: 'p1' }),
    delete: async (_args: unknown) => ({ id: 'p1' }),
  },
};
