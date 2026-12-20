import 'server-only';
export const db = {
  user: {
    findFirst: async () => ({ id: '1', name: 'Ada', passwordHash: 'hash' }),
  },
  post: {
    delete: async (_args: unknown) => ({ id: 'p1' }),
  },
};
