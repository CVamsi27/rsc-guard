export async function auth() {
  return { user: { id: '1' } };
}
export async function requireUser() {
  const session = await auth();
  if (!session) throw new Error('Unauthorized');
  return session.user;
}
