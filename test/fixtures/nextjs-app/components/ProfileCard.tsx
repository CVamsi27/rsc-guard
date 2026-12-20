'use client';
export function ProfileCard({ user }: { user: { id: string; name: string } }) {
  return <div>{user.name}</div>;
}
