import { ProfileCard } from '@/components/ProfileCard';
import { db } from '@/lib/db';

export default async function Page() {
  const user = await db.user.findFirst();
  return <ProfileCard user={{ id: user.id, name: user.name }} />;
}
