'use server';
import { requireUser } from '@/lib/auth';
import { db } from '@/lib/db';
import { idSchema } from '@/lib/schema';

export async function deletePost(id: string) {
  await requireUser();
  const parsed = idSchema.safeParse(id);
  await db.post.delete({ where: { id: parsed.data } });
}
