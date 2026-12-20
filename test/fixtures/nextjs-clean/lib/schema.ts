export const idSchema = {
  safeParse: (v: unknown) => ({ success: true, data: String(v) }),
};
