# Minimal fix playbooks

Keep each patch as small as possible and avoid touching unrelated code.

## Next.js App Router (`app/**/route.ts`)

Check auth inside the route handler itself (do not rely only on `middleware.ts`), then validate request input:

```ts
import { NextResponse } from 'next/server';
import { z } from 'zod';
import { auth } from '@/lib/auth';

const BodySchema = z.object({
  title: z.string().min(1).max(120),
});

export async function POST(req: Request) {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const parsed = BodySchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid input' }, { status: 400 });
  }

  return NextResponse.json({ ok: true });
}
```

## Next.js Server Actions (`"use server"`)

Server Actions are callable POST endpoints. Check auth and validate input at the top of every exported action before reading or changing data:

```ts
'use server';

import { z } from 'zod';
import { auth } from '@/lib/auth';

const InputSchema = z.object({ id: z.string().min(1) });

export async function deleteItem(rawInput: unknown) {
  const session = await auth();
  if (!session?.user?.id) throw new Error('Unauthorized');

  const { id } = InputSchema.parse(rawInput);
  return { deletedId: id };
}
```

## Express, Hono, and Fastify

Put auth middleware on the route itself or before route registrations on the router:

```js
router.use(requireAuth);

app.post('/api/orders', requireAuth, validateBody(OrderSchema), createOrder);
```

For authenticated APIs, replace `origin: '*'` plus `credentials: true` with an explicit list of allowed origins.

## Webhook signature verification

Verify the raw body signature with the provider SDK or HMAC plus constant-time comparison before trusting the payload:

```js
import crypto from 'node:crypto';

function verifyHmacSignature(rawBody, signatureHeader, secret) {
  if (!signatureHeader || !secret) return false;
  const expected = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  const a = Buffer.from(signatureHeader, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
```

For Stripe, pass the raw body (`await req.text()`) to `stripe.webhooks.constructEvent(rawBody, sig, process.env.STRIPE_WEBHOOK_SECRET)`.

## Supabase and Postgres SQL (RLS)

Enable RLS in a migration and scope policies to `auth.uid()` instead of `USING (true)` on private tables or mutations:

```sql
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "allow_all_orders" ON public.orders;

CREATE POLICY "orders_select_own"
  ON public.orders
  FOR SELECT
  USING (auth.uid() = user_id);

CREATE POLICY "orders_insert_own"
  ON public.orders
  FOR INSERT
  WITH CHECK (auth.uid() = user_id);

CREATE POLICY "orders_update_own"
  ON public.orders
  FOR UPDATE
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

CREATE POLICY "orders_delete_own"
  ON public.orders
  FOR DELETE
  USING (auth.uid() = user_id);
```

## Firebase Firestore rules

Replace `if true` and broad `/{document=**}` wildcards with per-collection ownership or role checks:

```text
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow read, write: if request.auth != null && request.auth.uid == userId;
    }

    match /orders/{orderId} {
      allow read, update, delete: if request.auth != null
        && resource.data.userId == request.auth.uid;
      allow create: if request.auth != null
        && request.resource.data.userId == request.auth.uid;
    }
  }
}
```
