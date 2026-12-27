import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { stripJs, stripSql, stripCommentsOnly, findMatchingBrace } from '../scripts/lib/strip.mjs';
import { isSensitiveFilename, resolveInside, readRepoFile, walkRepo } from '../scripts/lib/fs-walk.mjs';
import {
  stableFindingId,
  matchesAnyGlob,
  computeFindingDelta,
  evaluateDiffAntiCheat,
  parseUnifiedDiff,
} from '../scripts/lib/risk-rules.mjs';
import { scanRepository } from '../scripts/scan-surface.mjs';
import { validateSkill } from '../scripts/validate-skill.mjs';

function makeTempRepo(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-scan-test-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  return dir;
}

function cleanup(dir) {
  fs.rmSync(dir, { recursive: true, force: true });
}

test('stripJs removes comments and string interiors while preserving exact line count', () => {
  const src = [
    '// requireAuth() fake comment',
    'const label = "authorization req.user";',
    '/* multi\nline\nauth() */',
    'const ratio = a / b; const re = /auth\\(\\)/i;',
    'const tpl = `hello ${getUser(`nested ${x}`)} world`;',
    'realCall();',
  ].join('\n');

  const stripped = stripJs(src);
  assert.equal(stripped.split('\n').length, src.split('\n').length);
  assert.equal(/requireAuth/.test(stripped), false);
  assert.equal(/authorization/.test(stripped), false);
  assert.equal(/auth\(\)/.test(stripped), false);
  assert.equal(/getUser/.test(stripped), true);
  assert.equal(/realCall\(\)/.test(stripped), true);
  assert.equal(/a \/ b/.test(stripped), true);
});

test('stripSql handles --, nested block comments, single quotes, and dollar quotes', () => {
  const sql = [
    '-- USING (true) in comment',
    '/* outer /* nested */ USING (true) */',
    "COMMENT ON TABLE t IS 'USING (true)';",
    'CREATE FUNCTION f() AS $$ BEGIN RETURN \'USING (true)\'; END; $$;',
    'CREATE TABLE items (id int);',
  ].join('\n');
  const stripped = stripSql(sql);
  assert.equal(stripped.split('\n').length, sql.split('\n').length);
  assert.equal(/USING \(true\)/.test(stripped), false);
  assert.equal(/CREATE TABLE items/.test(stripped), true);
});

test('stripCommentsOnly and findMatchingBrace work cleanly on nested blocks', () => {
  const rules = 'match /a { // { fake\n  allow read: if true; }';
  const clean = stripCommentsOnly(rules);
  const open = clean.indexOf('{');
  const close = findMatchingBrace(clean, open);
  assert.ok(close > open);
  assert.equal(clean[close], '}');
});

test('fs-walk excludes sensitive files and blocks path traversal', () => {
  assert.equal(isSensitiveFilename('.env'), true);
  assert.equal(isSensitiveFilename('.env.local'), true);
  assert.equal(isSensitiveFilename('.env.production'), true);
  assert.equal(isSensitiveFilename('id_rsa'), true);
  assert.equal(isSensitiveFilename('cert.pem'), true);
  assert.equal(isSensitiveFilename('service-account-prod.json'), true);
  assert.equal(isSensitiveFilename('route.ts'), false);

  const dir = makeTempRepo({
    '.env': 'SECRET=do-not-read',
    'app/api/health/route.ts': 'export async function GET() { return Response.json({ ok: true }); }',
    'node_modules/pkg/index.js': 'export const x = 1;',
  });
  try {
    assert.throws(() => resolveInside(dir, '../outside.txt'));
    assert.throws(() => readRepoFile(dir, '.env'));
    const walked = walkRepo(dir);
    assert.deepEqual(walked, ['app/api/health/route.ts']);
  } finally {
    cleanup(dir);
  }
});

test('risk-rules: stable IDs, globs, delta calculation, and anti-cheat checks', () => {
  const id1 = stableFindingId('nextjs-route', 'app/api/a/route.ts', 'POST /api/a');
  const id2 = stableFindingId('nextjs-route', 'app/api/a/route.ts', 'POST /api/a');
  assert.equal(id1, id2);
  assert.match(id1, /^GP-[0-9a-f]{8}$/);

  assert.equal(matchesAnyGlob('app/api/[id]/route.ts', ['app/api/**/route.ts']), true);
  assert.equal(matchesAnyGlob('app/api/[id]/route.ts', ['app/api/[id]/route.ts']), true);
  assert.equal(matchesAnyGlob('src/other.ts', ['app/api/**']), false);

  const base = [
    { id: 'GP-1', status: 'CONFIRMED_RISK', severity: 'CRITICAL' },
    { id: 'GP-2', status: 'PROTECTED', severity: 'INFO' },
  ];
  const curr = [
    { id: 'GP-1', status: 'PROTECTED', severity: 'INFO' },
    { id: 'GP-3', status: 'CONFIRMED_RISK', severity: 'HIGH' },
  ];
  const delta = computeFindingDelta(base, curr, 'GP-1');
  assert.equal(delta.targetClosed, true);
  assert.equal(delta.closed.length, 1);
  assert.equal(delta.newCriticalOrHigh.length, 1);

  const diff = [
    'diff --git a/src/a.ts b/src/a.ts',
    '+++ b/src/a.ts',
    '@@ -1,2 +1,4 @@',
    '+// @ts-ignore',
    '+const x = y as any;',
    '+try { run(); } catch {}',
    '+try { clean(); } catch {} // guard-and-prove-allow: ignore ENOENT cleanup',
  ].join('\n');
  const parsed = parseUnifiedDiff(diff);
  const violations = evaluateDiffAntiCheat(parsed[0]);
  assert.equal(violations.length, 3);
  assert.deepEqual(
    violations.map((v) => v.code),
    ['TS_SUPPRESSION', 'EXPLICIT_ANY', 'EMPTY_CATCH_SINGLE_LINE']
  );

  const testViolations = evaluateDiffAntiCheat({
    file: 'test/orders.test.mjs',
    isNewFile: false,
    removed: [{ line: 10, text: 'assert.equal(res.status, 401);' }],
    added: [{ line: 10, text: 'console.log("ok");' }],
  });
  assert.equal(testViolations.length, 1);
  assert.equal(testViolations[0].code, 'ASSERTIONS_REMOVED');
});

test('scan-surface: Next.js App Router, Server Actions, middleware, webhooks, and allowlist', () => {
  const dir = makeTempRepo({
    'middleware.ts': 'export function middleware() {}',
    'app/api/orders/route.ts': `
      // auth() fake comment
      export async function POST(req) {
        const body = await req.json();
        return Response.json({ created: body });
      }
    `,
    'app/api/items/route.ts': `
      import { z } from 'zod';
      const schema = z.object({ name: z.string() });
      export const POST = withAuth(async (req) => {
        const data = schema.parse(await req.json());
        return Response.json(data);
      });
    `,
    'app/api/webhooks/stripe/route.ts': `
      export async function POST(req) {
        const evt = await req.json();
        return Response.json({ ok: true, id: evt.id });
      }
    `,
    'app/api/webhooks/github/route.ts': `
      import crypto from 'node:crypto';
      export async function POST(req) {
        const sig = req.headers.get('x-hub-signature-256');
        const hmac = crypto.createHmac('sha256', process.env.SECRET).update(await req.text()).digest('hex');
        return Response.json({ valid: sig === hmac });
      }
    `,
    'app/api/health/route.ts': `
      export async function GET() {
        return Response.json({ ok: true });
      }
    `,
    'app/actions/billing.ts': `
      'use server';
      export async function refundOrder(id) {
        return { refunded: id };
      }
      export async function updatePlan(input) {
        const session = await auth();
        const data = schema.parse(input);
        if (!session) throw new Error('Unauthorized');
        return data;
      }
    `,
    'app/api/shared/route.ts': `export { GET } from '../health/route';`,
    '.guard-and-prove-allowlist.json': JSON.stringify({
      entries: [
        { route: 'GET /api/health', file: 'app/api/health/route.ts', reason: 'Public liveness check' },
        { route: 'POST /api/orders', reason: '' },
      ],
    }),
  });

  try {
    const res = scanRepository(dir);
    assert.ok(res.stacks.includes('nextjs-app-router'));
    assert.ok(res.stacks.includes('nextjs-server-actions'));
    assert.deepEqual(res.middleware, ['middleware.ts']);

    const bySurface = new Map(res.findings.map((f) => [f.surface, f]));

    const orders = bySurface.get('POST /api/orders');
    assert.equal(orders.status, 'CONFIRMED_RISK');
    assert.equal(orders.severity, 'CRITICAL');
    assert.match(orders.reason, /defense-in-depth/);

    const items = bySurface.get('POST /api/items');
    assert.equal(items.status, 'PROTECTED');

    const stripeWh = bySurface.get('POST /api/webhooks/stripe');
    assert.equal(stripeWh.status, 'CONFIRMED_RISK');
    assert.equal(stripeWh.severity, 'CRITICAL');

    const githubWh = bySurface.get('POST /api/webhooks/github');
    assert.equal(githubWh.status, 'PROTECTED');

    const health = bySurface.get('GET /api/health');
    assert.equal(health.status, 'PUBLIC_ALLOWLIST');

    const refund = bySurface.get('ACTION refundOrder');
    assert.equal(refund.status, 'CONFIRMED_RISK');
    assert.equal(refund.severity, 'CRITICAL');

    const updatePlan = bySurface.get('ACTION updatePlan');
    assert.equal(updatePlan.status, 'PROTECTED');

    const shared = bySurface.get('GET /api/shared');
    assert.equal(shared.status, 'NEEDS_REVIEW');
  } finally {
    cleanup(dir);
  }
});

test('scan-surface: Express middleware ordering, 1-hop router mount, CORS, Hono, and Fastify', () => {
  const dir = makeTempRepo({
    'server/routes/admin.js': `
      import { Router } from 'express';
      const router = Router();
      router.delete('/users/:id', (req, res) => {
        if (!req.params.id) return res.status(400).end();
        res.json({ deleted: true });
      });
      export default router;
    `,
    'server/app.js': `
      import express from 'express';
      import cors from 'cors';
      import adminRouter from './routes/admin.js';
      const app = express();
      app.get('port');
      app.use(cors({ origin: '*', credentials: true }));
      app.post('/api/orders', (req, res) => res.json({ ok: true }));
      app.use('/api/admin', requireAuth, adminRouter);
      const protectedRouter = express.Router();
      protectedRouter.use(requireAuth);
      protectedRouter.post('/items', (req, res) => {
        const data = schema.parse(req.body);
        res.json(data);
      });
    `,
    'server/hono.ts': `
      import { Hono } from 'hono';
      const api = new Hono();
      api.post('/secret', (c) => c.json({ ok: true }));
      api.post('/me', (c) => {
        const user = c.get('user');
        if (!user) return c.text('no', 401);
        return c.json(user);
      });
    `,
    'server/fastify.ts': `
      import Fastify from 'fastify';
      const fastify = Fastify();
      fastify.post('/payments', { preHandler: [authenticate] }, async (req) => {
        const data = schema.parse(req.body);
        return data;
      });
    `,
  });

  try {
    const res = scanRepository(dir);
    assert.ok(res.stacks.includes('express'));
    assert.ok(res.stacks.includes('hono'));
    assert.ok(res.stacks.includes('fastify'));

    const bySurface = new Map(res.findings.map((f) => [f.surface, f]));

    const adminDel = bySurface.get('DELETE /api/admin/users/:id');
    assert.ok(adminDel, 'Expected mounted route DELETE /api/admin/users/:id');
    assert.equal(adminDel.status, 'PROTECTED');
    assert.equal(adminDel.checks.auth, 'yes');

    const orders = bySurface.get('POST /api/orders');
    assert.equal(orders.status, 'CONFIRMED_RISK');
    assert.equal(orders.severity, 'CRITICAL');

    const honoSecret = bySurface.get('POST /secret');
    assert.equal(honoSecret.status, 'CONFIRMED_RISK');
    const honoMe = bySurface.get('POST /me');
    assert.equal(honoMe.status, 'PROTECTED');

    const fastifyPay = bySurface.get('POST /payments');
    assert.equal(fastifyPay.status, 'PROTECTED');
  } finally {
    cleanup(dir);
  }
});

test('scan-surface: Supabase/Postgres SQL RLS across migrations and DROP POLICY', () => {
  const dir = makeTempRepo({
    'supabase/migrations/001_init.sql': `
      CREATE TABLE public.users (id uuid primary key);
      CREATE TABLE public.orders (id uuid primary key, user_id uuid);
      CREATE TABLE public.notes (id uuid primary key, user_id uuid);
      CREATE TABLE public.legacy_temp (id uuid primary key);

      ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
      CREATE POLICY "notes_open_all" ON public.notes FOR ALL USING (true);
      CREATE POLICY "users_open_select" ON public.users FOR SELECT USING (true);
    `,
    'supabase/migrations/002_harden.sql': `
      ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
      CREATE POLICY "orders_own" ON public.orders FOR SELECT USING (auth.uid() = user_id);
      DROP POLICY IF EXISTS "notes_open_all" ON public.notes;
      CREATE POLICY "notes_own" ON public.notes FOR ALL USING (auth.uid() = user_id);
      ALTER TABLE public.legacy_temp DISABLE ROW LEVEL SECURITY;
    `,
  });

  try {
    const res = scanRepository(dir);
    assert.ok(res.stacks.includes('supabase-sql'));
    const bySurface = new Map(res.findings.map((f) => [f.surface, f]));

    assert.equal(bySurface.get('SQL users').status, 'CONFIRMED_RISK');
    assert.equal(bySurface.get('SQL users').severity, 'CRITICAL');
    assert.equal(bySurface.get('POLICY users (SELECT)').status, 'CONFIRMED_RISK');
    assert.equal(bySurface.get('POLICY users (SELECT)').severity, 'CRITICAL');

    assert.equal(bySurface.get('SQL orders').status, 'PROTECTED');
    assert.equal(bySurface.get('POLICY orders (SELECT)').status, 'PROTECTED');

    assert.equal(bySurface.has('POLICY notes (ALL)') && bySurface.get('POLICY notes (ALL)').status === 'PROTECTED', true);

    assert.equal(bySurface.get('SQL legacy_temp').status, 'CONFIRMED_RISK');
    assert.equal(bySurface.get('SQL legacy_temp').severity, 'CRITICAL');
  } finally {
    cleanup(dir);
  }
});

test('scan-surface: Firestore rules detect open rules, wildcards, helpers, and comment fakes', () => {
  const dir = makeTempRepo({
    'firestore.rules': `
      rules_version = '2';
      service cloud.firestore {
        match /databases/{database}/documents {
          function isOwner(uid) {
            return request.auth != null && request.auth.uid == uid;
          }
          match /{document=**} {
            allow read, write: if request.auth != null; // fake comment request.auth.uid == x
          }
          match /public_dump/{id} {
            allow write: if true;
          }
          match /users/{userId} {
            allow read, write: if isOwner(userId);
          }
          match /locked/{id} {
            allow read, write: if false;
          }
        }
      }
    `,
  });

  try {
    const res = scanRepository(dir);
    assert.ok(res.stacks.includes('firestore-rules'));
    const bySurface = new Map(res.findings.map((f) => [f.surface, f]));

    assert.equal(bySurface.get('FIRESTORE /databases/{database}/documents/{document=**} (read, write)').status, 'CONFIRMED_RISK');
    assert.equal(bySurface.get('FIRESTORE /databases/{database}/documents/public_dump/{id} (write)').status, 'CONFIRMED_RISK');
    assert.equal(bySurface.get('FIRESTORE /databases/{database}/documents/public_dump/{id} (write)').severity, 'CRITICAL');
    assert.equal(bySurface.get('FIRESTORE /databases/{database}/documents/users/{userId} (read, write)').status, 'PROTECTED');
    assert.equal(bySurface.get('FIRESTORE /databases/{database}/documents/locked/{id} (read, write)').status, 'PROTECTED');
  } finally {
    cleanup(dir);
  }
});

test('validate-skill passes cleanly on guard-and-prove package itself', () => {
  const skillDir = path.resolve(import.meta.dirname, '..');
  const res = validateSkill(skillDir);
  assert.equal(res.valid, true, `Errors: ${res.errors.join('; ')}`);
  assert.equal(res.warnings.length, 0, `Warnings: ${res.warnings.join('; ')}`);
});
