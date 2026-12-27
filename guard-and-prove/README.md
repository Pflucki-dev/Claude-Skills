# guard-and-prove

A zero-dependency coding agent skill with two scripts:

1. `scripts/scan-surface.mjs` scans Next.js App Router routes, Server Actions, Pages API routes, Express/Hono/Fastify endpoints, Supabase/Postgres SQL migrations, and Firebase Firestore rules. It prints a Markdown table or JSON report with stable `GP-<hash>` IDs.
2. `scripts/proof-gate.mjs` enforces a scoped fix loop: capture baseline, run a failing reproduction check before editing, apply a minimal patch within a file and line budget, verify no suppressions or weakened tests were added, re-run the check and optional regression suite, compare the attack surface delta, and stop after 2 failed attempts.

## Quick start

```bash
node scripts/scan-surface.mjs --dir /path/to/repo

node scripts/proof-gate.mjs init \
  --dir /path/to/repo \
  --finding GP-1234abcd \
  --allow "app/api/orders/route.ts" \
  --max-files 3 \
  --max-lines 150

node scripts/proof-gate.mjs repro \
  --dir /path/to/repo \
  --cmd "node --test test/orders-auth.test.mjs" \
  --repro-file "test/orders-auth.test.mjs"

node scripts/proof-gate.mjs verify \
  --dir /path/to/repo \
  --regression-cmd "npm test"
```

## Validate and run tests

```bash
node scripts/validate-skill.mjs .
node --test test/scan-surface.test.mjs test/proof-gate.test.mjs
```

## Requirements

- Node.js 18 or newer (no external runtime packages)
- Git (required for `proof-gate.mjs`)
- macOS, Linux, or Windows

## License

MIT. See [LICENSE](LICENSE).
