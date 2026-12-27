# False positives and static analysis limits

`scan-surface.mjs` prefers honest uncertainty (`NEEDS_REVIEW`) over assuming code is safe.

## Allowlisting public routes or tables

Create `.guard-and-prove-allowlist.json` at the repo root (or pass `--allowlist <path>`). Each entry needs a `reason` of at least 5 characters. See `assets/allowlist.example.json` for an example.

Reasonable entries:
- `GET /api/health` or `/api/ready` returning only static status data
- `POST /api/auth/login` or `/api/auth/signup` (still keep validation and rate limiting)
- `FOR SELECT USING (true)` on a genuinely public catalog table like `public_articles`

Do not allowlist:
- Routes handling personal data, billing, tokens, or admin actions
- SQL mutation policies (`INSERT`, `UPDATE`, `DELETE`, `ALL`) using `USING (true)` or `WITH CHECK (true)`
- Firestore rules allowing writes with `if true`
- Webhook routes without signature checks

## Inline opt-out for proof-gate

If a single line legitimately needs a flagged pattern (such as ignoring `ENOENT` when deleting a temp file), add a reason on the same line:

```js
try { fs.unlinkSync(tmpPath); } catch {} // guard-and-prove-allow: ignore missing temp file during cleanup
```

## Known limits

1. Auth wrappers imported through multiple re-export layers may be marked `NEEDS_REVIEW` instead of `PROTECTED`.
2. Next.js `middleware.ts` is listed as defense in depth only; route handlers should still check auth directly.
3. Database triggers and `SECURITY DEFINER` RPC functions are not audited beyond table RLS and policy expressions.
4. Runtime exploitability is only proven when a failing-then-passing repro command runs; static policy checks without a local emulator should be reported as static-only.
