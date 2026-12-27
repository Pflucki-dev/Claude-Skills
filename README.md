# Claude Skills

Two small Node.js tools for coding agents, with no external dependencies.

- `claude-repo-guard`: Claude Code plugin with PreToolUse and PostToolUse hooks, a repo map script, a secret and conflict scanner, and a plugin validator.
- `guard-and-prove`: Skill in the agentskills.io `SKILL.md` format. `scan-surface.mjs` checks Next.js, Express, Hono, Fastify, Supabase/Postgres SQL migrations, and Firestore rules for missing auth or open access. `proof-gate.mjs` checks that fixes stay inside an allowed file list, pass a failing-to-passing test, and avoid suppressions or deleted assertions.

Requirements: Node.js 18 or newer. Git is needed for `proof-gate.mjs`.

Check and test:

```bash
node ./claude-repo-guard/scripts/validate.mjs ./claude-repo-guard
node --test ./claude-repo-guard/test/plugin.test.mjs

node ./guard-and-prove/scripts/validate-skill.mjs ./guard-and-prove
node --test ./guard-and-prove/test/scan-surface.test.mjs ./guard-and-prove/test/proof-gate.test.mjs
```

Details are in each subfolder's README.

License: MIT (see `LICENSE`).
