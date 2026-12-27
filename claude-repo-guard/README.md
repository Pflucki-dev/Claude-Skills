# claude-repo-guard

A zero-dependency Claude Code plugin combining deterministic `PreToolUse` safety hooks, instant `PostToolUse` syntax and merge-conflict feedback, token-efficient repository mapping, secret and `.env` drift auditing, and plugin manifest validation.

## Why Use This Plugin

- Stops destructive shell and git commands before they execute.
- Blocks writes to secret files and catches hardcoded API keys before they hit disk.
- Validates edited JSON/JS files and flags unresolved merge conflicts right after every edit.
- Maps unfamiliar repositories into a compact summary with stack, scripts, tree, and exported symbols.
- Audits full repos or staged git changes with line numbers and zero external dependencies.
- Validates Claude Code plugin manifests, marketplace entries, hooks, and skills.

## Installation

From GitHub (after publishing this repository):

```bash
/plugin marketplace add <owner>/<repo>
/plugin install claude-repo-guard@claude-repo-guard-marketplace
```

Run directly from a local clone:

```bash
claude --plugin-dir .
```

Validate with the Claude CLI:

```bash
claude plugin validate .
```

## Included Hooks

| Hook Event | Matcher | Behavior |
| --- | --- | --- |
| `PreToolUse` | `Bash` | Denies destructive `rm`, `sudo rm`, `mkfs`/`dd`, `chmod -R 777 /`, `git push --force`/`-f`, `git reset --hard`, `git clean -fd`, `git checkout -- .`, `git restore .`, default-branch deletion, and `curl`/`wget \| sh`. Asks before `--force-with-lease`, direct push to `main`/`master`, package publish, `DROP`/`TRUNCATE TABLE`, `terraform destroy`, and `kubectl delete`. |
| `PreToolUse` | `Write\|Edit\|MultiEdit` | Denies writes to `.env*` (templates like `.env.example`, `.env.sample`, `.env.template`, `.env.dist` stay allowed), SSH keys, `.pem`/`.key`/`.p12`/`.pfx`, `credentials.json`, `service-account*.json`, `.aws/credentials`, `.netrc`, and content matching common cloud/API/token patterns. |
| `PostToolUse` | `Write\|Edit\|MultiEdit` | Checks edited `.json` and `.js`/`.mjs`/`.cjs` files for syntax errors, detects unresolved git merge conflict markers, and flags potential leaked secrets with line numbers via `additionalContext`. |

## Included Skills

- `repo-context`: Builds a compact repo map before opening large numbers of files.
- `safe-release`: Runs staged or full secret, conflict-marker, sensitive-file, and `.env` drift audits before commit or release.
- `plugin-doctor`: Validates any Claude Code plugin manifest, marketplace catalog, hooks, skills, script references, and JS syntax.

## Standalone CLI Usage

```bash
npm run validate
npm test
npm run map
npm run audit
node scripts/audit.mjs --staged
node scripts/audit.mjs --json
node scripts/repo-map.mjs --depth 2 --json
node scripts/validate.mjs path/to/plugin
```

## Repository Layout

- `.claude-plugin/plugin.json`: Plugin manifest
- `.claude-plugin/marketplace.json`: Marketplace catalog entry
- `hooks/hooks.json`: `PreToolUse` and `PostToolUse` hook definitions
- `scripts/rules.mjs`: Pure command, path, secret, and conflict-marker rule engine
- `scripts/guard.mjs`: `PreToolUse` hook entrypoint
- `scripts/post-edit.mjs`: `PostToolUse` hook entrypoint
- `scripts/repo-map.mjs`: Repository context mapper
- `scripts/audit.mjs`: Secret, conflict-marker, sensitive-file, and `.env` drift auditor
- `scripts/validate.mjs`: Claude Code plugin validator
- `skills/repo-context/SKILL.md`: Codebase onboarding skill
- `skills/safe-release/SKILL.md`: Pre-commit and release safety skill
- `skills/plugin-doctor/SKILL.md`: Plugin validation and debugging skill
- `test/plugin.test.mjs`: Automated test suite using `node:test`
- `.github/workflows/ci.yml`: Continuous integration on Node.js 18, 20, and 22

## Requirements

- Node.js 18 or newer
- macOS, Linux, or Windows
- Zero external runtime packages

## License

MIT — see [LICENSE](LICENSE).
