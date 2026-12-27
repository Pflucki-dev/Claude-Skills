---
name: safe-release
description: Use this skill before committing, pushing, opening a pull request, tagging a release, or publishing a package to catch leaked secrets, sensitive files, unresolved merge conflicts, and .env configuration drift.
version: 1.0.0
---

# Safe Release Audit

Complete these checks before pushing or releasing:

1. Check repository status and branch with `git status --short --branch`.
2. Run the bundled audit scanner:
   Run `node "${CLAUDE_PLUGIN_ROOT}/scripts/audit.mjs" --dir .`.
   When committing staged files only, use `--staged`.
   For machine-readable output, add `--json`.
3. Stop immediately if the scanner exits with code `1` and resolve every reported sensitive file, leaked secret (with line number), unresolved merge conflict marker, or missing `.env` key.
4. Run the project's test and build scripts before pushing.
5. Inspect `git diff --cached --stat` (or `git diff --stat`) to verify no unintended artifacts are included.
6. Confirm with the user before pushing directly to `main` or `master`, rewriting history, or publishing a package.
7. Summarize branch name, audit status, test results, and any remaining manual actions.
