---
name: repo-context
description: Use this skill when exploring an unfamiliar repository, planning a refactor, or locating entry points, frameworks, scripts, and exported symbols efficiently without wasting context tokens.
version: 1.0.0
---

# Repository Context Map

Run this workflow before reading large numbers of files:

1. Generate a compact map of the project:
   Run `node "${CLAUDE_PLUGIN_ROOT}/scripts/repo-map.mjs" --dir . --depth 3`.
2. Use the detected frameworks, package scripts, entry points, and exported symbols to choose only the exact files relevant to the task.
3. For machine-readable output in follow-up scripts, add `--json`.
4. Read only the targeted source files needed to implement the change cleanly.
5. Re-run the map after adding or moving modules so structural summaries stay accurate.
