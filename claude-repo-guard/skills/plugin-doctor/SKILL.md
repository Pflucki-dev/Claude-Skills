---
name: plugin-doctor
description: Use this skill when creating, modifying, or debugging a Claude Code plugin to validate plugin.json, hooks.json, SKILL.md frontmatter, script references, and JavaScript syntax.
version: 1.0.0
---

# Claude Code Plugin Doctor

Follow this verification checklist for any plugin directory:

1. Run the validator against the target plugin root:
   Run `node "${CLAUDE_PLUGIN_ROOT}/scripts/validate.mjs" .`.
2. Confirm exit code `0` with zero errors across manifest fields, hook definitions, `${CLAUDE_PLUGIN_ROOT}` references, skill frontmatter, and script syntax.
3. For any reported issue, fix the exact referenced file and re-run validation until clean.
4. Test `PreToolUse` and `PostToolUse` hook scripts with representative `stdin` JSON payloads before distributing.
