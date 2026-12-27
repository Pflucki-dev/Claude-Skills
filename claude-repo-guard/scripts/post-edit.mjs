import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { extname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { findConflictMarkerLine, findSecretFindings } from './rules.mjs';

const JS_EXTENSIONS = new Set(['.js', '.mjs', '.cjs']);

export function inspectEditedFile(filePath) {
  const issues = [];
  const resolved = resolve(filePath);
  if (!existsSync(resolved)) {
    return { ok: true, file: resolved, issues };
  }

  let content = '';
  try {
    content = readFileSync(resolved, 'utf8');
  } catch {
    return { ok: true, file: resolved, issues };
  }

  const ext = extname(resolved).toLowerCase();

  if (ext === '.json') {
    try {
      JSON.parse(content);
    } catch (error) {
      issues.push(`Invalid JSON syntax in ${filePath}: ${error.message}`);
    }
  }

  if (JS_EXTENSIONS.has(ext)) {
    const check = spawnSync(process.execPath, ['--check', resolved], {
      encoding: 'utf8',
    });
    if (check.status !== 0) {
      const detail = (check.stderr || check.stdout || 'Syntax check failed')
        .trim()
        .split('\n')
        .slice(0, 4)
        .join(' ');
      issues.push(`JavaScript syntax error in ${filePath}: ${detail}`);
    }
  }

  const conflictLine = findConflictMarkerLine(content);
  if (conflictLine !== null) {
    issues.push(`Unresolved git merge conflict marker in ${filePath} at line ${conflictLine}.`);
  }

  const secrets = findSecretFindings(content);
  for (const secret of secrets) {
    issues.push(`Potential leaked secret (${secret.name}) detected in ${filePath} at line ${secret.line}.`);
  }

  return { ok: issues.length === 0, file: resolved, issues };
}

function buildContextOutput(message) {
  return JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PostToolUse',
      additionalContext: message,
    },
  });
}

function main() {
  let raw = '';
  try {
    raw = readFileSync(0, 'utf8');
  } catch {
    return 0;
  }

  if (!raw.trim()) {
    return 0;
  }

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    return 0;
  }

  const filePath = payload?.tool_input?.file_path ?? payload?.tool_input?.path ?? '';
  if (!filePath) {
    return 0;
  }

  const result = inspectEditedFile(filePath);
  if (!result.ok) {
    process.stdout.write(`${buildContextOutput(result.issues.join('\n'))}\n`);
  }

  return 0;
}

const isEntrypoint =
  process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  process.exitCode = main();
}
