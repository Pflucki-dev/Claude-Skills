import { readFileSync } from 'node:fs';
import { evaluateToolCall } from './rules.mjs';

function formatDecision(decision, reason) {
  return JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: decision,
      permissionDecisionReason: reason,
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

  const result = evaluateToolCall(payload);
  if (result.decision === 'deny' || result.decision === 'ask') {
    process.stdout.write(`${formatDecision(result.decision, result.reason)}\n`);
  }

  return 0;
}

process.exitCode = main();
