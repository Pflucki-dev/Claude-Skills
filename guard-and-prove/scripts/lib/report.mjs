import { SEVERITY_RANK } from './risk-rules.mjs';

function escapeCell(value) {
  return String(value ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export function formatScanMarkdown(result) {
  const lines = [];
  const { stacks, middleware, summary, findings } = result;

  lines.push('# Guard and Prove: Attack Surface Matrix');
  lines.push('');
  lines.push(`- Stacks detected: ${stacks.length ? stacks.join(', ') : 'none'}`);
  if (middleware.length > 0) {
    lines.push(
      `- Middleware (defense in depth only): ${middleware.map((m) => `\`${m}\``).join(', ')}`
    );
  }
  lines.push(
    `- Findings: ${summary.confirmedRisk} confirmed risk, ${summary.needsReview} needs review, ${summary.protected} protected, ${summary.publicAllowlist} allowlisted`
  );
  lines.push(
    `- Active severity: ${summary.bySeverity.CRITICAL} CRITICAL, ${summary.bySeverity.HIGH} HIGH, ${summary.bySeverity.MEDIUM} MEDIUM, ${summary.bySeverity.LOW} LOW`
  );
  lines.push('');

  if (findings.length === 0) {
    lines.push('No routes, server actions, SQL tables, or Firestore rules matched the supported stacks.');
    return lines.join('\n');
  }

  const sorted = [...findings].sort((a, b) => {
    const statusOrder = {
      CONFIRMED_RISK: 0,
      NEEDS_REVIEW: 1,
      PUBLIC_ALLOWLIST: 2,
      PROTECTED: 3,
    };
    const sDiff = (statusOrder[a.status] ?? 9) - (statusOrder[b.status] ?? 9);
    if (sDiff !== 0) return sDiff;
    const sevDiff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
    if (sevDiff !== 0) return sevDiff;
    return `${a.file}:${a.line}`.localeCompare(`${b.file}:${b.line}`);
  });

  lines.push('| ID | Severity | Status | Surface | Location | Checks | Note |');
  lines.push('| --- | --- | --- | --- | --- | --- | --- |');

  for (const f of sorted) {
    const checks = f.checks
      ? Object.entries(f.checks)
          .filter(([, v]) => v !== 'n/a')
          .map(([k, v]) => `${k}:${v}`)
          .join(', ')
      : '-';
    lines.push(
      `| ${f.id} | ${f.severity} | ${f.status} | ${escapeCell(f.surface)} | ${escapeCell(f.file)}:${f.line} | ${escapeCell(checks)} | ${escapeCell(f.reason)} |`
    );
  }

  return lines.join('\n');
}

export function formatVerifyMarkdown(report) {
  const lines = [];
  lines.push(`# Guard and Prove: Proof Gate (${report.status})`);
  lines.push('');
  lines.push(`- Target finding: ${report.targetFinding}`);
  lines.push(`- Attempts: ${report.attempts}/${report.maxAttempts}`);
  lines.push(
    `- Scope budget: ${report.scope.changedCodeFiles.length}/${report.scope.maxFiles} files, ${report.scope.linesChanged}/${report.scope.maxLines} lines`
  );
  lines.push('');
  lines.push('| Gate | Result | Detail |');
  lines.push('| --- | --- | --- |');
  for (const gate of report.gates) {
    lines.push(
      `| ${escapeCell(gate.name)} | ${gate.passed ? 'PASS' : 'FAIL'} | ${escapeCell(gate.detail)} |`
    );
  }

  if (report.antiCheatViolations && report.antiCheatViolations.length > 0) {
    lines.push('');
    lines.push('## Anti-cheat violations');
    for (const v of report.antiCheatViolations) {
      lines.push(`- ${v.file}:${v.line} [${v.code}] ${v.message} (${v.snippet})`);
    }
  }

  if (report.status === 'BLOCKED_LOOP') {
    lines.push('');
    lines.push('## Loop breaker triggered');
    lines.push(
      `Stopped after ${report.attempts} failed verify attempts for ${report.targetFinding}. Do not apply more blind edits. Summarize the failing gate, review changed files (${report.scope.changedCodeFiles.join(', ') || 'none'}), and either reset or ask the user how to proceed.`
    );
  }

  return lines.join('\n');
}
