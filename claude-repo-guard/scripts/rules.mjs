const DENY_COMMAND_PATTERNS = [
  {
    code: 'DESTRUCTIVE_RM',
    reason: 'Blocked destructive recursive delete command.',
    regex: /\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force|--force\s+--recursive)\s+(?:\/(?:\*|\s|$)|~(?:\/|\s|$)|\$HOME(?:\/|\s|$)|\*(?:\s|$)|\.(?:\/|\s|$))/i,
  },
  {
    code: 'SUDO_RM',
    reason: 'Blocked privileged recursive delete command.',
    regex: /\bsudo\s+rm\s+-[a-zA-Z]*r/i,
  },
  {
    code: 'DISK_FORMAT',
    reason: 'Blocked disk formatting or raw block-device write command.',
    regex: /\b(?:mkfs(?:\.[a-z0-9]+)?|dd\s+.*\bof=\/dev\/)/i,
  },
  {
    code: 'CHMOD_ROOT',
    reason: 'Blocked recursive chmod 777 on system root.',
    regex: /\bchmod\s+-R\s+777\s+\/(?:\s|$)/i,
  },
  {
    code: 'GIT_FORCE_PUSH',
    reason: 'Blocked force push. Use --force-with-lease only after explicit confirmation.',
    regex: /\bgit\s+push\b(?![^\n|;&]*--force-with-lease)(?:[^\n|;&]*\s(?:--force|-[a-zA-Z]*f[a-zA-Z]*)(?:\s|$))/i,
  },
  {
    code: 'GIT_DELETE_DEFAULT_BRANCH',
    reason: 'Blocked deletion of main or master branch.',
    regex: /\bgit\s+(?:branch\s+-D\s+(?:main|master)\b|push\s+\S+\s+:(?:main|master)\b)/i,
  },
  {
    code: 'GIT_HARD_RESET',
    reason: 'Blocked destructive git reset --hard.',
    regex: /\bgit\s+reset\s+--hard\b/i,
  },
  {
    code: 'GIT_CLEAN_FORCE',
    reason: 'Blocked git clean with force and directory removal flags.',
    regex: /\bgit\s+clean\s+(?:-[a-zA-Z]*f[a-zA-Z]*d|-[a-zA-Z]*d[a-zA-Z]*f)/i,
  },
  {
    code: 'GIT_DISCARD_ALL',
    reason: 'Blocked command that discards all working tree edits.',
    regex: /\bgit\s+(?:checkout\s+--\s+\.|restore\s+(?:--worktree\s+)?\.)(?:\s|$)/i,
  },
  {
    code: 'PIPE_TO_SHELL',
    reason: 'Blocked piping remote content directly into a shell interpreter.',
    regex: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh)\b/i,
  },
];

const ASK_COMMAND_PATTERNS = [
  {
    code: 'GIT_FORCE_WITH_LEASE',
    reason: 'Confirm before rewriting remote history with --force-with-lease.',
    regex: /\bgit\s+push\b[^\n|;&]*--force-with-lease/i,
  },
  {
    code: 'GIT_PUSH_DEFAULT_BRANCH',
    reason: 'Confirm before pushing directly to main or master.',
    regex: /\bgit\s+push\b[^\n|;&]*\b(?:main|master)\b(?:\s|$)/i,
  },
  {
    code: 'PACKAGE_PUBLISH',
    reason: 'Confirm before publishing a package to a registry.',
    regex: /\b(?:npm|yarn|pnpm)\s+publish\b/i,
  },
  {
    code: 'SQL_DESTRUCTIVE',
    reason: 'Confirm before running a destructive SQL statement.',
    regex: /\b(?:DROP\s+(?:TABLE|DATABASE)|TRUNCATE\s+TABLE)\b/i,
  },
  {
    code: 'INFRA_DESTRUCTIVE',
    reason: 'Confirm before deleting cloud resources or cluster objects.',
    regex: /\b(?:terraform\s+destroy|kubectl\s+delete)\b/i,
  },
];

const SENSITIVE_FILE_PATTERNS = [
  /(?:^|\/)\.env(?:\.(?!example$|sample$|template$|dist$)[a-zA-Z0-9._-]+)?$/i,
  /(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)$/i,
  /\.(?:pem|key|p12|pfx)$/i,
  /(?:^|\/)credentials\.json$/i,
  /(?:^|\/)service[-_]?account.*\.json$/i,
  /(?:^|\/)\.aws\/credentials$/i,
  /(?:^|\/)\.netrc$/i,
];

const SECRET_CONTENT_PATTERNS = [
  { name: 'AWS Access Key', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'GitHub Token', regex: /\bgh[pousr]_[A-Za-z0-9]{30,}\b/ },
  { name: 'GitHub Fine-Grained Token', regex: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/ },
  { name: 'GitLab Token', regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/ },
  { name: 'Stripe Live Key', regex: /\bsk_live_[A-Za-z0-9]{16,}\b/ },
  { name: 'Slack Token', regex: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/ },
  { name: 'Private Key Header', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { name: 'Anthropic Key', regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/ },
  { name: 'OpenAI Project Key', regex: /\bsk-proj-[A-Za-z0-9_-]{20,}\b/ },
  { name: 'Google API Key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { name: 'npm Token', regex: /\bnpm_[A-Za-z0-9]{36}\b/ },
  { name: 'PyPI Token', regex: /\bpypi-[A-Za-z0-9_-]{30,}\b/ },
];

export function isSensitiveFilePath(filePath) {
  const normalized = String(filePath ?? '').replace(/\\/g, '/').trim();
  if (!normalized) {
    return false;
  }
  return SENSITIVE_FILE_PATTERNS.some((pattern) => pattern.test(normalized));
}

export function findSecretFindings(content) {
  const text = String(content ?? '');
  if (!text) {
    return [];
  }
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  const seen = new Set();
  const findings = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const item of SECRET_CONTENT_PATTERNS) {
      if (!seen.has(item.name) && item.regex.test(line)) {
        seen.add(item.name);
        findings.push({ name: item.name, line: i + 1 });
      }
    }
  }
  return findings;
}

export function findSecretPattern(content) {
  const findings = findSecretFindings(content);
  return findings.length > 0 ? findings[0].name : null;
}

export function findConflictMarkerLine(content) {
  const text = String(content ?? '');
  if (!text) {
    return null;
  }
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  for (let i = 0; i < lines.length; i++) {
    if (/^(?:<{7}|>{7})\s/.test(lines[i])) {
      return i + 1;
    }
  }
  return null;
}

export function evaluateBashCommand(command) {
  const text = String(command ?? '').trim();
  if (!text) {
    return { decision: 'allow', code: null, reason: null };
  }

  for (const rule of DENY_COMMAND_PATTERNS) {
    if (rule.regex.test(text)) {
      return { decision: 'deny', code: rule.code, reason: rule.reason };
    }
  }

  for (const rule of ASK_COMMAND_PATTERNS) {
    if (rule.regex.test(text)) {
      return { decision: 'ask', code: rule.code, reason: rule.reason };
    }
  }

  return { decision: 'allow', code: null, reason: null };
}

function collectWriteText(toolInput) {
  const parts = [];
  if (typeof toolInput?.content === 'string') {
    parts.push(toolInput.content);
  }
  if (typeof toolInput?.new_string === 'string') {
    parts.push(toolInput.new_string);
  }
  if (Array.isArray(toolInput?.edits)) {
    for (const edit of toolInput.edits) {
      if (typeof edit?.new_string === 'string') {
        parts.push(edit.new_string);
      }
    }
  }
  return parts.join('\n');
}

export function evaluateToolCall(payload) {
  const toolName = String(payload?.tool_name ?? '');
  const toolInput = payload?.tool_input ?? {};

  if (toolName === 'Bash') {
    return evaluateBashCommand(toolInput.command);
  }

  if (toolName === 'Write' || toolName === 'Edit' || toolName === 'MultiEdit') {
    const filePath = toolInput.file_path ?? toolInput.path ?? '';
    if (isSensitiveFilePath(filePath)) {
      return {
        decision: 'deny',
        code: 'SENSITIVE_FILE_WRITE',
        reason: `Blocked write to sensitive file "${filePath}". Edit secret files outside the assistant.`,
      };
    }

    const secretName = findSecretPattern(collectWriteText(toolInput));
    if (secretName) {
      return {
        decision: 'deny',
        code: 'HARDCODED_SECRET',
        reason: `Blocked write containing potential ${secretName}. Load secrets from environment variables.`,
      };
    }
  }

  return { decision: 'allow', code: null, reason: null };
}

export function maskSecret(value) {
  const text = String(value ?? '');
  if (!text) {
    return '(empty)';
  }
  if (text.length <= 4) {
    return '****';
  }
  return `${text.slice(0, 2)}${'*'.repeat(Math.min(text.length - 4, 8))}${text.slice(-2)}`;
}
