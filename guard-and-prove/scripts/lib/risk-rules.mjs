import crypto from 'node:crypto';

export const SEVERITY_RANK = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
};

export const ACTIVE_RISK_STATUSES = new Set(['CONFIRMED_RISK', 'NEEDS_REVIEW']);

export const SENSITIVE_RESOURCE_RE =
  /\b(admin|users?|accounts?|profiles?|billing|payments?|invoices?|orders?|secrets?|tokens?|api[_-]?keys?|credentials?|sessions?|members?|tenants?|roles?|permissions?|internal|export|settings?|messages?|private|payouts?|webhooks?|subscriptions?|refunds?)\b/i;

export const PUBLIC_RESOURCE_RE =
  /\b(health|healthz|ready|readyz|ping|status|version|public|login|signin|sign-in|logout|signout|sign-out|register|signup|sign-up|callback|oauth|robots|sitemap|manifest|posts?|articles?|blogs?|products?|categories|plans|pricing|faq|docs?)\b/i;

export const WEBHOOK_PATH_RE =
  /\b(webhook|webhooks|stripe-webhook|github-webhook|clerk-webhook|svix|lemonsqueezy|paddle|shopify-webhook)\b/i;

export function stableFindingId(kind, file, subject) {
  const raw = `${kind}|${String(file).replace(/\\/g, '/')}|${subject}`;
  const hash = crypto.createHash('sha256').update(raw).digest('hex').slice(0, 8);
  return `GP-${hash}`;
}

export function globToRegExp(pattern) {
  const norm = String(pattern).trim().replace(/\\/g, '/').replace(/^\.\//, '');
  let regexStr = '^';
  for (let i = 0; i < norm.length; i += 1) {
    const ch = norm[i];
    if (ch === '*') {
      if (norm[i + 1] === '*') {
        if (norm[i + 2] === '/') {
          regexStr += '(?:.*/)?';
          i += 2;
        } else {
          regexStr += '.*';
          i += 1;
        }
      } else {
        regexStr += '[^/]*';
      }
    } else if (ch === '?') {
      regexStr += '[^/]';
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      regexStr += `\\${ch}`;
    } else {
      regexStr += ch;
    }
  }
  regexStr += '$';
  return new RegExp(regexStr);
}

export function matchesAnyGlob(relPath, patterns) {
  const norm = String(relPath).replace(/\\/g, '/').replace(/^\.\//, '');
  return patterns.some((pattern) => {
    if (!pattern) return false;
    return globToRegExp(pattern).test(norm);
  });
}

export function findAllowlistMatch(finding, allowlist) {
  const entries = allowlist && Array.isArray(allowlist.entries) ? allowlist.entries : [];
  for (const entry of entries) {
    if (!entry || typeof entry.reason !== 'string' || entry.reason.trim().length < 5) {
      continue;
    }
    if (entry.id && entry.id === finding.id) return entry;

    let hasSelector = false;
    if (entry.file) {
      hasSelector = true;
      if (!matchesAnyGlob(finding.file, [entry.file])) continue;
    }
    if (entry.route) {
      hasSelector = true;
      if (!finding.surface || !matchesAnyGlob(finding.surface, [entry.route])) continue;
    }
    if (entry.table) {
      hasSelector = true;
      if (finding.subject !== entry.table && finding.surface !== entry.table) continue;
    }
    if (entry.kind && entry.kind !== finding.kind) continue;
    if (entry.method && String(entry.method).toUpperCase() !== String(finding.method || '').toUpperCase()) {
      continue;
    }
    if (hasSelector) return entry;
  }
  return null;
}

export function isTestFilePath(relPath) {
  const norm = String(relPath).replace(/\\/g, '/').toLowerCase();
  return (
    /(?:^|\/)(?:__tests__|tests?|spec|e2e)\//.test(norm) ||
    /\.(?:test|spec)\.(?:[cm]?[jt]sx?|py|go|rb)$/.test(norm) ||
    /(?:^|\/)test_[^/]+\.py$/.test(norm)
  );
}

export function isActiveRisk(finding) {
  return ACTIVE_RISK_STATUSES.has(finding.status);
}

export function computeFindingDelta(baselineFindings, currentFindings, targetId = null) {
  const baseActive = new Map(
    baselineFindings.filter(isActiveRisk).map((f) => [f.id, f])
  );
  const currActive = new Map(
    currentFindings.filter(isActiveRisk).map((f) => [f.id, f])
  );

  const closed = [];
  const persisting = [];
  const newlyIntroduced = [];

  for (const [id, f] of baseActive.entries()) {
    if (currActive.has(id)) persisting.push(currActive.get(id));
    else closed.push(f);
  }

  for (const [id, f] of currActive.entries()) {
    if (!baseActive.has(id)) newlyIntroduced.push(f);
  }

  const newCriticalOrHigh = newlyIntroduced.filter(
    (f) => f.severity === 'CRITICAL' || f.severity === 'HIGH'
  );

  const targetNow = targetId
    ? currentFindings.find((f) => f.id === targetId) || null
    : null;
  const targetClosed = targetId
    ? !currActive.has(targetId)
    : null;

  return {
    closed,
    persisting,
    newlyIntroduced,
    newCriticalOrHigh,
    targetClosed,
    targetNow,
  };
}

export function parseUnifiedDiff(diffText) {
  const files = new Map();
  let currentFile = null;
  let newLineNum = 0;
  let oldLineNum = 0;

  for (const rawLine of diffText.split(/\r?\n/)) {
    if (rawLine.startsWith('diff --git ')) {
      currentFile = null;
      continue;
    }
    if (rawLine.startsWith('+++ ')) {
      const target = rawLine.slice(4).trim();
      if (target === '/dev/null') {
        currentFile = null;
        continue;
      }
      currentFile = target.replace(/^b\//, '').replace(/\\/g, '/');
      if (!files.has(currentFile)) {
        files.set(currentFile, { file: currentFile, added: [], removed: [] });
      }
      continue;
    }
    if (rawLine.startsWith('@@ ')) {
      const match = rawLine.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
      if (match) {
        oldLineNum = Number(match[1]);
        newLineNum = Number(match[2]);
      }
      continue;
    }
    if (!currentFile) continue;
    const entry = files.get(currentFile);
    if (rawLine.startsWith('+') && !rawLine.startsWith('+++')) {
      entry.added.push({ line: newLineNum, text: rawLine.slice(1) });
      newLineNum += 1;
    } else if (rawLine.startsWith('-') && !rawLine.startsWith('---')) {
      entry.removed.push({ line: oldLineNum, text: rawLine.slice(1) });
      oldLineNum += 1;
    } else if (rawLine.startsWith(' ')) {
      oldLineNum += 1;
      newLineNum += 1;
    }
  }

  return Array.from(files.values());
}

const ANTI_CHEAT_LINE_RULES = [
  {
    code: 'TS_SUPPRESSION',
    regex: /@ts-(?:ignore|expect-error|nocheck)\b/,
    message: 'TypeScript check suppression introduced',
  },
  {
    code: 'EXPLICIT_ANY',
    regex: /\bas\s+any\b/,
    message: 'Unsafe `as any` cast introduced',
  },
  {
    code: 'LINT_DISABLE',
    regex: /(?:eslint-disable(?:-next-line|-line)?|biome-ignore|#\s*noqa\b|#\s*type:\s*ignore\b|\/\/\s*nolint\b)/,
    message: 'Linter/type-checker disable directive introduced',
  },
  {
    code: 'SKIPPED_OR_FOCUSED_TEST',
    regex: /\b(?:test|it|describe)\.(?:skip|only|todo)\s*\(|\b(?:xit|xdescribe|fit|fdescribe)\s*\(|@pytest\.mark\.skip\b/,
    message: 'Skipped, todo, or focused test introduced',
  },
  {
    code: 'EMPTY_CATCH_SINGLE_LINE',
    regex: /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/,
    message: 'Empty catch block swallows errors silently',
  },
];

const ASSERTION_RE = /\b(?:expect\s*\(|assert(?:\.[a-zA-Z]+)?\s*\(|assert_(?:eq|ne|true|false|throws)\s*\()/g;

function countAssertions(lines) {
  let total = 0;
  for (const l of lines) {
    const matches = l.text.match(ASSERTION_RE);
    if (matches) total += matches.length;
  }
  return total;
}

export function evaluateDiffAntiCheat({ file, added = [], removed = [], isNewFile = false }) {
  const violations = [];
  const isTest = isTestFilePath(file);
  const isMarkdownOrDoc = /\.(?:md|txt|json|yml|yaml|lock)$/i.test(file);

  if (isMarkdownOrDoc) return violations;

  for (let i = 0; i < added.length; i += 1) {
    const { line, text } = added[i];
    if (/guard-and-prove-allow:\s*\S.{4,}/.test(text)) continue;

    for (const rule of ANTI_CHEAT_LINE_RULES) {
      if (rule.regex.test(text)) {
        violations.push({
          code: rule.code,
          file,
          line,
          message: rule.message,
          snippet: text.trim().slice(0, 120),
        });
      }
    }

    if (/\bcatch\s*(?:\([^)]*\))?\s*\{\s*$/.test(text)) {
      const next = added[i + 1];
      if (next && next.line === line + 1 && /^\s*\}\s*(?:;|\s|$)/.test(next.text)) {
        violations.push({
          code: 'EMPTY_CATCH_MULTILINE',
          file,
          line,
          message: 'Empty multi-line catch block swallows errors silently',
          snippet: `${text.trim()} ${next.text.trim()}`.slice(0, 120),
        });
      }
    }
  }

  if (isTest && !isNewFile && removed.length > 0) {
    const removedCount = countAssertions(removed);
    const addedCount = countAssertions(added);
    if (removedCount > addedCount) {
      violations.push({
        code: 'ASSERTIONS_REMOVED',
        file,
        line: removed[0].line,
        message: `Pre-existing test lost assertions (${removedCount} removed vs ${addedCount} added)`,
        snippet: removed[0].text.trim().slice(0, 120),
      });
    }
  }

  return violations;
}

export function summarizeFindings(findings) {
  const counts = {
    total: findings.length,
    confirmedRisk: 0,
    needsReview: 0,
    protected: 0,
    publicAllowlist: 0,
    bySeverity: {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      INFO: 0,
    },
  };

  for (const f of findings) {
    if (f.status === 'CONFIRMED_RISK') counts.confirmedRisk += 1;
    else if (f.status === 'NEEDS_REVIEW') counts.needsReview += 1;
    else if (f.status === 'PROTECTED') counts.protected += 1;
    else if (f.status === 'PUBLIC_ALLOWLIST') counts.publicAllowlist += 1;

    if (isActiveRisk(f) && counts.bySeverity[f.severity] !== undefined) {
      counts.bySeverity[f.severity] += 1;
    }
  }
  return counts;
}
