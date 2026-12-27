import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { findConflictMarkerLine, findSecretFindings, isSensitiveFilePath } from './rules.mjs';

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.vite',
  '.turbo',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  'target',
]);

const MAX_FILE_BYTES = 1024 * 1024;

function parseEnvKeys(content) {
  const keys = new Set();
  for (const line of content.replace(/\r\n/g, '\n').split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }
    const clean = trimmed.startsWith('export ') ? trimmed.slice(7).trim() : trimmed;
    const eqIndex = clean.indexOf('=');
    if (eqIndex > 0) {
      const key = clean.slice(0, eqIndex).trim();
      if (/^[A-Za-z_][A-Za-z0-9_.-]*$/.test(key)) {
        keys.add(key);
      }
    }
  }
  return keys;
}

function checkEnvDrift(rootDir) {
  const envPath = join(rootDir, '.env');
  const examplePath = join(rootDir, '.env.example');
  if (!existsSync(envPath) || !existsSync(examplePath)) {
    return [];
  }

  const findings = [];
  try {
    const envKeys = parseEnvKeys(readFileSync(envPath, 'utf8'));
    const exampleKeys = parseEnvKeys(readFileSync(examplePath, 'utf8'));
    for (const key of exampleKeys) {
      if (!envKeys.has(key)) {
        findings.push({
          file: '.env',
          code: 'ENV_MISSING_KEY',
          message: `Key "${key}" exists in .env.example but is missing in .env.`,
        });
      }
    }
    for (const key of envKeys) {
      if (!exampleKeys.has(key)) {
        findings.push({
          file: '.env',
          code: 'ENV_UNDOCUMENTED_KEY',
          message: `Key "${key}" exists in .env but is missing in .env.example.`,
        });
      }
    }
  } catch {
    return [];
  }
  return findings;
}

function walkDirectory(rootDir, currentDir = rootDir, files = []) {
  let entries;
  try {
    entries = readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return files;
  }
  for (const entry of entries) {
    if (IGNORED_DIRS.has(entry.name)) {
      continue;
    }
    const fullPath = join(currentDir, entry.name);
    if (entry.isDirectory()) {
      walkDirectory(rootDir, fullPath, files);
    } else if (entry.isFile()) {
      files.push(relative(rootDir, fullPath).replace(/\\/g, '/'));
    }
  }
  return files;
}

function getStagedFiles(cwd) {
  try {
    const out = execFileSync('git', ['diff', '--cached', '--name-only', '--diff-filter=ACMR'], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    return out
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean);
  } catch {
    return [];
  }
}

export function auditDirectory(targetDir, options = {}) {
  const rootDir = resolve(targetDir);
  const useStaged = options.stagedOnly === true;
  const files = useStaged ? getStagedFiles(rootDir) : walkDirectory(rootDir);
  const findings = [];

  for (const relPath of files) {
    const fullPath = join(rootDir, relPath);
    if (!existsSync(fullPath)) {
      continue;
    }

    if (isSensitiveFilePath(relPath)) {
      findings.push({
        file: relPath,
        code: 'SENSITIVE_FILE',
        message: 'Sensitive filename should not be committed or shipped.',
      });
    }

    let size = 0;
    try {
      size = statSync(fullPath).size;
    } catch {
      continue;
    }
    if (size === 0 || size > MAX_FILE_BYTES) {
      continue;
    }

    let buffer;
    try {
      buffer = readFileSync(fullPath);
    } catch {
      continue;
    }
    if (buffer.includes(0)) {
      continue;
    }

    const content = buffer.toString('utf8');
    const conflictLine = findConflictMarkerLine(content);
    if (conflictLine !== null) {
      findings.push({
        file: relPath,
        code: 'MERGE_CONFLICT',
        line: conflictLine,
        message: `Unresolved merge conflict marker at line ${conflictLine}.`,
      });
    }

    for (const secret of findSecretFindings(content)) {
      findings.push({
        file: relPath,
        code: 'SECRET_PATTERN',
        line: secret.line,
        message: `Matches potential ${secret.name} at line ${secret.line}.`,
      });
    }
  }

  if (!useStaged) {
    findings.push(...checkEnvDrift(rootDir));
  }

  return {
    ok: findings.length === 0,
    scannedFiles: files.length,
    mode: useStaged ? 'staged' : 'directory',
    findings,
  };
}

function parseCliArgs(argv) {
  const opts = { dir: process.cwd(), staged: false, json: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--staged') {
      opts.staged = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--dir' && argv[i + 1]) {
      opts.dir = argv[++i];
    }
  }
  return opts;
}

const isEntrypoint =
  process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  const opts = parseCliArgs(process.argv.slice(2));
  const report = auditDirectory(opts.dir, { stagedOnly: opts.staged });

  if (opts.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else if (report.ok) {
    process.stdout.write(`OK: ${report.scannedFiles} file(s) scanned (${report.mode}), no issues found.\n`);
  } else {
    for (const item of report.findings) {
      process.stdout.write(`[FAIL] ${item.code} ${item.file}: ${item.message}\n`);
    }
    process.stdout.write(`\nFound ${report.findings.length} issue(s) across ${report.scannedFiles} file(s).\n`);
  }

  process.exitCode = report.ok ? 0 : 1;
}
