#!/usr/bin/env node

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { scanRepository } from './scan-surface.mjs';
import { resolveInside, isSensitiveFilename, toPosix } from './lib/fs-walk.mjs';
import {
  matchesAnyGlob,
  parseUnifiedDiff,
  evaluateDiffAntiCheat,
  computeFindingDelta,
} from './lib/risk-rules.mjs';
import { formatVerifyMarkdown } from './lib/report.mjs';

function defaultStateFile(absRoot) {
  const hash = crypto.createHash('sha256').update(absRoot).digest('hex').slice(0, 16);
  const dir = path.join(os.tmpdir(), 'guard-and-prove');
  fs.mkdirSync(dir, { recursive: true });
  return path.join(dir, `${hash}.json`);
}

function sha256File(absPath) {
  if (!fs.existsSync(absPath)) return null;
  const stat = fs.statSync(absPath);
  if (!stat.isFile()) return null;
  return crypto.createHash('sha256').update(fs.readFileSync(absPath)).digest('hex');
}

function runGit(cwd, args) {
  return spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    shell: false,
    maxBuffer: 10 * 1024 * 1024,
  });
}

function ensureGitRepo(absRoot) {
  const res = runGit(absRoot, ['rev-parse', '--show-toplevel']);
  if (res.status !== 0) {
    throw new Error(`Not a git repository: ${absRoot}`);
  }
}

function snapshotDirtyFiles(absRoot) {
  const res = runGit(absRoot, ['status', '--porcelain=v1', '-uall']);
  if (res.status !== 0) {
    throw new Error(`git status failed: ${res.stderr.trim()}`);
  }
  const map = {};
  for (const rawLine of res.stdout.split(/\r?\n/)) {
    if (!rawLine) continue;
    let relPath = rawLine.slice(3).trim();
    if (relPath.includes(' -> ')) {
      relPath = relPath.split(' -> ').pop().trim();
    }
    if (relPath.startsWith('"') && relPath.endsWith('"')) {
      relPath = relPath.slice(1, -1);
    }
    const posix = toPosix(relPath);
    try {
      const abs = resolveInside(absRoot, posix);
      map[posix] = sha256File(abs) ?? 'DELETED';
    } catch {
      map[posix] = 'OUTSIDE';
    }
  }
  return map;
}

function readState(stateFile) {
  if (!fs.existsSync(stateFile)) {
    throw new Error('No active session. Run `init` first.');
  }
  return JSON.parse(fs.readFileSync(stateFile, 'utf8'));
}

function writeState(stateFile, state) {
  fs.mkdirSync(path.dirname(stateFile), { recursive: true });
  fs.writeFileSync(stateFile, JSON.stringify(state, null, 2), 'utf8');
}

function runUserCommand(cwd, command, timeoutMs = 60_000) {
  const started = Date.now();
  const res = spawnSync(command, {
    cwd,
    shell: true,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 10 * 1024 * 1024,
  });
  return {
    command,
    status: res.status ?? (res.error ? 1 : 0),
    timedOut: Boolean(res.error && res.error.code === 'ETIMEDOUT'),
    durationMs: Date.now() - started,
    output: `${res.stdout || ''}${res.stderr || ''}`.slice(-2000),
  };
}

function getFilesChangedSinceInit(absRoot, baselineDirty) {
  const currentDirty = snapshotDirtyFiles(absRoot);
  const changed = [];
  for (const [file, hash] of Object.entries(currentDirty)) {
    if (!(file in baselineDirty) || baselineDirty[file] !== hash) {
      changed.push(file);
    }
  }
  return changed.sort();
}

function getUntrackedFiles(absRoot) {
  const res = runGit(absRoot, ['ls-files', '--others', '--exclude-standard']);
  if (res.status !== 0) return new Set();
  return new Set(
    res.stdout
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean)
      .map(toPosix)
  );
}

function collectDiffForFiles(absRoot, changedFiles, baseHead) {
  const untracked = getUntrackedFiles(absRoot);
  const trackedChanged = changedFiles.filter((f) => !untracked.has(f));
  const diffEntries = [];

  if (trackedChanged.length > 0) {
    const diffRes = runGit(absRoot, ['diff', '--unified=3', baseHead, '--', ...trackedChanged]);
    if (diffRes.status === 0 && diffRes.stdout) {
      diffEntries.push(...parseUnifiedDiff(diffRes.stdout));
    }
  }

  for (const file of changedFiles) {
    if (!untracked.has(file)) continue;
    if (isSensitiveFilename(path.basename(file))) continue;
    try {
      const abs = resolveInside(absRoot, file);
      if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
      const text = fs.readFileSync(abs, 'utf8');
      const added = text.split(/\r?\n/).map((lineText, idx) => ({
        line: idx + 1,
        text: lineText,
      }));
      diffEntries.push({ file, added, removed: [], isNewFile: true });
    } catch {
    }
  }

  return diffEntries;
}

function parseArgs(argv) {
  const positional = [];
  const opts = {
    dir: '.',
    finding: null,
    allow: [],
    reproFiles: [],
    maxFiles: 3,
    maxLines: 150,
    maxAttempts: 2,
    timeoutMs: 60_000,
    cmd: null,
    verifyCmd: null,
    regressionCmd: null,
    stateFile: null,
    allowlistPath: null,
    allowNeedsReview: false,
    json: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--dir' && argv[i + 1]) opts.dir = argv[++i];
    else if (a === '--finding' && argv[i + 1]) opts.finding = argv[++i];
    else if (a === '--allow' && argv[i + 1]) {
      opts.allow.push(...argv[++i].split(',').map((s) => s.trim()).filter(Boolean));
    } else if (a === '--repro-file' && argv[i + 1]) {
      opts.reproFiles.push(toPosix(argv[++i].trim()).replace(/^\.\//, ''));
    } else if (a === '--max-files' && argv[i + 1]) opts.maxFiles = Number(argv[++i]);
    else if (a === '--max-lines' && argv[i + 1]) opts.maxLines = Number(argv[++i]);
    else if (a === '--max-attempts' && argv[i + 1]) opts.maxAttempts = Number(argv[++i]);
    else if (a === '--timeout' && argv[i + 1]) opts.timeoutMs = Number(argv[++i]);
    else if (a === '--cmd' && argv[i + 1]) opts.cmd = argv[++i];
    else if (a === '--verify-cmd' && argv[i + 1]) opts.verifyCmd = argv[++i];
    else if (a === '--regression-cmd' && argv[i + 1]) opts.regressionCmd = argv[++i];
    else if (a === '--state-file' && argv[i + 1]) opts.stateFile = path.resolve(argv[++i]);
    else if (a === '--allowlist' && argv[i + 1]) opts.allowlistPath = argv[++i];
    else if (a === '--allow-needs-review') opts.allowNeedsReview = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--help' || a === '-h') opts.help = true;
    else if (!a.startsWith('-')) positional.push(a);
  }

  return { command: positional[0] || '', opts };
}

function printResult(data, opts, markdownFn) {
  if (opts.json) console.log(JSON.stringify(data, null, 2));
  else if (markdownFn) console.log(markdownFn(data));
  else console.log(JSON.stringify(data, null, 2));
}

function handleInit(absRoot, stateFile, opts) {
  ensureGitRepo(absRoot);
  if (!opts.finding) throw new Error('`init` requires --finding <GP-id-or-bug-id>');
  if (opts.allow.length === 0) throw new Error('`init` requires --allow <glob1,glob2>');
  if (!Number.isFinite(opts.maxFiles) || opts.maxFiles < 1) throw new Error('--max-files must be >= 1');
  if (!Number.isFinite(opts.maxLines) || opts.maxLines < 1) throw new Error('--max-lines must be >= 1');
  if (!Number.isFinite(opts.maxAttempts) || opts.maxAttempts < 1) throw new Error('--max-attempts must be >= 1');

  const headRes = runGit(absRoot, ['rev-parse', 'HEAD']);
  const baseHead = headRes.status === 0 ? headRes.stdout.trim() : null;
  if (!baseHead) {
    throw new Error('Repository has no commits yet. Create an initial commit before running `init`.');
  }

  const baselineDirty = snapshotDirtyFiles(absRoot);
  const scan = scanRepository(absRoot, { allowlistPath: opts.allowlistPath });

  const state = {
    version: 1,
    root: absRoot,
    createdAt: new Date().toISOString(),
    targetFinding: opts.finding,
    baseHead,
    baselineDirty,
    allowGlobs: opts.allow,
    allowlistPath: opts.allowlistPath,
    maxFiles: opts.maxFiles,
    maxLines: opts.maxLines,
    maxAttempts: opts.maxAttempts,
    attempts: 0,
    status: 'INITIALIZED',
    repro: null,
    baselineFindings: scan.findings,
    targetIsScanFinding: scan.findings.some((f) => f.id === opts.finding),
    lastVerify: null,
  };

  writeState(stateFile, state);
  printResult(
    {
      status: state.status,
      targetFinding: state.targetFinding,
      targetIsScanFinding: state.targetIsScanFinding,
      allowGlobs: state.allowGlobs,
      maxFiles: state.maxFiles,
      maxLines: state.maxLines,
      maxAttempts: state.maxAttempts,
      preExistingDirtyCount: Object.keys(baselineDirty).length,
      baselineActiveFindings: scan.summary.confirmedRisk + scan.summary.needsReview,
    },
    opts,
    (d) =>
      [
        `# Guard & Prove — Session Initialized`,
        `- **Target finding:** \`${d.targetFinding}\` (${d.targetIsScanFinding ? 'tracked in attack matrix' : 'custom bug/task'})`,
        `- **Allowed files:** ${d.allowGlobs.map((g) => `\`${g}\``).join(', ')}`,
        `- **Scope budget:** max ${d.maxFiles} files · max ${d.maxLines} changed lines · max ${d.maxAttempts} failed attempts`,
        `- **Pre-existing dirty files preserved:** ${d.preExistingDirtyCount}`,
        `- **Baseline active scan findings:** ${d.baselineActiveFindings}`,
      ].join('\n')
  );
}

function handleRepro(absRoot, stateFile, opts) {
  ensureGitRepo(absRoot);
  const state = readState(stateFile);
  if (state.status === 'BLOCKED_LOOP') {
    throw new Error('Session is locked by loop breaker. Reset or ask the user before retrying.');
  }
  if (!opts.cmd) throw new Error('`repro` requires --cmd "<verification command>"');

  const reproFileHashes = {};
  for (const rel of opts.reproFiles) {
    const abs = resolveInside(absRoot, rel);
    const hash = sha256File(abs);
    if (!hash) throw new Error(`Repro file not found: ${rel}`);
    reproFileHashes[rel] = hash;
  }

  const run = runUserCommand(absRoot, opts.cmd, opts.timeoutMs);
  if (run.status === 0) {
    const errPayload = {
      status: 'REPRO_NOT_FAILING',
      targetFinding: state.targetFinding,
      command: opts.cmd,
      exitCode: 0,
      message: 'Reproduction command exited 0 before the fix. A valid proof requires a FAILING check first (Red -> Green).',
    };
    printResult(errPayload, opts, (d) => `FAIL: ${d.message}`);
    process.exit(1);
  }

  state.repro = {
    command: opts.cmd,
    exitCode: run.status,
    timedOut: run.timedOut,
    durationMs: run.durationMs,
    recordedAt: new Date().toISOString(),
    outputTail: run.output.slice(-600),
    fileHashes: reproFileHashes,
  };
  state.status = 'REPRO_RECORDED';
  writeState(stateFile, state);

  printResult(
    {
      status: state.status,
      targetFinding: state.targetFinding,
      exitCode: run.status,
      durationMs: run.durationMs,
      lockedReproFiles: Object.keys(reproFileHashes),
    },
    opts,
    (d) =>
      [
        `# Guard & Prove — Reproduction Confirmed (RED)`,
        `- **Target finding:** \`${d.targetFinding}\``,
        `- **Exit code:** ${d.exitCode} (${d.durationMs} ms)`,
        `- **Locked repro files:** ${d.lockedReproFiles.length ? d.lockedReproFiles.map((f) => `\`${f}\``).join(', ') : 'none'}`,
      ].join('\n')
  );
}

function handleVerify(absRoot, stateFile, opts) {
  ensureGitRepo(absRoot);
  const state = readState(stateFile);

  if (state.status === 'BLOCKED_LOOP') {
    const blocked = state.lastVerify || {
      status: 'BLOCKED_LOOP',
      targetFinding: state.targetFinding,
      attempts: state.attempts,
      maxAttempts: state.maxAttempts,
      scope: { changedCodeFiles: [], maxFiles: state.maxFiles, linesChanged: 0, maxLines: state.maxLines },
      gates: [{ name: 'Loop Breaker', passed: false, detail: 'Session already locked after max failed attempts' }],
      antiCheatViolations: [],
    };
    printResult(blocked, opts, formatVerifyMarkdown);
    process.exit(2);
  }

  if (!state.repro) {
    throw new Error('No failing reproduction recorded yet. Run `repro --cmd "..."` before `verify`.');
  }

  const verifyCmd = opts.verifyCmd || state.repro.command;
  const changedAll = getFilesChangedSinceInit(absRoot, state.baselineDirty);
  const lockedReproFiles = new Set(Object.keys(state.repro.fileHashes || {}));
  const changedCodeFiles = changedAll.filter((f) => !lockedReproFiles.has(f));

  const diffEntries = collectDiffForFiles(absRoot, changedAll, state.baseHead);
  let linesChanged = 0;
  for (const d of diffEntries) {
    if (lockedReproFiles.has(d.file)) continue;
    linesChanged += d.added.length + d.removed.length;
  }

  const gates = [];

  const outOfScope = changedCodeFiles.filter((f) => !matchesAnyGlob(f, state.allowGlobs));
  const overFileLimit = changedCodeFiles.length > state.maxFiles;
  const overLineLimit = linesChanged > state.maxLines;
  const scopePassed = outOfScope.length === 0 && !overFileLimit && !overLineLimit;
  const scopeDetails = [];
  if (outOfScope.length > 0) scopeDetails.push(`out of scope: ${outOfScope.join(', ')}`);
  if (overFileLimit) scopeDetails.push(`${changedCodeFiles.length} files > max ${state.maxFiles}`);
  if (overLineLimit) scopeDetails.push(`${linesChanged} lines > max ${state.maxLines}`);
  gates.push({
    name: 'Scope Budget',
    passed: scopePassed,
    detail: scopePassed
      ? `${changedCodeFiles.length}/${state.maxFiles} files, ${linesChanged}/${state.maxLines} lines within allow globs`
      : scopeDetails.join('; '),
  });

  const tamperedRepro = [];
  for (const [rel, expectedHash] of Object.entries(state.repro.fileHashes || {})) {
    const abs = resolveInside(absRoot, rel);
    const currentHash = sha256File(abs);
    if (currentHash !== expectedHash) tamperedRepro.push(rel);
  }
  gates.push({
    name: 'Repro Integrity',
    passed: tamperedRepro.length === 0,
    detail:
      tamperedRepro.length === 0
        ? lockedReproFiles.size > 0
          ? `${lockedReproFiles.size} locked repro file(s) unchanged`
          : 'no repro files locked (command-only proof)'
        : `Repro file modified after RED run: ${tamperedRepro.join(', ')}`,
  });

  const antiCheatViolations = [];
  for (const entry of diffEntries) {
    if (lockedReproFiles.has(entry.file)) continue;
    antiCheatViolations.push(...evaluateDiffAntiCheat(entry));
  }
  gates.push({
    name: 'Anti-Cheat Diff',
    passed: antiCheatViolations.length === 0,
    detail:
      antiCheatViolations.length === 0
        ? 'No suppressions, empty catches, skipped tests, or removed assertions'
        : `${antiCheatViolations.length} violation(s) detected in diff`,
  });

  const verifyRun = runUserCommand(absRoot, verifyCmd, opts.timeoutMs);
  gates.push({
    name: 'Proof-of-Fix (GREEN)',
    passed: verifyRun.status === 0,
    detail:
      verifyRun.status === 0
        ? `exit 0 (${verifyRun.durationMs} ms)`
        : `exit ${verifyRun.status}${verifyRun.timedOut ? ' (timeout)' : ''}`,
  });

  if (opts.regressionCmd) {
    const regRun = runUserCommand(absRoot, opts.regressionCmd, opts.timeoutMs);
    gates.push({
      name: 'Regression Suite',
      passed: regRun.status === 0,
      detail:
        regRun.status === 0
          ? `exit 0 (${regRun.durationMs} ms)`
          : `exit ${regRun.status}${regRun.timedOut ? ' (timeout)' : ''}`,
    });
  }

  const currentScan = scanRepository(absRoot, { allowlistPath: state.allowlistPath });
  const delta = computeFindingDelta(
    state.baselineFindings,
    currentScan.findings,
    state.targetIsScanFinding ? state.targetFinding : null
  );

  const targetOk =
    !state.targetIsScanFinding ||
    delta.targetClosed ||
    (opts.allowNeedsReview && delta.targetNow && delta.targetNow.status === 'NEEDS_REVIEW');
  const noNewHighCrit = delta.newCriticalOrHigh.length === 0;
  const deltaPassed = targetOk && noNewHighCrit;
  const deltaDetails = [];
  if (!targetOk) {
    deltaDetails.push(`target ${state.targetFinding} still active (${delta.targetNow?.status || 'active'})`);
  }
  if (!noNewHighCrit) {
    deltaDetails.push(
      `${delta.newCriticalOrHigh.length} new CRITICAL/HIGH finding(s): ${delta.newCriticalOrHigh.map((f) => f.id).join(', ')}`
    );
  }
  gates.push({
    name: 'Attack Surface Delta',
    passed: deltaPassed,
    detail: deltaPassed
      ? `${delta.closed.length} closed, ${delta.newlyIntroduced.length} new (0 CRITICAL/HIGH)`
      : deltaDetails.join('; '),
  });

  const allPassed = gates.every((g) => g.passed);
  if (!allPassed) {
    state.attempts += 1;
  }

  let status = allPassed ? 'PROVEN_FIXED' : 'VERIFY_FAILED';
  if (!allPassed && state.attempts >= state.maxAttempts) {
    status = 'BLOCKED_LOOP';
  }

  const report = {
    status,
    targetFinding: state.targetFinding,
    attempts: state.attempts,
    maxAttempts: state.maxAttempts,
    scope: {
      changedCodeFiles,
      outOfScope,
      maxFiles: state.maxFiles,
      linesChanged,
      maxLines: state.maxLines,
    },
    gates,
    antiCheatViolations,
    delta: {
      closedCount: delta.closed.length,
      newlyIntroducedCount: delta.newlyIntroduced.length,
      newCriticalOrHighIds: delta.newCriticalOrHigh.map((f) => f.id),
      targetClosed: delta.targetClosed,
    },
    verifiedAt: new Date().toISOString(),
  };

  state.status = status;
  state.lastVerify = report;
  writeState(stateFile, state);

  printResult(report, opts, formatVerifyMarkdown);
  if (status === 'PROVEN_FIXED') process.exit(0);
  if (status === 'BLOCKED_LOOP') process.exit(2);
  process.exit(1);
}

function handleStatus(stateFile, opts) {
  const state = readState(stateFile);
  const summary = {
    status: state.status,
    targetFinding: state.targetFinding,
    attempts: state.attempts,
    maxAttempts: state.maxAttempts,
    reproRecorded: Boolean(state.repro),
    allowGlobs: state.allowGlobs,
    lastVerify: state.lastVerify,
  };
  printResult(summary, opts, (d) =>
    [
      `# Guard & Prove — Session Status`,
      `- **Status:** \`${d.status}\``,
      `- **Target finding:** \`${d.targetFinding}\``,
      `- **Repro recorded:** ${d.reproRecorded ? 'yes' : 'no'}`,
      `- **Attempts:** ${d.attempts}/${d.maxAttempts}`,
      `- **Allowed globs:** ${d.allowGlobs.map((g) => `\`${g}\``).join(', ')}`,
    ].join('\n')
  );
}

function handleReset(stateFile, opts) {
  if (fs.existsSync(stateFile)) fs.unlinkSync(stateFile);
  printResult({ status: 'RESET' }, opts, () => 'Guard & Prove session reset.');
}

function main() {
  const { command, opts } = parseArgs(process.argv.slice(2));
  if (opts.help || !command) {
    console.log(
      [
        'Usage: node scripts/proof-gate.mjs <init|repro|verify|status|reset> [options]',
        '  init   --dir <path> --finding <id> --allow <glob1,glob2> [--max-files 3] [--max-lines 150] [--max-attempts 2]',
        '  repro  --dir <path> --cmd "<failing command>" [--repro-file <path>]',
        '  verify --dir <path> [--verify-cmd "<cmd>"] [--regression-cmd "<cmd>"] [--allow-needs-review]',
        '  status --dir <path> [--json]',
        '  reset  --dir <path>',
      ].join('\n')
    );
    process.exit(opts.help ? 0 : 2);
  }

  const absRoot = path.resolve(opts.dir);
  const stateFile = opts.stateFile || defaultStateFile(absRoot);

  if (command === 'init') handleInit(absRoot, stateFile, opts);
  else if (command === 'repro') handleRepro(absRoot, stateFile, opts);
  else if (command === 'verify') handleVerify(absRoot, stateFile, opts);
  else if (command === 'status') handleStatus(stateFile, opts);
  else if (command === 'reset') handleReset(stateFile, opts);
  else throw new Error(`Unknown command: ${command}`);
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  try {
    main();
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  }
}
