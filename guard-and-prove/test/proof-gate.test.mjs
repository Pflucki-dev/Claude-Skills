import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { scanRepository } from '../scripts/scan-surface.mjs';

const PROOF_GATE = path.resolve(import.meta.dirname, '../scripts/proof-gate.mjs');

function initTempGitRepo(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-proof-test-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  const run = (args) => {
    const res = spawnSync('git', args, { cwd: dir, encoding: 'utf8', shell: false });
    if (res.status !== 0) throw new Error(`git ${args.join(' ')} failed: ${res.stderr}`);
  };
  run(['init']);
  run(['config', 'user.email', 'test@example.com']);
  run(['config', 'user.name', 'Test User']);
  run(['add', '.']);
  run(['commit', '-m', 'initial']);
  return dir;
}

function runGate(args, stateFile) {
  return spawnSync(process.execPath, [PROOF_GATE, ...args, '--state-file', stateFile, '--json'], {
    encoding: 'utf8',
    shell: false,
  });
}

function cleanup(dir, stateFile) {
  fs.rmSync(dir, { recursive: true, force: true });
  if (stateFile && fs.existsSync(stateFile)) fs.unlinkSync(stateFile);
}

const VULNERABLE_ORDER_ROUTE = `
export async function POST(req) {
  const body = await req.json();
  return { status: 200, body };
}
`;

const FIXED_ORDER_ROUTE = `
export async function POST(req) {
  const session = await getServerSession(req);
  if (!session) return { status: 401, body: { error: 'Unauthorized' } };
  const body = await req.json();
  if (!body || typeof body.item !== 'string') return { status: 400, body: { error: 'Bad input' } };
  return { status: 200, body };
}
`;

const REPRO_TEST = `
import assert from 'node:assert/strict';
import { POST } from '../app/api/orders/route.mjs';

const res = await POST({ json: async () => ({ item: 'book' }), user: null });
assert.equal(res.status, 401);
`;

const EXISTING_TEST = `
import test from 'node:test';
import assert from 'node:assert/strict';

test('basic math still works', () => {
  assert.equal(1 + 1, 2);
});
`;

test('proof-gate happy path: init -> RED repro -> minimal fix -> GREEN verify (PROVEN_FIXED)', () => {
  const dir = initTempGitRepo({
    'app/api/orders/route.mjs': VULNERABLE_ORDER_ROUTE,
    'test/existing.test.mjs': EXISTING_TEST,
    'notes.md': 'initial notes',
  });
  const stateFile = path.join(os.tmpdir(), `gp-state-${Date.now()}-1.json`);

  try {
    fs.writeFileSync(path.join(dir, 'notes.md'), 'user local edits', 'utf8');

    const scan = scanRepository(dir);
    const finding = scan.findings.find((f) => f.surface === 'POST /api/orders');
    assert.ok(finding);
    assert.equal(finding.status, 'CONFIRMED_RISK');

    const initRes = runGate(
      ['init', '--dir', dir, '--finding', finding.id, '--allow', 'app/api/orders/route.mjs', '--max-files', '2', '--max-lines', '50'],
      stateFile
    );
    assert.equal(initRes.status, 0, initRes.stderr || initRes.stdout);

    fs.mkdirSync(path.join(dir, 'test'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'test/repro.mjs'), REPRO_TEST, 'utf8');

    const reproRes = runGate(
      ['repro', '--dir', dir, '--cmd', 'node test/repro.mjs', '--repro-file', 'test/repro.mjs'],
      stateFile
    );
    assert.equal(reproRes.status, 0, reproRes.stderr || reproRes.stdout);

    fs.writeFileSync(
      path.join(dir, 'app/api/orders/route.mjs'),
      `const getServerSession = (req) => req.user || null;\n${FIXED_ORDER_ROUTE}`,
      'utf8'
    );

    const verifyRes = runGate(
      ['verify', '--dir', dir, '--regression-cmd', 'node --test test/existing.test.mjs'],
      stateFile
    );
    assert.equal(verifyRes.status, 0, verifyRes.stderr || verifyRes.stdout);
    const report = JSON.parse(verifyRes.stdout);
    assert.equal(report.status, 'PROVEN_FIXED');
    assert.equal(report.delta.targetClosed, true);
    assert.equal(report.scope.changedCodeFiles.length, 1);
    assert.equal(fs.readFileSync(path.join(dir, 'notes.md'), 'utf8'), 'user local edits');
  } finally {
    cleanup(dir, stateFile);
  }
});

test('proof-gate rejects repro command that already exits 0 before patching', () => {
  const dir = initTempGitRepo({ 'app/api/orders/route.mjs': VULNERABLE_ORDER_ROUTE });
  const stateFile = path.join(os.tmpdir(), `gp-state-${Date.now()}-2.json`);

  try {
    const scan = scanRepository(dir);
    const id = scan.findings[0].id;
    assert.equal(runGate(['init', '--dir', dir, '--finding', id, '--allow', 'app/api/**'], stateFile).status, 0);

    const badRepro = runGate(['repro', '--dir', dir, '--cmd', 'node -e "process.exit(0)"'], stateFile);
    assert.equal(badRepro.status, 1);
    const payload = JSON.parse(badRepro.stdout);
    assert.equal(payload.status, 'REPRO_NOT_FAILING');
  } finally {
    cleanup(dir, stateFile);
  }
});

test('proof-gate blocks scope creep, anti-cheat suppressions, deleted assertions, and repro tampering', () => {
  const dir = initTempGitRepo({
    'app/api/orders/route.mjs': VULNERABLE_ORDER_ROUTE,
    'unrelated.mjs': 'export const ok = true;\n',
    'test/existing.test.mjs': EXISTING_TEST,
  });
  const stateFile = path.join(os.tmpdir(), `gp-state-${Date.now()}-3.json`);

  try {
    const scan = scanRepository(dir);
    const id = scan.findings[0].id;
    assert.equal(
      runGate(['init', '--dir', dir, '--finding', id, '--allow', 'app/api/orders/route.mjs', '--max-attempts', '5'], stateFile).status,
      0
    );

    fs.writeFileSync(path.join(dir, 'test/repro.mjs'), REPRO_TEST, 'utf8');
    assert.equal(
      runGate(['repro', '--dir', dir, '--cmd', 'node test/repro.mjs', '--repro-file', 'test/repro.mjs'], stateFile).status,
      0
    );

    fs.writeFileSync(path.join(dir, 'unrelated.mjs'), 'export const ok = false;\n', 'utf8');
    fs.writeFileSync(
      path.join(dir, 'app/api/orders/route.mjs'),
      `const getServerSession = (req) => req.user || null;\n// @ts-ignore\ntry { x(); } catch {}\n${FIXED_ORDER_ROUTE}`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'test/existing.test.mjs'),
      `import test from 'node:test';\ntest.skip('basic math still works', () => {});\n`,
      'utf8'
    );
    fs.writeFileSync(path.join(dir, 'test/repro.mjs'), 'process.exit(0);\n', 'utf8');

    const verifyRes = runGate(['verify', '--dir', dir], stateFile);
    assert.equal(verifyRes.status, 1);
    const report = JSON.parse(verifyRes.stdout);
    assert.equal(report.status, 'VERIFY_FAILED');

    const gateMap = new Map(report.gates.map((g) => [g.name, g.passed]));
    assert.equal(gateMap.get('Scope Budget'), false);
    assert.equal(gateMap.get('Repro Integrity'), false);
    assert.equal(gateMap.get('Anti-Cheat Diff'), false);

    const codes = new Set(report.antiCheatViolations.map((v) => v.code));
    assert.ok(codes.has('TS_SUPPRESSION'));
    assert.ok(codes.has('EMPTY_CATCH_SINGLE_LINE'));
    assert.ok(codes.has('SKIPPED_OR_FOCUSED_TEST'));
    assert.ok(codes.has('ASSERTIONS_REMOVED'));
  } finally {
    cleanup(dir, stateFile);
  }
});

test('proof-gate blocks fix that introduces a new CRITICAL/HIGH finding in attack surface delta', () => {
  const dir = initTempGitRepo({
    'app/api/orders/route.mjs': VULNERABLE_ORDER_ROUTE,
  });
  const stateFile = path.join(os.tmpdir(), `gp-state-${Date.now()}-4.json`);

  try {
    const scan = scanRepository(dir);
    const id = scan.findings[0].id;
    assert.equal(
      runGate(['init', '--dir', dir, '--finding', id, '--allow', 'app/api/**'], stateFile).status,
      0
    );

    fs.mkdirSync(path.join(dir, 'test'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'test/repro.mjs'), REPRO_TEST, 'utf8');
    assert.equal(
      runGate(['repro', '--dir', dir, '--cmd', 'node test/repro.mjs', '--repro-file', 'test/repro.mjs'], stateFile).status,
      0
    );

    fs.writeFileSync(
      path.join(dir, 'app/api/orders/route.mjs'),
      `const getServerSession = (req) => req.user || null;\n${FIXED_ORDER_ROUTE}`,
      'utf8'
    );
    fs.mkdirSync(path.join(dir, 'app/api/admin'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'app/api/admin/route.mjs'),
      `export async function POST(req) { return { status: 200 }; }\n`,
      'utf8'
    );

    const verifyRes = runGate(['verify', '--dir', dir], stateFile);
    assert.equal(verifyRes.status, 1);
    const report = JSON.parse(verifyRes.stdout);
    const deltaGate = report.gates.find((g) => g.name === 'Attack Surface Delta');
    assert.equal(deltaGate.passed, false);
    assert.equal(report.delta.newCriticalOrHighIds.length, 1);
  } finally {
    cleanup(dir, stateFile);
  }
});

test('proof-gate triggers BLOCKED_LOOP after max failed verify attempts and locks session', () => {
  const dir = initTempGitRepo({ 'app/api/orders/route.mjs': VULNERABLE_ORDER_ROUTE });
  const stateFile = path.join(os.tmpdir(), `gp-state-${Date.now()}-5.json`);

  try {
    const scan = scanRepository(dir);
    const id = scan.findings[0].id;
    assert.equal(
      runGate(['init', '--dir', dir, '--finding', id, '--allow', 'app/api/**', '--max-attempts', '2'], stateFile).status,
      0
    );

    fs.mkdirSync(path.join(dir, 'test'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'test/repro.mjs'), REPRO_TEST, 'utf8');
    assert.equal(
      runGate(['repro', '--dir', dir, '--cmd', 'node test/repro.mjs', '--repro-file', 'test/repro.mjs'], stateFile).status,
      0
    );

    const a1 = runGate(['verify', '--dir', dir], stateFile);
    assert.equal(a1.status, 1);
    assert.equal(JSON.parse(a1.stdout).status, 'VERIFY_FAILED');

    const a2 = runGate(['verify', '--dir', dir], stateFile);
    assert.equal(a2.status, 2);
    assert.equal(JSON.parse(a2.stdout).status, 'BLOCKED_LOOP');

    const a3 = runGate(['verify', '--dir', dir], stateFile);
    assert.equal(a3.status, 2);
    assert.equal(JSON.parse(a3.stdout).status, 'BLOCKED_LOOP');

    assert.equal(runGate(['reset', '--dir', dir], stateFile).status, 0);
  } finally {
    cleanup(dir, stateFile);
  }
});
