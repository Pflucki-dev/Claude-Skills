import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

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

const CODE_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.go', '.rs']);
const MAX_SCAN_BYTES = 256 * 1024;

function extractExports(content, ext) {
  const names = new Set();
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs' || ext === '.ts' || ext === '.tsx' || ext === '.jsx') {
    const regex = /\bexport\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|let|type|interface|enum)\s+([A-Za-z_][A-Za-z0-9_]*)/g;
    let match;
    while ((match = regex.exec(content)) !== null) {
      names.add(match[1]);
    }
  } else if (ext === '.py') {
    const regex = /^(?:async\s+)?(?:def|class)\s+([A-Za-z][A-Za-z0-9_]*)/gm;
    let match;
    while ((match = regex.exec(content)) !== null) {
      names.add(match[1]);
    }
  } else if (ext === '.go') {
    const regex = /^func\s+([A-Z][A-Za-z0-9_]*)\s*\(/gm;
    let match;
    while ((match = regex.exec(content)) !== null) {
      names.add(match[1]);
    }
  } else if (ext === '.rs') {
    const regex = /^pub\s+(?:async\s+)?(?:fn|struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)/gm;
    let match;
    while ((match = regex.exec(content)) !== null) {
      names.add(match[1]);
    }
  }
  return Array.from(names).slice(0, 12);
}

function collectFiles(rootDir, currentDir, depth, maxDepth, result) {
  let entries;
  try {
    entries = readdirSync(currentDir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name)
    );
  } catch {
    return;
  }

  for (const entry of entries) {
    if (IGNORED_DIRS.has(entry.name)) {
      continue;
    }
    const fullPath = join(currentDir, entry.name);
    const relPath = relative(rootDir, fullPath).replace(/\\/g, '/');

    if (entry.isDirectory()) {
      result.tree.push({ path: `${relPath}/`, depth, type: 'dir' });
      if (depth < maxDepth) {
        collectFiles(rootDir, fullPath, depth + 1, maxDepth, result);
      }
      continue;
    }

    if (!entry.isFile()) {
      continue;
    }

    result.fileCount += 1;
    const ext = extname(entry.name).toLowerCase() || entry.name;
    result.extensions[ext] = (result.extensions[ext] ?? 0) + 1;
    result.tree.push({ path: relPath, depth, type: 'file' });

    if (CODE_EXTENSIONS.has(ext) && !/\.(?:test|spec)\.[a-z]+$/i.test(entry.name)) {
      try {
        const size = statSync(fullPath).size;
        if (size > 0 && size <= MAX_SCAN_BYTES) {
          const content = readFileSync(fullPath, 'utf8');
          const symbols = extractExports(content, ext);
          if (symbols.length > 0) {
            result.exports.push({ file: relPath, symbols });
          }
        }
      } catch {
        continue;
      }
    }
  }
}

function detectProjectMeta(rootDir) {
  const meta = { name: null, scripts: [], dependencies: [], frameworks: [] };
  const pkgPath = join(rootDir, 'package.json');
  if (existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
      meta.name = pkg.name ?? null;
      meta.scripts = Object.keys(pkg.scripts ?? {});
      const allDeps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
      meta.dependencies = Object.keys(allDeps);
      if (allDeps.react) meta.frameworks.push('React');
      if (allDeps.next) meta.frameworks.push('Next.js');
      if (allDeps.vue) meta.frameworks.push('Vue');
      if (allDeps.express) meta.frameworks.push('Express');
      if (allDeps.vite) meta.frameworks.push('Vite');
      if (allDeps.typescript) meta.frameworks.push('TypeScript');
      if (allDeps.tailwindcss) meta.frameworks.push('Tailwind CSS');
      if (Array.isArray(pkg.workspaces) && pkg.workspaces.length > 0) {
        meta.frameworks.push('Workspaces');
      }
    } catch {
      meta.name = null;
    }
  }

  if (existsSync(join(rootDir, '.claude-plugin', 'plugin.json'))) {
    meta.frameworks.push('Claude Code Plugin');
  }
  if (existsSync(join(rootDir, '.github', 'workflows'))) {
    meta.frameworks.push('GitHub Actions');
  }
  if (existsSync(join(rootDir, 'pyproject.toml')) || existsSync(join(rootDir, 'requirements.txt'))) {
    meta.frameworks.push('Python');
  }
  if (existsSync(join(rootDir, 'go.mod'))) {
    meta.frameworks.push('Go');
  }
  if (existsSync(join(rootDir, 'Cargo.toml'))) {
    meta.frameworks.push('Rust');
  }

  return meta;
}

export function buildRepoMap(targetDir, options = {}) {
  const rootDir = resolve(targetDir);
  const maxDepth = Number.isInteger(options.maxDepth) ? options.maxDepth : 3;
  const collected = { fileCount: 0, extensions: {}, tree: [], exports: [] };
  collectFiles(rootDir, rootDir, 0, maxDepth, collected);
  const meta = detectProjectMeta(rootDir);

  const topExtensions = Object.entries(collected.extensions)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([ext, count]) => ({ ext, count }));

  return {
    root: rootDir,
    name: meta.name,
    frameworks: meta.frameworks,
    scripts: meta.scripts,
    fileCount: collected.fileCount,
    topExtensions,
    tree: collected.tree,
    exports: collected.exports.slice(0, 40),
  };
}

export function formatRepoMap(map) {
  const lines = [];
  lines.push(`# Repo Map: ${map.name || map.root}`);
  if (map.frameworks.length > 0) {
    lines.push(`Stack: ${map.frameworks.join(', ')}`);
  }
  if (map.scripts.length > 0) {
    lines.push(`Scripts: ${map.scripts.join(', ')}`);
  }
  lines.push(`Files: ${map.fileCount}`);

  if (map.topExtensions.length > 0) {
    lines.push(
      `Types: ${map.topExtensions.map((item) => `${item.ext} (${item.count})`).join(', ')}`
    );
  }

  lines.push('', '## Tree');
  for (const node of map.tree.slice(0, 120)) {
    const indent = '  '.repeat(node.depth);
    const label = node.path.split('/').filter(Boolean).pop() + (node.type === 'dir' ? '/' : '');
    lines.push(`${indent}- ${label}`);
  }

  if (map.exports.length > 0) {
    lines.push('', '## Exports');
    for (const item of map.exports) {
      lines.push(`- ${item.file}: ${item.symbols.join(', ')}`);
    }
  }

  return lines.join('\n');
}

function parseArgs(argv) {
  const opts = { dir: process.cwd(), depth: 3, json: false };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--json') {
      opts.json = true;
    } else if (argv[i] === '--dir' && argv[i + 1]) {
      opts.dir = argv[++i];
    } else if (argv[i] === '--depth' && argv[i + 1]) {
      const parsed = Number.parseInt(argv[++i], 10);
      if (Number.isInteger(parsed) && parsed >= 0) {
        opts.depth = parsed;
      }
    }
  }
  return opts;
}

const isEntrypoint =
  process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  const opts = parseArgs(process.argv.slice(2));
  const map = buildRepoMap(opts.dir, { maxDepth: opts.depth });
  if (opts.json) {
    process.stdout.write(`${JSON.stringify(map, null, 2)}\n`);
  } else {
    process.stdout.write(`${formatRepoMap(map)}\n`);
  }
}
