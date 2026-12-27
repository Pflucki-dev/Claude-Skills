import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  '.next',
  'build',
  'out',
  'coverage',
  '.turbo',
  '.vercel',
  '.cache',
  '.nuxt',
  '.svelte-kit',
  '__pycache__',
  '.guard-and-prove',
]);

export function toPosix(filePath) {
  return filePath.split(path.sep).join('/').replace(/\\/g, '/');
}

export function isSensitiveFilename(baseName) {
  const lower = baseName.toLowerCase();
  if (lower === '.env' || lower.startsWith('.env.')) return true;
  if (lower === '.netrc' || lower === 'id_rsa' || lower === 'id_ed25519') return true;
  if (lower === 'credentials.json' || lower.startsWith('service-account') && lower.endsWith('.json')) return true;
  if (/\.(pem|key|p12|pfx|keystore)$/i.test(lower)) return true;
  return false;
}

export function resolveInside(baseDir, relPath) {
  const absBase = path.resolve(baseDir);
  const resolved = path.resolve(absBase, relPath);
  if (resolved !== absBase && !resolved.startsWith(absBase + path.sep)) {
    throw new Error(`Path escapes repository root: ${relPath}`);
  }
  return resolved;
}

function loadGitignoreMatchers(rootDir) {
  const gitignorePath = path.join(rootDir, '.gitignore');
  if (!fs.existsSync(gitignorePath)) return [];
  let content = '';
  try {
    content = fs.readFileSync(gitignorePath, 'utf8');
  } catch {
    return [];
  }

  const matchers = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('!')) continue;
    const isDirOnly = trimmed.endsWith('/');
    const cleaned = trimmed.replace(/^\/+/, '').replace(/\/+$/, '');
    if (!cleaned) continue;

    let regexStr = '';
    for (let i = 0; i < cleaned.length; i += 1) {
      const ch = cleaned[i];
      if (ch === '*') {
        if (cleaned[i + 1] === '*') {
          regexStr += '.*';
          i += 1;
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

    const anchored = trimmed.startsWith('/') || cleaned.includes('/');
    const pattern = anchored
      ? new RegExp(`^${regexStr}(?:/|$)`)
      : new RegExp(`(?:^|/)${regexStr}(?:/|$)`);

    matchers.push({ pattern, isDirOnly });
  }
  return matchers;
}

function isIgnored(relPosix, isDir, matchers) {
  for (const { pattern, isDirOnly } of matchers) {
    if (isDirOnly && !isDir) {
      const parts = relPosix.split('/');
      let prefix = '';
      for (let i = 0; i < parts.length - 1; i += 1) {
        prefix = prefix ? `${prefix}/${parts[i]}` : parts[i];
        if (pattern.test(`${prefix}/`)) return true;
      }
      continue;
    }
    if (pattern.test(isDir ? `${relPosix}/` : relPosix)) return true;
  }
  return false;
}

export function walkRepo(rootDir, options = {}) {
  const {
    maxFiles = 5000,
    maxFileBytes = 1024 * 1024,
    extensions = null,
    exactNames = null,
    extraSkipDirs = [],
  } = options;

  const absRoot = path.resolve(rootDir);
  const realRoot = fs.realpathSync(absRoot);
  const skipDirs = new Set([...DEFAULT_SKIP_DIRS, ...extraSkipDirs]);
  const ignoreMatchers = loadGitignoreMatchers(absRoot);
  const visitedDirs = new Set();
  const files = [];

  function visit(currentDir) {
    if (files.length >= maxFiles) return;
    let realDir;
    try {
      realDir = fs.realpathSync(currentDir);
    } catch {
      return;
    }
    if (realDir !== realRoot && !realDir.startsWith(realRoot + path.sep)) return;
    if (visitedDirs.has(realDir)) return;
    visitedDirs.add(realDir);

    let entries;
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (files.length >= maxFiles) return;
      const fullPath = path.join(currentDir, entry.name);
      const relPosix = toPosix(path.relative(absRoot, fullPath));

      if (entry.isSymbolicLink()) {
        let stat;
        try {
          const targetReal = fs.realpathSync(fullPath);
          if (targetReal !== realRoot && !targetReal.startsWith(realRoot + path.sep)) {
            continue;
          }
          stat = fs.statSync(fullPath);
        } catch {
          continue;
        }
        if (stat.isDirectory()) {
          if (skipDirs.has(entry.name) || isIgnored(relPosix, true, ignoreMatchers)) continue;
          visit(fullPath);
        } else if (stat.isFile()) {
          if (isSensitiveFilename(entry.name)) continue;
          if (isIgnored(relPosix, false, ignoreMatchers)) continue;
          if (stat.size > maxFileBytes) continue;
          if (matchesFilter(entry.name, extensions, exactNames)) {
            files.push(relPosix);
          }
        }
        continue;
      }

      if (entry.isDirectory()) {
        if (skipDirs.has(entry.name) || isIgnored(relPosix, true, ignoreMatchers)) continue;
        visit(fullPath);
        continue;
      }

      if (entry.isFile()) {
        if (isSensitiveFilename(entry.name)) continue;
        if (isIgnored(relPosix, false, ignoreMatchers)) continue;
        if (!matchesFilter(entry.name, extensions, exactNames)) continue;
        try {
          const stat = fs.statSync(fullPath);
          if (stat.size <= maxFileBytes) {
            files.push(relPosix);
          }
        } catch {
        }
      }
    }
  }

  visit(absRoot);
  return files;
}

function matchesFilter(name, extensions, exactNames) {
  if (!extensions && !exactNames) return true;
  if (exactNames && exactNames.has(name.toLowerCase())) return true;
  if (extensions) {
    const ext = path.extname(name).toLowerCase();
    if (extensions.has(ext)) return true;
  }
  return false;
}

export function readRepoFile(rootDir, relPath) {
  const baseName = path.basename(relPath);
  if (isSensitiveFilename(baseName)) {
    throw new Error(`Refusing to read sensitive file: ${relPath}`);
  }
  const fullPath = resolveInside(rootDir, relPath);
  return fs.readFileSync(fullPath, 'utf8');
}
