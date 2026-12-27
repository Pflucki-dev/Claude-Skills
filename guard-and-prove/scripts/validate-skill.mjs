#!/usr/bin/env node

import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { isSensitiveFilename } from './lib/fs-walk.mjs';

const FORBIDDEN_DIRS = new Set(['node_modules', '.git', '.guard-and-prove', '__pycache__']);
const FORBIDDEN_FILES = new Set(['.ds_store', 'thumbs.db']);

function parseFrontmatter(content) {
  const match = content.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?/);
  if (!match) return { error: 'Missing YAML frontmatter delimited by ---' };

  const data = {};
  const lines = match[1].split(/\r?\n/);
  let currentKey = null;

  for (const raw of lines) {
    if (!raw.trim() || raw.trim().startsWith('#')) continue;
    const indent = raw.match(/^\s*/)[0].length;
    if (indent > 0 && currentKey) {
      if (typeof data[currentKey] === 'object' && data[currentKey] !== null) {
        const sub = raw.trim().match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
        if (sub) data[currentKey][sub[1]] = unquote(sub[2]);
      } else {
        data[currentKey] = `${data[currentKey]} ${raw.trim()}`.trim();
      }
      continue;
    }

    const kv = raw.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
    if (!kv) return { error: `Invalid frontmatter line: ${raw}` };
    const [, key, rawVal] = kv;
    const val = rawVal.trim();
    if (val === '') {
      data[key] = {};
      currentKey = key;
    } else if (val === '>' || val === '|') {
      data[key] = '';
      currentKey = key;
    } else {
      data[key] = unquote(val);
      currentKey = key;
    }
  }

  return { data, body: content.slice(match[0].length) };
}

function unquote(value) {
  const v = value.trim();
  if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
    return v.slice(1, -1);
  }
  return v;
}

function collectFiles(rootDir, errors) {
  const files = [];
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      const rel = path.relative(rootDir, full).split(path.sep).join('/');
      if (entry.isDirectory()) {
        if (FORBIDDEN_DIRS.has(entry.name)) {
          errors.push(`Forbidden directory inside skill package: ${rel}`);
          continue;
        }
        walk(full);
      } else if (entry.isFile()) {
        const lower = entry.name.toLowerCase();
        if (FORBIDDEN_FILES.has(lower)) {
          errors.push(`Junk file inside skill package: ${rel}`);
        } else if (isSensitiveFilename(entry.name)) {
          errors.push(`Sensitive file inside skill package: ${rel}`);
        }
        files.push(rel);
      }
    }
  }
  walk(rootDir);
  return files;
}

export function validateSkill(skillDir) {
  const absDir = path.resolve(skillDir);
  const errors = [];
  const warnings = [];

  if (!fs.existsSync(absDir) || !fs.statSync(absDir).isDirectory()) {
    return { valid: false, errors: [`Skill directory not found: ${absDir}`], warnings };
  }

  const skillMdPath = path.join(absDir, 'SKILL.md');
  if (!fs.existsSync(skillMdPath)) {
    return { valid: false, errors: ['Missing required SKILL.md at package root'], warnings };
  }

  const content = fs.readFileSync(skillMdPath, 'utf8');
  const parsed = parseFrontmatter(content);
  if (parsed.error) {
    errors.push(parsed.error);
  } else {
    const { data, body } = parsed;
    const dirName = path.basename(absDir);

    if (!data.name || typeof data.name !== 'string') {
      errors.push('Frontmatter missing required field: name');
    } else {
      if (data.name.length > 64) errors.push('Frontmatter name exceeds 64 characters');
      if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(data.name)) {
        errors.push(`Frontmatter name must be lowercase alphanumeric + hyphens: ${data.name}`);
      }
      if (data.name !== dirName) {
        warnings.push(`Frontmatter name "${data.name}" differs from directory name "${dirName}"`);
      }
    }

    if (!data.description || typeof data.description !== 'string' || data.description.trim().length === 0) {
      errors.push('Frontmatter missing required field: description');
    } else if (data.description.length > 1024) {
      errors.push(`Frontmatter description exceeds 1024 characters (${data.description.length})`);
    }

    if (data.compatibility && String(data.compatibility).length > 500) {
      errors.push('Frontmatter compatibility exceeds 500 characters');
    }

    const refRe = /(?:^|[\s(`"'[])((?:scripts|references|assets)\/[A-Za-z0-9._/-]+)/g;
    const seenRefs = new Set();
    let m;
    while ((m = refRe.exec(body)) !== null) {
      const refPath = m[1].replace(/[),.:;'"`]+$/, '');
      if (seenRefs.has(refPath)) continue;
      seenRefs.add(refPath);
      const target = path.join(absDir, refPath);
      if (!fs.existsSync(target)) {
        errors.push(`Broken local reference in SKILL.md: ${refPath}`);
      }
    }
  }

  const files = collectFiles(absDir, errors);
  const scriptFiles = files.filter((f) => /^scripts\/.*\.m?js$/.test(f));
  for (const rel of scriptFiles) {
    const res = spawnSync(process.execPath, ['--check', path.join(absDir, rel)], {
      encoding: 'utf8',
    });
    if (res.status !== 0) {
      errors.push(`Syntax error in ${rel}: ${(res.stderr || res.stdout).trim()}`);
    }
  }

  return {
    valid: errors.length === 0,
    dir: absDir,
    fileCount: files.length,
    scriptCount: scriptFiles.length,
    errors,
    warnings,
  };
}

function main() {
  const target = process.argv[2] || '.';
  const result = validateSkill(target);
  console.log(`Validated: ${result.dir} (${result.fileCount} files, ${result.scriptCount} scripts)`);
  for (const w of result.warnings) console.log(`WARN: ${w}`);
  for (const e of result.errors) console.error(`ERROR: ${e}`);
  if (!result.valid) process.exit(1);
  console.log('PASS: Skill package is valid.');
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  main();
}
