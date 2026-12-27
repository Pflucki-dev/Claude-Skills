import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

function parseFrontmatter(content) {
  const match = /^---\r?\n([\s\S]*?)\r?\n---/.exec(content);
  if (!match) {
    return null;
  }
  const fields = {};
  for (const line of match[1].split(/\r?\n/)) {
    const colon = line.indexOf(':');
    if (colon > 0) {
      const key = line.slice(0, colon).trim();
      const value = line.slice(colon + 1).trim();
      fields[key] = value;
    }
  }
  return fields;
}

function checkReferencedScripts(command, rootDir, errors, source) {
  const regex = /\$\{CLAUDE_PLUGIN_ROOT\}\/([A-Za-z0-9._/-]+)/g;
  let match;
  while ((match = regex.exec(command)) !== null) {
    const target = join(rootDir, match[1]);
    if (!existsSync(target)) {
      errors.push(`${source}: referenced script does not exist: ${match[1]}`);
    }
  }
}

export function validatePlugin(targetDir) {
  const rootDir = resolve(targetDir);
  const errors = [];
  const checked = [];

  const manifestPath = join(rootDir, '.claude-plugin', 'plugin.json');
  if (!existsSync(manifestPath)) {
    errors.push('Missing required file: .claude-plugin/plugin.json');
  } else {
    try {
      const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
      checked.push('.claude-plugin/plugin.json');
      if (!manifest.name || typeof manifest.name !== 'string') {
        errors.push('.claude-plugin/plugin.json: missing string field "name"');
      }
      if (!manifest.version || typeof manifest.version !== 'string') {
        errors.push('.claude-plugin/plugin.json: missing string field "version"');
      }
      if (!manifest.description || typeof manifest.description !== 'string') {
        errors.push('.claude-plugin/plugin.json: missing string field "description"');
      }
    } catch (error) {
      errors.push(`.claude-plugin/plugin.json: invalid JSON (${error.message})`);
    }
  }

  const marketplacePath = join(rootDir, '.claude-plugin', 'marketplace.json');
  if (existsSync(marketplacePath)) {
    try {
      const market = JSON.parse(readFileSync(marketplacePath, 'utf8'));
      checked.push('.claude-plugin/marketplace.json');
      if (!market.name || typeof market.name !== 'string') {
        errors.push('.claude-plugin/marketplace.json: missing string field "name"');
      }
      if (!market.owner || typeof market.owner !== 'object' || !market.owner.name) {
        errors.push('.claude-plugin/marketplace.json: missing object field "owner.name"');
      }
      if (!Array.isArray(market.plugins) || market.plugins.length === 0) {
        errors.push('.claude-plugin/marketplace.json: expected non-empty array "plugins"');
      } else {
        for (const entry of market.plugins) {
          if (!entry.name || typeof entry.name !== 'string') {
            errors.push('.claude-plugin/marketplace.json: plugin entry missing string "name"');
          }
          if (!entry.source) {
            errors.push('.claude-plugin/marketplace.json: plugin entry missing "source"');
          } else if (typeof entry.source === 'string' && entry.source.startsWith('.')) {
            const sourceDir = resolve(rootDir, entry.source);
            if (!existsSync(sourceDir)) {
              errors.push(`.claude-plugin/marketplace.json: source path does not exist: ${entry.source}`);
            }
          }
        }
      }
    } catch (error) {
      errors.push(`.claude-plugin/marketplace.json: invalid JSON (${error.message})`);
    }
  }

  const hooksPath = join(rootDir, 'hooks', 'hooks.json');
  if (existsSync(hooksPath)) {
    try {
      const hooksJson = JSON.parse(readFileSync(hooksPath, 'utf8'));
      checked.push('hooks/hooks.json');
      const events = hooksJson?.hooks;
      if (!events || typeof events !== 'object') {
        errors.push('hooks/hooks.json: missing "hooks" object');
      } else {
        for (const [eventName, entries] of Object.entries(events)) {
          if (!Array.isArray(entries)) {
            errors.push(`hooks/hooks.json: event "${eventName}" must be an array`);
            continue;
          }
          for (const entry of entries) {
            if (!Array.isArray(entry.hooks)) {
              errors.push(`hooks/hooks.json: "${eventName}" entry missing "hooks" array`);
              continue;
            }
            for (const hook of entry.hooks) {
              if (hook.type === 'command') {
                if (!hook.command || typeof hook.command !== 'string') {
                  errors.push(`hooks/hooks.json: command hook in "${eventName}" missing "command"`);
                } else {
                  checkReferencedScripts(hook.command, rootDir, errors, 'hooks/hooks.json');
                }
              }
            }
          }
        }
      }
    } catch (error) {
      errors.push(`hooks/hooks.json: invalid JSON (${error.message})`);
    }
  }

  const skillsDir = join(rootDir, 'skills');
  if (existsSync(skillsDir)) {
    const seenSkillNames = new Set();
    for (const entry of readdirSync(skillsDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) {
        continue;
      }
      const skillFile = join(skillsDir, entry.name, 'SKILL.md');
      const rel = `skills/${entry.name}/SKILL.md`;
      if (!existsSync(skillFile)) {
        errors.push(`Missing ${rel}`);
        continue;
      }
      const content = readFileSync(skillFile, 'utf8');
      checked.push(rel);
      const fm = parseFrontmatter(content);
      if (!fm || !fm.name || !fm.description) {
        errors.push(`${rel}: YAML frontmatter must define "name" and "description"`);
      } else {
        if (!/^[a-z0-9-]+$/.test(fm.name)) {
          errors.push(`${rel}: skill "name" must use lowercase letters, digits, or hyphens`);
        }
        if (seenSkillNames.has(fm.name)) {
          errors.push(`${rel}: duplicate skill name "${fm.name}"`);
        }
        seenSkillNames.add(fm.name);
      }
      const body = content.replace(/^---\r?\n[\s\S]*?\r?\n---/, '').trim();
      if (!body) {
        errors.push(`${rel}: missing skill instructions body`);
      }
      checkReferencedScripts(content, rootDir, errors, rel);
    }
  }

  const scriptsDir = join(rootDir, 'scripts');
  if (existsSync(scriptsDir)) {
    for (const entry of readdirSync(scriptsDir, { withFileTypes: true })) {
      if (!entry.isFile() || !/\.(?:mjs|cjs|js)$/.test(entry.name)) {
        continue;
      }
      const scriptPath = join(scriptsDir, entry.name);
      checked.push(`scripts/${entry.name}`);
      const check = spawnSync(process.execPath, ['--check', scriptPath], { encoding: 'utf8' });
      if (check.status !== 0) {
        errors.push(`scripts/${entry.name}: syntax error (${(check.stderr || '').trim()})`);
      }
    }
  }

  return {
    ok: errors.length === 0,
    root: rootDir,
    checkedCount: checked.length,
    checked,
    errors,
  };
}

const isEntrypoint =
  process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  const target = process.argv[2] ?? process.cwd();
  const result = validatePlugin(target);
  if (result.ok) {
    process.stdout.write(`VALID: ${result.checkedCount} plugin file(s) verified.\n`);
  } else {
    for (const err of result.errors) {
      process.stdout.write(`[ERROR] ${err}\n`);
    }
    process.stdout.write(`\nValidation failed with ${result.errors.length} error(s).\n`);
  }
  process.exitCode = result.ok ? 0 : 1;
}
