#!/usr/bin/env node

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { walkRepo, readRepoFile, resolveInside, toPosix } from './lib/fs-walk.mjs';
import {
  stripJs,
  stripSql,
  stripCommentsOnly,
  findMatchingBrace,
  findMatchingParen,
  lineNumberAt,
} from './lib/strip.mjs';
import {
  stableFindingId,
  findAllowlistMatch,
  summarizeFindings,
  SENSITIVE_RESOURCE_RE,
  PUBLIC_RESOURCE_RE,
  WEBHOOK_PATH_RE,
} from './lib/risk-rules.mjs';
import { formatScanMarkdown } from './lib/report.mjs';

const CODE_EXTENSIONS = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx']);
const SQL_EXTENSIONS = new Set(['.sql']);

const AUTH_CALL_NO_STR_RE =
  /\b(?:auth\s*\(|getServerSession\b|getSession\b|getServerAuthSession\b|getAuth\b|requireAuth\b|requireUser\b|requireSession\b|requireAdmin\b|requireRole\b|authenticate\b|authorize\b|verifyToken\b|verifyIdToken\b|verifyJwt\b|jwt\.verify\b|jwtVerify\b|checkAuth\b|assertAuth\b|validateSession\b|verifySession\b|currentUser\b|supabase\.auth\.getUser\b|supabase\.auth\.getSession\b|req\.user\b|request\.user\b)/;

const AUTH_MIDDLEWARE_RE =
  /\b(?:auth|requireAuth|requireUser|requireSession|requireAdmin|requireRole|authenticate|authorize|verifyToken|verifyIdToken|verifyJwt|checkAuth|assertAuth|withAuth|withSession|protect|protected|isAuthenticated|ensureAuth|guard|sessionMiddleware|clerkMiddleware)\b/i;

const VALIDATION_RE =
  /\b(?:zod|valibot|yup|joi|ajv|superstruct|arktype|typebox|safeParse|z\.object|z\.string|z\.number|z\.enum|schema\.validate|zValidator|class-validator)\b|\.parse\s*\(|\bvalidate\w*\s*\(|\bvalidator\s*\(/;

const RATE_LIMIT_RE =
  /\b(?:rateLimit|ratelimit|Ratelimit|rateLimiter|limiter|upstash|throttle|express-rate-limit|slowDown)\b/i;

const WEBHOOK_SIG_CALL_RE =
  /\b(?:constructEvent|verifyWebhook|createHmac|timingSafeEqual|verifySignature|validateSignature|svix)\b|\bWebhook\s*\(/;

const WEBHOOK_SIG_STR_RE =
  /\b(?:stripe-signature|x-hub-signature|x-hub-signature-256|svix-signature|webhook-signature|x-webhook-signature|paddle-signature|x-shopify-hmac-sha256)\b/i;

const TEST_OR_FIXTURE_SKIP_RE = /(?:^|\/)(?:__tests__|test|tests|spec|e2e|fixtures?)\//i;

function isCodeTestPath(relPath) {
  return TEST_OR_FIXTURE_SKIP_RE.test(relPath) || /\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(relPath);
}

function readPackageDeps(rootDir) {
  const pkgPath = path.join(rootDir, 'package.json');
  if (!fs.existsSync(pkgPath)) return new Set();
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    return new Set([
      ...Object.keys(pkg.dependencies || {}),
      ...Object.keys(pkg.devDependencies || {}),
    ]);
  } catch {
    return new Set();
  }
}

function nextAppRouteFromFile(relPath) {
  const normalized = relPath
    .replace(/^(?:src\/)?app\//, '/')
    .replace(/\/route\.[cm]?[jt]sx?$/, '');
  const segments = normalized
    .split('/')
    .filter((s) => s && !/^\(.+\)$/.test(s))
    .map((s) => {
      const catchAll = s.match(/^\[\.\.\.(.+)\]$/);
      if (catchAll) return `*${catchAll[1]}`;
      const optCatch = s.match(/^\[\[\.\.\.(.+)\]\]$/);
      if (optCatch) return `*${optCatch[1]}?`;
      const dyn = s.match(/^\[(.+)\]$/);
      if (dyn) return `:${dyn[1]}`;
      return s;
    });
  return '/' + segments.join('/');
}

function nextPagesRouteFromFile(relPath) {
  const normalized = relPath
    .replace(/^(?:src\/)?pages/, '')
    .replace(/\.[cm]?[jt]sx?$/, '')
    .replace(/\/index$/, '');
  const segments = normalized
    .split('/')
    .filter(Boolean)
    .map((s) => {
      const catchAll = s.match(/^\[\.\.\.(.+)\]$/);
      if (catchAll) return `*${catchAll[1]}`;
      const dyn = s.match(/^\[(.+)\]$/);
      if (dyn) return `:${dyn[1]}`;
      return s;
    });
  return '/' + segments.join('/');
}

function hasCorsWildcardWithCredentials(codeWithStrings) {
  const corsBlockRe = /\bcors\s*\(\s*\{([\s\S]{0,400}?)\}\s*\)/g;
  let m;
  while ((m = corsBlockRe.exec(codeWithStrings)) !== null) {
    const body = m[1];
    const wildcardOrigin = /origin\s*:\s*(?:['"]\*['"]|true)/.test(body);
    const credsTrue = /credentials\s*:\s*true/.test(body);
    if (wildcardOrigin && credsTrue) {
      return { offset: m.index, detail: 'CORS allows wildcard/reflected origin with credentials: true' };
    }
  }
  const originStar = /access-control-allow-origin['"]\s*,\s*['"]\*['"]/i.test(codeWithStrings);
  const credsHeader = /access-control-allow-credentials['"]\s*,\s*['"]true['"]/i.test(codeWithStrings);
  if (originStar && credsHeader) {
    return { offset: 0, detail: 'Response headers set Access-Control-Allow-Origin: * with credentials: true' };
  }
  return null;
}

function analyzeHandlerSignals({ codeNoStr, codeWithStr, wrapperText = '', surface, method }) {
  const authByWrapper = AUTH_MIDDLEWARE_RE.test(wrapperText);
  const authInBody =
    AUTH_CALL_NO_STR_RE.test(codeNoStr) ||
    /\b(?:c|ctx)\.get\s*\(\s*['"](?:user|auth|session|jwtPayload)['"]/.test(codeWithStr);
  const hasAuth = authByWrapper || authInBody;

  const hasValidation =
    VALIDATION_RE.test(codeNoStr) ||
    /\b(?:typeof\s+\w+\s*[!=]==|if\s*\(\s*!)/.test(codeNoStr);
  const hasRateLimit = RATE_LIMIT_RE.test(codeNoStr) || RATE_LIMIT_RE.test(wrapperText);

  const isWebhook = WEBHOOK_PATH_RE.test(surface);
  const hasWebhookSig =
    WEBHOOK_SIG_CALL_RE.test(codeNoStr) || WEBHOOK_SIG_STR_RE.test(codeWithStr);

  const corsIssue = hasCorsWildcardWithCredentials(codeWithStr);
  const isMutating = ['POST', 'PUT', 'PATCH', 'DELETE', 'ALL'].includes(method);
  const searchableSurface = surface
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[/_:-]+/g, ' ');
  const isSensitive = SENSITIVE_RESOURCE_RE.test(searchableSurface);
  const isLikelyPublic = PUBLIC_RESOURCE_RE.test(searchableSurface) && !isSensitive;

  return {
    hasAuth,
    authByWrapper,
    hasValidation,
    hasRateLimit,
    isWebhook,
    hasWebhookSig,
    corsIssue,
    isMutating,
    isSensitive,
    isLikelyPublic,
  };
}

function buildRouteFinding({ kind, file, line, method, route, signals, notePrefix = '' }) {
  const surface = `${method} ${route}`;
  const checks = {
    auth: signals.hasAuth ? 'yes' : 'no',
    validation: signals.isMutating ? (signals.hasValidation ? 'yes' : 'no') : 'n/a',
    rateLimit: signals.hasRateLimit ? 'yes' : 'no',
    webhookSig: signals.isWebhook ? (signals.hasWebhookSig ? 'yes' : 'no') : 'n/a',
  };

  let status = 'PROTECTED';
  let severity = 'INFO';
  const reasons = [];
  if (notePrefix) reasons.push(notePrefix);

  if (signals.corsIssue) {
    status = 'CONFIRMED_RISK';
    severity = 'CRITICAL';
    reasons.push(signals.corsIssue.detail);
  }

  if (signals.isWebhook && !signals.hasWebhookSig) {
    status = 'CONFIRMED_RISK';
    severity = 'CRITICAL';
    reasons.push('Webhook route has no detected signature verification');
  } else if (!signals.hasAuth && !signals.isWebhook) {
    if (signals.isSensitive && signals.isMutating) {
      status = 'CONFIRMED_RISK';
      severity = 'CRITICAL';
      reasons.push('Sensitive mutating route has no detected auth check');
    } else if (signals.isSensitive) {
      status = 'NEEDS_REVIEW';
      severity = 'HIGH';
      reasons.push('Sensitive route has no detected auth check');
    } else if (signals.isMutating && !signals.isLikelyPublic) {
      status = 'NEEDS_REVIEW';
      severity = 'HIGH';
      reasons.push('Mutating route has no detected auth check (verify helper/wrapper or allowlist)');
    } else if (!signals.isLikelyPublic) {
      status = 'NEEDS_REVIEW';
      severity = 'MEDIUM';
      reasons.push('No detected auth check (verify whether intentionally public)');
    } else {
      reasons.push('Looks like a public endpoint — confirm no private data is returned');
      status = 'NEEDS_REVIEW';
      severity = 'LOW';
    }
  }

  if (signals.isMutating && !signals.hasValidation && !signals.isWebhook && status === 'PROTECTED') {
    status = 'NEEDS_REVIEW';
    severity = 'MEDIUM';
    reasons.push('Auth present, but no detected input validation');
  } else if (signals.isMutating && !signals.hasValidation && !signals.isWebhook) {
    reasons.push('no detected input validation');
  }

  if (status === 'PROTECTED' && reasons.length === 0) {
    reasons.push(
      signals.isWebhook
        ? 'Webhook signature verification detected'
        : 'Auth check detected'
    );
  }

  return {
    id: stableFindingId(kind, file, `${method} ${route}`),
    kind,
    file,
    line,
    method,
    subject: `${method} ${route}`,
    surface,
    severity,
    status,
    checks,
    reason: reasons.join('; '),
  };
}

function scanNextAppRoute(file, source, hasGlobalMiddleware) {
  const findings = [];
  const route = nextAppRouteFromFile(file);
  const codeNoStr = stripJs(source);
  const codeWithStr = stripJs(source, { keepStrings: true });
  const mwNote = hasGlobalMiddleware ? 'global middleware exists (defense-in-depth only)' : '';

  const methodsFound = new Set();

  const fnRe = /\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/g;
  let m;
  while ((m = fnRe.exec(codeNoStr)) !== null) {
    const method = m[1];
    methodsFound.add(method);
    const line = lineNumberAt(codeNoStr, m.index);
    const braceIdx = codeNoStr.indexOf('{', m.index);
    const endIdx = braceIdx === -1 ? codeNoStr.length : findMatchingBrace(codeNoStr, braceIdx);
    const sliceEnd = endIdx === -1 ? codeNoStr.length : endIdx + 1;
    const bodyNoStr = codeNoStr.slice(m.index, sliceEnd);
    const bodyWithStr = codeWithStr.slice(m.index, sliceEnd);
    const signals = analyzeHandlerSignals({
      codeNoStr: bodyNoStr,
      codeWithStr: bodyWithStr,
      surface: `${method} ${route}`,
      method,
    });
    findings.push(
      buildRouteFinding({
        kind: 'nextjs-route',
        file,
        line,
        method,
        route,
        signals,
        notePrefix: mwNote,
      })
    );
  }

  const constRe = /\bexport\s+(?:const|let)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*=\s*/g;
  while ((m = constRe.exec(codeNoStr)) !== null) {
    const method = m[1];
    if (methodsFound.has(method)) continue;
    methodsFound.add(method);
    const line = lineNumberAt(codeNoStr, m.index);
    const rhsStart = m.index + m[0].length;
    const stmtEnd = findStatementEnd(codeNoStr, rhsStart);
    const exprNoStr = codeNoStr.slice(rhsStart, stmtEnd);
    const exprWithStr = codeWithStr.slice(rhsStart, stmtEnd);
    const wrapperHeader = exprNoStr.slice(0, Math.min(200, exprNoStr.length));
    const signals = analyzeHandlerSignals({
      codeNoStr: exprNoStr,
      codeWithStr: exprWithStr,
      wrapperText: wrapperHeader,
      surface: `${method} ${route}`,
      method,
    });
    findings.push(
      buildRouteFinding({
        kind: 'nextjs-route',
        file,
        line,
        method,
        route,
        signals,
        notePrefix: mwNote,
      })
    );
  }

  const reExportRe = /\bexport\s*\{([^}]+)\}\s*from\b/g;
  while ((m = reExportRe.exec(codeNoStr)) !== null) {
    const line = lineNumberAt(codeNoStr, m.index);
    const specifiers = m[1].split(',').map((s) => s.trim());
    for (const spec of specifiers) {
      const parts = spec.split(/\s+as\s+/);
      const exported = (parts[1] || parts[0] || '').trim();
      if (/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/.test(exported) && !methodsFound.has(exported)) {
        methodsFound.add(exported);
        findings.push({
          id: stableFindingId('nextjs-route', file, `${exported} ${route}`),
          kind: 'nextjs-route',
          file,
          line,
          method: exported,
          subject: `${exported} ${route}`,
          surface: `${exported} ${route}`,
          severity: 'MEDIUM',
          status: 'NEEDS_REVIEW',
          checks: { auth: 'unknown', validation: 'unknown', rateLimit: 'unknown', webhookSig: 'n/a' },
          reason: 'Re-exported handler — inspect target module directly',
        });
      }
    }
  }

  return findings;
}

function findStatementEnd(code, start) {
  let parenDepth = 0;
  let braceDepth = 0;
  let bracketDepth = 0;
  for (let i = start; i < code.length; i += 1) {
    const ch = code[i];
    if (ch === '(') parenDepth += 1;
    else if (ch === ')') parenDepth = Math.max(0, parenDepth - 1);
    else if (ch === '{') braceDepth += 1;
    else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1);
    else if (ch === '[') bracketDepth += 1;
    else if (ch === ']') bracketDepth = Math.max(0, bracketDepth - 1);
    else if (ch === ';' && parenDepth === 0 && braceDepth === 0 && bracketDepth === 0) {
      return i + 1;
    }
  }
  return code.length;
}

function scanNextServerActions(file, source) {
  const codeWithStr = stripJs(source, { keepStrings: true });
  const codeNoStr = stripJs(source);
  const findings = [];

  const isFileLevel = /^\s*['"]use server['"]\s*;?/.test(codeWithStr);

  if (isFileLevel) {
    const exportFnRe = /\bexport\s+(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g;
    let m;
    while ((m = exportFnRe.exec(codeNoStr)) !== null) {
      const fnName = m[1];
      const line = lineNumberAt(codeNoStr, m.index);
      const braceIdx = codeNoStr.indexOf('{', m.index);
      const endIdx = braceIdx === -1 ? codeNoStr.length : findMatchingBrace(codeNoStr, braceIdx);
      const sliceEnd = endIdx === -1 ? codeNoStr.length : endIdx + 1;
      const signals = analyzeHandlerSignals({
        codeNoStr: codeNoStr.slice(m.index, sliceEnd),
        codeWithStr: codeWithStr.slice(m.index, sliceEnd),
        surface: `ACTION ${fnName}`,
        method: 'POST',
      });
      findings.push(
        buildRouteFinding({
          kind: 'server-action',
          file,
          line,
          method: 'ACTION',
          route: fnName,
          signals,
          notePrefix: 'Server Action (publicly callable POST endpoint)',
        })
      );
    }
    return findings;
  }

  const inlineDirectiveRe = /['"]use server['"]/g;
  let dm;
  const seenOffsets = new Set();
  while ((dm = inlineDirectiveRe.exec(codeWithStr)) !== null) {
    let depth = 0;
    let openIdx = -1;
    for (let i = dm.index - 1; i >= 0; i -= 1) {
      if (codeNoStr[i] === '}') depth += 1;
      else if (codeNoStr[i] === '{') {
        if (depth === 0) {
          openIdx = i;
          break;
        }
        depth -= 1;
      }
    }
    if (openIdx === -1 || seenOffsets.has(openIdx)) continue;
    seenOffsets.add(openIdx);
    const endIdx = findMatchingBrace(codeNoStr, openIdx);
    const sliceEnd = endIdx === -1 ? codeNoStr.length : endIdx + 1;
    const prefix = codeNoStr.slice(Math.max(0, openIdx - 120), openIdx);
    const nameMatch = prefix.match(/(?:function\s+([A-Za-z_$][A-Za-z0-9_$]*)|(?:const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=)/);
    const fnName = (nameMatch && (nameMatch[1] || nameMatch[2])) || `inlineAction@${lineNumberAt(codeNoStr, openIdx)}`;
    const line = lineNumberAt(codeNoStr, openIdx);
    const signals = analyzeHandlerSignals({
      codeNoStr: codeNoStr.slice(openIdx, sliceEnd),
      codeWithStr: codeWithStr.slice(openIdx, sliceEnd),
      surface: `ACTION ${fnName}`,
      method: 'POST',
    });
    findings.push(
      buildRouteFinding({
        kind: 'server-action',
        file,
        line,
        method: 'ACTION',
        route: fnName,
        signals,
        notePrefix: 'Inline Server Action',
      })
    );
  }

  return findings;
}

function scanNextPagesApi(file, source) {
  const route = nextPagesRouteFromFile(file);
  const codeNoStr = stripJs(source);
  const codeWithStr = stripJs(source, { keepStrings: true });
  const exportMatch = codeNoStr.match(/\bexport\s+default\s+/);
  if (!exportMatch) return [];

  const line = lineNumberAt(codeNoStr, exportMatch.index);
  const wrapperHeader = codeNoStr.slice(exportMatch.index, Math.min(codeNoStr.length, exportMatch.index + 160));
  const signals = analyzeHandlerSignals({
    codeNoStr,
    codeWithStr,
    wrapperText: wrapperHeader,
    surface: `API ${route}`,
    method: 'POST',
  });

  return [
    buildRouteFinding({
      kind: 'nextjs-pages-api',
      file,
      line,
      method: 'ALL',
      route,
      signals,
    }),
  ];
}

function parseRelativeImports(codeWithStr, currentFile, rootDir) {
  const imports = new Map();
  const dir = path.dirname(currentFile);
  const impRe = /\bimport\s+([^;'"]+?)\s+from\s+['"](\.[^'"]+)['"]/g;
  let m;
  while ((m = impRe.exec(codeWithStr)) !== null) {
    const clause = m[1].trim();
    const spec = m[2];
    const resolved = resolveImportCandidate(dir, spec, rootDir);
    if (!resolved) continue;

    const defaultMatch = clause.match(/^([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*,|$)/);
    if (defaultMatch) imports.set(defaultMatch[1], resolved);

    const namedMatch = clause.match(/\{([^}]+)\}/);
    if (namedMatch) {
      for (const item of namedMatch[1].split(',')) {
        const parts = item.trim().split(/\s+as\s+/);
        const local = (parts[1] || parts[0] || '').trim();
        if (local) imports.set(local, resolved);
      }
    }
  }
  return imports;
}

function resolveImportCandidate(dir, spec, rootDir) {
  const candidates = [
    spec,
    `${spec}.ts`,
    `${spec}.js`,
    `${spec}.mjs`,
    `${spec}.cjs`,
    `${spec}.tsx`,
    `${spec}.jsx`,
    `${spec}/index.ts`,
    `${spec}/index.js`,
  ];
  for (const cand of candidates) {
    try {
      const rel = toPosix(path.join(dir, cand));
      const full = resolveInside(rootDir, rel);
      if (fs.existsSync(full) && fs.statSync(full).isFile()) {
        return rel;
      }
    } catch {
      continue;
    }
  }
  return null;
}

function joinRoutePaths(prefix, routePath) {
  const p = String(prefix || '').replace(/\/+$/, '');
  const r = String(routePath || '/').replace(/^\/+/, '');
  const joined = `${p}/${r}`.replace(/\/+/g, '/');
  return joined.startsWith('/') ? joined : `/${joined}`;
}

function scanHttpFrameworkFiles(codeFiles, fileSources, rootDir) {
  const detectedStacks = new Set();
  const fileInfo = new Map();

  for (const file of codeFiles) {
    const source = fileSources.get(file);
    if (!source) continue;
    const codeNoStr = stripJs(source);
    const codeWithStr = stripJs(source, { keepStrings: true });

    const isExpress = /\bfrom\s+['"]express['"]|\brequire\s*\(\s*['"]express['"]\s*\)|\bexpress\s*\(\s*\)|\bRouter\s*\(\s*\)/.test(codeWithStr);
    const isHono = /\bfrom\s+['"]hono['"]|\bnew\s+Hono\s*(?:<[^>]*>)?\s*\(/.test(codeWithStr);
    const isFastify = /\bfrom\s+['"]fastify['"]|\bFastify\s*\(/.test(codeWithStr);

    if (!isExpress && !isHono && !isFastify) continue;
    if (isExpress) detectedStacks.add('express');
    if (isHono) detectedStacks.add('hono');
    if (isFastify) detectedStacks.add('fastify');

    const routerVars = new Set(['app', 'router', 'server', 'fastify']);
    const declRe = /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:express|Router|fastify|Fastify)\s*\(|\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*new\s+Hono\b/g;
    let dm;
    while ((dm = declRe.exec(codeNoStr)) !== null) {
      routerVars.add(dm[1] || dm[2]);
    }

    const imports = parseRelativeImports(codeWithStr, file, rootDir);
    const uses = [];
    const routes = [];
    const corsAppIssue = hasCorsWildcardWithCredentials(codeWithStr);

    const callRe = /\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(use|get|post|put|patch|delete|all)\s*\(/g;
    let cm;
    while ((cm = callRe.exec(codeNoStr)) !== null) {
      const varName = cm[1];
      const verb = cm[2];
      if (!routerVars.has(varName)) continue;
      const openParen = codeNoStr.indexOf('(', cm.index + cm[1].length);
      if (openParen === -1) continue;
      const closeParen = findMatchingParen(codeNoStr, openParen);
      if (closeParen === -1) continue;

      const argsNoStr = codeNoStr.slice(openParen + 1, closeParen);
      const argsWithStr = codeWithStr.slice(openParen + 1, closeParen);
      const line = lineNumberAt(codeNoStr, cm.index);

      if (verb === 'use') {
        const pathMatch = argsWithStr.match(/^\s*['"]([^'"]+)['"]\s*,/);
        const prefix = pathMatch ? pathMatch[1] : '/';
        const authProtected = AUTH_MIDDLEWARE_RE.test(argsNoStr);
        const rateLimited = RATE_LIMIT_RE.test(argsNoStr);

        let mountedFile = null;
        for (const [impName, impFile] of imports.entries()) {
          if (new RegExp(`\\b${impName}\\b`).test(argsNoStr)) {
            mountedFile = impFile;
            break;
          }
        }
        uses.push({ varName, prefix, line, offset: cm.index, authProtected, rateLimited, mountedFile });
        continue;
      }

      const routePathMatch = argsWithStr.match(/^\s*['"]([^'"]+)['"]/);
      if (!routePathMatch) continue;
      const routePath = routePathMatch[1];

      if (verb === 'get' && !argsNoStr.includes(',')) continue;

      routes.push({
        varName,
        method: verb.toUpperCase(),
        routePath,
        line,
        offset: cm.index,
        argsNoStr,
        argsWithStr,
      });
    }

    fileInfo.set(file, { uses, routes, corsAppIssue });
  }

  const inheritedByFile = new Map();
  for (const [file, info] of fileInfo.entries()) {
    for (const u of info.uses) {
      if (!u.mountedFile || !fileInfo.has(u.mountedFile)) continue;
      const existing = inheritedByFile.get(u.mountedFile) || [];
      existing.push({
        prefix: u.prefix,
        authProtected: u.authProtected,
        rateLimited: u.rateLimited,
        fromFile: file,
        fromLine: u.line,
      });
      inheritedByFile.set(u.mountedFile, existing);
    }
  }

  const findings = [];
  for (const [file, info] of fileInfo.entries()) {
    const inheritedList = inheritedByFile.get(file) || [];
    const inheritedPrefix = inheritedList.length === 1 ? inheritedList[0].prefix : '';
    const inheritedAuth = inheritedList.some((i) => i.authProtected);
    const inheritedRate = inheritedList.some((i) => i.rateLimited);

    for (const r of info.routes) {
      const priorUses = info.uses.filter(
        (u) => u.varName === r.varName && u.offset < r.offset && !u.mountedFile
      );
      const localAuthMw = priorUses.some(
        (u) =>
          u.authProtected &&
          (u.prefix === '/' || r.routePath === u.prefix || r.routePath.startsWith(`${u.prefix.replace(/\/+$/, '')}/`))
      );
      const localRateMw = priorUses.some(
        (u) =>
          u.rateLimited &&
          (u.prefix === '/' || r.routePath === u.prefix || r.routePath.startsWith(`${u.prefix.replace(/\/+$/, '')}/`))
      );

      const fullRoute = inheritedPrefix
        ? joinRoutePaths(inheritedPrefix, r.routePath)
        : r.routePath;

      const bodyBrace = r.argsNoStr.indexOf('{');
      const wrapperText = bodyBrace === -1 ? r.argsNoStr : r.argsNoStr.slice(0, bodyBrace);

      const signals = analyzeHandlerSignals({
        codeNoStr: r.argsNoStr,
        codeWithStr: r.argsWithStr,
        wrapperText,
        surface: `${r.method} ${fullRoute}`,
        method: r.method,
      });

      if (localAuthMw || inheritedAuth) signals.hasAuth = true;
      if (localRateMw || inheritedRate) signals.hasRateLimit = true;
      if (info.corsAppIssue && !signals.corsIssue) {
        signals.corsIssue = info.corsAppIssue;
      }

      const notes = [];
      if (inheritedAuth) {
        const src = inheritedList.find((i) => i.authProtected);
        notes.push(`inherited auth middleware from ${src.fromFile}:${src.fromLine}`);
      } else if (localAuthMw) {
        notes.push('protected by router middleware');
      }

      findings.push(
        buildRouteFinding({
          kind: 'http-route',
          file,
          line: r.line,
          method: r.method,
          route: fullRoute,
          signals,
          notePrefix: notes.join('; '),
        })
      );
    }
  }

  return { stacks: Array.from(detectedStacks), findings };
}

function normalizeTableName(raw) {
  return raw
    .trim()
    .replace(/"/g, '')
    .toLowerCase()
    .replace(/^public\./, '');
}

function scanSqlFiles(sqlFiles, fileSources) {
  const tables = new Map();
  const policies = new Map();

  for (const file of sqlFiles) {
    const source = fileSources.get(file);
    if (!source) continue;
    const stripped = stripSql(source);

    const createTableRe = /\bCREATE\s+(?!TEMP\b|TEMPORARY\b)(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_."]+)/gi;
    let m;
    while ((m = createTableRe.exec(stripped)) !== null) {
      const table = normalizeTableName(m[1]);
      if (!tables.has(table)) {
        tables.set(table, {
          name: table,
          file,
          line: lineNumberAt(stripped, m.index),
          rlsEnabled: false,
          rlsDisabled: false,
        });
      }
    }

    const rlsRe = /\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([A-Za-z0-9_."]+)\s+(ENABLE|DISABLE)\s+ROW\s+LEVEL\s+SECURITY\b/gi;
    while ((m = rlsRe.exec(stripped)) !== null) {
      const table = normalizeTableName(m[1]);
      const action = m[2].toUpperCase();
      if (!tables.has(table)) {
        tables.set(table, {
          name: table,
          file,
          line: lineNumberAt(stripped, m.index),
          rlsEnabled: false,
          rlsDisabled: false,
        });
      }
      const entry = tables.get(table);
      if (action === 'ENABLE') {
        entry.rlsEnabled = true;
        entry.rlsDisabled = false;
      } else {
        entry.rlsEnabled = false;
        entry.rlsDisabled = true;
      }
    }

    const dropPolRe = /\bDROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?(?:"([^"]+)"|([A-Za-z0-9_]+))\s+ON\s+([A-Za-z0-9_."]+)/gi;
    while ((m = dropPolRe.exec(stripped)) !== null) {
      const polName = (m[1] || m[2]).toLowerCase();
      const table = normalizeTableName(m[3]);
      policies.delete(`${table}|${polName}`);
    }

    const createPolRe = /\bCREATE\s+POLICY\s+(?:"([^"]+)"|([A-Za-z0-9_]+))\s+ON\s+([A-Za-z0-9_."]+)/gi;
    while ((m = createPolRe.exec(stripped)) !== null) {
      const polName = (m[1] || m[2]);
      const table = normalizeTableName(m[3]);
      const line = lineNumberAt(stripped, m.index);
      const semiIdx = stripped.indexOf(';', m.index);
      const stmt = stripped.slice(m.index, semiIdx === -1 ? stripped.length : semiIdx + 1);

      const forMatch = stmt.match(/\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b/i);
      const operation = forMatch ? forMatch[1].toUpperCase() : 'ALL';

      const extractExpr = (keyword) => {
        const kwMatch = stmt.match(new RegExp(`\\b${keyword}\\s*\\(`, 'i'));
        if (!kwMatch) return null;
        const openIdx = kwMatch.index + kwMatch[0].length - 1;
        const closeIdx = findMatchingParen(stmt, openIdx);
        if (closeIdx === -1) return null;
        return stmt.slice(openIdx + 1, closeIdx).trim();
      };

      const usingExpr = extractExpr('USING');
      const checkExpr = extractExpr('WITH\\s+CHECK');

      policies.set(`${table}|${polName.toLowerCase()}`, {
        name: polName,
        table,
        file,
        line,
        operation,
        usingExpr,
        checkExpr,
      });
    }
  }

  const findings = [];
  const hasSqlSurface = tables.size > 0 || policies.size > 0;

  for (const t of tables.values()) {
    const isSensitive = SENSITIVE_RESOURCE_RE.test(t.name);
    if (t.rlsDisabled) {
      findings.push({
        id: stableFindingId('sql-rls', t.file, t.name),
        kind: 'sql-rls',
        file: t.file,
        line: t.line,
        method: 'TABLE',
        subject: t.name,
        surface: `SQL ${t.name}`,
        severity: 'CRITICAL',
        status: 'CONFIRMED_RISK',
        checks: { rls: 'disabled' },
        reason: 'Row Level Security is explicitly disabled on table',
      });
    } else if (!t.rlsEnabled) {
      findings.push({
        id: stableFindingId('sql-rls', t.file, t.name),
        kind: 'sql-rls',
        file: t.file,
        line: t.line,
        method: 'TABLE',
        subject: t.name,
        surface: `SQL ${t.name}`,
        severity: isSensitive ? 'CRITICAL' : 'HIGH',
        status: 'CONFIRMED_RISK',
        checks: { rls: 'missing' },
        reason: 'Table created without ENABLE ROW LEVEL SECURITY',
      });
    } else {
      findings.push({
        id: stableFindingId('sql-rls', t.file, t.name),
        kind: 'sql-rls',
        file: t.file,
        line: t.line,
        method: 'TABLE',
        subject: t.name,
        surface: `SQL ${t.name}`,
        severity: 'INFO',
        status: 'PROTECTED',
        checks: { rls: 'enabled' },
        reason: 'Row Level Security is enabled on table',
      });
    }
  }

  const isAlwaysTrueExpr = (expr) => {
    if (!expr) return false;
    const strippedParens = expr.replace(/[()\s]+/g, '').toLowerCase();
    return strippedParens === 'true' || strippedParens === '1=1';
  };

  for (const p of policies.values()) {
    const usingTrue = isAlwaysTrueExpr(p.usingExpr);
    const checkTrue = isAlwaysTrueExpr(p.checkExpr);
    const isMutating = p.operation !== 'SELECT';
    const isSensitive = SENSITIVE_RESOURCE_RE.test(p.table);
    const isPublicTable = PUBLIC_RESOURCE_RE.test(p.table) && !isSensitive;
    const hasScopedCheck =
      /\b(?:auth\.uid|auth\.jwt|auth\.role|current_setting|exists\s*\()/i.test(
        `${p.usingExpr || ''} ${p.checkExpr || ''}`
      );

    if (usingTrue || checkTrue) {
      let severity = 'HIGH';
      if (isMutating || isSensitive) severity = 'CRITICAL';
      else if (isPublicTable) severity = 'MEDIUM';
      findings.push({
        id: stableFindingId('sql-policy', p.file, `${p.table}:${p.name}`),
        kind: 'sql-policy',
        file: p.file,
        line: p.line,
        method: p.operation,
        subject: p.table,
        surface: `POLICY ${p.table} (${p.operation})`,
        severity,
        status: 'CONFIRMED_RISK',
        checks: { rlsPolicy: 'open-true' },
        reason: `Policy "${p.name}" uses permissive ${usingTrue ? 'USING (true)' : 'WITH CHECK (true)'}`,
      });
    } else if (hasScopedCheck) {
      findings.push({
        id: stableFindingId('sql-policy', p.file, `${p.table}:${p.name}`),
        kind: 'sql-policy',
        file: p.file,
        line: p.line,
        method: p.operation,
        subject: p.table,
        surface: `POLICY ${p.table} (${p.operation})`,
        severity: 'INFO',
        status: 'PROTECTED',
        checks: { rlsPolicy: 'scoped' },
        reason: `Policy "${p.name}" enforces auth/row-scoped condition`,
      });
    } else {
      findings.push({
        id: stableFindingId('sql-policy', p.file, `${p.table}:${p.name}`),
        kind: 'sql-policy',
        file: p.file,
        line: p.line,
        method: p.operation,
        subject: p.table,
        surface: `POLICY ${p.table} (${p.operation})`,
        severity: 'MEDIUM',
        status: 'NEEDS_REVIEW',
        checks: { rlsPolicy: 'custom' },
        reason: `Policy "${p.name}" uses a custom condition — verify tenant/owner isolation`,
      });
    }
  }

  return { detected: hasSqlSurface, findings };
}

function scanFirestoreRules(file, source) {
  const clean = stripCommentsOnly(source);
  const findings = [];

  const helperSafety = new Map();
  const fnRe = /\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*\{/g;
  let fm;
  while ((fm = fnRe.exec(clean)) !== null) {
    const openIdx = fm.index + fm[0].length - 1;
    const endIdx = findMatchingBrace(clean, openIdx);
    const body = endIdx === -1 ? '' : clean.slice(openIdx, endIdx + 1);
    const checksOwnerOrRole =
      /\b(?:request\.auth\.uid|request\.auth\.token|resource\.data\.|request\.resource\.data\.|get\s*\(|exists\s*\()/.test(
        body
      );
    helperSafety.set(fm[1], checksOwnerOrRole);
  }

  function hasStrongHelperCall(expr) {
    for (const [name, strong] of helperSafety.entries()) {
      if (strong && new RegExp(`\\b${name}\\s*\\(`).test(expr)) return true;
    }
    return false;
  }

  function walkMatchBlocks(startIdx, endIdx, parentPath) {
    const matchRe = /\bmatch\s+(\/(?:[^{}\s]|\{[^}]*\})+)\s*\{/g;
    matchRe.lastIndex = startIdx;
    let m;
    while ((m = matchRe.exec(clean)) !== null && m.index < endIdx) {
      const openIdx = m.index + m[0].length - 1;
      const closeIdx = findMatchingBrace(clean, openIdx);
      if (closeIdx === -1 || closeIdx > endIdx) continue;

      const segment = m[1];
      const fullPath = parentPath ? `${parentPath.replace(/\/+$/, '')}${segment.startsWith('/') ? segment : '/' + segment}` : segment;

      const directRanges = [];
      let cursor = openIdx + 1;
      const nestedRe = /\bmatch\s+\/(?:[^{}\s]|\{[^}]*\})+\s*\{/g;
      nestedRe.lastIndex = cursor;
      let nm;
      while ((nm = nestedRe.exec(clean)) !== null && nm.index < closeIdx) {
        directRanges.push([cursor, nm.index]);
        const nOpen = nm.index + nm[0].length - 1;
        const nClose = findMatchingBrace(clean, nOpen);
        if (nClose === -1) break;
        cursor = nClose + 1;
        nestedRe.lastIndex = cursor;
      }
      directRanges.push([cursor, closeIdx]);

      for (const [rStart, rEnd] of directRanges) {
        const snippet = clean.slice(rStart, rEnd);
        const allowRe = /\ballow\s+([^:;]+?)\s*:\s*if\s+([^;]+);/g;
        let am;
        while ((am = allowRe.exec(snippet)) !== null) {
          const ops = am[1].replace(/\s+/g, ' ').trim();
          const expr = am[2].replace(/\s+/g, ' ').trim();
          const line = lineNumberAt(clean, rStart + am.index);
          const isWildcard = /\{[^}]*=\*\*\}/.test(fullPath);
          const isWrite = /\b(?:write|create|update|delete)\b/.test(ops);
          const normExpr = expr.replace(/[()\s]+/g, '');

          const hasOwnerOrRole =
            /\b(?:request\.auth\.uid|request\.auth\.token|resource\.data\.|request\.resource\.data\.)/.test(expr) ||
            hasStrongHelperCall(expr);
          const hasAuthOnly =
            /\brequest\.auth\s*!=\s*null\b/.test(expr) && !hasOwnerOrRole;

          if (normExpr === 'true') {
            findings.push({
              id: stableFindingId('firestore-rule', file, `${fullPath}:${ops}`),
              kind: 'firestore-rule',
              file,
              line,
              method: ops.toUpperCase(),
              subject: fullPath,
              surface: `FIRESTORE ${fullPath} (${ops})`,
              severity: isWrite || isWildcard ? 'CRITICAL' : 'HIGH',
              status: 'CONFIRMED_RISK',
              checks: { auth: 'no', ownerCheck: 'no' },
              reason: `Rule allows ${ops} unconditionally (if true)`,
            });
          } else if (normExpr === 'false') {
            findings.push({
              id: stableFindingId('firestore-rule', file, `${fullPath}:${ops}`),
              kind: 'firestore-rule',
              file,
              line,
              method: ops.toUpperCase(),
              subject: fullPath,
              surface: `FIRESTORE ${fullPath} (${ops})`,
              severity: 'INFO',
              status: 'PROTECTED',
              checks: { auth: 'denied' },
              reason: 'Explicitly denied (if false)',
            });
          } else if (hasOwnerOrRole) {
            findings.push({
              id: stableFindingId('firestore-rule', file, `${fullPath}:${ops}`),
              kind: 'firestore-rule',
              file,
              line,
              method: ops.toUpperCase(),
              subject: fullPath,
              surface: `FIRESTORE ${fullPath} (${ops})`,
              severity: 'INFO',
              status: 'PROTECTED',
              checks: { auth: 'yes', ownerCheck: 'yes' },
              reason: 'Checks authenticated uid, token claim, resource field, or helper',
            });
          } else if (hasAuthOnly && isWildcard) {
            findings.push({
              id: stableFindingId('firestore-rule', file, `${fullPath}:${ops}`),
              kind: 'firestore-rule',
              file,
              line,
              method: ops.toUpperCase(),
              subject: fullPath,
              surface: `FIRESTORE ${fullPath} (${ops})`,
              severity: 'HIGH',
              status: 'CONFIRMED_RISK',
              checks: { auth: 'yes', ownerCheck: 'no' },
              reason: 'Recursive wildcard allows any signed-in user without ownership or role check',
            });
          } else if (hasAuthOnly && isWrite) {
            findings.push({
              id: stableFindingId('firestore-rule', file, `${fullPath}:${ops}`),
              kind: 'firestore-rule',
              file,
              line,
              method: ops.toUpperCase(),
              subject: fullPath,
              surface: `FIRESTORE ${fullPath} (${ops})`,
              severity: 'MEDIUM',
              status: 'NEEDS_REVIEW',
              checks: { auth: 'yes', ownerCheck: 'no' },
              reason: 'Checks sign-in only — verify ownership/role restriction for writes',
            });
          } else {
            findings.push({
              id: stableFindingId('firestore-rule', file, `${fullPath}:${ops}`),
              kind: 'firestore-rule',
              file,
              line,
              method: ops.toUpperCase(),
              subject: fullPath,
              surface: `FIRESTORE ${fullPath} (${ops})`,
              severity: 'MEDIUM',
              status: 'NEEDS_REVIEW',
              checks: { auth: 'custom' },
              reason: `Custom condition "${expr.slice(0, 80)}" — verify access boundary`,
            });
          }
        }
      }

      walkMatchBlocks(openIdx + 1, closeIdx, fullPath);
      matchRe.lastIndex = closeIdx + 1;
    }
  }

  walkMatchBlocks(0, clean.length, '');
  return findings;
}

function loadAllowlist(rootDir, allowlistPath) {
  const candidates = allowlistPath
    ? [path.resolve(rootDir, allowlistPath)]
    : [path.join(rootDir, '.guard-and-prove-allowlist.json')];
  for (const cand of candidates) {
    if (!fs.existsSync(cand)) continue;
    try {
      return JSON.parse(fs.readFileSync(cand, 'utf8'));
    } catch (err) {
      throw new Error(`Invalid allowlist JSON at ${cand}: ${err.message}`);
    }
  }
  return { entries: [] };
}

export function scanRepository(rootDir, options = {}) {
  const absRoot = path.resolve(rootDir);
  if (!fs.existsSync(absRoot) || !fs.statSync(absRoot).isDirectory()) {
    throw new Error(`Directory not found: ${absRoot}`);
  }

  const allowlist = options.allowlist || loadAllowlist(absRoot, options.allowlistPath);
  const deps = readPackageDeps(absRoot);
  const stacks = new Set();
  const middleware = [];
  const findings = [];

  const allFiles = walkRepo(absRoot, {
    extensions: new Set([...CODE_EXTENSIONS, ...SQL_EXTENSIONS]),
    exactNames: new Set(['firestore.rules']),
  });

  const codeFiles = [];
  const sqlFiles = [];
  const firestoreFiles = [];
  const fileSources = new Map();

  for (const rel of allFiles) {
    if (rel.toLowerCase().endsWith('firestore.rules')) {
      firestoreFiles.push(rel);
    } else if (SQL_EXTENSIONS.has(path.extname(rel).toLowerCase())) {
      sqlFiles.push(rel);
    } else if (CODE_EXTENSIONS.has(path.extname(rel).toLowerCase()) && !isCodeTestPath(rel)) {
      codeFiles.push(rel);
    } else {
      continue;
    }
    try {
      fileSources.set(rel, readRepoFile(absRoot, rel));
    } catch {
    }
  }

  for (const rel of codeFiles) {
    if (/^(?:src\/)?middleware\.[cm]?[jt]s$/.test(rel)) {
      middleware.push(rel);
    }
  }
  const hasGlobalMiddleware = middleware.length > 0;

  for (const rel of codeFiles) {
    const src = fileSources.get(rel);
    if (!src) continue;

    if (/^(?:src\/)?app\/.*\/route\.[cm]?[jt]sx?$/.test(rel) || /^(?:src\/)?app\/route\.[cm]?[jt]sx?$/.test(rel)) {
      stacks.add('nextjs-app-router');
      findings.push(...scanNextAppRoute(rel, src, hasGlobalMiddleware));
      continue;
    }

    if (/^(?:src\/)?pages\/api\/.*\.[cm]?[jt]sx?$/.test(rel)) {
      stacks.add('nextjs-pages-router');
      findings.push(...scanNextPagesApi(rel, src));
      continue;
    }

    if (/['"]use server['"]/.test(src)) {
      const actionFindings = scanNextServerActions(rel, src);
      if (actionFindings.length > 0) {
        stacks.add('nextjs-server-actions');
        findings.push(...actionFindings);
      }
    }
  }

  const httpResult = scanHttpFrameworkFiles(codeFiles, fileSources, absRoot);
  for (const s of httpResult.stacks) stacks.add(s);
  findings.push(...httpResult.findings);

  if (sqlFiles.length > 0) {
    const sqlResult = scanSqlFiles(sqlFiles, fileSources);
    if (sqlResult.detected) stacks.add('supabase-sql');
    findings.push(...sqlResult.findings);
  }

  for (const rel of firestoreFiles) {
    const src = fileSources.get(rel);
    if (!src) continue;
    stacks.add('firestore-rules');
    findings.push(...scanFirestoreRules(rel, src));
  }

  if (stacks.size === 0 && deps.has('next')) stacks.add('next');

  const annotatedFindings = findings.map((f) => {
    const match = findAllowlistMatch(f, allowlist);
    if (!match) return f;
    return {
      ...f,
      status: 'PUBLIC_ALLOWLIST',
      severity: 'INFO',
      reason: `Allowlisted: ${match.reason}`,
    };
  });

  const summary = summarizeFindings(annotatedFindings);
  return {
    root: absRoot,
    stacks: Array.from(stacks).sort(),
    middleware,
    summary,
    findings: annotatedFindings,
  };
}

function parseCliArgs(argv) {
  const opts = {
    dir: '.',
    json: false,
    allowlistPath: null,
    failOn: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--dir' && argv[i + 1]) opts.dir = argv[++i];
    else if (arg === '--allowlist' && argv[i + 1]) opts.allowlistPath = argv[++i];
    else if (arg === '--fail-on' && argv[i + 1]) opts.failOn = argv[++i].toUpperCase();
    else if (arg === '--json') opts.json = true;
    else if (arg === '--help' || arg === '-h') opts.help = true;
  }
  return opts;
}

function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.help) {
    console.log(
      'Usage: node scripts/scan-surface.mjs [--dir <path>] [--allowlist <file>] [--fail-on confirmed|high|critical] [--json]'
    );
    process.exit(0);
  }

  const result = scanRepository(opts.dir, { allowlistPath: opts.allowlistPath });
  if (opts.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(formatScanMarkdown(result));
  }

  if (opts.failOn === 'CRITICAL' && result.summary.bySeverity.CRITICAL > 0) process.exit(1);
  if (
    opts.failOn === 'HIGH' &&
    (result.summary.bySeverity.CRITICAL > 0 || result.summary.bySeverity.HIGH > 0)
  ) {
    process.exit(1);
  }
  if (opts.failOn === 'CONFIRMED' && result.summary.confirmedRisk > 0) process.exit(1);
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
