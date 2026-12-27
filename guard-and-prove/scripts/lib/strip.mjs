const REGEX_PREV_KEYWORDS = new Set([
  'return',
  'throw',
  'case',
  'delete',
  'void',
  'typeof',
  'yield',
  'await',
  'in',
  'of',
  'instanceof',
  'new',
  'do',
  'else',
]);

const REGEX_PREV_CHARS = new Set([
  '(', '[', '{', ',', ';', ':', '=', '!', '&', '|', '?',
  '+', '-', '*', '%', '~', '^', '<', '>', '\n',
]);

function isIdentChar(ch) {
  return ch !== undefined && /[A-Za-z0-9_$]/.test(ch);
}

function canStartRegex(prevChar, prevWord) {
  if (!prevChar) return true;
  if (REGEX_PREV_CHARS.has(prevChar)) return true;
  if (prevWord && REGEX_PREV_KEYWORDS.has(prevWord)) return true;
  return false;
}

export function stripJs(source, options = {}) {
  const { keepStrings = false } = options;
  const len = source.length;
  const out = new Array(len);

  let i = 0;
  let prevChar = '';
  let prevWord = '';
  let currentWord = '';
  const templateBraceStack = [];

  const flushWord = () => {
    if (currentWord) {
      prevWord = currentWord;
      currentWord = '';
    }
  };

  while (i < len) {
    const ch = source[i];
    const next = source[i + 1];

    const consumeTemplateBody = () => {
      while (i < len) {
        const tc = source[i];
        const tn = source[i + 1];
        if (tc === '\\' && i + 1 < len) {
          out[i] = keepStrings ? tc : ' ';
          out[i + 1] = tn === '\n' ? '\n' : (keepStrings ? tn : ' ');
          i += 2;
          continue;
        }
        if (tc === '`') {
          out[i] = '`';
          i += 1;
          prevChar = '`';
          prevWord = '';
          return;
        }
        if (tc === '$' && tn === '{') {
          out[i] = '$';
          out[i + 1] = '{';
          i += 2;
          templateBraceStack.push(1);
          prevChar = '{';
          prevWord = '';
          return;
        }
        out[i] = tc === '\n' ? '\n' : (keepStrings ? tc : ' ');
        i += 1;
      }
    };

    if (ch === '/' && next === '/') {
      flushWord();
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      while (i < len && source[i] !== '\n') {
        out[i] = ' ';
        i += 1;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      flushWord();
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      while (i < len) {
        if (source[i] === '*' && source[i + 1] === '/') {
          out[i] = ' ';
          out[i + 1] = ' ';
          i += 2;
          break;
        }
        out[i] = source[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }

    if (ch === '\'' || ch === '"') {
      flushWord();
      const quote = ch;
      out[i] = quote;
      i += 1;
      while (i < len) {
        const sc = source[i];
        if (sc === '\\' && i + 1 < len) {
          out[i] = keepStrings ? sc : ' ';
          out[i + 1] = source[i + 1] === '\n' ? '\n' : (keepStrings ? source[i + 1] : ' ');
          i += 2;
          continue;
        }
        if (sc === quote) {
          out[i] = quote;
          i += 1;
          break;
        }
        out[i] = sc === '\n' ? '\n' : (keepStrings ? sc : ' ');
        i += 1;
      }
      prevChar = quote;
      prevWord = '';
      continue;
    }

    if (ch === '`') {
      flushWord();
      out[i] = '`';
      i += 1;
      consumeTemplateBody();
      continue;
    }

    if (templateBraceStack.length > 0) {
      if (ch === '{') {
        templateBraceStack[templateBraceStack.length - 1] += 1;
      } else if (ch === '}') {
        templateBraceStack[templateBraceStack.length - 1] -= 1;
        if (templateBraceStack[templateBraceStack.length - 1] === 0) {
          templateBraceStack.pop();
          flushWord();
          out[i] = '}';
          i += 1;
          consumeTemplateBody();
          continue;
        }
      }
    }

    if (ch === '/' && next !== '/' && next !== '*') {
      flushWord();
      if (canStartRegex(prevChar, prevWord)) {
        out[i] = '/';
        i += 1;
        let inCharClass = false;
        while (i < len) {
          const rc = source[i];
          if (rc === '\\' && i + 1 < len) {
            out[i] = keepStrings ? rc : ' ';
            out[i + 1] = source[i + 1] === '\n' ? '\n' : (keepStrings ? source[i + 1] : ' ');
            i += 2;
            continue;
          }
          if (rc === '[') {
            inCharClass = true;
            out[i] = keepStrings ? rc : ' ';
            i += 1;
            continue;
          }
          if (rc === ']') {
            inCharClass = false;
            out[i] = keepStrings ? rc : ' ';
            i += 1;
            continue;
          }
          if (rc === '/' && !inCharClass) {
            out[i] = '/';
            i += 1;
            while (i < len && /[a-z]/i.test(source[i])) {
              out[i] = source[i];
              i += 1;
            }
            break;
          }
          if (rc === '\n') {
            out[i] = '\n';
            i += 1;
            break;
          }
          out[i] = keepStrings ? rc : ' ';
          i += 1;
        }
        prevChar = '/';
        prevWord = '';
        continue;
      }
    }

    out[i] = ch;
    if (isIdentChar(ch)) {
      currentWord += ch;
      prevChar = ch;
    } else {
      flushWord();
      if (!/\s/.test(ch)) {
        prevChar = ch;
        prevWord = '';
      }
    }
    i += 1;
  }

  return out.join('');
}

export function stripSql(source) {
  const len = source.length;
  const out = new Array(len);
  let i = 0;

  while (i < len) {
    const ch = source[i];
    const next = source[i + 1];

    if (ch === '-' && next === '-') {
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      while (i < len && source[i] !== '\n') {
        out[i] = ' ';
        i += 1;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      let depth = 1;
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      while (i < len && depth > 0) {
        if (source[i] === '/' && source[i + 1] === '*') {
          depth += 1;
          out[i] = ' ';
          out[i + 1] = ' ';
          i += 2;
          continue;
        }
        if (source[i] === '*' && source[i + 1] === '/') {
          depth -= 1;
          out[i] = ' ';
          out[i + 1] = ' ';
          i += 2;
          continue;
        }
        out[i] = source[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }

    if (ch === '\'') {
      out[i] = '\'';
      i += 1;
      while (i < len) {
        if (source[i] === '\'' && source[i + 1] === '\'') {
          out[i] = ' ';
          out[i + 1] = ' ';
          i += 2;
          continue;
        }
        if (source[i] === '\'') {
          out[i] = '\'';
          i += 1;
          break;
        }
        out[i] = source[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }

    if (ch === '$') {
      const tagMatch = source.slice(i).match(/^\$[A-Za-z_0-9]*\$/);
      if (tagMatch) {
        const tag = tagMatch[0];
        for (let k = 0; k < tag.length; k += 1) out[i + k] = tag[k];
        i += tag.length;
        const endIdx = source.indexOf(tag, i);
        const stop = endIdx === -1 ? len : endIdx;
        while (i < stop) {
          out[i] = source[i] === '\n' ? '\n' : ' ';
          i += 1;
        }
        if (endIdx !== -1) {
          for (let k = 0; k < tag.length; k += 1) out[i + k] = tag[k];
          i += tag.length;
        }
        continue;
      }
    }

    out[i] = ch;
    i += 1;
  }

  return out.join('');
}

export function stripCommentsOnly(source) {
  const len = source.length;
  const out = new Array(len);
  let i = 0;

  while (i < len) {
    const ch = source[i];
    const next = source[i + 1];

    if (ch === '/' && next === '/') {
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      while (i < len && source[i] !== '\n') {
        out[i] = ' ';
        i += 1;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      while (i < len) {
        if (source[i] === '*' && source[i + 1] === '/') {
          out[i] = ' ';
          out[i + 1] = ' ';
          i += 2;
          break;
        }
        out[i] = source[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }

    if (ch === '\'' || ch === '"') {
      const quote = ch;
      out[i] = quote;
      i += 1;
      while (i < len) {
        if (source[i] === '\\' && i + 1 < len) {
          out[i] = source[i];
          out[i + 1] = source[i + 1];
          i += 2;
          continue;
        }
        out[i] = source[i];
        if (source[i] === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }

    out[i] = ch;
    i += 1;
  }

  return out.join('');
}

export function findMatchingBrace(code, openIndex) {
  if (openIndex < 0 || code[openIndex] !== '{') return -1;
  let depth = 0;
  for (let i = openIndex; i < code.length; i += 1) {
    if (code[i] === '{') depth += 1;
    else if (code[i] === '}') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

export function findMatchingParen(code, openIndex) {
  if (openIndex < 0 || code[openIndex] !== '(') return -1;
  let depth = 0;
  for (let i = openIndex; i < code.length; i += 1) {
    if (code[i] === '(') depth += 1;
    else if (code[i] === ')') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

export function lineNumberAt(text, offset) {
  let line = 1;
  const limit = Math.min(Math.max(0, offset), text.length);
  for (let i = 0; i < limit; i += 1) {
    if (text[i] === '\n') line += 1;
  }
  return line;
}
