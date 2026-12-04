// Lantern — Gno realm safety scanner (rule engine).
//
// Pure ES module, zero dependencies: runs in Node 24 and in the browser.
//
// The rules are CONSERVATIVE HEURISTICS over Gno source text, not a proof of
// safety or of a vulnerability. They target the interrealm traps documented
// in Gno's effective-gno / AI contract review guidance:
//   payable functions must pair OriginSend with IsUserCall, IsUser() alone
//   is not authorization, bankers/realms are ephemeral and must not be
//   stored, GetCoins must not take a caller-supplied address, Render output
//   must sanitize user/state strings, iteration in Render/crossing
//   functions must be bounded, authorization must come from
//   cur.Previous().Address() (never an address parameter or OriginCaller),
//   and math/rand must not decide value, winners, or draws.
//
// Parsing approach: comments and string/rune literals are masked out
// (replaced by spaces, preserving offsets and newlines) before any rule
// runs, so trigger words inside comments or strings never produce findings
// and brace matching for function extraction stays accurate. Line numbers
// always refer to the original source.
//
// Scoring (transparent, deterministic):
//   score = max(0, 100 - sum of severity weights over all findings)
//   weights: critical 25, high 15, medium 8, low 3, info 1
//   grade:   A >= 90, B >= 75, C >= 60, D >= 40, otherwise F
// To avoid inflating the penalty for one root cause, each rule emits at
// most one finding per function (rule banker-stored-in-state: one per
// declaration/assignment site), and is-user-only-auth is suppressed when
// origin-send-without-user-call already fired for the same function,
// because both are fixed by adding the same IsUserCall check.

/** Severity weights subtracted from 100 per finding. */
export const SEVERITY_WEIGHTS = Object.freeze({
  critical: 25,
  high: 15,
  medium: 8,
  low: 3,
  info: 1,
});

const SEVERITIES = Object.keys(SEVERITY_WEIGHTS);

/**
 * Rule metadata. `fix` is the default remediation shown on every finding
 * of that rule.
 */
export const RULES = Object.freeze([
  {
    id: 'origin-send-without-user-call',
    title: 'OriginSend read without IsUserCall check',
    severity: 'critical',
    description:
      'A crossing/public function reads incoming coins via OriginSend but never checks IsUserCall. ' +
      'Without that pairing, coins credited through an interrealm call or `maketx run` can be ' +
      'mistaken for a direct user payment, so payment accounting can be spoofed.',
    fix: 'Guard the function with cur.Previous().IsUserCall() (panic if false) before trusting unsafe.OriginSend().',
  },
  {
    id: 'is-user-only-auth',
    title: 'Sensitive function authorized with IsUser() only',
    severity: 'high',
    description:
      'A sensitive or payable function authorizes the caller with IsUser() but not IsUserCall. ' +
      'IsUser() also passes for calls routed through `maketx run` or another realm, so it does ' +
      'not prove the user directly invoked this function.',
    fix: 'Require cur.Previous().IsUserCall() for sensitive/payable entry points; keep IsUser() only as an additional check.',
  },
  {
    id: 'banker-stored-in-state',
    title: 'Banker stored in global variable or struct field',
    severity: 'high',
    description:
      'A banker value is stored in realm state (global variable or struct field). Bankers are ' +
      'ephemeral, per-call capabilities; persisting one can retain send authority beyond the ' +
      'call it was created for and breaks the interrealm safety model.',
    fix: 'Create the banker locally inside each crossing function (e.g. banker.NewReadonlyBanker()) and never store it in state.',
  },
  {
    id: 'get-coins-caller-address',
    title: 'GetCoins called with caller/parameter address',
    severity: 'medium',
    description:
      'GetCoins is called with an address that comes from a function parameter or the caller. ' +
      'Balance checks must not trust a caller-supplied address; this pattern can be used to ' +
      'probe or confuse coin accounting for arbitrary accounts.',
    fix: 'Read the realm balance with banker.NewReadonlyBanker().GetCoin(addr, denom) using the realm\'s own address, not a caller-supplied one.',
  },
  {
    id: 'render-unsanitized-input',
    title: 'Render embeds user/state string without sanitization',
    severity: 'medium',
    description:
      'Render builds its Markdown output from a user-supplied parameter or a state string ' +
      'without passing it through a sanitize/Escape function. Unescaped Markdown/HTML from ' +
      'stored or reflected input can inject links, images, or formatting into gnoweb.',
    fix: 'Escape every user/state string before embedding it in Render output (e.g. the markdown sanitize package), or render only static text and numbers.',
  },
  {
    id: 'unbounded-iteration',
    title: 'Unbounded iteration over global collection in Render/crossing function',
    severity: 'medium',
    description:
      'Render or a crossing function iterates over a global AVL/map/slice with no visible ' +
      'limit, page size, or break guard. As state grows, the call eventually exceeds gas and ' +
      'the realm becomes unusable (denial of service by growth).',
    fix: 'Bound the loop: accept a limit/offset (pagination), iterate a sliced window, or break after a fixed maximum number of entries.',
  },
  {
    id: 'auth-by-address-parameter',
    title: 'Authorization compares a spoofable address parameter',
    severity: 'critical',
    description:
      'Authorization compares an address passed as a function parameter against the stored ' +
      'owner/admin. Anyone can pass the owner\'s address as an argument, so this check ' +
      'authenticates nobody.',
    fix: 'Compare cur.Previous().Address() against the stored owner/admin instead of trusting an address parameter.',
  },
  {
    id: 'origin-caller-auth',
    title: 'OriginCaller used for authorization',
    severity: 'high',
    description:
      'OriginCaller (the tx.origin equivalent) is used in an authorization comparison. It ' +
      'identifies the transaction originator, not the immediate caller, so intermediary realms ' +
      'can confuse who is actually being authorized.',
    fix: 'Authorize with cur.Previous().Address() (the immediate caller), and reserve OriginCaller for display/logging only.',
  },
  {
    id: 'math-rand-for-value',
    title: 'math/rand decides value, winner, or draw',
    severity: 'medium',
    description:
      'math/rand is used in a function that decides value, a winner, or a draw. There is no ' +
      'cryptographic randomness on-chain and math/rand output is predictable/reproducible, so ' +
      'outcomes can be anticipated or gamed.',
    fix: 'Do not use math/rand for value-bearing outcomes; use a commit-reveal scheme or another verifiable, unpredictable process.',
  },
]);

const RULE_BY_ID = new Map(RULES.map((rule) => [rule.id, rule]));

// ---------------------------------------------------------------------------
// Source masking: blank comments and string/rune literal contents while
// preserving length, offsets, and newlines.
// ---------------------------------------------------------------------------

function maskSource(content) {
  const masked = content.split('');
  const noComments = content.split('');
  const blank = (arr, i) => {
    if (arr[i] !== '\n' && arr[i] !== '\r') arr[i] = ' ';
  };
  let i = 0;
  const n = content.length;
  while (i < n) {
    const c = content[i];
    const next = i + 1 < n ? content[i + 1] : '';
    if (c === '/' && next === '/') {
      while (i < n && content[i] !== '\n') {
        blank(masked, i);
        blank(noComments, i);
        i++;
      }
    } else if (c === '/' && next === '*') {
      blank(masked, i);
      blank(noComments, i);
      blank(masked, i + 1);
      blank(noComments, i + 1);
      i += 2;
      while (i < n && !(content[i] === '*' && content[i + 1] === '/')) {
        blank(masked, i);
        blank(noComments, i);
        i++;
      }
      if (i < n) {
        blank(masked, i);
        blank(noComments, i);
        blank(masked, i + 1);
        blank(noComments, i + 1);
        i += 2;
      }
    } else if (c === '"' || c === "'") {
      // Quoted string or rune literal: keep delimiters in `masked`, blank
      // the interior so trigger words inside never match a rule.
      const quote = c;
      i++;
      while (i < n && content[i] !== quote && content[i] !== '\n') {
        if (content[i] === '\\') {
          blank(masked, i);
          i++;
          if (i < n && content[i] !== '\n') {
            blank(masked, i);
            i++;
          }
        } else {
          blank(masked, i);
          i++;
        }
      }
      if (i < n && content[i] === quote) i++;
    } else if (c === '`') {
      i++;
      while (i < n && content[i] !== '`') {
        blank(masked, i);
        i++;
      }
      if (i < n) i++;
    } else {
      i++;
    }
  }
  return { masked: masked.join(''), noComments: noComments.join('') };
}

function lineStartsOf(content) {
  const starts = [0];
  for (let i = 0; i < content.length; i++) {
    if (content[i] === '\n') starts.push(i + 1);
  }
  return starts;
}

function lineOfOffset(lineStarts, offset) {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (lineStarts[mid] <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo + 1; // 1-based
}

function countLines(content) {
  if (content === '') return 0;
  let lines = 0;
  for (let i = 0; i < content.length; i++) if (content[i] === '\n') lines++;
  return content.endsWith('\n') ? lines : lines + 1;
}

/** Index of the closing delimiter matching the opener at `openIdx`, or -1. */
function matchPair(text, openIdx, open, close) {
  let depth = 0;
  for (let i = openIdx; i < text.length; i++) {
    if (text[i] === open) depth++;
    else if (text[i] === close) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function splitTopLevel(text) {
  const parts = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (c === ',' && depth === 0) {
      parts.push(text.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(text.slice(start));
  return parts;
}

const IDENT_RE = /[A-Za-z_]\w*/g;
function identifiersIn(text) {
  return new Set(text.match(IDENT_RE) || []);
}
function containsAnyIdentifier(text, names) {
  if (names.size === 0) return false;
  for (const id of identifiersIn(text)) if (names.has(id)) return true;
  return false;
}

// ---------------------------------------------------------------------------
// Parsing: parameters, functions, globals, struct fields, imports.
// ---------------------------------------------------------------------------

const TYPE_KEYWORDS = new Set(['map', 'chan', 'func', 'struct', 'interface', 'select']);

function parseParams(paramsRaw) {
  const parts = splitTopLevel(paramsRaw)
    .map((p) => p.trim())
    .filter((p) => p !== '');
  const params = [];
  let pendingNames = [];
  for (let idx = 0; idx < parts.length; idx++) {
    const part = parts[idx];
    const named = part.match(/^([A-Za-z_]\w*)\s+(.+)$/s);
    if (named && !TYPE_KEYWORDS.has(named[1])) {
      const type = named[2].trim();
      for (const name of pendingNames) params.push({ name, type });
      pendingNames = [];
      params.push({ name: named[1], type });
    } else if (/^[A-Za-z_]\w*$/.test(part)) {
      // Either a grouped name (`a, b address`) or an unnamed typed param.
      const nextPart = parts[idx + 1] || '';
      const nextNamed = nextPart.match(/^([A-Za-z_]\w*)\s+(.+)$/s);
      if (nextNamed && !TYPE_KEYWORDS.has(nextNamed[1])) {
        pendingNames.push(part);
      } else {
        params.push({ name: null, type: part });
      }
    } else {
      params.push({ name: null, type: part });
    }
  }
  for (const name of pendingNames) params.push({ name, type: '' });
  return params.filter((p) => p.name !== '_');
}

function extractFunctions(file) {
  const { masked } = file;
  const functions = [];
  const re = /\bfunc\s+(?:\(\s*([A-Za-z_]\w*)\s+([^)]*?)\)\s*)?([A-Za-z_]\w*)\s*\(/g;
  let m;
  while ((m = re.exec(masked)) !== null) {
    const name = m[3];
    const openParen = m.index + m[0].length - 1;
    const closeParen = matchPair(masked, openParen, '(', ')');
    if (closeParen === -1) continue;
    // Find the body brace, skipping struct/interface return types and
    // bailing out on body-less declarations.
    let pos = closeParen + 1;
    let bodyStart = -1;
    for (;;) {
      const brace = masked.indexOf('{', pos);
      if (brace === -1) break;
      const segment = masked.slice(closeParen + 1, brace);
      if (/\bfunc\b/.test(segment) || segment.includes(';')) break;
      if (/\b(struct|interface)\s*$/.test(segment.trimEnd())) {
        const closeBrace = matchPair(masked, brace, '{', '}');
        if (closeBrace === -1) break;
        pos = closeBrace + 1;
        continue;
      }
      bodyStart = brace;
      break;
    }
    if (bodyStart === -1) continue;
    const bodyEnd = matchPair(masked, bodyStart, '{', '}');
    const end = bodyEnd === -1 ? masked.length : bodyEnd;
    const params = parseParams(masked.slice(openParen + 1, closeParen));
    functions.push({
      name,
      receiver: m[1] ? { name: m[1], type: (m[2] || '').trim() } : null,
      params,
      file,
      startOffset: m.index,
      bodyStart,
      bodyEnd: end,
      bodyText: masked.slice(bodyStart, end + 1),
      isExported: /^[A-Z]/.test(name),
      isCrossing: params.length > 0 && params[0].type === 'realm',
      isRender: name === 'Render',
    });
  }
  return functions;
}

function braceDepths(masked) {
  const depth = new Int32Array(masked.length + 1);
  let d = 0;
  for (let i = 0; i < masked.length; i++) {
    depth[i] = d;
    if (masked[i] === '{') d++;
    else if (masked[i] === '}') d = Math.max(0, d - 1);
  }
  depth[masked.length] = d;
  return depth;
}

function parseDeclRest(rest) {
  // rest is everything after the name list: `[type] [= initializer]`.
  // Find a bare `=` (not part of ==, <=, >=, !=) without lookbehind,
  // which older Safari versions cannot parse.
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] !== '=') continue;
    const prev = i > 0 ? rest[i - 1] : '';
    const next = i + 1 < rest.length ? rest[i + 1] : '';
    if (prev === '=' || prev === '!' || prev === '<' || prev === '>' || next === '=') continue;
    return { type: rest.slice(0, i).trim(), init: rest.slice(i + 1).trim() };
  }
  return { type: rest.trim(), init: '' };
}

function extractGlobals(file) {
  const { masked } = file;
  const depth = braceDepths(masked);
  const globals = [];
  const addDecl = (kind, namesRaw, rest, offset) => {
    const { type, init } = parseDeclRest(rest);
    for (const name of namesRaw.split(',').map((s) => s.trim())) {
      if (!/^[A-Za-z_]\w*$/.test(name) || name === '_') continue;
      globals.push({
        name,
        kind,
        type,
        init,
        file,
        offset,
        line: lineOfOffset(file.lineStarts, offset),
      });
    }
  };

  // var ( ... ) / const ( ... ) blocks at top level.
  const blockRe = /\b(var|const)\s*\(/g;
  let m;
  const blockSpans = [];
  while ((m = blockRe.exec(masked)) !== null) {
    if (depth[m.index] !== 0) continue;
    const openParen = m.index + m[0].length - 1;
    const closeParen = matchPair(masked, openParen, '(', ')');
    if (closeParen === -1) continue;
    blockSpans.push([m.index, closeParen]);
    const inner = masked.slice(openParen + 1, closeParen);
    let offset = openParen + 1;
    for (const line of inner.split('\n')) {
      const decl = line.match(/^\s*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*(.*)$/);
      if (decl && decl[2] !== undefined) {
        addDecl(m[1], decl[1], decl[2], offset + (line.length - line.trimStart().length));
      }
      offset += line.length + 1;
    }
  }

  // Single-line var/const declarations at top level.
  let offset = 0;
  for (const line of masked.split('\n')) {
    const lineOffset = offset;
    offset += line.length + 1;
    if (depth[lineOffset] !== 0) continue;
    if (blockSpans.some(([a, b]) => lineOffset >= a && lineOffset <= b)) continue;
    const decl = line.match(/^\s*(var|const)\s+([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*(.*)$/);
    if (!decl) continue;
    if (decl[3].trimStart().startsWith('(')) continue;
    addDecl(decl[1], decl[2], decl[3], lineOffset + (line.length - line.trimStart().length));
  }
  return globals;
}

function extractStructFields(file) {
  const { masked } = file;
  const fields = [];
  const re = /\btype\s+([A-Za-z_]\w*)\s+struct\s*\{/g;
  let m;
  while ((m = re.exec(masked)) !== null) {
    const openBrace = m.index + m[0].length - 1;
    const closeBrace = matchPair(masked, openBrace, '{', '}');
    if (closeBrace === -1) continue;
    const inner = masked.slice(openBrace + 1, closeBrace);
    let offset = openBrace + 1;
    for (const line of inner.split('\n')) {
      const lineOffset = offset;
      offset += line.length + 1;
      const trimmed = line.trim();
      if (trimmed === '' || trimmed === '}' || trimmed === '{') continue;
      const named = trimmed.match(/^([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s+(.+)$/);
      if (named) {
        fields.push({
          structName: m[1],
          name: named[1],
          type: named[2].trim(),
          file,
          offset: lineOffset + (line.length - line.trimStart().length),
          line: lineOfOffset(file.lineStarts, lineOffset),
        });
      } else if (/^[A-Za-z_][\w.]*$/.test(trimmed)) {
        // Embedded field, e.g. `banker.Banker`.
        fields.push({
          structName: m[1],
          name: trimmed,
          type: trimmed,
          file,
          offset: lineOffset + (line.length - line.trimStart().length),
          line: lineOfOffset(file.lineStarts, lineOffset),
        });
      }
    }
  }
  return fields;
}

function extractRandAliases(file) {
  const aliases = new Set();
  const consider = (alias, path) => {
    if (path !== 'math/rand' && path !== 'math/rand/v2') return;
    if (alias === '_' || alias === '.') return;
    aliases.add(alias || 'rand');
  };
  // Import blocks: locate in masked source (so strings cannot fake one),
  // read the paths from the comment-free source at the same offsets.
  const blockRe = /\bimport\s*\(/g;
  let m;
  while ((m = blockRe.exec(file.masked)) !== null) {
    const openParen = m.index + m[0].length - 1;
    const closeParen = matchPair(file.masked, openParen, '(', ')');
    if (closeParen === -1) continue;
    const inner = file.noComments.slice(openParen + 1, closeParen);
    const lineRe = /(?:([A-Za-z_]\w*|_|\.)\s+)?"([^"]+)"/g;
    let lm;
    while ((lm = lineRe.exec(inner)) !== null) consider(lm[1], lm[2]);
  }
  const singleRe = /\bimport\s+(?:([A-Za-z_]\w*|_|\.)\s+)?"([^"]+)"/g;
  while ((m = singleRe.exec(file.noComments)) !== null) {
    if (file.masked.slice(m.index, m.index + 6) !== 'import') continue;
    consider(m[1], m[2]);
  }
  return aliases;
}

function parseFile(name, content) {
  const { masked, noComments } = maskSource(content);
  const file = {
    name,
    content,
    masked,
    noComments,
    lineStarts: lineStartsOf(content),
    lines: content.split('\n'),
  };
  file.functions = extractFunctions(file);
  file.globals = extractGlobals(file);
  file.structFields = extractStructFields(file);
  file.randAliases = extractRandAliases(file);
  return file;
}

// ---------------------------------------------------------------------------
// Shared helpers for rule checks.
// ---------------------------------------------------------------------------

function evidenceAt(file, offset) {
  const line = lineOfOffset(file.lineStarts, offset);
  const text = (file.lines[line - 1] || '').trim();
  return text.length > 160 ? text.slice(0, 157) + '...' : text;
}

function makeFinding(ruleId, file, offset, detail) {
  const rule = RULE_BY_ID.get(ruleId);
  return {
    ruleId,
    severity: rule.severity,
    file: file.name,
    line: lineOfOffset(file.lineStarts, offset),
    title: rule.title,
    detail,
    fix: rule.fix,
    evidence: evidenceAt(file, offset),
  };
}

/** Body lines of a function with absolute offsets, in source order. */
function bodyLines(fn) {
  const lines = [];
  let offset = fn.bodyStart;
  for (const text of fn.bodyText.split('\n')) {
    lines.push({ text, offset });
    offset += text.length + 1;
  }
  return lines;
}

const ASSIGN_RE = /^\s*([A-Za-z_][\w\s,]*?)\s*(:=|\+=|=)\s*(.+)$/;
const RANGE_RE = /^\s*for\s+([A-Za-z_][\w\s,]*?)\s*:?=\s*range\s+(.+?)\s*\{?\s*$/;
const CONTROL_KEYWORDS = new Set(['if', 'for', 'switch', 'return', 'else', 'case']);

/**
 * Parse a simple assignment line. Returns {names, op, rhs} or null.
 * Comparisons (==, <=, ...) and control lines are rejected.
 */
function parseAssignment(line) {
  const m = line.match(ASSIGN_RE);
  if (!m) return null;
  if (m[2] === '=' && m[3].startsWith('=')) return null; // == comparison
  const names = m[1].split(',').map((s) => s.trim());
  if (names.some((n) => !/^[A-Za-z_]\w*$/.test(n))) return null;
  if (CONTROL_KEYWORDS.has(names[0])) return null;
  return { names: names.filter((n) => n !== '_'), op: m[2], rhs: m[3] };
}

/**
 * Function body plus bodies of local helper functions it calls
 * (transitively). Lets a guard helper such as assertUserCall(cur) satisfy
 * the IsUserCall pairing instead of producing a false positive.
 */
function effectiveBody(fn, ctx) {
  if (ctx.effectiveBodyCache.has(fn)) return ctx.effectiveBodyCache.get(fn);
  const visited = new Set([fn]);
  const parts = [fn.bodyText];
  const queue = [fn];
  while (queue.length > 0) {
    const current = queue.shift();
    const callRe = /\b([A-Za-z_]\w*)\s*\(/g;
    let m;
    while ((m = callRe.exec(current.bodyText)) !== null) {
      const callee = ctx.functionsByName.get(m[1]);
      if (callee && !visited.has(callee)) {
        visited.add(callee);
        parts.push(callee.bodyText);
        queue.push(callee);
      }
    }
  }
  const text = parts.join('\n');
  ctx.effectiveBodyCache.set(fn, text);
  return text;
}

// IsUserCall() or the equivalent runtime.AssertOriginCall() guard
// (the pattern wugnot uses) both prove a direct user call.
const IS_USER_CALL_RE = /\b(?:IsUserCall|AssertOriginCall)\s*\(/;
const ORIGIN_SEND_RE = /\bOriginSend\s*\(/;
const CALLER_ADDRESS_RE = /\bPrevious\s*\(\s*\)\s*\.\s*Address\s*\(|\bOriginCaller\s*\(/;

// ---------------------------------------------------------------------------
// Rule checks. Each returns an array of findings.
// ---------------------------------------------------------------------------

function checkOriginSendWithoutUserCall(ctx) {
  const findings = [];
  for (const fn of ctx.functions) {
    if (fn.isRender || !(fn.isExported || fn.isCrossing)) continue;
    const m = fn.bodyText.match(ORIGIN_SEND_RE);
    if (!m) continue;
    if (IS_USER_CALL_RE.test(effectiveBody(fn, ctx))) continue;
    findings.push(
      makeFinding(
        'origin-send-without-user-call',
        fn.file,
        fn.bodyStart + m.index,
        `Function ${fn.name} reads OriginSend (incoming coins) without any IsUserCall check, ` +
          'so a payment routed through another realm or `maketx run` can be mistaken for a direct user payment.',
      ),
    );
    ctx.originSendFlagged.add(fn);
  }
  return findings;
}

const SENSITIVE_NAME_RE =
  /^(Withdraw|Deposit|Mint|Burn|Transfer|Claim|Payout|Admin|Set|Update|Delete|Remove|Pause|Grant|Revoke|Pay|Buy|Sell|Swap|Stake|Unstake)/;
const BANKER_USE_RE = /\b(banker|Banker|SendCoins|NewBanker|NewReadonlyBanker)\b/;

function checkIsUserOnlyAuth(ctx) {
  const findings = [];
  for (const fn of ctx.functions) {
    if (fn.isRender || !(fn.isExported || fn.isCrossing)) continue;
    // Same root cause and same fix as origin-send-without-user-call:
    // do not double-count it.
    if (ctx.originSendFlagged.has(fn)) continue;
    const m = fn.bodyText.match(/\bIsUser\s*\(\s*\)/);
    if (!m) continue;
    if (IS_USER_CALL_RE.test(effectiveBody(fn, ctx))) continue;
    const writesGlobal = bodyLines(fn).some(({ text }) => {
      const assignment = parseAssignment(text);
      return assignment && assignment.names.some((n) => ctx.globalVars.has(n));
    });
    const sensitive =
      ORIGIN_SEND_RE.test(fn.bodyText) ||
      BANKER_USE_RE.test(fn.bodyText) ||
      SENSITIVE_NAME_RE.test(fn.name) ||
      fn.name.includes('Admin') ||
      writesGlobal;
    if (!sensitive) continue;
    findings.push(
      makeFinding(
        'is-user-only-auth',
        fn.file,
        fn.bodyStart + m.index,
        `Sensitive function ${fn.name} authorizes with IsUser() only and never checks IsUserCall, ` +
          'so calls routed through `maketx run` or another realm also pass.',
      ),
    );
  }
  return findings;
}

const BANKER_CTOR_RE = /\b(NewBanker|NewReadonlyBanker|NewRealmBanker)\s*\(/;
const BANKER_TYPE_RE = /\bBanker\b/;

function checkBankerStoredInState(ctx) {
  const findings = [];
  const seenDeclLines = new Set();
  for (const decl of ctx.allGlobals) {
    if (decl.kind !== 'var') continue;
    const stored =
      BANKER_TYPE_RE.test(decl.type) || BANKER_CTOR_RE.test(decl.init) || /\bbanker\s*\./.test(decl.init);
    if (!stored) continue;
    const key = `${decl.file.name}:${decl.line}`;
    if (seenDeclLines.has(key)) continue;
    seenDeclLines.add(key);
    findings.push(
      makeFinding(
        'banker-stored-in-state',
        decl.file,
        decl.offset,
        `Global variable ${decl.name} stores a banker in realm state; bankers are ephemeral per-call capabilities and must not be persisted.`,
      ),
    );
  }
  for (const field of ctx.allStructFields) {
    if (!BANKER_TYPE_RE.test(field.type)) continue;
    findings.push(
      makeFinding(
        'banker-stored-in-state',
        field.file,
        field.offset,
        `Struct ${field.structName} field ${field.name} stores a banker in state; bankers are ephemeral per-call capabilities and must not be persisted.`,
      ),
    );
  }
  // Assignment of a banker value into a global variable or struct field.
  for (const fn of ctx.functions) {
    const bankerLocals = new Set();
    for (const { text, offset } of bodyLines(fn)) {
      const fieldAssign = text.match(/^\s*([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)+)\s*=(?!=)\s*(.+)$/);
      const assignment = parseAssignment(text);
      const rhs = fieldAssign ? fieldAssign[2] : assignment ? assignment.rhs : null;
      if (rhs === null) continue;
      const rhsIsBanker = BANKER_CTOR_RE.test(rhs) || containsAnyIdentifier(rhs, bankerLocals);
      if (!rhsIsBanker) continue;
      if (fieldAssign) {
        findings.push(
          makeFinding(
            'banker-stored-in-state',
            fn.file,
            offset + (text.length - text.trimStart().length),
            `Function ${fn.name} assigns a banker into struct field ${fieldAssign[1].replace(/\s+/g, '')}, persisting an ephemeral capability in state.`,
          ),
        );
      } else if (assignment.names.some((n) => ctx.globalVars.has(n))) {
        findings.push(
          makeFinding(
            'banker-stored-in-state',
            fn.file,
            offset + (text.length - text.trimStart().length),
            `Function ${fn.name} assigns a banker into a global variable, persisting an ephemeral capability in state.`,
          ),
        );
      } else {
        for (const name of assignment.names) bankerLocals.add(name);
      }
    }
  }
  return findings;
}

function checkGetCoinsCallerAddress(ctx) {
  const findings = [];
  for (const fn of ctx.functions) {
    const tainted = new Set(
      fn.params.filter((p) => p.name && p.type !== 'realm').map((p) => p.name),
    );
    let reported = false;
    for (const { text, offset } of bodyLines(fn)) {
      if (!reported) {
        const callRe = /\bGetCoins\s*\(/g;
        let m;
        while ((m = callRe.exec(text)) !== null) {
          const openParen = m.index + m[0].length - 1;
          const closeParen = matchPair(text, openParen, '(', ')');
          const arg = closeParen === -1 ? text.slice(openParen + 1) : text.slice(openParen + 1, closeParen);
          if (CALLER_ADDRESS_RE.test(arg) || containsAnyIdentifier(arg, tainted)) {
            findings.push(
              makeFinding(
                'get-coins-caller-address',
                fn.file,
                offset + m.index,
                `Function ${fn.name} calls GetCoins with an address derived from a parameter or the caller instead of the realm's own address.`,
              ),
            );
            reported = true;
            break;
          }
        }
      }
      const assignment = parseAssignment(text);
      if (assignment && (CALLER_ADDRESS_RE.test(assignment.rhs) || containsAnyIdentifier(assignment.rhs, tainted))) {
        for (const name of assignment.names) tainted.add(name);
      }
    }
  }
  return findings;
}

const SANITIZER_RE = /sanitize|Escape/;
const STRING_COLLECTION_TYPE_RE = /\[\]string|map\[[^\]]+\]string|\bavl\.Tree\b/;

function checkRenderUnsanitizedInput(ctx) {
  const findings = [];
  for (const fn of ctx.functions) {
    if (!fn.isRender) continue;
    const tainted = new Set(ctx.globalStringVars);
    for (const param of fn.params) {
      if (param.name && param.type === 'string') tainted.add(param.name);
    }
    let reported = false;
    for (const { text, offset } of bodyLines(fn)) {
      // Sink check first (uses taint state before this line's assignment).
      // For control lines, only the part after `{` can build output.
      let segment = text;
      let segmentOffset = 0;
      if (/^\s*(if|for|switch|else)\b/.test(text)) {
        const brace = text.indexOf('{');
        segment = brace === -1 ? '' : text.slice(brace + 1);
        segmentOffset = brace === -1 ? text.length : brace + 1;
      }
      if (!reported && segment !== '' && !SANITIZER_RE.test(segment)) {
        const probe = segment.replace(/\b(?:len|cap)\s*\([^)]*\)/g, 'len()');
        const isSink =
          /^\s*return\b/.test(probe) ||
          /\bSprintf\s*\(/.test(probe) ||
          /\bWriteString\s*\(/.test(probe) ||
          probe.includes('+=') ||
          probe.includes('+');
        if (isSink && containsAnyIdentifier(probe, tainted)) {
          const trimmed = segment.length - segment.trimStart().length;
          findings.push(
            makeFinding(
              'render-unsanitized-input',
              fn.file,
              offset + segmentOffset + trimmed,
              'Render embeds a user-supplied or state string in its Markdown output without sanitize/Escape, allowing Markdown/HTML injection into gnoweb.',
            ),
          );
          reported = true;
        }
      }
      // Taint propagation (sequential, flow-insensitive beyond line order).
      const range = text.match(RANGE_RE);
      if (range) {
        const collection = range[2];
        const firstIdent = (collection.match(/[A-Za-z_]\w*/) || [])[0];
        if (
          containsAnyIdentifier(collection, tainted) ||
          (firstIdent && ctx.globalStringCollections.has(firstIdent))
        ) {
          for (const name of range[1].split(',').map((s) => s.trim())) {
            if (/^[A-Za-z_]\w*$/.test(name) && name !== '_') tainted.add(name);
          }
        }
        continue;
      }
      const assignment = parseAssignment(text);
      if (!assignment) continue;
      if (SANITIZER_RE.test(assignment.rhs)) {
        for (const name of assignment.names) tainted.delete(name);
        continue;
      }
      // Numeric results cannot inject Markdown: balances, amounts, sizes,
      // lengths and numeric conversions cleanse string taint
      // (e.g. balance := Token.BalanceOf(owner) in wugnot's Render).
      if (
        /\.(?:BalanceOf|AmountOf|Size|Len|Count|TotalSupply)\s*\(/.test(assignment.rhs) ||
        /^\s*(?:int|int8|int16|int32|int64|uint|uint8|uint16|uint32|uint64|float32|float64|len|cap)\s*\(/.test(assignment.rhs)
      ) {
        for (const name of assignment.names) tainted.delete(name);
        continue;
      }
      const rhsIds = identifiersIn(assignment.rhs);
      const fromStateCollection =
        [...rhsIds].some((id) => ctx.globalStringCollections.has(id)) &&
        (assignment.rhs.includes('[') || assignment.rhs.includes('.'));
      if (containsAnyIdentifier(assignment.rhs, tainted) || fromStateCollection) {
        for (const name of assignment.names) tainted.add(name);
      }
    }
  }
  return findings;
}

const LIMIT_HINT_RE = /\b(limit|maxItems|maxResults|pageSize|perPage|offset|cursor)\b/i;
const BREAK_GUARD_RE = /\bif\s+[^\n{]*(?:>=|>)\s*(?:\d+|[A-Za-z_]\w*)\s*\{[\s\S]{0,120}?\bbreak\b/;

function checkUnboundedIteration(ctx) {
  const findings = [];
  for (const fn of ctx.functions) {
    if (!fn.isRender && !fn.isCrossing) continue;
    const candidates = [];
    const rangeRe = /\bfor\s+(?:[A-Za-z_][\w\s,]*?\s*:?=\s*)?range\s+([^\s{]+)/g;
    let m;
    while ((m = rangeRe.exec(fn.bodyText)) !== null) {
      candidates.push({ offset: m.index, collection: m[1] });
    }
    const lenRe = /\bfor\s+[^\n{]*\blen\s*\(\s*([A-Za-z_]\w*)\s*\)[^\n{]*\{/g;
    while ((m = lenRe.exec(fn.bodyText)) !== null) {
      candidates.push({ offset: m.index, collection: m[1] });
    }
    const iterateRe = /\b([A-Za-z_]\w*)\s*\.\s*Iterate\s*\(/g;
    while ((m = iterateRe.exec(fn.bodyText)) !== null) {
      candidates.push({ offset: m.index, collection: m[1] });
    }
    candidates.sort((a, b) => a.offset - b.offset);
    const bounded =
      LIMIT_HINT_RE.test(fn.bodyText) ||
      fn.params.some((p) => p.name && LIMIT_HINT_RE.test(p.name)) ||
      BREAK_GUARD_RE.test(fn.bodyText);
    for (const candidate of candidates) {
      const firstIdent = (candidate.collection.match(/[A-Za-z_]\w*/) || [])[0];
      if (!firstIdent || !ctx.globalVars.has(firstIdent)) continue;
      if (candidate.collection.includes('[:') || candidate.collection.includes('[') && candidate.collection.includes(':')) {
        continue; // iterating a sliced window is bounded
      }
      if (bounded) continue;
      findings.push(
        makeFinding(
          'unbounded-iteration',
          fn.file,
          fn.bodyStart + candidate.offset,
          `${fn.isRender ? 'Render' : `Crossing function ${fn.name}`} iterates over global collection ${firstIdent} with no limit, pagination, or break guard; the call will exceed gas as state grows.`,
        ),
      );
      break; // one finding per function
    }
  }
  return findings;
}

const ADDRESS_PARAM_NAME_RE = /addr|caller|sender|user|owner/i;
const EMPTY_ADDRESS_RE = /^(?:""|''|``|nil|address\s*\(\s*""\s*\))$/;

function checkAuthByAddressParameter(ctx) {
  const findings = [];
  for (const fn of ctx.functions) {
    if (fn.isRender || !(fn.isExported || fn.isCrossing)) continue;
    const tainted = new Set(
      fn.params
        .filter(
          (p) =>
            p.name &&
            (p.type === 'address' || (p.type === 'string' && ADDRESS_PARAM_NAME_RE.test(p.name))),
        )
        .map((p) => p.name),
    );
    if (tainted.size === 0) continue;
    const callerDerived = new Set();
    let reported = false;
    for (const { text, offset } of bodyLines(fn)) {
      if (!reported && /(==|!=)/.test(text) && containsAnyIdentifier(text, tainted)) {
        const sides = text.split(/==|!=/);
        const otherSides = sides.filter((side) => !containsAnyIdentifier(side, tainted));
        const comparedAgainstCaller =
          CALLER_ADDRESS_RE.test(text) || containsAnyIdentifier(text, callerDerived);
        const onlyEmptyCheck =
          otherSides.length > 0 &&
          otherSides.every((side) => EMPTY_ADDRESS_RE.test(side.trim().replace(/[{;].*$/, '').trim()));
        if (!comparedAgainstCaller && !onlyEmptyCheck) {
          findings.push(
            makeFinding(
              'auth-by-address-parameter',
              fn.file,
              offset + (text.length - text.trimStart().length),
              `Function ${fn.name} authorizes by comparing an address parameter, which any caller can spoof by passing the owner's address.`,
            ),
          );
          reported = true;
        }
      }
      const assignment = parseAssignment(text);
      if (assignment) {
        if (containsAnyIdentifier(assignment.rhs, tainted)) {
          for (const name of assignment.names) tainted.add(name);
        }
        if (CALLER_ADDRESS_RE.test(assignment.rhs)) {
          for (const name of assignment.names) callerDerived.add(name);
        }
      }
    }
  }
  return findings;
}

function checkOriginCallerAuth(ctx) {
  const findings = [];
  for (const fn of ctx.functions) {
    const aliases = new Set();
    let reported = false;
    for (const { text, offset } of bodyLines(fn)) {
      const hasOriginCaller = /\bOriginCaller\s*\(/.test(text);
      const authContext =
        /(==|!=)/.test(text) || /^\s*(if|else\s+if)\b/.test(text) || /\b(require|assert|mustBe|onlyOwner)\w*\s*\(/i.test(text);
      if (!reported && authContext && (hasOriginCaller || containsAnyIdentifier(text, aliases))) {
        findings.push(
          makeFinding(
            'origin-caller-auth',
            fn.file,
            offset + (text.length - text.trimStart().length),
            `Function ${fn.name} uses OriginCaller in an authorization check; OriginCaller is the transaction originator, not the immediate caller.`,
          ),
        );
        reported = true;
      }
      const assignment = parseAssignment(text);
      if (assignment && hasOriginCaller) {
        for (const name of assignment.names) aliases.add(name);
      }
    }
  }
  return findings;
}

const RAND_VALUE_NAME_RE = /winner|prize|lottery|raffle|jackpot|draw|reward|payout|amount|value|bet|gamble/i;
const RAND_VALUE_BODY_RE = /\b(winner|winning|prize|lottery|raffle|jackpot|reward|payout)\b/i;
const RAND_FUNCS = 'Intn|Int63n|Int31n|Int63|Int31|Int|Float64|Float32|Shuffle|Perm|Read|NormFloat64|ExpFloat64';

function checkMathRandForValue(ctx) {
  const findings = [];
  for (const fn of ctx.functions) {
    const aliases = fn.file.randAliases;
    if (aliases.size === 0) continue;
    const valueContext = RAND_VALUE_NAME_RE.test(fn.name) || RAND_VALUE_BODY_RE.test(fn.bodyText);
    if (!valueContext) continue;
    for (const alias of aliases) {
      const callRe = new RegExp(`\\b${alias}\\s*\\.\\s*(?:${RAND_FUNCS})\\s*\\(`);
      const m = fn.bodyText.match(callRe);
      if (m) {
        findings.push(
          makeFinding(
            'math-rand-for-value',
            fn.file,
            fn.bodyStart + m.index,
            `Function ${fn.name} uses math/rand in a value/winner/draw decision; math/rand is predictable and there is no cryptographic randomness on-chain.`,
          ),
        );
        break;
      }
    }
  }
  return findings;
}

const CHECKS = {
  'origin-send-without-user-call': checkOriginSendWithoutUserCall,
  'is-user-only-auth': checkIsUserOnlyAuth,
  'banker-stored-in-state': checkBankerStoredInState,
  'get-coins-caller-address': checkGetCoinsCallerAddress,
  'render-unsanitized-input': checkRenderUnsanitizedInput,
  'unbounded-iteration': checkUnboundedIteration,
  'auth-by-address-parameter': checkAuthByAddressParameter,
  'origin-caller-auth': checkOriginCallerAuth,
  'math-rand-for-value': checkMathRandForValue,
};

// ---------------------------------------------------------------------------
// Public API.
// ---------------------------------------------------------------------------

function gradeForScore(score) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

function compareStrings(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function sortFindings(findings) {
  return [...findings].sort(
    (a, b) =>
      compareStrings(String(a.file), String(b.file)) ||
      a.line - b.line ||
      compareStrings(String(a.ruleId), String(b.ruleId)),
  );
}

/**
 * Scan Gno source files with the Lantern rule set.
 *
 * @param {Array<{name: string, content: string}>} files
 *   Source files of one realm/package. Globals and helper functions are
 *   resolved across all files, as they would be within one package.
 * @param {{rules?: string[]}} [options]
 *   `rules`: optional subset of rule ids to run (default: all rules).
 *   Unknown ids are ignored.
 * @returns {{score: number, grade: string, findings: object[],
 *   stats: object, rulesChecked: string[]}}
 *   `rulesChecked` lists the rule ids actually run, in RULES order;
 *   `stats.rulesChecked` is their count. Findings are sorted by
 *   file, then line, then ruleId. Score/grade follow the formula
 *   documented at the top of this module.
 */
export function scanFiles(files, options = {}) {
  if (!Array.isArray(files)) {
    throw new TypeError('scanFiles: files must be an array of {name, content}');
  }
  for (const file of files) {
    if (!file || typeof file.name !== 'string' || typeof file.content !== 'string') {
      throw new TypeError('scanFiles: each file must be {name: string, content: string}');
    }
  }
  if (options === null || typeof options !== 'object') {
    throw new TypeError('scanFiles: options must be an object');
  }
  let ruleIds = RULES.map((rule) => rule.id);
  if (options.rules !== undefined) {
    if (!Array.isArray(options.rules)) {
      throw new TypeError('scanFiles: options.rules must be an array of rule ids');
    }
    const wanted = new Set(options.rules);
    ruleIds = ruleIds.filter((id) => wanted.has(id));
  }

  const parsedFiles = files.map((file) => parseFile(file.name, file.content));
  const allGlobals = parsedFiles.flatMap((file) => file.globals);
  const ctx = {
    files: parsedFiles,
    functions: parsedFiles.flatMap((file) => file.functions),
    functionsByName: new Map(),
    allGlobals,
    allStructFields: parsedFiles.flatMap((file) => file.structFields),
    globalVars: new Set(allGlobals.filter((g) => g.kind === 'var').map((g) => g.name)),
    globalStringVars: new Set(
      allGlobals
        .filter((g) => g.kind === 'var' && (g.type === 'string' || g.init.startsWith('"')))
        .map((g) => g.name),
    ),
    globalStringCollections: new Set(
      allGlobals
        .filter((g) => g.kind === 'var' && STRING_COLLECTION_TYPE_RE.test(g.type))
        .map((g) => g.name),
    ),
    effectiveBodyCache: new Map(),
    originSendFlagged: new Set(),
  };
  for (const fn of ctx.functions) {
    if (!ctx.functionsByName.has(fn.name)) ctx.functionsByName.set(fn.name, fn);
  }

  let findings = [];
  for (const ruleId of ruleIds) {
    findings = findings.concat(CHECKS[ruleId](ctx));
  }
  findings = sortFindings(findings);

  const bySeverity = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  const byRule = Object.fromEntries(ruleIds.map((id) => [id, 0]));
  let deduction = 0;
  for (const finding of findings) {
    bySeverity[finding.severity] = (bySeverity[finding.severity] || 0) + 1;
    byRule[finding.ruleId] = (byRule[finding.ruleId] || 0) + 1;
    deduction += SEVERITY_WEIGHTS[finding.severity] || 0;
  }
  const score = Math.max(0, 100 - deduction);

  return {
    score,
    grade: gradeForScore(score),
    findings,
    stats: {
      fileCount: parsedFiles.length,
      totalLines: parsedFiles.reduce((sum, file) => sum + countLines(file.content), 0),
      functionCount: ctx.functions.length,
      findingCount: findings.length,
      rulesChecked: ruleIds.length,
      bySeverity,
      byRule,
    },
    rulesChecked: ruleIds,
  };
}

/**
 * Render a report as Markdown for export/sharing.
 *
 * @param {object} report Report returned by scanFiles.
 * @param {{title?: string, realmPath?: string, generatedAt?: string}} [meta]
 *   Optional title/realm path; `generatedAt` is only printed when the
 *   caller supplies it (this function never invents a timestamp).
 * @returns {string} Markdown document.
 */
export function reportToMarkdown(report, meta = {}) {
  const findings = sortFindings(report.findings || []);
  const stats = report.stats || {};
  const title =
    (typeof meta.title === 'string' && meta.title) ||
    (typeof meta.realmPath === 'string' && meta.realmPath
      ? `Lantern report — ${meta.realmPath}`
      : 'Lantern report');
  const lines = [];
  lines.push(`# ${title}`);
  lines.push('');
  lines.push(`- Score: **${report.score}/100 (${report.grade})**`);
  lines.push(
    `- Files scanned: ${stats.fileCount ?? 0} · Lines: ${stats.totalLines ?? 0} · ` +
      `Functions: ${stats.functionCount ?? 0} · Rules checked: ${stats.rulesChecked ?? (report.rulesChecked || []).length}`,
  );
  const bySeverity = stats.bySeverity || {};
  lines.push(
    `- Findings: ${findings.length} ` +
      `(critical ${bySeverity.critical || 0}, high ${bySeverity.high || 0}, ` +
      `medium ${bySeverity.medium || 0}, low ${bySeverity.low || 0}, info ${bySeverity.info || 0})`,
  );
  if (typeof meta.generatedAt === 'string' && meta.generatedAt) {
    lines.push(`- Generated: ${meta.generatedAt}`);
  }
  lines.push('');
  lines.push(
    '> Lantern rules are conservative heuristics, not a proof of safety or of a vulnerability. ' +
      'Review each finding in context.',
  );
  lines.push('');
  lines.push('## Findings');
  lines.push('');
  if (findings.length === 0) {
    lines.push('No findings. No rule matched the scanned source.');
    lines.push('');
  }
  for (const finding of findings) {
    lines.push(`### [${String(finding.severity).toUpperCase()}] ${finding.title} (\`${finding.ruleId}\`)`);
    lines.push('');
    lines.push(`- Location: \`${finding.file}:${finding.line}\``);
    lines.push(`- Detail: ${finding.detail}`);
    lines.push(`- Fix: ${finding.fix}`);
    if (finding.evidence) {
      lines.push(`- Evidence: \`${String(finding.evidence).replace(/`/g, "'")}\``);
    }
    lines.push('');
  }
  return lines.join('\n');
}

/**
 * Deterministic canonical string for a report, suitable for hashing
 * (e.g. SHA-256) and anchoring the hash in the Lantern registry realm.
 * Contains no timestamp; findings are sorted by file/line/ruleId and all
 * object keys are emitted in a fixed order, so the same report always
 * produces the same string regardless of input file order.
 *
 * @param {object} report Report returned by scanFiles.
 * @returns {string} Compact JSON string (canonical format version 1).
 */
export function canonicalReport(report) {
  const findings = sortFindings(report.findings || []).map((finding) => ({
    ruleId: finding.ruleId,
    severity: finding.severity,
    file: finding.file,
    line: finding.line,
    title: finding.title,
    detail: finding.detail,
    fix: finding.fix,
    evidence: finding.evidence,
  }));
  const stats = report.stats || {};
  const bySeverity = {};
  for (const severity of SEVERITIES) {
    bySeverity[severity] = (stats.bySeverity && stats.bySeverity[severity]) || 0;
  }
  const byRule = {};
  const ruleIds = [...(report.rulesChecked || RULES.map((rule) => rule.id))].sort(compareStrings);
  for (const ruleId of ruleIds) {
    byRule[ruleId] = (stats.byRule && stats.byRule[ruleId]) || 0;
  }
  return JSON.stringify({
    v: 1,
    score: report.score,
    grade: report.grade,
    rulesChecked: ruleIds,
    stats: {
      fileCount: stats.fileCount || 0,
      totalLines: stats.totalLines || 0,
      functionCount: stats.functionCount || 0,
      findingCount: findings.length,
      bySeverity,
      byRule,
    },
    findings,
  });
}
