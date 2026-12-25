/**
 * Recursive-descent JS / PCRE-compatible regular expression parser -> typed AST.
 * Supports literals, char classes, ranges, shorthands, capturing/non-capturing/named/atomic
 * groups, lookahead/lookbehind, greedy/lazy/possessive quantifiers, alternations, anchors,
 * inline flags, and backreferences.
 */

import * as CS from "./charset.mjs";

export class RegexSyntaxError extends Error {
  constructor(message, offset, pattern) {
    super(`Regex syntax error at offset ${offset}: ${message}`);
    this.name = "RegexSyntaxError";
    this.offset = offset;
    this.pattern = pattern;
  }
}

/**
 * Parse a string that may be either a /pattern/flags literal or a raw pattern.
 * @param {string} input
 * @param {string} [defaultFlags=""]
 * @returns {{ pattern: string, flags: string }}
 */
export function parseRegexLiteral(input, defaultFlags = "") {
  if (typeof input !== "string") {
    throw new TypeError("Pattern must be a string");
  }
  if (input.startsWith("/") && input.length >= 2) {
    for (let i = input.length - 1; i >= 1; i--) {
      if (input[i] === "/") {
        const flags = input.slice(i + 1);
        if (/^[gimsuydv]*$/.test(flags)) {
          let backslashes = 0;
          for (let j = i - 1; j >= 1 && input[j] === "\\"; j--) backslashes++;
          if (backslashes % 2 === 0) {
            return { pattern: input.slice(1, i), flags: flags || defaultFlags };
          }
        }
        break;
      }
    }
  }
  return { pattern: input, flags: defaultFlags };
}

/**
 * Parse a regex pattern into an AST.
 * @param {string} pattern
 * @param {string} [flags=""]
 */
export function parseRegex(pattern, flags = "") {
  const state = {
    pattern,
    flags,
    pos: 0,
    groupCount: 0,
    namedGroups: new Map(),
  };

  const body = parseAlternation(state, false);
  if (state.pos < state.pattern.length) {
    throw new RegexSyntaxError(
      `Unexpected character '${state.pattern[state.pos]}'`,
      state.pos,
      pattern
    );
  }

  return {
    type: "Regex",
    pattern,
    flags,
    groupCount: state.groupCount,
    namedGroups: Object.fromEntries(state.namedGroups),
    body,
    start: 0,
    end: pattern.length,
    raw: pattern,
  };
}

function parseAlternation(state, inGroup) {
  const start = state.pos;
  const branches = [parseSequence(state, inGroup)];
  while (state.pos < state.pattern.length && state.pattern[state.pos] === "|") {
    state.pos++;
    branches.push(parseSequence(state, inGroup));
  }
  const end = state.pos;
  return {
    type: "Alternation",
    branches,
    start,
    end,
    raw: state.pattern.slice(start, end),
  };
}

function parseSequence(state, inGroup) {
  const start = state.pos;
  const elements = [];

  while (state.pos < state.pattern.length) {
    const ch = state.pattern[state.pos];
    if (ch === "|") break;
    if (ch === ")" && inGroup) break;
    if (ch === ")" && !inGroup) {
      throw new RegexSyntaxError("Unmatched ')'", state.pos, state.pattern);
    }

    const atom = parseAtom(state);
    if (!atom) continue;

    const quantified = maybeParseQuantifier(state, atom);
    elements.push(quantified);
  }

  const end = state.pos;
  return {
    type: "Sequence",
    elements,
    start,
    end,
    raw: state.pattern.slice(start, end),
  };
}

function parseAtom(state) {
  const start = state.pos;
  const ch = state.pattern[state.pos];

  if (ch === "^" || ch === "$") {
    state.pos++;
    return { type: "Anchor", kind: ch, start, end: state.pos, raw: ch };
  }

  if (ch === ".") {
    state.pos++;
    return {
      type: "Shorthand",
      kind: "dot",
      charset: CS.shorthand("dot", state.flags),
      start,
      end: state.pos,
      raw: ".",
    };
  }

  if (ch === "(") {
    return parseGroup(state);
  }

  if (ch === "[") {
    return parseCharClass(state);
  }

  if (ch === "\\") {
    return parseEscape(state, false);
  }

  if (ch === "*" || ch === "+" || ch === "?") {
    throw new RegexSyntaxError(`Nothing to repeat before '${ch}'`, start, state.pattern);
  }

  const cp = state.pattern.codePointAt(state.pos);
  const len = cp > 0xffff ? 2 : 1;
  const value = state.pattern.slice(state.pos, state.pos + len);
  state.pos += len;
  let charset = CS.fromChar(cp);
  if (state.flags.includes("i")) charset = CS.applyIgnoreCase(charset);
  return {
    type: "Literal",
    value,
    codePoint: cp,
    escaped: false,
    charset,
    start,
    end: state.pos,
    raw: value,
  };
}

function parseGroup(state) {
  const start = state.pos;
  state.pos++; // consume '('

  let kind = "capturing";
  let name = undefined;
  let index = undefined;
  const prevFlags = state.flags;

  if (state.pattern[state.pos] === "?") {
    state.pos++;
    const next = state.pattern[state.pos];
    if (next === ":") {
      state.pos++;
      kind = "non-capturing";
    } else if (next === "=") {
      state.pos++;
      kind = "lookahead";
    } else if (next === "!") {
      state.pos++;
      kind = "neg-lookahead";
    } else if (next === ">") {
      state.pos++;
      kind = "atomic";
    } else if (next === "<") {
      state.pos++;
      const after = state.pattern[state.pos];
      if (after === "=") {
        state.pos++;
        kind = "lookbehind";
      } else if (after === "!") {
        state.pos++;
        kind = "neg-lookbehind";
      } else {
        const close = state.pattern.indexOf(">", state.pos);
        if (close === -1) {
          throw new RegexSyntaxError("Unterminated named group", start, state.pattern);
        }
        name = state.pattern.slice(state.pos, close);
        state.pos = close + 1;
        kind = "named";
        index = ++state.groupCount;
        state.namedGroups.set(name, index);
      }
    } else if (next === "P" && state.pattern[state.pos + 1] === "<") {
      state.pos += 2;
      const close = state.pattern.indexOf(">", state.pos);
      if (close === -1) {
        throw new RegexSyntaxError("Unterminated Python named group", start, state.pattern);
      }
      name = state.pattern.slice(state.pos, close);
      state.pos = close + 1;
      kind = "named";
      index = ++state.groupCount;
      state.namedGroups.set(name, index);
    } else if (next === "P" && state.pattern[state.pos + 1] === "=") {
      state.pos += 2;
      const close = state.pattern.indexOf(")", state.pos);
      if (close === -1) {
        throw new RegexSyntaxError("Unterminated (?P=name)", start, state.pattern);
      }
      const refName = state.pattern.slice(state.pos, close);
      state.pos = close + 1;
      return {
        type: "Backreference",
        name: refName,
        index: state.namedGroups.get(refName),
        start,
        end: state.pos,
        raw: state.pattern.slice(start, state.pos),
      };
    } else if (/[imsxU-]/.test(next || "")) {
      let flagStr = "";
      while (state.pos < state.pattern.length && /[imsxU-]/.test(state.pattern[state.pos])) {
        flagStr += state.pattern[state.pos++];
      }
      const [addFlags, removeFlags = ""] = flagStr.split("-");
      let updated = state.flags;
      for (const f of addFlags) {
        if (!updated.includes(f)) updated += f;
      }
      for (const f of removeFlags) {
        updated = updated.replaceAll(f, "");
      }
      if (state.pattern[state.pos] === ")") {
        state.pos++;
        state.flags = updated;
        return null;
      }
      if (state.pattern[state.pos] === ":") {
        state.pos++;
        state.flags = updated;
        kind = "non-capturing";
      } else {
        throw new RegexSyntaxError("Invalid inline flag group", start, state.pattern);
      }
    } else {
      throw new RegexSyntaxError(`Unsupported group syntax '(?${next || ""}'`, start, state.pattern);
    }
  } else {
    index = ++state.groupCount;
  }

  const body = parseAlternation(state, true);
  if (state.pattern[state.pos] !== ")") {
    throw new RegexSyntaxError("Unterminated group '('", start, state.pattern);
  }
  state.pos++;
  state.flags = prevFlags;

  const end = state.pos;
  return {
    type: "Group",
    kind,
    name,
    index,
    body,
    start,
    end,
    raw: state.pattern.slice(start, end),
  };
}

function parseCharClass(state) {
  const start = state.pos;
  state.pos++; // consume '['

  let negated = false;
  if (state.pattern[state.pos] === "^") {
    negated = true;
    state.pos++;
  }

  const elements = [];
  const sets = [];
  let first = true;

  while (state.pos < state.pattern.length) {
    const ch = state.pattern[state.pos];
    if (ch === "]" && !first) {
      state.pos++;
      let charset = CS.unionMany(sets);
      if (state.flags.includes("i")) charset = CS.applyIgnoreCase(charset);
      if (negated) charset = CS.complement(charset);
      return {
        type: "CharClass",
        negated,
        elements,
        charset,
        start,
        end: state.pos,
        raw: state.pattern.slice(start, state.pos),
      };
    }
    first = false;

    const item = parseClassItem(state);
    if (
      item.type === "Literal" &&
      state.pattern[state.pos] === "-" &&
      state.pattern[state.pos + 1] !== undefined &&
      state.pattern[state.pos + 1] !== "]"
    ) {
      state.pos++; // consume '-'
      const right = parseClassItem(state);
      if (right.type === "Literal") {
        if (item.codePoint > right.codePoint) {
          throw new RegexSyntaxError(
            `Range out of order in character class: ${item.value}-${right.value}`,
            item.start,
            state.pattern
          );
        }
        const rangeSet = CS.fromRange(item.codePoint, right.codePoint);
        elements.push({
          type: "Range",
          from: item,
          to: right,
          charset: rangeSet,
          start: item.start,
          end: right.end,
        });
        sets.push(rangeSet);
      } else {
        elements.push(item);
        sets.push(item.charset);
        const dashSet = CS.fromChar(45);
        elements.push({ type: "Literal", value: "-", codePoint: 45, escaped: false, charset: dashSet });
        sets.push(dashSet);
        elements.push(right);
        sets.push(right.charset);
      }
    } else {
      elements.push(item);
      sets.push(item.charset);
    }
  }

  throw new RegexSyntaxError("Unterminated character class '['", start, state.pattern);
}

function parseClassItem(state) {
  const start = state.pos;
  if (state.pattern[state.pos] === "\\") {
    return parseEscape(state, true);
  }
  const cp = state.pattern.codePointAt(state.pos);
  const len = cp > 0xffff ? 2 : 1;
  const value = state.pattern.slice(state.pos, state.pos + len);
  state.pos += len;
  return {
    type: "Literal",
    value,
    codePoint: cp,
    escaped: false,
    charset: CS.fromChar(cp),
    start,
    end: state.pos,
    raw: value,
  };
}

function parseEscape(state, inClass) {
  const start = state.pos;
  state.pos++; // consume backslash
  if (state.pos >= state.pattern.length) {
    throw new RegexSyntaxError("Trailing backslash", start, state.pattern);
  }
  const ch = state.pattern[state.pos++];

  if (ch === "d" || ch === "D" || ch === "w" || ch === "W" || ch === "s" || ch === "S") {
    return {
      type: "Shorthand",
      kind: ch,
      charset: CS.shorthand(ch, state.flags),
      start,
      end: state.pos,
      raw: "\\" + ch,
    };
  }

  if (!inClass && (ch === "b" || ch === "B" || ch === "A" || ch === "Z" || ch === "z")) {
    return {
      type: "Anchor",
      kind: ch,
      start,
      end: state.pos,
      raw: "\\" + ch,
    };
  }

  // Numeric backreferences (1..9+) outside char class
  if (!inClass && ch >= "1" && ch <= "9") {
    let digits = ch;
    while (state.pos < state.pattern.length && /[0-9]/.test(state.pattern[state.pos])) {
      const candidate = Number(digits + state.pattern[state.pos]);
      if (candidate <= state.groupCount) {
        digits += state.pattern[state.pos++];
      } else {
        break;
      }
    }
    return {
      type: "Backreference",
      index: Number(digits),
      start,
      end: state.pos,
      raw: "\\" + digits,
    };
  }

  if (!inClass && ch === "k" && state.pattern[state.pos] === "<") {
    state.pos++;
    const close = state.pattern.indexOf(">", state.pos);
    if (close === -1) {
      throw new RegexSyntaxError("Unterminated named backreference", start, state.pattern);
    }
    const name = state.pattern.slice(state.pos, close);
    state.pos = close + 1;
    return {
      type: "Backreference",
      name,
      index: state.namedGroups.get(name),
      start,
      end: state.pos,
      raw: state.pattern.slice(start, state.pos),
    };
  }

  if ((ch === "p" || ch === "P") && state.pattern[state.pos] === "{") {
    const close = state.pattern.indexOf("}", state.pos);
    if (close !== -1) {
      const prop = state.pattern.slice(state.pos + 1, close);
      state.pos = close + 1;
      let base = CS.shorthand("w", state.flags);
      if (/^(Nd|Number|Digit)$/i.test(prop)) base = CS.shorthand("d", state.flags);
      else if (/^(Z|Zs|White_Space|Space)$/i.test(prop)) base = CS.shorthand("s", state.flags);
      else if (/^(L|Letter|Lu|Ll|Alpha)$/i.test(prop)) {
        base = CS.normalize([[65, 90], [97, 122], [0xc0, 0x024f]]);
      } else {
        base = CS.shorthand("dot", state.flags);
      }
      const charset = ch === "P" ? CS.complement(base) : base;
      return {
        type: "Shorthand",
        kind: ch + "{" + prop + "}",
        charset,
        start,
        end: state.pos,
        raw: state.pattern.slice(start, state.pos),
      };
    }
  }

  let cp;
  switch (ch) {
    case "n": cp = 10; break;
    case "r": cp = 13; break;
    case "t": cp = 9; break;
    case "f": cp = 12; break;
    case "v": cp = 11; break;
    case "0": cp = 0; break;
    case "b": cp = 8; break;
    case "x": {
      const hex = state.pattern.slice(state.pos, state.pos + 2);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        state.pos += 2;
        cp = parseInt(hex, 16);
      } else {
        cp = "x".codePointAt(0);
      }
      break;
    }
    case "u": {
      if (state.pattern[state.pos] === "{") {
        const close = state.pattern.indexOf("}", state.pos);
        if (close !== -1) {
          const hex = state.pattern.slice(state.pos + 1, close);
          if (/^[0-9a-fA-F]+$/.test(hex)) {
            state.pos = close + 1;
            cp = Math.min(CS.MAX_CODEPOINT, parseInt(hex, 16));
            break;
          }
        }
      }
      const hex = state.pattern.slice(state.pos, state.pos + 4);
      if (/^[0-9a-fA-F]{4}$/.test(hex)) {
        state.pos += 4;
        cp = parseInt(hex, 16);
      } else {
        cp = "u".codePointAt(0);
      }
      break;
    }
    case "c": {
      const ctrl = state.pattern[state.pos];
      if (ctrl && /[a-zA-Z]/.test(ctrl)) {
        state.pos++;
        cp = ctrl.toUpperCase().codePointAt(0) % 32;
      } else {
        cp = "c".codePointAt(0);
      }
      break;
    }
    default:
      cp = ch.codePointAt(0);
      break;
  }

  let charset = CS.fromChar(cp);
  if (!inClass && state.flags.includes("i")) charset = CS.applyIgnoreCase(charset);
  return {
    type: "Literal",
    value: String.fromCodePoint(cp),
    codePoint: cp,
    escaped: true,
    charset,
    start,
    end: state.pos,
    raw: state.pattern.slice(start, state.pos),
  };
}

function maybeParseQuantifier(state, atom) {
  if (state.pos >= state.pattern.length) return atom;
  const ch = state.pattern[state.pos];

  let min = 0;
  let max = Infinity;
  let matched = false;

  if (ch === "*") {
    state.pos++;
    min = 0;
    max = Infinity;
    matched = true;
  } else if (ch === "+") {
    state.pos++;
    min = 1;
    max = Infinity;
    matched = true;
  } else if (ch === "?") {
    state.pos++;
    min = 0;
    max = 1;
    matched = true;
  } else if (ch === "{") {
    const saved = state.pos;
    const m = /^\{(\d+)(?:,(\d*))?\}/.exec(state.pattern.slice(state.pos));
    if (m) {
      state.pos += m[0].length;
      min = Number(m[1]);
      if (m[2] === undefined) {
        max = min;
      } else if (m[2] === "") {
        max = Infinity;
      } else {
        max = Number(m[2]);
        if (max < min) {
          throw new RegexSyntaxError(
            `Quantifier range out of order: {${min},${max}}`,
            saved,
            state.pattern
          );
        }
      }
      matched = true;
    }
  }

  if (!matched) return atom;

  let greedy = true;
  let possessive = false;
  if (state.pattern[state.pos] === "?") {
    greedy = false;
    state.pos++;
  } else if (state.pattern[state.pos] === "+") {
    possessive = true;
    state.pos++;
  }

  return {
    type: "Quantifier",
    body: atom,
    min,
    max,
    greedy,
    possessive,
    start: atom.start,
    end: state.pos,
    raw: state.pattern.slice(atom.start, state.pos),
  };
}

/**
 * Serialize an AST node back into regex source text.
 * @param {object} node
 * @returns {string}
 */
export function serializeAst(node) {
  if (!node) return "";
  switch (node.type) {
    case "Regex":
      return serializeAst(node.body);
    case "Alternation":
      return node.branches.map(serializeAst).join("|");
    case "Sequence":
      return node.elements.map(serializeAst).join("");
    case "Quantifier": {
      const inner = serializeAst(node.body);
      let q;
      if (node.min === 0 && node.max === Infinity) q = "*";
      else if (node.min === 1 && node.max === Infinity) q = "+";
      else if (node.min === 0 && node.max === 1) q = "?";
      else if (node.min === node.max) q = `{${node.min}}`;
      else if (node.max === Infinity) q = `{${node.min},}`;
      else q = `{${node.min},${node.max}}`;
      if (!node.greedy) q += "?";
      else if (node.possessive) q += "+";
      return inner + q;
    }
    case "Group": {
      const body = serializeAst(node.body);
      switch (node.kind) {
        case "capturing": return `(${body})`;
        case "non-capturing": return `(?:${body})`;
        case "named": return `(?<${node.name}>${body})`;
        case "lookahead": return `(?=${body})`;
        case "neg-lookahead": return `(?!${body})`;
        case "lookbehind": return `(?<=${body})`;
        case "neg-lookbehind": return `(?<!${body})`;
        case "atomic": return `(?>${body})`;
        default: return `(${body})`;
      }
    }
    case "CharClass":
    case "Literal":
    case "Shorthand":
    case "Anchor":
    case "Backreference":
      return node.raw;
    default:
      return node.raw || "";
  }
}
