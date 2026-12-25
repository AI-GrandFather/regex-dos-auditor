/**
 * Interval-based Unicode character set algebra for ReDoS analysis & witness synthesis.
 * Each CharSet is a sorted, disjoint array of inclusive [start, end] codepoint pairs.
 */

export const MAX_CODEPOINT = 0x10ffff;

/**
 * Sort and merge overlapping or adjacent intervals.
 * @param {Array<[number, number]>} intervals
 * @returns {Array<[number, number]>}
 */
export function normalize(intervals) {
  if (!intervals || intervals.length === 0) return [];
  const sorted = intervals
    .map(([a, b]) => [
      Math.max(0, Math.min(a, b)),
      Math.min(MAX_CODEPOINT, Math.max(a, b)),
    ])
    .filter(([a, b]) => a <= b)
    .sort((x, y) => x[0] - y[0] || x[1] - y[1]);

  if (sorted.length === 0) return [];
  const out = [sorted[0]];
  for (let i = 1; i < sorted.length; i++) {
    const prev = out[out.length - 1];
    const cur = sorted[i];
    if (cur[0] <= prev[1] + 1) {
      if (cur[1] > prev[1]) prev[1] = cur[1];
    } else {
      out.push(cur);
    }
  }
  return out;
}

export function empty() {
  return [];
}

export function all() {
  return [[0, MAX_CODEPOINT]];
}

export function fromChar(cp) {
  if (cp < 0 || cp > MAX_CODEPOINT) return [];
  return [[cp, cp]];
}

export function fromRange(start, end) {
  return normalize([[start, end]]);
}

export function union(a, b) {
  if (a.length === 0) return b;
  if (b.length === 0) return a;
  return normalize([...a, ...b]);
}

export function unionMany(sets) {
  const flat = [];
  for (const s of sets) {
    for (const iv of s) flat.push(iv);
  }
  return normalize(flat);
}

export function intersect(a, b) {
  const out = [];
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const lo = Math.max(a[i][0], b[j][0]);
    const hi = Math.min(a[i][1], b[j][1]);
    if (lo <= hi) out.push([lo, hi]);
    if (a[i][1] < b[j][1]) i++;
    else j++;
  }
  return out;
}

export function complement(a) {
  if (a.length === 0) return [[0, MAX_CODEPOINT]];
  const out = [];
  let cur = 0;
  for (const [lo, hi] of a) {
    if (cur < lo) out.push([cur, lo - 1]);
    cur = hi + 1;
  }
  if (cur <= MAX_CODEPOINT) out.push([cur, MAX_CODEPOINT]);
  return out;
}

export function subtract(a, b) {
  if (a.length === 0 || b.length === 0) return a;
  return intersect(a, complement(b));
}

export function isEmpty(a) {
  return a.length === 0;
}

export function overlaps(a, b) {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    if (Math.max(a[i][0], b[j][0]) <= Math.min(a[i][1], b[j][1])) return true;
    if (a[i][1] < b[j][1]) i++;
    else j++;
  }
  return false;
}

export function contains(a, cp) {
  let lo = 0;
  let hi = a.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const [s, e] = a[mid];
    if (cp < s) hi = mid - 1;
    else if (cp > e) lo = mid + 1;
    else return true;
  }
  return false;
}

export function equals(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i][0] !== b[i][0] || a[i][1] !== b[i][1]) return false;
  }
  return true;
}

export function isSubset(a, b) {
  return isEmpty(subtract(a, b));
}

export function applyIgnoreCase(set) {
  const extra = [...set];
  for (const [lo, hi] of set) {
    const uLo = Math.max(lo, 65);
    const uHi = Math.min(hi, 90);
    if (uLo <= uHi) extra.push([uLo + 32, uHi + 32]);
    const lLo = Math.max(lo, 97);
    const lHi = Math.min(hi, 122);
    if (lLo <= lHi) extra.push([lLo - 32, lHi - 32]);
  }
  return normalize(extra);
}

const DIGIT = [[48, 57]];
const WORD = normalize([
  [48, 57],
  [65, 90],
  [95, 95],
  [97, 122],
]);
const SPACE = normalize([
  [9, 13],
  [32, 32],
  [160, 160],
  [0xfeff, 0xfeff],
]);
const LINE_TERMINATORS = normalize([
  [10, 10],
  [13, 13],
  [0x2028, 0x2029],
]);

export function shorthand(kind, flags = "") {
  switch (kind) {
    case "d":
      return DIGIT;
    case "D":
      return complement(DIGIT);
    case "w":
      return WORD;
    case "W":
      return complement(WORD);
    case "s":
      return SPACE;
    case "S":
      return complement(SPACE);
    case "dot":
      return flags.includes("s") ? all() : complement(LINE_TERMINATORS);
    default:
      return all();
  }
}

const PREFERRED_SAMPLE_CHARS = [
  "a", "0", "b", "1", "x", "_", "-", " ", ".", "A", "c", "2", "z", "/", ":", "@",
];

const PREFERRED_FAIL_CODEPOINTS = [
  33,  // !
  10,  // LF
  64,  // @
  35,  // #
  126, // ~
  37,  // %
  94,  // ^
  38,  // &
  42,  // *
  63,  // ?
  124, // |
  59,  // ;
  0,   // NUL
];

/**
 * Pick a deterministic, readable character belonging to set.
 * @param {Array<[number, number]>} set
 * @returns {string|null}
 */
export function sampleChar(set) {
  if (isEmpty(set)) return null;
  for (const ch of PREFERRED_SAMPLE_CHARS) {
    const cp = ch.codePointAt(0);
    if (contains(set, cp)) return ch;
  }
  const printable = intersect(set, [[33, 126]]);
  if (!isEmpty(printable)) {
    return String.fromCodePoint(printable[0][0]);
  }
  return String.fromCodePoint(set[0][0]);
}

/**
 * Pick a deterministic character NOT in set.
 * @param {Array<[number, number]>} set
 * @returns {string|null}
 */
export function sampleNonMatchingChar(set) {
  const comp = complement(set);
  if (isEmpty(comp)) return null;
  for (const cp of PREFERRED_FAIL_CODEPOINTS) {
    if (contains(comp, cp)) return String.fromCodePoint(cp);
  }
  return sampleChar(comp);
}

/**
 * Format a charset as a compact regex class string for safe rewrite suggestions.
 * @param {Array<[number, number]>} set
 * @returns {string}
 */
export function formatCharset(set) {
  if (equals(set, DIGIT)) return "\\d";
  if (equals(set, WORD)) return "\\w";
  if (equals(set, SPACE)) return "\\s";
  if (equals(set, complement(LINE_TERMINATORS))) return ".";
  if (set.length === 1 && set[0][0] === set[0][1]) {
    return escapeRegexChar(String.fromCodePoint(set[0][0]));
  }
  const parts = [];
  for (const [lo, hi] of set) {
    if (hi - lo === 0) {
      parts.push(escapeClassChar(lo));
    } else if (hi - lo === 1) {
      parts.push(escapeClassChar(lo) + escapeClassChar(hi));
    } else {
      parts.push(`${escapeClassChar(lo)}-${escapeClassChar(hi)}`);
    }
    if (parts.length > 16) return "[...]";
  }
  return `[${parts.join("")}]`;
}

function escapeRegexChar(ch) {
  if (/[\\^$.*+?()[\]{}|/]/.test(ch)) return "\\" + ch;
  if (ch === "\n") return "\\n";
  if (ch === "\r") return "\\r";
  if (ch === "\t") return "\\t";
  return ch;
}

function escapeClassChar(cp) {
  const ch = String.fromCodePoint(cp);
  if (ch === "\\" || ch === "]" || ch === "-" || ch === "^") return "\\" + ch;
  if (cp === 10) return "\\n";
  if (cp === 13) return "\\r";
  if (cp === 9) return "\\t";
  if (cp < 32 || cp > 126) return `\\x${cp.toString(16).padStart(2, "0")}`;
  return ch;
}
