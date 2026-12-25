/**
 * Static ReDoS complexity & structural analyzer on Regex ASTs.
 * Detects catastrophic exponential O(2^n) and polynomial O(n^k) backtracking patterns
 * with CWE-1333 metadata, false-positive disjoint-delimiter filtering, and safe rewrite suggestions.
 */

import * as CS from "./charset.mjs";
import { parseRegex, parseRegexLiteral, serializeAst } from "./parser.mjs";

export const SEVERITY_RANK = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  none: 0,
};

export const RULES = {
  NESTED_QUANTIFIER: {
    id: "REDOS001",
    name: "nested-quantifier",
    cwe: "CWE-1333",
    title: "Catastrophic nested quantifiers (star-height > 1)",
  },
  OVERLAPPING_ALTERNATION: {
    id: "REDOS002",
    name: "overlapping-alternation",
    cwe: "CWE-1333",
    title: "Overlapping alternation inside repetition",
  },
  OVERLAPPING_ADJACENT_QUANTIFIERS: {
    id: "REDOS003",
    name: "overlapping-adjacent-quantifiers",
    cwe: "CWE-1333",
    title: "Overlapping adjacent unbounded quantifiers",
  },
  QUANTIFIED_BACKREFERENCE: {
    id: "REDOS004",
    name: "quantified-backreference",
    cwe: "CWE-1333",
    title: "Unbounded quantifier with variable-length backreference",
  },
  UNANCHORED_WILDCARD_SCAN: {
    id: "REDOS005",
    name: "unanchored-wildcard-scan",
    cwe: "CWE-1333",
    title: "Unanchored greedy wildcard scan",
  },
};

export function isUnbounded(q) {
  return q && q.type === "Quantifier" && !q.possessive && (q.max === Infinity || q.max - q.min >= 10);
}

export function canMatchEmpty(node) {
  if (!node) return true;
  switch (node.type) {
    case "Regex":
      return canMatchEmpty(node.body);
    case "Alternation":
      return node.branches.some(canMatchEmpty);
    case "Sequence":
      return node.elements.every(canMatchEmpty);
    case "Quantifier":
      return node.min === 0 || canMatchEmpty(node.body);
    case "Group":
      if (
        node.kind === "lookahead" ||
        node.kind === "neg-lookahead" ||
        node.kind === "lookbehind" ||
        node.kind === "neg-lookbehind"
      ) {
        return true;
      }
      return canMatchEmpty(node.body);
    case "Anchor":
      return true;
    case "Backreference":
      return true;
    case "Literal":
    case "Shorthand":
    case "CharClass":
      return false;
    default:
      return false;
  }
}

export function firstCharset(node) {
  if (!node) return CS.empty();
  switch (node.type) {
    case "Regex":
      return firstCharset(node.body);
    case "Alternation":
      return CS.unionMany(node.branches.map(firstCharset));
    case "Sequence": {
      const sets = [];
      for (const el of node.elements) {
        sets.push(firstCharset(el));
        if (!canMatchEmpty(el)) break;
      }
      return CS.unionMany(sets);
    }
    case "Quantifier":
      return node.max === 0 ? CS.empty() : firstCharset(node.body);
    case "Group":
      if (
        node.kind === "lookahead" ||
        node.kind === "neg-lookahead" ||
        node.kind === "lookbehind" ||
        node.kind === "neg-lookbehind"
      ) {
        return CS.empty();
      }
      return firstCharset(node.body);
    case "Literal":
    case "Shorthand":
    case "CharClass":
      return node.charset;
    default:
      return CS.empty();
  }
}

export function lastCharset(node) {
  if (!node) return CS.empty();
  switch (node.type) {
    case "Regex":
      return lastCharset(node.body);
    case "Alternation":
      return CS.unionMany(node.branches.map(lastCharset));
    case "Sequence": {
      const sets = [];
      for (let i = node.elements.length - 1; i >= 0; i--) {
        const el = node.elements[i];
        sets.push(lastCharset(el));
        if (!canMatchEmpty(el)) break;
      }
      return CS.unionMany(sets);
    }
    case "Quantifier":
      return node.max === 0 ? CS.empty() : lastCharset(node.body);
    case "Group":
      if (
        node.kind === "lookahead" ||
        node.kind === "neg-lookahead" ||
        node.kind === "lookbehind" ||
        node.kind === "neg-lookbehind"
      ) {
        return CS.empty();
      }
      return lastCharset(node.body);
    case "Literal":
    case "Shorthand":
    case "CharClass":
      return node.charset;
    default:
      return CS.empty();
  }
}

export function allCharset(node) {
  if (!node) return CS.empty();
  switch (node.type) {
    case "Regex":
      return allCharset(node.body);
    case "Alternation":
      return CS.unionMany(node.branches.map(allCharset));
    case "Sequence":
      return CS.unionMany(node.elements.map(allCharset));
    case "Quantifier":
      return node.max === 0 ? CS.empty() : allCharset(node.body);
    case "Group":
      if (
        node.kind === "lookahead" ||
        node.kind === "neg-lookahead" ||
        node.kind === "lookbehind" ||
        node.kind === "neg-lookbehind"
      ) {
        return CS.empty();
      }
      return allCharset(node.body);
    case "Literal":
    case "Shorthand":
    case "CharClass":
      return node.charset;
    default:
      return CS.empty();
  }
}

export function starHeight(node) {
  if (!node) return 0;
  switch (node.type) {
    case "Regex":
      return starHeight(node.body);
    case "Alternation":
      return Math.max(0, ...node.branches.map(starHeight));
    case "Sequence":
      return Math.max(0, ...node.elements.map(starHeight));
    case "Group":
      if (node.kind === "atomic") return 0;
      return starHeight(node.body);
    case "Quantifier":
      return (isUnbounded(node) ? 1 : 0) + starHeight(node.body);
    default:
      return 0;
  }
}

/**
 * Extract a shortest concrete string matched by node (best effort).
 * @param {object} node
 * @returns {string|null}
 */
export function sampleMinString(node) {
  if (!node) return "";
  switch (node.type) {
    case "Regex":
      return sampleMinString(node.body);
    case "Alternation": {
      let best = null;
      for (const b of node.branches) {
        const s = sampleMinString(b);
        if (s !== null && (best === null || s.length < best.length)) best = s;
      }
      return best;
    }
    case "Sequence": {
      let out = "";
      for (const el of node.elements) {
        const s = sampleMinString(el);
        if (s === null) return null;
        out += s;
      }
      return out;
    }
    case "Quantifier": {
      if (node.min === 0) return "";
      const one = sampleMinString(node.body);
      if (one === null) return null;
      return one.repeat(Math.min(node.min, 8));
    }
    case "Group":
      if (
        node.kind === "lookahead" ||
        node.kind === "neg-lookahead" ||
        node.kind === "lookbehind" ||
        node.kind === "neg-lookbehind"
      ) {
        return "";
      }
      return sampleMinString(node.body);
    case "Literal":
      return node.value;
    case "Shorthand":
    case "CharClass":
      return CS.sampleChar(node.charset);
    case "Anchor":
    case "Backreference":
      return "";
    default:
      return "";
  }
}

function unwrapSingleGroup(node) {
  let cur = node;
  while (cur) {
    if (cur.type === "Group" && (cur.kind === "capturing" || cur.kind === "non-capturing" || cur.kind === "named")) {
      cur = cur.body;
    } else if (cur.type === "Alternation" && cur.branches.length === 1) {
      cur = cur.branches[0];
    } else if (cur.type === "Sequence" && cur.elements.length === 1) {
      cur = cur.elements[0];
    } else {
      break;
    }
  }
  return cur;
}

function findInnerUnboundedQuantifiers(node, path = []) {
  const results = [];
  if (!node) return results;
  switch (node.type) {
    case "Alternation":
      for (const b of node.branches) {
        results.push(...findInnerUnboundedQuantifiers(b, [...path, node]));
      }
      break;
    case "Sequence":
      for (const el of node.elements) {
        results.push(...findInnerUnboundedQuantifiers(el, [...path, node]));
      }
      break;
    case "Group":
      if (
        node.kind === "atomic" ||
        node.kind === "lookahead" ||
        node.kind === "neg-lookahead" ||
        node.kind === "lookbehind" ||
        node.kind === "neg-lookbehind"
      ) {
        return results;
      }
      results.push(...findInnerUnboundedQuantifiers(node.body, [...path, node]));
      break;
    case "Quantifier":
      if (isUnbounded(node)) {
        results.push({ quantifier: node, path });
      }
      results.push(...findInnerUnboundedQuantifiers(node.body, [...path, node]));
      break;
  }
  return results;
}

/**
 * Check if a mandatory non-nullable token disjoint from innerCs separates inner
 * from itself across iterations of outer.body.
 */
function hasMandatoryDisjointSeparator(outerBody, innerQuantifier) {
  const innerCs = allCharset(innerQuantifier);
  if (CS.isEmpty(innerCs)) return false;

  let unwrapped = outerBody;
  while (
    unwrapped &&
    unwrapped.type === "Group" &&
    (unwrapped.kind === "capturing" || unwrapped.kind === "non-capturing" || unwrapped.kind === "named")
  ) {
    unwrapped = unwrapped.body;
  }
  if (!unwrapped) return false;

  const branches = unwrapped.type === "Alternation" ? unwrapped.branches : [unwrapped];
  for (const branch of branches) {
    const seq = branch.type === "Sequence" ? branch.elements : [branch];
    const idx = seq.findIndex((el) => containsNode(el, innerQuantifier));
    if (idx === -1) continue;

    for (let i = 0; i < seq.length; i++) {
      if (i === idx) continue;
      const sibling = seq[i];
      if (!canMatchEmpty(sibling)) {
        const sibCs = allCharset(sibling);
        if (!CS.isEmpty(sibCs) && !CS.overlaps(sibCs, innerCs)) {
          return true;
        }
      }
    }
  }
  return false;
}

function containsNode(root, target) {
  if (!root) return false;
  if (root === target) return true;
  switch (root.type) {
    case "Alternation":
      return root.branches.some((b) => containsNode(b, target));
    case "Sequence":
      return root.elements.some((e) => containsNode(e, target));
    case "Group":
    case "Quantifier":
      return containsNode(root.body, target);
    default:
      return false;
  }
}

/**
 * Analyze a parsed AST (or pattern string) for ReDoS vulnerabilities.
 * @param {string|object} input - Pattern string, /pattern/flags literal, or parsed AST
 * @param {string} [flags=""]
 */
export function analyzeRegex(input, flags = "") {
  let ast;
  if (typeof input === "string") {
    const parsed = parseRegexLiteral(input, flags);
    ast = parseRegex(parsed.pattern, parsed.flags);
  } else {
    ast = input;
  }

  const findings = [];
  const captureGroups = new Map();
  collectCaptureGroups(ast.body, captureGroups);

  walk(ast.body, []);

  const seen = new Set();
  const uniqueFindings = [];
  for (const f of findings) {
    const key = `${f.ruleId}:${f.start}:${f.end}`;
    if (!seen.has(key)) {
      seen.add(key);
      uniqueFindings.push(f);
    }
  }

  uniqueFindings.sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.start - b.start
  );

  let maxSeverity = "none";
  let worstComplexity = "O(n)";
  for (const f of uniqueFindings) {
    if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[maxSeverity]) {
      maxSeverity = f.severity;
    }
    if (f.complexityClass === "exponential") {
      worstComplexity = "O(2^n)";
    } else if (f.complexityClass === "polynomial" && worstComplexity !== "O(2^n)") {
      worstComplexity = f.complexity || "O(n^2)";
    }
  }

  return {
    pattern: ast.pattern,
    flags: ast.flags,
    vulnerable: uniqueFindings.length > 0,
    severity: maxSeverity,
    complexity: worstComplexity,
    starHeight: starHeight(ast),
    findings: uniqueFindings,
    ast,
  };

  function collectCaptureGroups(node, map) {
    if (!node) return;
    if (node.type === "Group" && (node.kind === "capturing" || node.kind === "named") && node.index) {
      map.set(node.index, node);
    }
    if (node.type === "Alternation") node.branches.forEach((b) => collectCaptureGroups(b, map));
    else if (node.type === "Sequence") node.elements.forEach((e) => collectCaptureGroups(e, map));
    else if (node.type === "Group" || node.type === "Quantifier") collectCaptureGroups(node.body, map);
  }

  function walk(node, ancestors) {
    if (!node) return;

    if (node.type === "Quantifier" && isUnbounded(node)) {
      checkNestedQuantifier(node, ancestors);
      checkOverlappingAlternation(node, ancestors);
      checkOptionalSequence(node, ancestors);
      checkQuantifiedBackreference(node, ancestors);
    }

    if (node.type === "Sequence") {
      checkAdjacentQuantifiers(node, ancestors);
      if (ancestors.length === 1 && ancestors[0].type === "Alternation") {
        checkUnanchoredWildcard(node);
      }
    }

    switch (node.type) {
      case "Alternation":
        for (const b of node.branches) walk(b, [...ancestors, node]);
        break;
      case "Sequence":
        for (const el of node.elements) walk(el, [...ancestors, node]);
        break;
      case "Group":
        if (node.kind !== "atomic") {
          walk(node.body, [...ancestors, node]);
        }
        break;
      case "Quantifier":
        walk(node.body, [...ancestors, node]);
        break;
    }
  }

  function checkNestedQuantifier(outer, ancestors) {
    const inners = findInnerUnboundedQuantifiers(outer.body);
    if (inners.length === 0) return;

    for (const { quantifier: inner } of inners) {
      if (hasMandatoryDisjointSeparator(outer.body, inner)) continue;

      const innerCore = unwrapSingleGroup(outer.body);
      let suggestedFix = null;
      if (innerCore === inner) {
        const min = outer.min === 0 || inner.min === 0 ? 0 : outer.min * inner.min;
        const q = min === 0 ? "*" : min === 1 ? "+" : `{${min},}`;
        const collapsed = serializeAst(inner.body) + q;
        suggestedFix = replaceSpan(ast.pattern, outer.start, outer.end, collapsed);
      } else {
        suggestedFix = replaceSpan(
          ast.pattern,
          outer.start,
          outer.end,
          `(?:${serializeAst(outer.body).replaceAll("+", "").replaceAll("*", "")})+`
        );
      }

      findings.push({
        ruleId: RULES.NESTED_QUANTIFIER.id,
        ruleName: RULES.NESTED_QUANTIFIER.name,
        cwe: RULES.NESTED_QUANTIFIER.cwe,
        title: RULES.NESTED_QUANTIFIER.title,
        severity: "critical",
        complexityClass: "exponential",
        complexity: "O(2^n)",
        start: outer.start,
        end: outer.end,
        snippet: outer.raw,
        message: `Nested unbounded quantifier '${outer.raw}' wraps '${inner.raw}' without a disjoint delimiter, causing exponential O(2^n) backtracking.`,
        suggestedFix,
        fixExplanation:
          innerCore === inner
            ? "Collapse redundant nested quantifiers into a single repetition."
            : "Remove redundant inner repetition, introduce a mandatory disjoint delimiter, or use an atomic group.",
        node: outer,
        innerNode: inner,
        ancestors,
      });
      break;
    }
  }

  /**
   * In `(?:a?b?)*` the text "ab" can be one iteration or two, so n copies split 2^n ways.
   */
  function checkOptionalSequence(outer, ancestors) {
    const body = unwrapSingleGroup(outer.body);
    if (body?.type !== "Sequence") return;
    const consuming = body.elements.filter((el) => !CS.isEmpty(allCharset(el)));
    if (consuming.length < 2 || !consuming.every(canMatchEmpty)) return;
    findings.push({
      ruleId: RULES.NESTED_QUANTIFIER.id,
      ruleName: "optional-sequence",
      cwe: RULES.NESTED_QUANTIFIER.cwe,
      title: "Repeated group made only of optional parts",
      severity: "critical",
      complexityClass: "exponential",
      complexity: "O(2^n)",
      start: outer.start,
      end: outer.end,
      snippet: outer.raw,
      message: `Every part of the repeated group in '${outer.raw}' is optional, so the same text can be split across iterations in O(2^n) ways.`,
      suggestedFix: null,
      fixExplanation: "Make at least one part of the group mandatory, or list the alternatives explicitly.",
      node: outer,
      pump: consuming.map((el) => CS.sampleChar(firstCharset(el)) || "").join(""),
      ancestors,
    });
  }

  function checkOverlappingAlternation(outer, ancestors) {
    let body = outer.body;
    while (
      body &&
      body.type === "Group" &&
      (body.kind === "capturing" || body.kind === "non-capturing" || body.kind === "named")
    ) {
      body = body.body;
    }
    if (!body || body.type !== "Alternation" || body.branches.length < 2) return;

    for (let i = 0; i < body.branches.length; i++) {
      for (let j = i + 1; j < body.branches.length; j++) {
        const a = body.branches[i];
        const b = body.branches[j];
        const firstA = firstCharset(a);
        const firstB = firstCharset(b);
        if (!CS.overlaps(firstA, firstB)) continue;

        const minA = sampleMinString(a);
        const minB = sampleMinString(b);
        const overlapCs = CS.intersect(firstA, firstB);

        const singleCharOverlap =
          isSingleTokenBranch(a) && isSingleTokenBranch(b) && !CS.isEmpty(overlapCs);
        const prefixOverlap =
          minA !== null &&
          minB !== null &&
          minA.length > 0 &&
          minB.length > 0 &&
          (minA.startsWith(minB) || minB.startsWith(minA));

        if (!singleCharOverlap && !prefixOverlap) continue;

        let suggestedFix = null;
        if (singleCharOverlap) {
          const merged = CS.formatCharset(CS.union(firstA, firstB));
          const q = outer.min === 0 ? "*" : "+";
          suggestedFix = replaceSpan(ast.pattern, outer.start, outer.end, merged + q);
        } else if (prefixOverlap) {
          const shorter = minA.length <= minB.length ? minA : minB;
          const longer = minA.length <= minB.length ? minB : minA;
          const rest = longer.slice(shorter.length);
          const q = outer.min === 0 ? "*" : "+";
          const factored = rest === shorter || rest === ""
            ? `(?:${shorter})${q}`
            : `(?:${shorter}(?:${rest})?)${q}`;
          suggestedFix = replaceSpan(ast.pattern, outer.start, outer.end, factored);
        }

        findings.push({
          ruleId: RULES.OVERLAPPING_ALTERNATION.id,
          ruleName: RULES.OVERLAPPING_ALTERNATION.name,
          cwe: RULES.OVERLAPPING_ALTERNATION.cwe,
          title: RULES.OVERLAPPING_ALTERNATION.title,
          severity: "critical",
          complexityClass: "exponential",
          complexity: "O(2^n)",
          start: outer.start,
          end: outer.end,
          snippet: outer.raw,
          message: `Alternation branches '${a.raw}' and '${b.raw}' inside '${outer.raw}' match overlapping inputs, causing exponential O(2^n) backtracking.`,
          suggestedFix,
          fixExplanation: singleCharOverlap
            ? "Merge overlapping single-character branches into a single character class."
            : "Factor out the common prefix or make alternation branches mutually disjoint.",
          node: outer,
          overlapBranches: [a, b],
          overlapCharset: overlapCs,
          ancestors,
        });
        return;
      }
    }
  }

  function checkAdjacentQuantifiers(seq, ancestors) {
    const els = seq.elements;
    let i = 0;
    while (i < els.length) {
      if (!isUnbounded(els[i])) {
        i++;
        continue;
      }

      const chain = [els[i]];
      let j = i + 1;
      while (j < els.length) {
        let probe = j;
        while (probe < els.length && !isUnbounded(els[probe]) && canMatchEmpty(els[probe])) {
          probe++;
        }
        if (probe < els.length && isUnbounded(els[probe])) {
          const prev = chain[chain.length - 1];
          const next = els[probe];
          if (CS.overlaps(lastCharset(prev), firstCharset(next))) {
            chain.push(next);
            j = probe + 1;
            continue;
          }
        }
        break;
      }

      if (chain.length >= 2) {
        const k = chain.length;
        const first = chain[0];
        const last = chain[chain.length - 1];
        const overlapCs = CS.intersect(lastCharset(chain[0]), firstCharset(chain[1]));
        const isBroadWildcard =
          chain.some((q) => q.body.type === "Shorthand" && q.body.kind === "dot");
        const severity = k >= 3 || (isBroadWildcard && k >= 2) ? "high" : "medium";

        let suggestedFix = null;
        if (k === 2 && CS.equals(allCharset(chain[0]), allCharset(chain[1]))) {
          const minSum = chain[0].min + chain[1].min;
          const q = minSum === 0 ? "*" : minSum === 1 ? "+" : `{${minSum},}`;
          suggestedFix = replaceSpan(
            ast.pattern,
            first.start,
            last.end,
            serializeAst(chain[0].body) + q
          );
        } else if (k === 2 && CS.isSubset(allCharset(chain[0]), allCharset(chain[1]))) {
          const prefixPart = chain[0].min > 0 ? serializeAst(chain[0].body) + (chain[0].min > 1 ? `{${chain[0].min}}` : "") : "";
          suggestedFix = replaceSpan(
            ast.pattern,
            first.start,
            last.end,
            prefixPart + serializeAst(chain[1])
          );
        }

        findings.push({
          ruleId: RULES.OVERLAPPING_ADJACENT_QUANTIFIERS.id,
          ruleName: RULES.OVERLAPPING_ADJACENT_QUANTIFIERS.name,
          cwe: RULES.OVERLAPPING_ADJACENT_QUANTIFIERS.cwe,
          title: RULES.OVERLAPPING_ADJACENT_QUANTIFIERS.title,
          severity,
          complexityClass: "polynomial",
          complexity: `O(n^${k})`,
          start: first.start,
          end: last.end,
          snippet: ast.pattern.slice(first.start, last.end),
          message: `${k} adjacent overlapping unbounded quantifiers '${ast.pattern.slice(first.start, last.end)}' cause polynomial O(n^${k}) backtracking on non-matching input.`,
          suggestedFix,
          fixExplanation:
            "Merge identical adjacent quantifiers or make their character classes mutually disjoint.",
          node: first,
          chain,
          overlapCharset: overlapCs,
          ancestors,
        });
        i = j;
      } else {
        i++;
      }
    }
  }

  function checkQuantifiedBackreference(outer, ancestors) {
    if (outer.body.type !== "Backreference") return;
    const refGroup = captureGroups.get(outer.body.index);
    if (!refGroup) return;
    // Variable-length captured group repeated via backreference is catastrophic
    const innerUnbounded = findInnerUnboundedQuantifiers(refGroup.body);
    if (innerUnbounded.length === 0) return;

    findings.push({
      ruleId: RULES.QUANTIFIED_BACKREFERENCE.id,
      ruleName: RULES.QUANTIFIED_BACKREFERENCE.name,
      cwe: RULES.QUANTIFIED_BACKREFERENCE.cwe,
      title: RULES.QUANTIFIED_BACKREFERENCE.title,
      severity: "high",
      complexityClass: "exponential",
      complexity: "O(2^n)",
      start: refGroup.start,
      end: outer.end,
      snippet: ast.pattern.slice(refGroup.start, outer.end),
      message: `Quantified backreference '${outer.raw}' references variable-length group '${refGroup.raw}', causing severe backtracking.`,
      suggestedFix: null,
      fixExplanation:
        "Bound the captured group length (e.g., {1,64}) or validate repetition in imperative code instead of a quantified backreference.",
      node: outer,
      refGroup,
      ancestors,
    });
  }

  function checkUnanchoredWildcard(seq) {
    if (seq.elements.length < 2) return;
    const first = seq.elements[0];
    if (first.type === "Anchor") return;
    if (!isUnbounded(first)) return;
    const isBroad =
      (first.body.type === "Shorthand" && (first.body.kind === "dot" || first.body.kind === "s" || first.body.kind === "w")) ||
      (first.body.type === "CharClass" && first.body.negated);
    if (!isBroad) return;

    const alreadyCovered = findings.some((f) => f.start <= first.start && f.end >= first.end);
    if (alreadyCovered) return;

    const rest = seq.elements.slice(1);
    const hasTrailingRequirement = rest.some((el) => !canMatchEmpty(el) || el.type === "Anchor");
    if (!hasTrailingRequirement) return;

    findings.push({
      ruleId: RULES.UNANCHORED_WILDCARD_SCAN.id,
      ruleName: RULES.UNANCHORED_WILDCARD_SCAN.name,
      cwe: RULES.UNANCHORED_WILDCARD_SCAN.cwe,
      title: RULES.UNANCHORED_WILDCARD_SCAN.title,
      severity: "low",
      complexityClass: "polynomial",
      complexity: "O(n^2)",
      start: first.start,
      end: seq.end,
      snippet: seq.raw,
      message: `Unanchored leading quantifier '${first.raw}' retries from every input offset on non-matching strings (O(n^2) worst-case).`,
      suggestedFix: "^" + ast.pattern,
      fixExplanation: "Anchor the pattern with '^' or remove the redundant leading wildcard.",
      node: first,
      ancestors: [],
    });
  }
}

function isSingleTokenBranch(branch) {
  const els = branch.type === "Sequence" ? branch.elements : [branch];
  return (
    els.length === 1 &&
    (els[0].type === "Literal" || els[0].type === "Shorthand" || els[0].type === "CharClass")
  );
}

function replaceSpan(str, start, end, replacement) {
  return str.slice(0, start) + replacement + str.slice(end);
}
