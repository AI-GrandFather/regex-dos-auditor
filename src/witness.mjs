/**
 * Adversarial attack witness synthesizer & empirical backtracking VM verifier.
 * Synthesizes concrete pump payloads (prefix + pump.repeat(k) + suffix) directly from
 * vulnerable AST subtrees and measures step growth on the step-bounded VM.
 */

import * as CS from "./charset.mjs";
import { compileRegex, runVM } from "./vm.mjs";
import { allCharset, firstCharset, sampleMinString, SEVERITY_RANK } from "./analyzer.mjs";

const DEFAULT_LENGTHS = [8, 12, 16, 20];

/**
 * Synthesize an adversarial pump witness for a finding and verify step growth on the VM.
 * @param {object} ast
 * @param {object} finding
 * @param {{ maxSteps?: number, lengths?: number[] }} [options]
 */
export function synthesizeAndVerifyWitness(ast, finding, options = {}) {
  const maxSteps = options.maxSteps ?? 100_000;
  const lengths = options.lengths ?? DEFAULT_LENGTHS;

  const { prefix, pump, pumpCharset } = buildPumpComponents(ast, finding);
  if (!pump) {
    return null;
  }

  const compiled = compileRegex(ast);
  const suffixCandidates = buildSuffixCandidates(ast, finding, pumpCharset);

  const probeK = lengths[Math.min(1, lengths.length - 1)];
  let bestSuffix = suffixCandidates[0] ?? "!";
  let bestProbeSteps = -1;

  for (const cand of suffixCandidates) {
    const input = prefix + pump.repeat(probeK) + cand;
    const res = runVM(compiled, input, { maxSteps });
    if (res.steps > bestProbeSteps) {
      bestProbeSteps = res.steps;
      bestSuffix = cand;
    }
    if (res.aborted) break;
  }

  const samples = [];
  for (const k of lengths) {
    const input = prefix + pump.repeat(k) + bestSuffix;
    const res = runVM(compiled, input, { maxSteps });
    samples.push({
      k,
      inputLength: input.length,
      steps: res.steps,
      backtracks: res.backtracks,
      maxStackDepth: res.maxStackDepth,
      aborted: res.aborted,
      matched: res.matched,
    });
  }

  const { empiricalClass, growthRatio, confirmed } = classifyGrowth(samples, maxSteps);
  const maxSample = samples[samples.length - 1];

  return {
    prefix,
    pump,
    suffix: bestSuffix,
    expression: formatPayloadExpression(prefix, pump, maxSample.k, bestSuffix),
    samplePayload: prefix + pump.repeat(Math.min(maxSample.k, 24)) + bestSuffix,
    maxStepsBudget: maxSteps,
    samples,
    empiricalClass,
    growthRatio,
    confirmed,
  };
}

/**
 * Check every static finding on the VM and report the worst one that really backtracks.
 * Static rules over-approximate: `^(?: *\\n)+` has nested quantifiers but nothing after the
 * group can fail, so it never backtracks. A pattern whose attack strings all run in linear
 * time is reported as "low" for manual review instead of as a critical vulnerability.
 */
export function confirmFindings(analysis, options = {}) {
  let best = null;
  for (const finding of analysis.findings) {
    const witness = synthesizeAndVerifyWitness(analysis.ast, finding, options);
    if (witness?.confirmed) {
      const exponential = witness.empiricalClass === "exponential";
      const severity = finding.complexityClass === "exponential" && !exponential ? "high" : finding.severity;
      const complexity = exponential ? finding.complexity : finding.complexityClass === "exponential" ? "O(n^2)" : finding.complexity;
      if (!best || SEVERITY_RANK[severity] > SEVERITY_RANK[best.severity]) {
        best = { primary: finding, witness, severity, complexity };
      }
    }
  }
  if (best) return best;
  const primary = analysis.findings[0];
  return {
    primary,
    witness: synthesizeAndVerifyWitness(analysis.ast, primary, options),
    severity: "low",
    complexity: "O(n) in testing",
  };
}

function buildPumpComponents(ast, finding) {
  const prefix = buildPrefixBeforeOffset(ast.body, finding.start);

  if (finding.ruleName === "optional-sequence") {
    return { prefix, pump: finding.pump, pumpCharset: allCharset(finding.node.body) };
  }

  if (finding.ruleName === "nested-quantifier") {
    const inner = finding.innerNode || finding.node;
    const pump = sampleMinString(inner.body) || CS.sampleChar(allCharset(inner.body)) || "a";
    return { prefix, pump, pumpCharset: allCharset(inner.body) };
  }

  if (finding.ruleName === "overlapping-alternation") {
    let pump = null;
    let pumpCharset = finding.overlapCharset || allCharset(finding.node.body);
    if (finding.overlapBranches) {
      const [a, b] = finding.overlapBranches;
      const minA = sampleMinString(a);
      const minB = sampleMinString(b);
      if (minA && minB) {
        const shorter = minA.length <= minB.length ? minA : minB;
        if (shorter.length === 1 && finding.overlapCharset && !CS.isEmpty(finding.overlapCharset)) {
          pump = CS.sampleChar(finding.overlapCharset);
        } else {
          pump = shorter;
        }
      }
    }
    if (!pump) pump = CS.sampleChar(pumpCharset) || "a";
    return { prefix, pump, pumpCharset };
  }

  if (finding.ruleName === "overlapping-adjacent-quantifiers") {
    const cs = finding.overlapCharset && !CS.isEmpty(finding.overlapCharset)
      ? finding.overlapCharset
      : allCharset(finding.node.body);
    const pump = CS.sampleChar(cs) || "a";
    return { prefix, pump, pumpCharset: cs };
  }

  if (finding.ruleName === "quantified-backreference") {
    const cs = finding.refGroup ? allCharset(finding.refGroup.body) : CS.shorthand("w");
    const pump = CS.sampleChar(cs) || "a";
    return { prefix, pump, pumpCharset: cs };
  }

  const cs = allCharset(finding.node.body);
  const pump = CS.sampleChar(cs) || "a";
  return { prefix, pump, pumpCharset: cs };
}

function buildPrefixBeforeOffset(node, targetStart) {
  if (!node || node.start >= targetStart) return "";
  if (node.type === "Alternation") {
    for (const b of node.branches) {
      if (b.start <= targetStart && b.end >= targetStart) {
        return buildPrefixBeforeOffset(b, targetStart);
      }
    }
    return "";
  }
  if (node.type === "Sequence") {
    let out = "";
    for (const el of node.elements) {
      if (el.end <= targetStart) {
        out += sampleMinString(el) || "";
      } else if (el.start < targetStart && el.end >= targetStart) {
        out += buildPrefixBeforeOffset(el, targetStart);
        break;
      } else {
        break;
      }
    }
    return out;
  }
  if (node.type === "Group" || node.type === "Quantifier") {
    return buildPrefixBeforeOffset(node.body, targetStart);
  }
  return "";
}

function buildSuffixCandidates(ast, finding, pumpCharset) {
  const candidates = [];
  const nonPump = CS.sampleNonMatchingChar(pumpCharset);
  if (nonPump) candidates.push(nonPump);

  const trailingCs = findTrailingCharset(ast.body, finding.end);
  if (trailingCs && !CS.isEmpty(trailingCs)) {
    const nonTrailing = CS.sampleNonMatchingChar(CS.union(pumpCharset, trailingCs));
    if (nonTrailing && !candidates.includes(nonTrailing)) candidates.push(nonTrailing);
  }

  for (const fallback of ["!", "\n", "@", "#\n", ""]) {
    if (!candidates.includes(fallback)) candidates.push(fallback);
  }
  return candidates;
}

function findTrailingCharset(node, afterOffset) {
  if (!node || node.end <= afterOffset) return CS.empty();
  if (node.type === "Alternation") {
    return CS.unionMany(node.branches.map((b) => findTrailingCharset(b, afterOffset)));
  }
  if (node.type === "Sequence") {
    for (const el of node.elements) {
      if (el.start >= afterOffset) return firstCharset(el);
      if (el.end > afterOffset) return findTrailingCharset(el, afterOffset);
    }
  }
  if (node.type === "Group" || node.type === "Quantifier") {
    return findTrailingCharset(node.body, afterOffset);
  }
  return CS.empty();
}

function classifyGrowth(samples, maxSteps) {
  if (samples.length < 2) {
    return { empiricalClass: "linear", growthRatio: 1, confirmed: false };
  }

  let maxRatioPerStep4 = 1;
  let anyAborted = false;
  for (const s of samples) {
    if (s.aborted) anyAborted = true;
  }

  for (let i = 1; i < samples.length; i++) {
    const prev = samples[i - 1];
    const cur = samples[i];
    if (prev.steps <= 0) continue;
    const rawRatio = cur.steps / prev.steps;
    const dk = Math.max(1, cur.k - prev.k);
    const normRatio = Math.pow(rawRatio, 4 / dk);
    if (normRatio > maxRatioPerStep4) maxRatioPerStep4 = normRatio;
  }

  const first = samples[0];
  const last = samples[samples.length - 1];
  const kRatio = last.k / Math.max(1, first.k);
  const stepRatio = last.steps / Math.max(1, first.steps);

  if (anyAborted || maxRatioPerStep4 >= 4.0) {
    return {
      empiricalClass: "exponential",
      growthRatio: Number(maxRatioPerStep4.toFixed(2)),
      confirmed: true,
    };
  }

  const expectedLinear = kRatio * 1.45;
  if (stepRatio > Math.pow(kRatio, 1.45) && last.steps > 150 && stepRatio > expectedLinear) {
    return {
      empiricalClass: "polynomial",
      growthRatio: Number(maxRatioPerStep4.toFixed(2)),
      confirmed: true,
    };
  }

  return {
    empiricalClass: "linear",
    growthRatio: Number(maxRatioPerStep4.toFixed(2)),
    confirmed: false,
  };
}

function formatPayloadExpression(prefix, pump, k, suffix) {
  const parts = [];
  if (prefix) parts.push(JSON.stringify(prefix));
  parts.push(`${JSON.stringify(pump)}.repeat(${k})`);
  if (suffix) parts.push(JSON.stringify(suffix));
  return parts.join(" + ");
}
