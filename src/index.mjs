/**
 * Public programmatic API for regex-dos-auditor.
 */

export * as charset from "./charset.mjs";
export { parseRegex, parseRegexLiteral, serializeAst, RegexSyntaxError } from "./parser.mjs";
export { analyzeRegex, RULES, SEVERITY_RANK, starHeight } from "./analyzer.mjs";
export { compileRegex, runVM } from "./vm.mjs";
export { synthesizeAndVerifyWitness } from "./witness.mjs";
export { scanPath, extractRegexesFromSource } from "./scanner.mjs";
export { formatCheckTerminal, formatScanTerminal, formatJson, formatSarif } from "./reporters.mjs";
export { generateHtmlReport, renderStepChartSvg } from "./report-html.mjs";

import { analyzeRegex } from "./analyzer.mjs";
import { synthesizeAndVerifyWitness } from "./witness.mjs";

/**
 * Convenience helper: statically analyze a single regex and verify with the VM.
 * @param {string} pattern
 * @param {{ flags?: string, maxSteps?: number, lengths?: number[], runVm?: boolean }} [options]
 */
export function auditRegex(pattern, options = {}) {
  const analysis = analyzeRegex(pattern, options.flags || "");
  let witness = null;
  if (analysis.vulnerable && (options.runVm ?? true)) {
    witness = synthesizeAndVerifyWitness(analysis.ast, analysis.findings[0], {
      maxSteps: options.maxSteps ?? 100_000,
      lengths: options.lengths,
    });
  }
  return { ...analysis, witness };
}
