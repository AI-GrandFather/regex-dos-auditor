/**
 * Output formatters: ANSI colorized terminal report, structured JSON, and SARIF 2.1.0.
 */

import { RULES } from "./analyzer.mjs";

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  blue: "\x1b[34m",
  magenta: "\x1b[35m",
  cyan: "\x1b[36m",
  bgRed: "\x1b[41m",
  white: "\x1b[37m",
};

function useColor(options = {}) {
  if (options.color === false) return false;
  if (options.color === true) return true;
  if (process.env.NO_COLOR) return false;
  return Boolean(process.stdout && process.stdout.isTTY);
}

function paint(text, code, colored) {
  return colored ? code + text + ANSI.reset : text;
}

function severityBadge(sev, colored) {
  const label = sev.toUpperCase().padEnd(8);
  if (!colored) return `[${label.trim()}]`;
  switch (sev) {
    case "critical":
      return ANSI.bgRed + ANSI.white + ANSI.bold + " CRITICAL " + ANSI.reset;
    case "high":
      return ANSI.red + ANSI.bold + "HIGH    " + ANSI.reset;
    case "medium":
      return ANSI.yellow + ANSI.bold + "MEDIUM  " + ANSI.reset;
    case "low":
      return ANSI.cyan + "LOW     " + ANSI.reset;
    default:
      return ANSI.green + "SAFE    " + ANSI.reset;
  }
}

/**
 * Format a single-pattern check/fuzz result for terminal output.
 */
export function formatCheckTerminal(result, options = {}) {
  const c = useColor(options);
  const lines = [];
  const patDisplay = `/${result.pattern}/${result.flags || ""}`;

  lines.push("");
  lines.push(
    `${severityBadge(result.severity, c)} ${paint(patDisplay, ANSI.bold, c)}  ${paint(result.complexity, ANSI.magenta, c)}  (star-height: ${result.starHeight})`
  );

  if (!result.vulnerable) {
    lines.push(paint("  No ReDoS backtracking vulnerabilities detected.", ANSI.green, c));
    lines.push("");
    return lines.join("\n");
  }

  for (const f of result.findings) {
    lines.push("");
    lines.push(`  ${paint(f.ruleId, ANSI.bold, c)} [${f.cwe}] ${f.title}`);
    lines.push(`  ${paint("Reason:", ANSI.dim, c)}  ${f.message}`);
    if (f.suggestedFix) {
      lines.push(`  ${paint("Fix:", ANSI.green, c)}     /${f.suggestedFix}/${result.flags || ""}`);
    }
    if (f.fixExplanation) {
      lines.push(`  ${paint("Note:", ANSI.dim, c)}    ${f.fixExplanation}`);
    }
  }

  if (result.witness) {
    const w = result.witness;
    lines.push("");
    lines.push(paint("  Empirical Backtracking VM Verification:", ANSI.bold + ANSI.cyan, c));
    lines.push(`    Payload:    ${w.expression}`);
    lines.push(
      `    Empirical:  ${w.empiricalClass} (growth ratio per +4 chars: ${w.growthRatio}x, budget: ${w.maxStepsBudget.toLocaleString()} steps)`
    );
    const table = w.samples
      .map(
        (s) =>
          `k=${String(s.k).padStart(2)} -> ${s.steps.toLocaleString().padStart(8)} steps (${s.backtracks.toLocaleString()} backtracks)${s.aborted ? " [BUDGET EXCEEDED]" : ""}`
      )
      .join("\n    ");
    lines.push("    " + table);
  }

  lines.push("");
  return lines.join("\n");
}

/**
 * Format a directory scan result for terminal output.
 */
export function formatScanTerminal(scanResult, options = {}) {
  const c = useColor(options);
  const { summary, findings } = scanResult;
  const lines = [];

  lines.push("");
  lines.push(paint("regex-dos-auditor scan summary", ANSI.bold, c));
  lines.push(
    `  Files scanned: ${summary.filesScanned} | Regexes audited: ${summary.regexesFound} | Suppressed: ${summary.suppressed} | Findings: ${summary.totalFindings}`
  );
  lines.push(
    `  Critical: ${summary.bySeverity.critical} | High: ${summary.bySeverity.high} | Medium: ${summary.bySeverity.medium} | Low: ${summary.bySeverity.low}`
  );

  if (findings.length === 0) {
    lines.push("");
    lines.push(paint("  All scanned regular expressions passed ReDoS checks.", ANSI.green, c));
    lines.push("");
    return lines.join("\n");
  }

  for (const f of findings) {
    lines.push("");
    lines.push(
      `${severityBadge(f.severity, c)} ${paint(`${f.file}:${f.line}:${f.column}`, ANSI.bold, c)} (${f.language}) ${paint(f.complexity, ANSI.magenta, c)}`
    );
    lines.push(`  Pattern: /${f.pattern}/${f.flags}`);
    lines.push(`  Rule:    ${f.ruleId} [${f.cwe}] ${f.message}`);
    if (f.suggestedFix) {
      lines.push(`  ${paint("Fix:", ANSI.green, c)}     /${f.suggestedFix}/${f.flags}`);
    }
    if (f.witness) {
      const last = f.witness.samples[f.witness.samples.length - 1];
      lines.push(
        `  Witness: ${f.witness.expression} -> ${last.steps.toLocaleString()} VM steps${last.aborted ? " (budget exceeded)" : ""} [${f.witness.empiricalClass}]`
      );
    }
  }

  lines.push("");
  return lines.join("\n");
}

/**
 * Format scan or check result as pretty JSON.
 */
export function formatJson(data) {
  return JSON.stringify(
    data,
    (key, value) => {
      // Strip raw AST internals from JSON output to keep payloads compact
      if (key === "ast" || key === "node" || key === "innerNode" || key === "ancestors" || key === "chain" || key === "overlapBranches" || key === "refGroup" || key === "overlapCharset") {
        return undefined;
      }
      return value;
    },
    2
  ) + "\n";
}

/**
 * Generate a SARIF 2.1.0 report ready for GitHub Code Scanning.
 * @param {object} scanResult
 * @param {{ version?: string }} [meta]
 */
export function formatSarif(scanResult, meta = {}) {
  const version = meta.version || "1.1.0";
  const ruleEntries = Object.values(RULES).map((r) => ({
    id: r.id,
    name: r.name,
    shortDescription: { text: r.title },
    fullDescription: {
      text: `${r.title}. Vulnerable regular expressions can trigger catastrophic backtracking (${r.cwe}) on adversarial inputs.`,
    },
    helpUri: "https://cwe.mitre.org/data/definitions/1333.html",
    properties: {
      tags: ["security", "external/cwe/cwe-1333", "redos", "regex"],
      precision: "high",
      "security-severity": r.id === "REDOS001" || r.id === "REDOS002" ? "8.6" : r.id === "REDOS004" ? "7.5" : "5.3",
    },
  }));

  const results = scanResult.findings.map((f) => {
    const level =
      f.severity === "critical" || f.severity === "high"
        ? "error"
        : f.severity === "medium"
        ? "warning"
        : "note";

    const msgParts = [f.message];
    if (f.suggestedFix) msgParts.push(`Suggested fix: /${f.suggestedFix}/${f.flags}`);
    if (f.witness) {
      const last = f.witness.samples[f.witness.samples.length - 1];
      msgParts.push(
        `Witness payload: ${f.witness.expression} (${last.steps} VM steps, ${f.witness.empiricalClass})`
      );
    }

    return {
      ruleId: f.ruleId,
      level,
      message: {
        text: msgParts.join(" "),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: f.file,
            },
            region: {
              startLine: f.line,
              startColumn: f.column,
            },
          },
        },
      ],
      properties: {
        severity: f.severity,
        complexity: f.complexity,
        cwe: f.cwe,
        pattern: f.pattern,
        flags: f.flags,
        suggestedFix: f.suggestedFix,
        witness: f.witness
          ? {
              expression: f.witness.expression,
              empiricalClass: f.witness.empiricalClass,
              growthRatio: f.witness.growthRatio,
              samples: f.witness.samples,
            }
          : null,
      },
    };
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "regex-dos-auditor",
            version,
            informationUri: "https://github.com/AI-GrandFather/regex-dos-auditor",
            rules: ruleEntries,
          },
        },
        results,
      },
    ],
  };
}
