#!/usr/bin/env node
/**
 * regex-dos-auditor CLI
 * Exit codes:
 *   0 - Clean (or no findings at/above --fail-on threshold)
 *   1 - Findings detected at/above --fail-on threshold
 *   2 - Usage or parse error
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  auditRegex,
  scanPath,
  SEVERITY_RANK,
  formatCheckTerminal,
  formatScanTerminal,
  formatJson,
  formatSarif,
  generateHtmlReport,
} from "../src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../package.json"), "utf8"));

const HELP = `regex-dos-auditor v${pkg.version}
Zero-dependency ReDoS static analyzer, step-bounded backtracking VM, and multi-language scanner.

Usage:
  regex-dos-auditor check <pattern> [options]
  regex-dos-auditor fuzz <pattern> [options]
  regex-dos-auditor scan <dir|file> [options]
  regex-dos-auditor report <dir|file> --out <file.html> [options]
  regex-dos-auditor sarif <dir|file> --out <file.sarif> [options]

Options:
  --flags <flags>        Regex flags for check/fuzz (e.g. i, m, s)
  --out <path>           Output file path (for report/sarif)
  --json                 Emit JSON output to stdout
  --sarif <path>         Also write SARIF 2.1.0 report during scan
  --html <path>          Also write interactive HTML dashboard during scan
  --fail-on <severity>   Exit 1 if findings >= severity (critical|high|medium|low) [default: low]
  --max-steps <n>        VM step budget per witness run [default: 100000]
  --lengths <a,b,c,...>  Pump lengths for fuzz/check [default: 8,12,16,20]
  --ignore <glob>        Ignore glob pattern during scan (repeatable)
  --no-vm                Skip empirical backtracking VM verification
  -v, --version          Print version
  -h, --help             Print this help
`;

function parseArgs(argv) {
  const positionals = [];
  const opts = {
    flags: "",
    out: null,
    json: false,
    sarif: null,
    html: null,
    failOn: "low",
    maxSteps: 100_000,
    lengths: null,
    ignore: [],
    runVm: true,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      opts.help = true;
    } else if (arg === "-v" || arg === "--version") {
      opts.version = true;
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--no-vm") {
      opts.runVm = false;
    } else if (arg === "--flags") {
      opts.flags = argv[++i] ?? "";
    } else if (arg === "--out" || arg === "-o") {
      opts.out = argv[++i] ?? null;
    } else if (arg === "--sarif") {
      opts.sarif = argv[++i] ?? null;
    } else if (arg === "--html") {
      opts.html = argv[++i] ?? null;
    } else if (arg === "--fail-on") {
      opts.failOn = (argv[++i] ?? "").toLowerCase();
    } else if (arg === "--max-steps") {
      opts.maxSteps = Number(argv[++i]);
    } else if (arg === "--lengths") {
      const raw = argv[++i] ?? "";
      opts.lengths = raw
        .split(",")
        .map((n) => Number(n.trim()))
        .filter((n) => Number.isFinite(n) && n > 0);
    } else if (arg === "--ignore") {
      opts.ignore.push(argv[++i] ?? "");
    } else if (arg.startsWith("-")) {
      throw new UsageError(`Unknown option: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }

  if (!["critical", "high", "medium", "low"].includes(opts.failOn)) {
    throw new UsageError(`Invalid --fail-on value '${opts.failOn}'. Expected critical|high|medium|low.`);
  }
  if (!Number.isFinite(opts.maxSteps) || opts.maxSteps < 100) {
    throw new UsageError("Invalid --max-steps value. Must be >= 100.");
  }

  return { command: positionals[0], target: positionals[1], opts };
}

class UsageError extends Error {
  constructor(msg) {
    super(msg);
    this.name = "UsageError";
  }
}

function exceedsThreshold(severity, failOn) {
  return (SEVERITY_RANK[severity] || 0) >= (SEVERITY_RANK[failOn] || 1);
}

function main() {
  let parsed;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\nRun 'regex-dos-auditor --help' for usage.\n`);
    process.exitCode = 2;
    return;
  }

  const { command, target, opts } = parsed;

  if (opts.version) {
    process.stdout.write(`${pkg.version}\n`);
    return;
  }
  if (opts.help || !command) {
    process.stdout.write(HELP);
    process.exitCode = command ? 0 : 2;
    return;
  }

  try {
    if (command === "check" || command === "fuzz") {
      if (!target) throw new UsageError(`Missing <pattern> for '${command}' command.`);
      const lengths = opts.lengths || (command === "fuzz" ? [6, 10, 14, 18, 22] : [8, 12, 16, 20]);
      const result = auditRegex(target, {
        flags: opts.flags,
        maxSteps: opts.maxSteps,
        lengths,
        runVm: command === "fuzz" ? true : opts.runVm,
      });

      if (opts.json) {
        process.stdout.write(formatJson(result));
      } else {
        process.stdout.write(formatCheckTerminal(result));
      }
      process.exitCode = result.vulnerable && exceedsThreshold(result.severity, opts.failOn) ? 1 : 0;
      return;
    }

    if (command === "scan" || command === "report" || command === "sarif") {
      if (!target) throw new UsageError(`Missing <dir|file> for '${command}' command.`);
      if (!fs.existsSync(target)) throw new UsageError(`Target path does not exist: ${target}`);

      const scanResult = scanPath(target, {
        ignore: opts.ignore,
        maxSteps: opts.maxSteps,
        runVm: opts.runVm,
      });

      if (command === "report") {
        if (!opts.out) throw new UsageError("Missing required --out <file.html> for 'report' command.");
        fs.mkdirSync(path.dirname(path.resolve(opts.out)), { recursive: true });
        fs.writeFileSync(opts.out, generateHtmlReport(scanResult), "utf8");
        process.stdout.write(`Wrote HTML dashboard to ${opts.out} (${scanResult.findings.length} findings)\n`);
      } else if (command === "sarif") {
        if (!opts.out) throw new UsageError("Missing required --out <file.sarif> for 'sarif' command.");
        fs.mkdirSync(path.dirname(path.resolve(opts.out)), { recursive: true });
        fs.writeFileSync(
          opts.out,
          JSON.stringify(formatSarif(scanResult, { version: pkg.version }), null, 2) + "\n",
          "utf8"
        );
        process.stdout.write(`Wrote SARIF 2.1.0 report to ${opts.out} (${scanResult.findings.length} findings)\n`);
      } else {
        if (opts.sarif) {
          fs.mkdirSync(path.dirname(path.resolve(opts.sarif)), { recursive: true });
          fs.writeFileSync(
            opts.sarif,
            JSON.stringify(formatSarif(scanResult, { version: pkg.version }), null, 2) + "\n",
            "utf8"
          );
        }
        if (opts.html) {
          fs.mkdirSync(path.dirname(path.resolve(opts.html)), { recursive: true });
          fs.writeFileSync(opts.html, generateHtmlReport(scanResult), "utf8");
        }
        if (opts.json) {
          process.stdout.write(formatJson(scanResult));
        } else {
          process.stdout.write(formatScanTerminal(scanResult));
        }
      }

      const hasFail = scanResult.findings.some((f) => exceedsThreshold(f.severity, opts.failOn));
      process.exitCode = hasFail ? 1 : 0;
      return;
    }

    throw new UsageError(`Unknown command: ${command}`);
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exitCode = 2;
  }
}

main();
