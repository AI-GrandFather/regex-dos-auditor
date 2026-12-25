# regex-dos-auditor

[![CI](https://github.com/AI-GrandFather/regex-dos-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/AI-GrandFather/regex-dos-auditor/actions/workflows/ci.yml)
[![Node](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen)](https://nodejs.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-blue)](./package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](./LICENSE)

Zero-dependency Regular Expression Denial of Service (ReDoS / **CWE-1333**) static analyzer, step-bounded backtracking VM, adversarial witness synthesizer, and multi-language source scanner.

![Terminal demo of regex-dos-auditor](docs/demo.svg)

Run it without cloning or installing (Node.js 20 or newer):

```bash
npx github:AI-GrandFather/regex-dos-auditor check "^(\w+\s?)*$"
```

[What changed in the latest version](CHANGELOG.md)

## Why

A single vulnerable regex like `/^([a-zA-Z0-9._-]+)+@/` can stall a Node.js event loop or Python worker for minutes on a 30-character input. Most regex linters either rely on naive string heuristics (causing false positives on safe delimited patterns like `^([a-z]+,)+$`) or run `RegExp.prototype.test()` directly (which can hang your CI runner).

`regex-dos-auditor` combines:

1. **Real Regex Parser & AST** (`src/parser.mjs`) — recursive-descent parser for JS/PCRE syntax (character classes, ranges, shorthands, capturing/non-capturing/named/atomic groups, lookarounds, greedy/lazy/possessive quantifiers, inline flags, backreferences) backed by interval-based Unicode character-set algebra (`src/charset.mjs`).
2. **Static ReDoS Complexity Analyzer** (`src/analyzer.mjs`) — detects nested quantifiers (`O(2^n)`), overlapping alternations under repetition (`O(2^n)`), overlapping adjacent quantifiers (`O(n^k)`), quantified variable-length backreferences, and unanchored wildcard scans, with disjoint-delimiter filtering to suppress false positives and concrete safe rewrite suggestions.
3. **Step-Bounded Instrumented Backtracking VM & Witness Synthesizer** (`src/vm.mjs`, `src/witness.mjs`) — synthesizes adversarial pump strings (`prefix + pump.repeat(k) + suffix`) directly from vulnerable AST subtrees and empirically measures backtracking growth across `k = 8, 12, 16, 20` under a strict `maxSteps` budget so it **never** freezes Node.js.
4. **Multi-Language Source Scanner** (`src/scanner.mjs`) — extracts regex literals and constructor calls from JavaScript, TypeScript, Python (`re.compile`, `re.search`, etc.), and counts Go patterns without reporting them, because Go's RE2 engine always runs in linear time. Findings have exact file/line/column locations, `.redosignore`, and `// redos-ignore-next-line` suppressions.
5. **CI & Executive Reporters** (`src/reporters.mjs`, `src/report-html.mjs`) — ANSI terminal output, JSON, **SARIF 2.1.0** for GitHub Code Scanning, and a standalone zero-CDN interactive HTML dashboard with inline SVG step-growth charts.

## Quickstart

Requires **Node.js 20+**. Zero `npm install` dependencies needed.

```bash
git clone https://github.com/AI-GrandFather/regex-dos-auditor.git
cd regex-dos-auditor

# Audit a single pattern with empirical VM verification
node bin/regex-dos-auditor.mjs check "^(a+)+$"

# Scan the included multi-language examples
node bin/regex-dos-auditor.mjs scan examples

# Generate a standalone interactive HTML dashboard
node bin/regex-dos-auditor.mjs report examples --out redos-report.html

# Generate a SARIF 2.1.0 file for GitHub Code Scanning
node bin/regex-dos-auditor.mjs sarif examples --out redos.sarif
```

## How severity is decided

A pattern is **critical** only when a generated attack string really makes it backtrack exponentially. Slower-than-linear patterns that need a very long input are **low** or **medium**. This keeps CI from failing on patterns that only look risky.

## CLI Reference

```
regex-dos-auditor check <pattern> [--flags <f>] [--json] [--no-vm] [--max-steps <n>] [--fail-on <sev>]
regex-dos-auditor fuzz <pattern> [--flags <f>] [--lengths 6,10,14,18,22] [--max-steps <n>] [--json]
regex-dos-auditor scan <dir|file> [--json] [--sarif <file>] [--html <file>] [--fail-on <sev>] [--ignore <glob>]
regex-dos-auditor report <dir|file> --out <file.html> [--fail-on <sev>]
regex-dos-auditor sarif <dir|file> --out <file.sarif> [--fail-on <sev>]
```

**Exit codes**
- `0` — No findings at or above `--fail-on` (default: `low`)
- `1` — One or more findings at or above `--fail-on`
- `2` — Usage or syntax error

## Sample Output

```text
[CRITICAL] /^(a+)+$/  O(2^n)  (star-height: 2)

  REDOS001 [CWE-1333] Catastrophic nested quantifiers (star-height > 1)
  Reason:  Nested unbounded quantifier '(a+)+' wraps 'a+' without a disjoint delimiter, causing exponential O(2^n) backtracking.
  Fix:     /^a+$/
  Note:    Collapse redundant nested quantifiers into a single repetition.

  Empirical Backtracking VM Verification:
    Payload:    "a".repeat(20) + "!"
    Empirical:  exponential (growth ratio per +4 chars: 15.81x, budget: 100,000 steps)
    k= 8 ->    1,562 steps (255 backtracks)
    k=12 ->   24,606 steps (4,095 backtracks)
    k=16 ->  100,000 steps (16,660 backtracks) [BUDGET EXCEEDED]
    k=20 ->  100,000 steps (16,660 backtracks) [BUDGET EXCEEDED]
```

## GitHub Actions & Code Scanning (SARIF)

```yaml
- name: Run ReDoS audit
  run: node bin/regex-dos-auditor.mjs sarif src --out redos.sarif --fail-on high

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: redos.sarif
```

## Inline Suppression & `.redosignore`

Ignore a specific line in JS/TS/Go/Python:

```js
// redos-ignore-next-line
const legacy = /^(a+)+$/;
```

Or add glob patterns to a `.redosignore` file in the scanned root directory.

## Programmatic API

```js
import { auditRegex, scanPath, formatSarif, generateHtmlReport } from "./src/index.mjs";

const res = auditRegex("^([a-zA-Z0-9._-]+)+$");
console.log(res.severity, res.complexity, res.witness.expression);
```

## Architecture

```
src/
  charset.mjs       Interval-based Unicode character-set algebra
  parser.mjs        Recursive-descent JS/PCRE regex parser & AST serializer
  analyzer.mjs      Static ReDoS detector, disjoint-delimiter filter & rewrite engine
  vm.mjs            Step-bounded NFA bytecode compiler & backtracking VM
  witness.mjs       Adversarial pump synthesizer & empirical growth classifier
  scanner.mjs       Multi-language JS/TS/Python regex extractor (Go is counted only)
  reporters.mjs     Terminal, JSON, and SARIF 2.1.0 formatters
  report-html.mjs   Standalone interactive HTML dashboard with inline SVG charts
bin/
  regex-dos-auditor.mjs  Zero-dependency CLI
```

## License

MIT © 2026 [Mian Muhammad Athar](https://atharbuilds.com)
