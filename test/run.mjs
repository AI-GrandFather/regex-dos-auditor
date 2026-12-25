import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  charset,
  parseRegex,
  parseRegexLiteral,
  serializeAst,
  RegexSyntaxError,
  analyzeRegex,
  compileRegex,
  runVM,
  synthesizeAndVerifyWitness,
  scanPath,
  extractRegexesFromSource,
  formatSarif,
  generateHtmlReport,
  auditRegex,
} from "../src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const CLI = path.join(ROOT, "bin/regex-dos-auditor.mjs");

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed++;
    console.error(`  FAIL  ${name}`);
    console.error("       ", err.stack || err.message);
  }
}

console.log("\nRunning regex-dos-auditor test suite...\n");

// 1. Character set algebra
test("charset algebra: union, intersect, complement, ignoreCase, sampling", () => {
  const digits = charset.shorthand("d");
  const word = charset.shorthand("w");
  assert.equal(charset.overlaps(digits, word), true);
  assert.equal(charset.isSubset(digits, word), true);
  assert.equal(charset.isSubset(word, digits), false);
  const letters = charset.subtract(word, digits);
  assert.equal(charset.contains(letters, "a".codePointAt(0)), true);
  assert.equal(charset.contains(letters, "5".codePointAt(0)), false);
  const sample = charset.sampleChar(digits);
  assert.ok(sample && /^[0-9]$/.test(sample));
  const failCh = charset.sampleNonMatchingChar(word);
  assert.ok(failCh && !/^\w$/.test(failCh));
});

// 2. Parser AST edge cases
test("parser handles groups, char classes, ranges, shorthands, lookarounds, quantifiers & backrefs", () => {
  const ast = parseRegex("^(?<user>[a-z0-9._-]+)(?:@)(?=example\\.com)(\\w+)\\2{1,3}?$", "i");
  assert.equal(ast.type, "Regex");
  assert.equal(ast.groupCount, 2);
  assert.equal(ast.namedGroups.user, 1);
  assert.equal(serializeAst(ast), "^(?<user>[a-z0-9._-]+)(?:@)(?=example\\.com)(\\w+)\\2{1,3}?$");

  const lit = parseRegexLiteral("/foo\\/bar/gi");
  assert.equal(lit.pattern, "foo\\/bar");
  assert.equal(lit.flags, "gi");

  assert.throws(() => parseRegex("(unclosed"), RegexSyntaxError);
  assert.throws(() => parseRegex("[z-a]"), RegexSyntaxError);
});

// 3. Exponential nested quantifier detection + VM witness confirmation
test("detects exponential nested quantifier ^(a+)+$ with safe rewrite and VM blowup confirmation", () => {
  const res = auditRegex("^(a+)+$", { maxSteps: 50_000 });
  assert.equal(res.vulnerable, true);
  assert.equal(res.severity, "critical");
  assert.equal(res.complexity, "O(2^n)");
  assert.equal(res.findings[0].ruleId, "REDOS001");
  assert.equal(res.findings[0].cwe, "CWE-1333");
  assert.equal(res.findings[0].suggestedFix, "^a+$");
  assert.ok(res.witness, "witness should be synthesized");
  assert.equal(res.witness.empiricalClass, "exponential");
  assert.equal(res.witness.confirmed, true);
  assert.ok(res.witness.samples[res.witness.samples.length - 1].steps >= 10_000);
});

// 4. Complex email-like nested quantifier ([a-zA-Z0-9._-]+)+$
test("detects nested quantifier in ^([a-zA-Z0-9._-]+)+$ and never hangs VM", () => {
  const t0 = Date.now();
  const res = auditRegex("^([a-zA-Z0-9._-]+)+$", { maxSteps: 40_000, lengths: [8, 12, 16, 20] });
  const elapsed = Date.now() - t0;
  assert.equal(res.vulnerable, true);
  assert.equal(res.severity, "critical");
  assert.equal(res.witness.empiricalClass, "exponential");
  assert.ok(elapsed < 3000, `VM took too long: ${elapsed}ms`);
});

// 5. Overlapping alternation under repetition: (a|aa)+ and (w|d)+
test("detects overlapping alternation (a|aa)+ and (\w|\d)+ with rewrite suggestions", () => {
  const r1 = auditRegex("^(a|aa)+$", { maxSteps: 40_000 });
  assert.equal(r1.vulnerable, true);
  assert.equal(r1.severity, "critical");
  assert.equal(r1.findings[0].ruleId, "REDOS002");
  assert.equal(r1.witness.empiricalClass, "exponential");

  const r2 = auditRegex("^(\\w|\\d)+$", { maxSteps: 40_000 });
  assert.equal(r2.vulnerable, true);
  assert.equal(r2.findings[0].ruleId, "REDOS002");
  assert.equal(r2.findings[0].suggestedFix, "^\\w+$");
  assert.equal(r2.witness.empiricalClass, "exponential");
});

// 6. Polynomial backtracking: overlapping adjacent quantifiers
test("detects polynomial backtracking in \s+\s+$ and ^[a-z]+[a-z0-9]+$", () => {
  const r1 = auditRegex("^\\s+\\s+$", { maxSteps: 50_000, lengths: [10, 20, 30, 40] });
  assert.equal(r1.vulnerable, true);
  assert.equal(r1.findings[0].ruleId, "REDOS003");
  assert.equal(r1.complexity, "O(n^2)");
  assert.equal(r1.findings[0].suggestedFix, "^\\s{2,}$");
  assert.equal(r1.witness.empiricalClass, "polynomial");

  const r2 = auditRegex("^[a-z]+[a-z0-9]+$", { maxSteps: 50_000, lengths: [10, 20, 30, 40] });
  assert.equal(r2.vulnerable, true);
  assert.equal(r2.findings[0].ruleId, "REDOS003");
  assert.equal(r2.findings[0].suggestedFix, "^[a-z][a-z0-9]+$");
});

// 7. Cubic polynomial O(n^3) severity escalation
test("classifies 3 adjacent overlapping quantifiers as O(n^3) high severity", () => {
  const r = analyzeRegex("^a+a+a+$");
  assert.equal(r.vulnerable, true);
  assert.equal(r.severity, "high");
  assert.equal(r.complexity, "O(n^3)");
});

// 8. Safe regexes & disjoint-delimiter false-positive avoidance
test("does not false-positive on safe linear regexes or disjoint-delimited nested quantifiers", () => {
  const safePatterns = [
    "^[a-z0-9-]+$",
    "^\\d{4}-\\d{2}-\\d{2}$",
    "^([a-z0-9-]+\\.)+[a-z]{2,63}$",
    "^([a-z]+,)+[a-z]+$",
    "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    "^(?>a+)+$", // atomic group is safe
    "^(a++)+$",  // possessive inner quantifier is safe
  ];
  for (const pat of safePatterns) {
    const r = analyzeRegex(pat);
    assert.equal(r.vulnerable, false, `False positive on safe pattern: ${pat}`);
  }
});

// 9. Backtracking VM correctness on matches & non-matches
test("backtracking VM matches valid inputs and rejects non-matching inputs accurately", () => {
  const compiled = compileRegex(parseRegex("^([a-z]+)-\\1$"));
  assert.equal(runVM(compiled, "abc-abc").matched, true);
  assert.equal(runVM(compiled, "abc-def").matched, false);

  const la = compileRegex(parseRegex("^(?=.*[0-9])[a-z0-9]{4,}$"));
  assert.equal(runVM(la, "abc1").matched, true);
  assert.equal(runVM(la, "abcd").matched, false);
});

// 10. Multi-language source extractor (JS, TS, Python, Go)
test("extracts regexes accurately across JS, TS, Python, and Go without confusing division", () => {
  const js = `
    const ratio = total / count / 2;
    const re1 = /^(a+)+$/i;
    const re2 = new RegExp("^(\\\\w|\\\\d)+$", "m");
  `;
  const jsRes = extractRegexesFromSource(js, "javascript");
  assert.equal(jsRes.length, 2);
  assert.equal(jsRes[0].pattern, "^(a+)+$");
  assert.equal(jsRes[0].flags, "i");
  assert.equal(jsRes[1].pattern, "^(\\w|\\d)+$");
  assert.equal(jsRes[1].flags, "m");

  const py = 'P = re.compile(r"^(\\w|\\d)+$", re.IGNORECASE)\n';
  const pyRes = extractRegexesFromSource(py, "python");
  assert.equal(pyRes.length, 1);
  assert.equal(pyRes[0].pattern, "^(\\w|\\d)+$");
  assert.equal(pyRes[0].flags, "i");

  const go = 'var r = regexp.MustCompile(`^([a-z]+)+$`)\n';
  const goRes = extractRegexesFromSource(go, "go");
  assert.equal(goRes.length, 1);
  assert.equal(goRes[0].pattern, "^([a-z]+)+$");
});

// 11. Directory scan of examples/ + inline suppression
test("severity follows VM evidence: safe lookalikes are low, real attacks stay critical", () => {
  const safe = ["^(?: {0,3}(?:(?:[*+-]|\\d{1,9}[.)])[ \\t]+|>[ \\t]?))+", "^(?:[ \\t]*(?:\\n|$))+", "(a+)+", "^([a-z]+,)+$"];
  for (const p of safe) assert.ok(["low", "none"].includes(auditRegex(p).severity), `false alarm on ${p}`);
  const attacks = ["^(a+)+$", "(a|aa)+$", "(x+x+)+y", "^(\\w+\\s?)*$", "^(?:\\w+[.-]?)+@x$", "^(?:a?b?)*c$"];
  for (const p of attacks) assert.equal(auditRegex(p).severity, "critical", `missed ${p}`);
});

test("scans examples/ across JS, TS, Python, Go and respects redos-ignore-next-line", () => {
  const scan = scanPath(path.join(ROOT, "examples"), { maxSteps: 30_000 });
  assert.equal(scan.summary.filesScanned, 4);
  assert.ok(scan.summary.suppressed >= 1, "should suppress redos-ignore-next-line");
  assert.ok(scan.summary.totalFindings >= 5, `expected >= 5 findings, got ${scan.summary.totalFindings}`);
  const langs = new Set(scan.findings.map((f) => f.language));
  assert.ok(langs.has("javascript"));
  assert.ok(langs.has("typescript"));
  assert.ok(langs.has("python"));
  // Go uses RE2 (linear time): its regexes are counted but never reported
  assert.ok(!langs.has("go"));
  assert.ok(scan.summary.linearEngine > 0);
});

// 12. SARIF 2.1.0 schema validation
test("generates valid SARIF 2.1.0 output with CWE-1333 rules and exact locations", () => {
  const scan = scanPath(path.join(ROOT, "examples"), { maxSteps: 20_000 });
  const sarif = formatSarif(scan, { version: "1.0.0" });
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.$schema, "https://json.schemastore.org/sarif-2.1.0.json");
  assert.equal(sarif.runs.length, 1);
  const run = sarif.runs[0];
  assert.equal(run.tool.driver.name, "regex-dos-auditor");
  assert.ok(run.tool.driver.rules.length >= 5);
  assert.equal(run.results.length, scan.findings.length);
  for (const r of run.results) {
    assert.ok(r.ruleId.startsWith("REDOS"));
    assert.ok(["error", "warning", "note"].includes(r.level));
    const loc = r.locations[0].physicalLocation;
    assert.ok(loc.artifactLocation.uri.length > 0);
    assert.ok(loc.region.startLine >= 1);
    assert.ok(loc.region.startColumn >= 1);
  }
});

// 13. HTML report generation + inline <script> syntax check via new Function()
test("generates standalone HTML dashboard with valid inline JS and SVG step charts", () => {
  const scan = scanPath(path.join(ROOT, "examples"), { maxSteps: 20_000 });
  const html = generateHtmlReport(scan);
  assert.ok(html.startsWith("<!DOCTYPE html>"));
  assert.ok(!html.includes("https://cdn."), "must have zero external CDNs");
  assert.ok(html.includes("<svg "), "must include inline SVG step-growth charts");

  // Extract every <script> block and verify valid JS syntax with new Function
  const scriptMatches = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  assert.ok(scriptMatches.length >= 1, "expected inline <script>");
  for (const m of scriptMatches) {
    assert.doesNotThrow(() => new Function(m[1]), "inline HTML <script> failed syntax check");
  }
});

// 14. CLI check, scan, report, sarif, JSON output & exit codes
test("CLI commands return proper exit codes (0 clean, 1 findings, 2 usage error) and valid JSON", () => {
  // Clean pattern -> exit 0
  const safeOut = execFileSync(process.execPath, [CLI, "check", "^[a-z0-9-]+$", "--json"], {
    encoding: "utf8",
  });
  const safeJson = JSON.parse(safeOut);
  assert.equal(safeJson.vulnerable, false);

  // Vulnerable pattern -> exit 1
  let vulnExit = 0;
  let vulnOut = "";
  try {
    execFileSync(process.execPath, [CLI, "check", "^(a+)+$", "--json", "--max-steps", "20000"], {
      encoding: "utf8",
    });
  } catch (err) {
    vulnExit = err.status;
    vulnOut = err.stdout;
  }
  assert.equal(vulnExit, 1);
  const vulnJson = JSON.parse(vulnOut);
  assert.equal(vulnJson.severity, "critical");
  assert.equal(vulnJson.witness.empiricalClass, "exponential");

  // Usage error -> exit 2
  let usageExit = 0;
  try {
    execFileSync(process.execPath, [CLI, "unknown-cmd"], { encoding: "utf8", stdio: "pipe" });
  } catch (err) {
    usageExit = err.status;
  }
  assert.equal(usageExit, 2);

  // report & sarif file generation in temp dir
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "redos-test-"));
  const htmlPath = path.join(tmpDir, "dash.html");
  const sarifPath = path.join(tmpDir, "out.sarif");
  try {
    try {
      execFileSync(process.execPath, [CLI, "report", path.join(ROOT, "examples"), "--out", htmlPath, "--max-steps", "15000"], {
        encoding: "utf8",
      });
    } catch (err) {
      assert.equal(err.status, 1);
    }
    assert.ok(fs.existsSync(htmlPath));
    assert.ok(fs.readFileSync(htmlPath, "utf8").includes("regex-dos-auditor"));

    try {
      execFileSync(process.execPath, [CLI, "sarif", path.join(ROOT, "examples"), "--out", sarifPath, "--max-steps", "15000"], {
        encoding: "utf8",
      });
    } catch (err) {
      assert.equal(err.status, 1);
    }
    assert.ok(fs.existsSync(sarifPath));
    assert.equal(JSON.parse(fs.readFileSync(sarifPath, "utf8")).version, "2.1.0");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// 15. .redosignore support
test("respects .redosignore patterns in scanned directories", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "redos-ign-"));
  try {
    fs.writeFileSync(path.join(tmpDir, ".redosignore"), "ignored.js\n");
    fs.writeFileSync(path.join(tmpDir, "ignored.js"), "const a = /^(a+)+$/;\n");
    fs.writeFileSync(path.join(tmpDir, "kept.js"), "const b = /^[a-z]+$/;\n");
    const scan = scanPath(tmpDir);
    assert.equal(scan.summary.filesScanned, 1);
    assert.equal(scan.summary.totalFindings, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

console.log(`\nResults: ${passed} passed, ${failed} failed (total ${passed + failed})\n`);
if (failed > 0) process.exitCode = 1;
