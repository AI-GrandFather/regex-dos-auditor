/**
 * Multi-language source code scanner for regex extraction & ReDoS auditing.
 * Supports JavaScript/TypeScript (.js, .mjs, .cjs, .jsx, .ts, .tsx, .mts, .cts),
 * Python (.py), and Go (.go), plus .redosignore and inline suppression comments.
 */

import fs from "node:fs";
import path from "node:path";
import { analyzeRegex } from "./analyzer.mjs";
import { confirmFindings } from "./witness.mjs";

const DEFAULT_IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "out",
  "coverage",
  ".next",
  ".nuxt",
  "vendor",
  "__pycache__",
  ".venv",
  "venv",
  "target",
]);

// Go's regexp package is RE2-based and guarantees linear time, so backtracking cannot occur.
const LINEAR_TIME_LANGS = new Set(["go"]);

const EXT_TO_LANG = new Map([
  [".js", "javascript"],
  [".mjs", "javascript"],
  [".cjs", "javascript"],
  [".jsx", "javascript"],
  [".ts", "typescript"],
  [".tsx", "typescript"],
  [".mts", "typescript"],
  [".cts", "typescript"],
  [".py", "python"],
  [".go", "go"],
]);

/**
 * Scan a file or directory recursively for vulnerable regular expressions.
 * @param {string} targetPath
 * @param {{ ignore?: string[], maxSteps?: number, runVm?: boolean }} [options]
 */
export function scanPath(targetPath, options = {}) {
  const absTarget = path.resolve(targetPath);
  const stat = fs.statSync(absTarget);
  const rootDir = stat.isDirectory() ? absTarget : path.dirname(absTarget);

  const ignorePatterns = [...(options.ignore || []), ...loadRedosIgnore(rootDir)];
  const files = stat.isDirectory()
    ? collectFiles(absTarget, rootDir, ignorePatterns)
    : [absTarget];

  const runVm = options.runVm ?? true;
  const maxSteps = options.maxSteps ?? 100_000;

  let regexesFound = 0;
  let suppressed = 0;
  let parseErrors = 0;
  let linearEngine = 0;
  const findings = [];

  for (const file of files) {
    const ext = path.extname(file).toLowerCase();
    const language = EXT_TO_LANG.get(ext);
    if (!language) continue;

    let content;
    try {
      content = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }

    const extracted = extractRegexesFromSource(content, language);
    if (LINEAR_TIME_LANGS.has(language)) {
      regexesFound += extracted.length;
      linearEngine += extracted.length;
      continue;
    }
    const lines = content.split(/\r?\n/);
    const relFile = path.relative(rootDir, file) || path.basename(file);

    for (const item of extracted) {
      regexesFound++;
      if (isSuppressed(lines, item.line)) {
        suppressed++;
        continue;
      }

      let analysis;
      try {
        analysis = analyzeRegex(item.pattern, item.flags);
      } catch {
        parseErrors++;
        continue;
      }

      if (!analysis.vulnerable) continue;

      const { primary, witness, severity, complexity } = runVm
        ? confirmFindings(analysis, { maxSteps })
        : { primary: analysis.findings[0], witness: null, severity: analysis.severity, complexity: analysis.complexity };

      findings.push({
        file: relFile.replaceAll("\\", "/"),
        absolutePath: file,
        line: item.line,
        column: item.column,
        language,
        pattern: item.pattern,
        flags: item.flags,
        sourceSnippet: (lines[item.line - 1] || "").trim(),
        severity,
        complexity,
        confirmed: witness ? witness.confirmed : null,
        starHeight: analysis.starHeight,
        ruleId: primary.ruleId,
        ruleName: primary.ruleName,
        cwe: primary.cwe,
        title: primary.title,
        message: primary.message,
        suggestedFix: primary.suggestedFix,
        fixExplanation: primary.fixExplanation,
        allIssues: analysis.findings.map((f) => ({
          ruleId: f.ruleId,
          ruleName: f.ruleName,
          severity: f.severity,
          complexity: f.complexity,
          snippet: f.snippet,
          message: f.message,
          suggestedFix: f.suggestedFix,
        })),
        witness,
      });
    }
  }

  const summary = {
    filesScanned: files.length,
    regexesFound,
    suppressed,
    parseErrors,
    linearEngine,
    totalFindings: findings.length,
    bySeverity: {
      critical: findings.filter((f) => f.severity === "critical").length,
      high: findings.filter((f) => f.severity === "high").length,
      medium: findings.filter((f) => f.severity === "medium").length,
      low: findings.filter((f) => f.severity === "low").length,
    },
  };

  return { rootDir, summary, findings };
}

function loadRedosIgnore(rootDir) {
  const ignorePath = path.join(rootDir, ".redosignore");
  if (!fs.existsSync(ignorePath)) return [];
  try {
    return fs
      .readFileSync(ignorePath, "utf8")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#"));
  } catch {
    return [];
  }
}

function matchesGlob(relPath, pattern) {
  const normalized = relPath.replaceAll("\\", "/");
  const cleanPat = pattern.replace(/\/$/, "");
  if (normalized === cleanPat || normalized.startsWith(cleanPat + "/")) return true;
  const escaped = cleanPat
    .replace(/[.+^$()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, "___GLOBSTAR___")
    .replace(/\*/g, "[^/]*")
    .replace(/___GLOBSTAR___/g, ".*")
    .replace(/\?/g, "[^/]");
  return new RegExp("^" + escaped + "$").test(normalized);
}

function collectFiles(dir, rootDir, ignorePatterns) {
  const out = [];
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    if (entry.isDirectory() && DEFAULT_IGNORED_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    const rel = path.relative(rootDir, full).replaceAll("\\", "/");
    if (ignorePatterns.some((p) => matchesGlob(rel, p))) continue;
    if (entry.isDirectory()) {
      out.push(...collectFiles(full, rootDir, ignorePatterns));
    } else if (entry.isFile() && EXT_TO_LANG.has(path.extname(entry.name).toLowerCase())) {
      out.push(full);
    }
  }
  return out;
}

function isSuppressed(lines, lineNum) {
  const cur = lines[lineNum - 1] || "";
  const prev = lines[lineNum - 2] || "";
  if (/redos-ignore(?!-next-line)/i.test(cur)) return true;
  if (/redos-ignore-next-line/i.test(prev)) return true;
  return false;
}

/**
 * Extract regex patterns with 1-based line and column from source code.
 * @param {string} source
 * @param {"javascript"|"typescript"|"python"|"go"} language
 */
export function extractRegexesFromSource(source, language) {
  if (language === "javascript" || language === "typescript") {
    return extractJsRegexes(source);
  }
  if (language === "python") {
    return extractPythonRegexes(source);
  }
  if (language === "go") {
    return extractGoRegexes(source);
  }
  return [];
}

function offsetToLineCol(source, offset) {
  let line = 1;
  let lastNl = -1;
  for (let i = 0; i < offset; i++) {
    if (source[i] === "\n") {
      line++;
      lastNl = i;
    }
  }
  return { line, column: offset - lastNl };
}

const REGEX_PRECEDING_KEYWORDS = new Set([
  "return", "case", "throw", "in", "of", "typeof", "void", "delete", "new", "yield", "await", "else", "do",
]);

function extractJsRegexes(src) {
  const results = [];
  let i = 0;
  let prevTokenType = "punct";

  while (i < src.length) {
    const ch = src[i];

    if (/\s/.test(ch)) {
      i++;
      continue;
    }

    if (ch === "/" && src[i + 1] === "/") {
      const nl = src.indexOf("\n", i + 2);
      i = nl === -1 ? src.length : nl + 1;
      continue;
    }

    if (ch === "/" && src[i + 1] === "*") {
      const end = src.indexOf("*/", i + 2);
      i = end === -1 ? src.length : end + 2;
      continue;
    }

    if (ch === "'" || ch === '"' || ch === "`") {
      i = scanJsString(src, i, ch);
      prevTokenType = "value";
      continue;
    }

    if (ch === "/" && (prevTokenType === "punct" || prevTokenType === "keyword")) {
      const lit = tryScanJsRegexLiteral(src, i);
      if (lit) {
        const { line, column } = offsetToLineCol(src, i);
        results.push({
          pattern: lit.pattern,
          flags: lit.flags,
          line,
          column,
        });
        i = lit.end;
        prevTokenType = "value";
        continue;
      }
    }

    if (/[A-Za-z_$]/.test(ch)) {
      const start = i;
      while (i < src.length && /[A-Za-z0-9_$]/.test(src[i])) i++;
      const word = src.slice(start, i);

      if (word === "RegExp") {
        const call = tryScanRegExpConstructor(src, i);
        if (call) {
          const { line, column } = offsetToLineCol(src, start);
          results.push({
            pattern: call.pattern,
            flags: call.flags,
            line,
            column,
          });
          i = call.end;
          prevTokenType = "value";
          continue;
        }
      }

      prevTokenType = REGEX_PRECEDING_KEYWORDS.has(word) ? "keyword" : "ident";
      continue;
    }

    if (/[0-9]/.test(ch)) {
      while (i < src.length && /[0-9a-fA-FxXoObB._]/.test(src[i])) i++;
      prevTokenType = "value";
      continue;
    }

    if (ch === ")" || ch === "]" || ch === "}") {
      prevTokenType = "value";
      i++;
      continue;
    }

    prevTokenType = "punct";
    i++;
  }

  return results;
}

function scanJsString(src, start, quote) {
  let i = start + 1;
  while (i < src.length) {
    if (src[i] === "\\") {
      i += 2;
      continue;
    }
    if (src[i] === quote) return i + 1;
    i++;
  }
  return src.length;
}

function tryScanJsRegexLiteral(src, start) {
  let i = start + 1;
  let inClass = false;
  while (i < src.length) {
    const ch = src[i];
    if (ch === "\n" || ch === "\r") return null;
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (ch === "[") {
      inClass = true;
      i++;
      continue;
    }
    if (ch === "]") {
      inClass = false;
      i++;
      continue;
    }
    if (ch === "/" && !inClass) {
      const pattern = src.slice(start + 1, i);
      if (pattern.length === 0) return null;
      i++;
      let flags = "";
      while (i < src.length && /[gimsuydv]/.test(src[i])) {
        flags += src[i++];
      }
      return { pattern, flags, end: i };
    }
    i++;
  }
  return null;
}

function tryScanRegExpConstructor(src, pos) {
  let i = pos;
  while (i < src.length && /\s/.test(src[i])) i++;
  if (src[i] !== "(") return null;
  i++;
  while (i < src.length && /\s/.test(src[i])) i++;

  const q1 = src[i];
  if (q1 !== '"' && q1 !== "'") return null;
  const end1 = scanJsString(src, i, q1);
  const rawPat = src.slice(i + 1, end1 - 1);
  const pattern = unescapeJsString(rawPat);
  i = end1;

  let flags = "";
  while (i < src.length && /\s/.test(src[i])) i++;
  if (src[i] === ",") {
    i++;
    while (i < src.length && /\s/.test(src[i])) i++;
    const q2 = src[i];
    if (q2 === '"' || q2 === "'") {
      const end2 = scanJsString(src, i, q2);
      flags = src.slice(i + 1, end2 - 1);
      i = end2;
    }
  }
  while (i < src.length && /\s/.test(src[i])) i++;
  if (src[i] === ")") i++;
  return { pattern, flags, end: i };
}

function unescapeJsString(raw) {
  let out = "";
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] === "\\" && i + 1 < raw.length) {
      const next = raw[++i];
      if (next === "n") out += "\n";
      else if (next === "r") out += "\r";
      else if (next === "t") out += "\t";
      else if (next === "\\") out += "\\";
      else if (next === '"' || next === "'") out += next;
      else out += "\\" + next;
    } else {
      out += raw[i];
    }
  }
  return out;
}

function extractPythonRegexes(src) {
  const results = [];
  const callRe = /\bre\.(?:compile|match|search|fullmatch|findall|finditer|sub|split)\s*\(\s*(r?)(?:("""|''')|(["']))/g;
  let m;
  while ((m = callRe.exec(src)) !== null) {
    const isRaw = m[1] === "r";
    const quote = m[2] || m[3];
    const strStart = callRe.lastIndex;
    let end = -1;
    if (quote.length === 3) {
      end = src.indexOf(quote, strStart);
    } else {
      let i = strStart;
      while (i < src.length) {
        if (src[i] === "\\") { i += 2; continue; }
        if (src[i] === quote) { end = i; break; }
        if (src[i] === "\n") break;
        i++;
      }
    }
    if (end === -1) continue;
    const rawContent = src.slice(strStart, end);
    const pattern = isRaw ? rawContent : unescapeJsString(rawContent);
    const { line, column } = offsetToLineCol(src, m.index);
    const tail = src.slice(end + quote.length, end + quote.length + 80);
    let flags = "";
    if (/re\.(?:IGNORECASE|I)\b/.test(tail)) flags += "i";
    if (/re\.(?:MULTILINE|M)\b/.test(tail)) flags += "m";
    if (/re\.(?:DOTALL|S)\b/.test(tail)) flags += "s";
    results.push({ pattern, flags, line, column });
  }
  return results;
}

function extractGoRegexes(src) {
  const results = [];
  const callRe = /\bregexp\.(?:MustCompile|Compile|MustCompilePOSIX|CompilePOSIX|MatchString)\s*\(\s*(`|")/g;
  let m;
  while ((m = callRe.exec(src)) !== null) {
    const quote = m[1];
    const strStart = callRe.lastIndex;
    let end = -1;
    if (quote === "`") {
      end = src.indexOf("`", strStart);
    } else {
      let i = strStart;
      while (i < src.length) {
        if (src[i] === "\\") { i += 2; continue; }
        if (src[i] === '"') { end = i; break; }
        if (src[i] === "\n") break;
        i++;
      }
    }
    if (end === -1) continue;
    const rawContent = src.slice(strStart, end);
    const pattern = quote === "`" ? rawContent : unescapeJsString(rawContent);
    const { line, column } = offsetToLineCol(src, m.index);
    results.push({ pattern, flags: "", line, column });
  }
  return results;
}
