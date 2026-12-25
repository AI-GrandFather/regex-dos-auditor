/**
 * Standalone interactive HTML dashboard generator for regex-dos-auditor.
 * Zero external CDN dependencies. Supports dark/light theme, live search, severity &
 * language filters, inline SVG step-growth charts, and one-click witness/fix copy.
 */

function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function safeJsonEmbed(obj) {
  return JSON.stringify(obj)
    .replaceAll("<", "\\u003c")
    .replaceAll(">", "\\u003e")
    .replaceAll("&", "\\u0026")
    .replaceAll("\u2028", "\\u2028")
    .replaceAll("\u2029", "\\u2029");
}

/**
 * Render an inline SVG step-growth chart for a finding's VM witness samples.
 */
export function renderStepChartSvg(witness) {
  if (!witness || !witness.samples || witness.samples.length < 2) {
    return "";
  }
  const w = 320;
  const h = 110;
  const padL = 44;
  const padR = 14;
  const padT = 14;
  const padB = 24;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  const samples = witness.samples;
  const minK = samples[0].k;
  const maxK = samples[samples.length - 1].k;
  const maxSteps = Math.max(10, ...samples.map((s) => s.steps));

  const xOf = (k) =>
    padL + (maxK === minK ? 0 : ((k - minK) / (maxK - minK)) * plotW);
  const yOf = (steps) =>
    padT + plotH - (steps / maxSteps) * plotH;

  const pts = samples.map((s) => `${xOf(s.k).toFixed(1)},${yOf(s.steps).toFixed(1)}`).join(" ");
  const areaPts = `${xOf(minK).toFixed(1)},${(padT + plotH).toFixed(1)} ${pts} ${xOf(maxK).toFixed(1)},${(padT + plotH).toFixed(1)}`;

  const strokeColor =
    witness.empiricalClass === "exponential"
      ? "#ef4444"
      : witness.empiricalClass === "polynomial"
      ? "#f59e0b"
      : "#10b981";

  const dots = samples
    .map((s) => {
      const cx = xOf(s.k).toFixed(1);
      const cy = yOf(s.steps).toFixed(1);
      return `<circle cx="${cx}" cy="${cy}" r="3.5" fill="${strokeColor}"><title>k=${s.k}: ${s.steps.toLocaleString()} steps${s.aborted ? " (budget cap)" : ""}</title></circle>`;
    })
    .join("");

  const xLabels = samples
    .map((s) => `<text x="${xOf(s.k).toFixed(1)}" y="${h - 6}" text-anchor="middle" class="chart-axis">k=${s.k}</text>`)
    .join("");

  const yMaxLabel = maxSteps >= 1000 ? `${(maxSteps / 1000).toFixed(0)}k` : String(maxSteps);

  return `<svg viewBox="0 0 ${w} ${h}" class="step-chart" role="img" aria-label="VM step growth chart">
    <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT + plotH}" class="chart-grid" />
    <line x1="${padL}" y1="${padT + plotH}" x2="${w - padR}" y2="${padT + plotH}" class="chart-grid" />
    <text x="${padL - 6}" y="${padT + 4}" text-anchor="end" class="chart-axis">${yMaxLabel}</text>
    <text x="${padL - 6}" y="${padT + plotH}" text-anchor="end" class="chart-axis">0</text>
    <polygon points="${areaPts}" fill="${strokeColor}" fill-opacity="0.14" />
    <polyline points="${pts}" fill="none" stroke="${strokeColor}" stroke-width="2.2" stroke-linejoin="round" />
    ${dots}
    ${xLabels}
  </svg>`;
}

/**
 * Generate a complete standalone HTML report string from a scan result.
 * @param {object} scanResult
 */
export function generateHtmlReport(scanResult) {
  const { summary, findings, rootDir } = scanResult;
  const generatedAt = new Date().toISOString();

  const clientData = findings.map((f, idx) => ({
    id: idx,
    file: f.file,
    line: f.line,
    column: f.column,
    language: f.language,
    pattern: f.pattern,
    flags: f.flags,
    severity: f.severity,
    complexity: f.complexity,
    ruleId: f.ruleId,
    cwe: f.cwe,
    title: f.title,
    message: f.message,
    sourceSnippet: f.sourceSnippet,
    suggestedFix: f.suggestedFix,
    fixExplanation: f.fixExplanation,
    witnessExpr: f.witness ? f.witness.expression : "",
    witnessClass: f.witness ? f.witness.empiricalClass : "",
    witnessGrowth: f.witness ? f.witness.growthRatio : 0,
    chartSvg: renderStepChartSvg(f.witness),
  }));

  const languages = [...new Set(findings.map((f) => f.language))].sort();

  const cardsHtml = clientData
    .map(
      (f) => `
      <article class="card sev-${escapeHtml(f.severity)}" data-sev="${escapeHtml(f.severity)}" data-lang="${escapeHtml(f.language)}" data-search="${escapeHtml((f.file + " " + f.pattern + " " + f.ruleId + " " + f.message).toLowerCase())}">
        <div class="card-head">
          <div class="badges">
            <span class="badge badge-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span>
            <span class="badge badge-mono">${escapeHtml(f.complexity)}</span>
            <span class="badge badge-muted">${escapeHtml(f.ruleId)} · ${escapeHtml(f.cwe)}</span>
            <span class="badge badge-muted">${escapeHtml(f.language)}</span>
          </div>
          <div class="location">${escapeHtml(f.file)}:${f.line}:${f.column}</div>
        </div>
        <h3 class="card-title">${escapeHtml(f.title)}</h3>
        <p class="card-msg">${escapeHtml(f.message)}</p>
        <div class="code-block">
          <div class="code-label">Vulnerable Pattern</div>
          <code>/${escapeHtml(f.pattern)}/${escapeHtml(f.flags)}</code>
        </div>
        ${f.suggestedFix ? `
        <div class="code-block fix-block">
          <div class="code-label">
            <span>Suggested Safe Rewrite</span>
            <button type="button" class="copy-btn" data-copy="${escapeHtml("/" + f.suggestedFix + "/" + f.flags)}">Copy Fix</button>
          </div>
          <code>/${escapeHtml(f.suggestedFix)}/${escapeHtml(f.flags)}</code>
          <div class="fix-note">${escapeHtml(f.fixExplanation || "")}</div>
        </div>` : ""}
        ${f.witnessExpr ? `
        <div class="witness-row">
          <div class="witness-meta">
            <div class="code-label">
              <span>Adversarial Witness (${escapeHtml(f.witnessClass)}, ${f.witnessGrowth}x / +4 chars)</span>
              <button type="button" class="copy-btn" data-copy="${escapeHtml(f.witnessExpr)}">Copy Witness</button>
            </div>
            <code class="witness-code">${escapeHtml(f.witnessExpr)}</code>
          </div>
          <div class="witness-chart">${f.chartSvg}</div>
        </div>` : ""}
      </article>`
    )
    .join("\n");

  return `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>regex-dos-auditor — ReDoS Security Report</title>
<style>
  :root[data-theme="dark"] {
    --bg: #0b0f17;
    --panel: #121826;
    --panel-2: #182133;
    --border: #253047;
    --text: #e5edf8;
    --muted: #94a3b8;
    --code-bg: #090d14;
    --accent: #38bdf8;
  }
  :root[data-theme="light"] {
    --bg: #f8fafc;
    --panel: #ffffff;
    --panel-2: #f1f5f9;
    --border: #cbd5e1;
    --text: #0f172a;
    --muted: #475569;
    --code-bg: #f1f5f9;
    --accent: #0284c7;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 28px 20px 64px; }
  header {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 24px;
  }
  h1 { margin: 0; font-size: 1.55rem; letter-spacing: -0.02em; }
  .sub { color: var(--muted); font-size: 0.9rem; margin-top: 4px; }
  .theme-btn {
    background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
    padding: 8px 14px; border-radius: 8px; cursor: pointer; font-size: 0.85rem;
  }
  .kpis {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
    gap: 12px; margin-bottom: 22px;
  }
  .kpi {
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
    padding: 14px 16px;
  }
  .kpi-val { font-size: 1.65rem; font-weight: 700; }
  .kpi-label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .kpi-crit .kpi-val { color: #ef4444; }
  .kpi-high .kpi-val { color: #f97316; }
  .kpi-med .kpi-val { color: #eab308; }
  .kpi-low .kpi-val { color: #38bdf8; }
  .controls {
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 20px;
  }
  .search {
    flex: 1; min-width: 220px; background: var(--panel); color: var(--text);
    border: 1px solid var(--border); border-radius: 8px; padding: 9px 12px; font-size: 0.92rem;
  }
  .pill {
    background: var(--panel); color: var(--muted); border: 1px solid var(--border);
    border-radius: 999px; padding: 6px 13px; cursor: pointer; font-size: 0.82rem; font-weight: 600;
  }
  .pill.active { background: var(--accent); color: #0b0f17; border-color: var(--accent); }
  select.lang-select {
    background: var(--panel); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 7px 10px; font-size: 0.85rem;
  }
  .card {
    background: var(--panel); border: 1px solid var(--border); border-left: 4px solid var(--border);
    border-radius: 10px; padding: 18px; margin-bottom: 14px;
  }
  .card.sev-critical { border-left-color: #ef4444; }
  .card.sev-high { border-left-color: #f97316; }
  .card.sev-medium { border-left-color: #eab308; }
  .card.sev-low { border-left-color: #38bdf8; }
  .card-head {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px;
  }
  .badges { display: flex; flex-wrap: wrap; gap: 6px; }
  .badge {
    font-size: 0.72rem; font-weight: 700; padding: 2px 8px; border-radius: 6px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }
  .badge-critical { background: #ef4444; color: #fff; }
  .badge-high { background: #f97316; color: #fff; }
  .badge-medium { background: #eab308; color: #0f172a; }
  .badge-low { background: #38bdf8; color: #0f172a; }
  .badge-mono { background: var(--panel-2); color: var(--accent); border: 1px solid var(--border); }
  .badge-muted { background: var(--panel-2); color: var(--muted); }
  .location { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.82rem; color: var(--muted); }
  .card-title { margin: 10px 0 4px; font-size: 1.05rem; }
  .card-msg { margin: 0 0 12px; color: var(--muted); font-size: 0.9rem; }
  .code-block {
    background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px;
    padding: 10px 12px; margin-bottom: 10px; overflow-x: auto;
  }
  .fix-block { border-color: #10b98155; }
  .code-label {
    display: flex; justify-content: space-between; align-items: center;
    font-size: 0.74rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; margin-bottom: 4px;
  }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.88rem; word-break: break-all; }
  .fix-note { font-size: 0.8rem; color: var(--muted); margin-top: 6px; }
  .witness-row {
    display: flex; flex-wrap: wrap; gap: 14px; align-items: center;
    background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px;
  }
  .witness-meta { flex: 1; min-width: 240px; }
  .witness-chart { width: 320px; max-width: 100%; }
  .step-chart { width: 100%; height: auto; display: block; }
  .chart-grid { stroke: var(--border); stroke-width: 1; }
  .chart-axis { fill: var(--muted); font-size: 9px; font-family: ui-monospace, monospace; }
  .copy-btn {
    background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 6px; padding: 3px 8px; cursor: pointer; font-size: 0.72rem;
  }
  .empty { text-align: center; padding: 48px 16px; color: var(--muted); background: var(--panel); border-radius: 10px; border: 1px solid var(--border); }
  .hidden { display: none !important; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>regex-dos-auditor</h1>
      <div class="sub">Target: ${escapeHtml(rootDir || ".")} · Generated ${escapeHtml(generatedAt)}</div>
    </div>
    <button type="button" class="theme-btn" id="themeToggle">Toggle Light / Dark</button>
  </header>

  <section class="kpis">
    <div class="kpi"><div class="kpi-val">${summary.filesScanned}</div><div class="kpi-label">Files Scanned</div></div>
    <div class="kpi"><div class="kpi-val">${summary.regexesFound}</div><div class="kpi-label">Regexes Audited</div></div>
    <div class="kpi kpi-crit"><div class="kpi-val">${summary.bySeverity.critical}</div><div class="kpi-label">Critical</div></div>
    <div class="kpi kpi-high"><div class="kpi-val">${summary.bySeverity.high}</div><div class="kpi-label">High</div></div>
    <div class="kpi kpi-med"><div class="kpi-val">${summary.bySeverity.medium}</div><div class="kpi-label">Medium</div></div>
    <div class="kpi kpi-low"><div class="kpi-val">${summary.bySeverity.low}</div><div class="kpi-label">Low</div></div>
  </section>

  <section class="controls">
    <input type="search" class="search" id="searchInput" placeholder="Filter by file, pattern, rule ID, or message..." />
    <button type="button" class="pill active" data-filter="all">All (${findings.length})</button>
    <button type="button" class="pill" data-filter="critical">Critical</button>
    <button type="button" class="pill" data-filter="high">High</button>
    <button type="button" class="pill" data-filter="medium">Medium</button>
    <button type="button" class="pill" data-filter="low">Low</button>
    <select class="lang-select" id="langFilter" aria-label="Language filter">
      <option value="all">All languages</option>
      ${languages.map((l) => `<option value="${escapeHtml(l)}">${escapeHtml(l)}</option>`).join("")}
    </select>
  </section>

  <main id="cards">
    ${findings.length === 0 ? '<div class="empty">No ReDoS vulnerabilities found.</div>' : cardsHtml}
  </main>
</div>
<script>
(function () {
  var REPORT_COUNT = ${safeJsonEmbed(findings.length)};
  var activeSev = "all";
  var searchEl = document.getElementById("searchInput");
  var langEl = document.getElementById("langFilter");
  var themeBtn = document.getElementById("themeToggle");
  var pills = Array.prototype.slice.call(document.querySelectorAll(".pill"));
  var cards = Array.prototype.slice.call(document.querySelectorAll(".card"));

  function applyFilters() {
    var q = (searchEl ? searchEl.value : "").trim().toLowerCase();
    var lang = langEl ? langEl.value : "all";
    for (var i = 0; i < cards.length; i++) {
      var card = cards[i];
      var sevOk = activeSev === "all" || card.getAttribute("data-sev") === activeSev;
      var langOk = lang === "all" || card.getAttribute("data-lang") === lang;
      var searchOk = !q || (card.getAttribute("data-search") || "").indexOf(q) !== -1;
      if (sevOk && langOk && searchOk) {
        card.classList.remove("hidden");
      } else {
        card.classList.add("hidden");
      }
    }
  }

  for (var p = 0; p < pills.length; p++) {
    pills[p].addEventListener("click", function (ev) {
      activeSev = ev.currentTarget.getAttribute("data-filter") || "all";
      for (var k = 0; k < pills.length; k++) pills[k].classList.remove("active");
      ev.currentTarget.classList.add("active");
      applyFilters();
    });
  }

  if (searchEl) searchEl.addEventListener("input", applyFilters);
  if (langEl) langEl.addEventListener("change", applyFilters);

  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      var root = document.documentElement;
      var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
    });
  }

  document.addEventListener("click", function (ev) {
    var btn = ev.target && ev.target.closest ? ev.target.closest(".copy-btn") : null;
    if (!btn) return;
    var text = btn.getAttribute("data-copy") || "";
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        var prev = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(function () { btn.textContent = prev; }, 1200);
      });
    }
  });

  if (REPORT_COUNT >= 0) applyFilters();
})();
</script>
</body>
</html>
`;
}
