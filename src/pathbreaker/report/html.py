"""Self-contained HTML report with an interactive Cytoscape.js graph.

Safety: every resource name, tag and piece of evidence comes from the scanned account or the
Terraform under review, which in a pull request may be written by an attacker. So:

* the data is embedded as JSON in a ``<script type="application/json">`` block with ``<``, ``>``,
  ``&`` and U+2028/2029 escaped, so it can never close the tag;
* the page script only ever writes text with ``textContent`` (never ``innerHTML``);
* a Content-Security-Policy allows only the two inline scripts, by hash, and no network access.
"""

from __future__ import annotations

import base64
import hashlib
import json
from importlib import resources
from typing import Any

_ESC = {ord("<"): "\\u003c", ord(">"): "\\u003e", ord("&"): "\\u0026", 0x2028: "\\u2028", 0x2029: "\\u2029"}


def safe_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, ensure_ascii=False).translate(_ESC)


def _vendor(name: str) -> str:
    return (resources.files("pathbreaker.report") / "vendor" / name).read_text(encoding="utf-8")


def _sha256(script: str) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode()


APP_JS = r"""
(function () {
  "use strict";
  const data = JSON.parse(document.getElementById("pb-data").textContent);
  const $ = (id) => document.getElementById(id);
  function el(tag, text, cls) {
    const e = document.createElement(tag);
    if (text !== undefined && text !== null) e.textContent = String(text);
    if (cls) e.className = cls;
    return e;
  }
  const s = data.summary;
  $("meta").textContent = `source: ${data.source} · account ${data.account_id || "?"} · ${data.region || ""}` +
    ` · ${s.paths} paths (${s.high} high, ${s.medium} medium, ${s.low} low) · ${s.findings} misconfigurations` +
    ` · ${s.not_assessed} areas not assessed`;

  const kindColor = {internet: "#c0392b", user: "#8e44ad", role: "#2c3e50", ec2: "#d35400", lambda: "#e67e22",
    s3: "#16a085", secret: "#27ae60", data: "#b7950b", admin: "#7b241c", sg: "#7f8c8d", subnet: "#95a5a6",
    rt: "#95a5a6", group: "#5d6d7e"};
  const onPath = new Set();
  data.paths.forEach((p) => p.nodes.forEach((n) => onPath.add(n)));
  const elements = [];
  data.nodes.forEach((n) => elements.push({data: {id: n.id, label: n.label, kind: n.kind,
    hot: onPath.has(n.id) ? 1 : 0}}));
  data.edges.forEach((e, i) => elements.push({data: {id: "e" + i, source: e.src, target: e.dst, label: e.kind,
    rule: e.rule, conf: e.confidence}}));
  data.context_edges.forEach((e, i) => elements.push({data: {id: "c" + i, source: e.src, target: e.dst,
    label: "", conf: "context"}}));
  const cy = cytoscape({
    container: $("graph"), elements: elements,
    layout: {name: "breadthfirst", directed: true, spacingFactor: 1.1,
      roots: ["internet"].filter((r) => onPath.has(r))},
    style: [
      {selector: "node", style: {"label": "data(label)", "font-size": 9, "text-wrap": "wrap", "text-max-width": 110,
        "background-color": (n) => kindColor[n.data("kind")] || "#999", "color": "#222", "text-valign": "bottom",
        "width": 18, "height": 18, "opacity": (n) => n.data("hot") ? 1 : 0.45}},
      {selector: "edge", style: {"width": 1.5, "curve-style": "bezier", "target-arrow-shape": "triangle",
        "line-color": "#999", "target-arrow-color": "#999", "label": "data(label)", "font-size": 7, "color": "#555"}},
      {selector: "edge[conf = 'possible']", style: {"line-style": "dashed"}},
      {selector: "edge[conf = 'context']", style: {"line-style": "dotted", "width": 0.8, "target-arrow-shape": "none"}},
      {selector: "edge.hl", style: {"line-color": "#c0392b", "target-arrow-color": "#c0392b", "width": 3,
        "opacity": 1, "z-index": 9}},
      {selector: "node.hl", style: {"border-width": 3, "border-color": "#c0392b", "opacity": 1}},
    ],
  });

  function showPath(p) {
    cy.elements().removeClass("hl");
    for (let i = 0; i < p.nodes.length - 1; i++) {
      cy.getElementById(p.nodes[i]).addClass("hl");
      cy.edges().filter((e) => e.data("source") === p.nodes[i] && e.data("target") === p.nodes[i + 1]).addClass("hl");
    }
    cy.getElementById(p.nodes[p.nodes.length - 1]).addClass("hl");
    const box = $("detail");
    box.replaceChildren();
    box.appendChild(el("h3", `Path ${p.id}: score ${p.score.score} (${p.score.band}), ${p.confidence}`));
    const sc = p.score;
    box.appendChild(el("p", `score = 100 × exposure ${sc.exposure} × impact ${sc.impact} × confidence ` +
      `${sc.confidence} × length ${sc.length} = ${sc.score}`, "mono"));
    const ol = el("ol");
    p.alternatives.forEach((alts) => {
      const li = el("li");
      const e0 = alts[0];
      li.appendChild(el("strong", `${e0.src} → ${e0.dst}`));
      alts.forEach((e) => {
        const d = el("div", null, "edge");
        d.appendChild(el("span", `${e.rule} ${e.kind} [${e.confidence}] `, "tag"));
        d.appendChild(el("span", e.rule_title));
        const ul = el("ul");
        e.evidence.forEach((x) => ul.appendChild(el("li", x)));
        d.appendChild(ul);
        li.appendChild(d);
      });
      ol.appendChild(li);
    });
    box.appendChild(ol);
    box.appendChild(el("h4", "Fixes that break this path"));
    const fl = el("ul");
    p.fix_keys.forEach((k) => {
      const f = data.fixes[k];
      fl.appendChild(el("li", f ? `${f.title}${f.template ? " (templated)" : " (manual)"}: ${f.guidance}` : k));
    });
    if (!p.fix_keys.length) fl.appendChild(el("li", "no single change breaks every alternative; see choke points"));
    box.appendChild(fl);
  }

  const tb = $("paths");
  data.paths.forEach((p) => {
    const tr = el("tr");
    tr.appendChild(el("td", p.score.score));
    tr.appendChild(el("td", p.score.band, "band-" + p.score.band));
    tr.appendChild(el("td", p.confidence));
    tr.appendChild(el("td", p.nodes.join(" → "), "mono"));
    tr.addEventListener("click", () => showPath(p));
    tb.appendChild(tr);
  });
  if (!data.paths.length) $("detail").appendChild(el("p", "No attack paths found."));
  else showPath(data.paths[0]);

  const fp = $("fixplans");
  data.fix_plans.forEach((plan) => {
    const li = el("li");
    li.appendChild(el("strong", `Top ${plan.k} (${plan.method}): breaks ${plan.pct_paths}% of high-risk paths ` +
      `(${plan.pct_score}% of their score)`));
    const ul = el("ul");
    plan.keys.forEach((k) => ul.appendChild(el("li", data.fixes[k] ? data.fixes[k].title : k)));
    li.appendChild(ul);
    fp.appendChild(li);
  });
  const fd = $("findings");
  data.findings.forEach((f) => {
    const tr = el("tr");
    [f.category, f.resource, f.confidence, f.evidence.join("; ")].forEach((x) => tr.appendChild(el("td", x)));
    fd.appendChild(tr);
  });
  const na = $("gaps");
  data.not_assessed.forEach((g) => na.appendChild(el("li", `${g.service}: ${g.resource} (${g.reason})`)));
  if (!data.not_assessed.length) na.appendChild(el("li", "everything in scope was assessed"));
})();
"""

CSS = """
body{font:14px/1.45 system-ui,sans-serif;margin:0;color:#222;background:#fafafa}
header{padding:12px 20px;background:#1f2d3a;color:#fff}header h1{margin:0;font-size:18px}
#meta{opacity:.85;font-size:12px}main{display:grid;grid-template-columns:1.2fr 1fr;gap:12px;padding:12px}
section{background:#fff;border:1px solid #ddd;border-radius:6px;padding:10px;overflow:auto}
#graph{height:520px}table{border-collapse:collapse;width:100%;font-size:12px}
td,th{border-bottom:1px solid #eee;padding:4px;text-align:left;vertical-align:top}#paths tr{cursor:pointer}
#paths tr:hover{background:#f3f6f9}.mono{font-family:ui-monospace,monospace;font-size:12px}
.tag{font-family:ui-monospace,monospace;background:#eef;padding:0 3px;border-radius:3px}
.band-high{color:#c0392b;font-weight:600}.band-medium{color:#d68910}.edge{margin:4px 0 6px 6px}
.wide{grid-column:1/3}footer{padding:8px 20px;font-size:11px;color:#777}
"""


def render_html(analysis: dict[str, Any], title: str = "PathBreaker report") -> str:
    cy = _vendor("cytoscape.min.js")
    csp = (
        f"default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
        f"script-src '{_sha256(cy)}' '{_sha256(APP_JS)}'; base-uri 'none'; form-action 'none'"
    )
    from html import escape

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{escape(csp)}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)}</title><style>{CSS}</style></head>
<body><header><h1>{escape(title)}</h1><div id="meta"></div></header>
<main>
<section><h2>Graph</h2><div id="graph"></div>
<p class="mono">solid = confirmed · dashed = possible · dotted = context (not an attack step)
 · click a path</p></section>
<section><h2>Attack paths</h2><table><thead><tr><th>score</th><th>band</th><th>confidence</th><th>path</th></tr></thead>
<tbody id="paths"></tbody></table><div id="detail"></div></section>
<section><h2>Smallest fix sets</h2><ol id="fixplans"></ol></section>
<section><h2>Not assessed</h2><ul id="gaps"></ul></section>
<section class="wide"><h2>Misconfigurations</h2><table><thead><tr><th>category</th><th>resource</th>
<th>confidence</th><th>evidence</th></tr></thead><tbody id="findings"></tbody></table></section>
</main>
<footer>Generated by PathBreaker {escape(str(analysis.get("tool", {}).get("version", "")))}. Read-only analysis;
"possible" means a condition or value could not be resolved. Graph: Cytoscape.js (MIT).</footer>
<script type="application/json" id="pb-data">{safe_json(analysis)}</script>
<script>{cy}</script>
<script>{APP_JS}</script>
</body></html>
"""
