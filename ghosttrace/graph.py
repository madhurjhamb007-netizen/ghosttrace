"""Interactive intelligence graph built with PyVis (vis-network).

The generated HTML is fully self-contained (vis-network is inlined, no CDN) and
adds a click handler that opens an evidence panel for the selected node. The
panel lists the entity's attributes, confidence, supporting findings and every
relationship attached to it.
"""
from __future__ import annotations

import html as html_lib
import json
import re
from pathlib import Path
from typing import Any

from pyvis.network import Network

from .config import Settings
from .models import STATUS_LABELS

NODE_STYLES: dict[str, dict[str, Any]] = {
    "username": {"color": "#22d3ee", "shape": "dot", "size": 26, "group": "Username"},
    "email": {"color": "#a78bfa", "shape": "dot", "size": 26, "group": "Email address"},
    "domain": {"color": "#60a5fa", "shape": "hexagon", "size": 22, "group": "Domain"},
    "profile": {"color": "#34d399", "shape": "box", "size": 20, "group": "Public profile"},
    "organization": {"color": "#fbbf24", "shape": "ellipse", "size": 22, "group": "Organization"},
    "ip_address": {"color": "#38bdf8", "shape": "dot", "size": 14, "group": "IP address"},
    "nameserver": {"color": "#818cf8", "shape": "diamond", "size": 16, "group": "Nameserver"},
    "mail_server": {"color": "#818cf8", "shape": "diamond", "size": 16, "group": "Mail server"},
    "dns_record": {"color": "#94a3b8", "shape": "box", "size": 14, "group": "DNS record"},
    "registrar": {"color": "#f472b6", "shape": "box", "size": 18, "group": "Registrar"},
    "certificate": {"color": "#f97316", "shape": "hexagon", "size": 18, "group": "Certificate"},
    "breach": {"color": "#f87171", "shape": "triangle", "size": 22, "group": "Breach"},
}
DEFAULT_STYLE = {"color": "#94a3b8", "shape": "dot", "size": 16, "group": "Other"}


def _truncate(text: str, limit: int = 30) -> str:
    text = str(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _js_safe(value: Any) -> str:
    """Neutralise sequences that could terminate an inline ``<script>`` block.

    Node/edge strings originate from public sources (registrant organisations,
    certificate issuers, website titles, ...). PyVis serialises them into an
    inline script, so ``</`` is rewritten to its JavaScript-equivalent escaped
    form. The rendered label still looks identical.
    """
    return str(value if value is not None else "").replace("</", "<\\/")


_DATA_LINE_RE = re.compile(r"^(\s*(?:nodes|edges)\s*=\s*new\s+vis\.DataSet\()(.*)(\);[ \t]*)$", re.MULTILINE)


def _sanitise_inline_data(html: str) -> str:
    """Defence in depth: escape ``</`` inside the inline nodes/edges DataSet literals."""
    return _DATA_LINE_RE.sub(lambda m: m.group(1) + m.group(2).replace("</", "<\\/") + m.group(3), html)


_EXTERNAL_LINK_RE = re.compile(r"<link\b[^>]*\bhref\s*=\s*[\"']https?://[^>]*>", re.IGNORECASE)
_EXTERNAL_SCRIPT_RE = re.compile(r"<script\b[^>]*\bsrc\s*=\s*[\"']https?://[^>]*>\s*</script>", re.IGNORECASE | re.DOTALL)


def _strip_external_assets(html: str) -> str:
    """Remove remote stylesheet/script tags that PyVis' template adds even with ``cdn_resources='in_line'``.

    GhostTrace ships the graph as a fully self-contained document: no third-party
    CDN is contacted when the graph is opened, which avoids leaking the viewed
    investigation to external services and keeps the graph usable offline.
    """
    html = _EXTERNAL_LINK_RE.sub("", html)
    html = _EXTERNAL_SCRIPT_RE.sub("", html)
    return html


def build_graph_data(bundle: dict[str, Any]) -> dict[str, Any]:
    """Convert persisted entities/relationships into a JSON graph description."""
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    for entity in bundle.get("entities") or []:
        style = NODE_STYLES.get(entity.get("type", ""), DEFAULT_STYLE)
        attrs = entity.get("attributes") or {}
        is_root = attrs.get("role") == "investigation target"
        nodes.append(
            {
                "id": entity["id"],
                "label": _truncate(entity.get("label", ""), 30),
                "full_label": entity.get("label", ""),
                "type": entity.get("type", "other"),
                "group": style["group"],
                "color": style["color"],
                "shape": style["shape"],
                "size": (style["size"] + 6) if is_root else style["size"],
                "root": is_root,
                "value": entity.get("value", ""),
                "confidence": entity.get("confidence"),
                "confidence_label": entity.get("confidence_label"),
                "attributes": attrs,
                "finding_ids": entity.get("finding_ids") or [],
            }
        )
    node_ids = {n["id"] for n in nodes}
    for rel in bundle.get("relationships") or []:
        if rel.get("source_id") not in node_ids or rel.get("target_id") not in node_ids:
            continue
        edges.append(
            {
                "from": rel["source_id"],
                "to": rel["target_id"],
                "relation": rel.get("relation", ""),
                "label": rel.get("label") or rel.get("relation", ""),
                "confidence": rel.get("confidence"),
                "confidence_label": rel.get("confidence_label"),
                "inferred": bool(rel.get("inferred")),
                "explanation": rel.get("explanation", ""),
                "finding_ids": rel.get("finding_ids") or [],
            }
        )
    return {
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "nodes": len(nodes),
            "edges": len(edges),
            "inferred_edges": sum(1 for e in edges if e["inferred"]),
            "groups": sorted({n["group"] for n in nodes}),
        },
    }


def _panel_info(bundle: dict[str, Any], graph_data: dict[str, Any]) -> dict[str, Any]:
    findings_by_id = {f["id"]: f for f in bundle.get("findings") or []}
    labels = {n["id"]: n["full_label"] for n in graph_data["nodes"]}
    info: dict[str, Any] = {}
    for node in graph_data["nodes"]:
        related_findings = []
        for fid in node.get("finding_ids") or []:
            f = findings_by_id.get(fid)
            if not f:
                continue
            related_findings.append(
                {
                    "title": f.get("title", ""),
                    "status": f.get("status", ""),
                    "status_label": STATUS_LABELS.get(f.get("status", ""), f.get("status", "")),
                    "explanation": (f.get("explanation") or "")[:500],
                    "evidence": (f.get("evidence") or "")[:400],
                    "source": f.get("source", ""),
                    "source_url": f.get("source_url"),
                    "collected_at": f.get("collected_at", ""),
                    "confidence_label": f.get("confidence_label") or "n/a",
                    "confidence": f.get("confidence"),
                }
            )
        relationships = []
        for edge in graph_data["edges"]:
            if edge["from"] == node["id"]:
                relationships.append(
                    {
                        "direction": "outgoing",
                        "label": edge["label"],
                        "other": labels.get(edge["to"], "?"),
                        "confidence": edge["confidence"],
                        "inferred": edge["inferred"],
                        "explanation": edge["explanation"],
                    }
                )
            elif edge["to"] == node["id"]:
                relationships.append(
                    {
                        "direction": "incoming",
                        "label": edge["label"],
                        "other": labels.get(edge["from"], "?"),
                        "confidence": edge["confidence"],
                        "inferred": edge["inferred"],
                        "explanation": edge["explanation"],
                    }
                )
        info[node["id"]] = {
            "label": node["full_label"],
            "type": node["type"],
            "group": node["group"],
            "color": node["color"],
            "value": node["value"],
            "confidence": node["confidence"],
            "confidence_label": node["confidence_label"] or "n/a",
            "attributes": node["attributes"],
            "findings": related_findings[:8],
            "relationships": relationships,
        }
    return info


_PANEL_CSS = """
html, body { height: 100%; margin: 0; background: #070c17; overflow: hidden; font-family: Inter, "Segoe UI", system-ui, -apple-system, sans-serif; }
#mynetwork { outline: none; }
#gt-hint { position: absolute; left: 14px; top: 12px; z-index: 9; font-size: 11px; letter-spacing: .02em; color: #8ea3c0;
  background: rgba(8, 14, 27, .82); border: 1px solid #1b2b44; border-radius: 999px; padding: 6px 12px; pointer-events: none; }
#gt-panel { position: absolute; top: 12px; right: 12px; bottom: 12px; width: 372px; max-width: calc(100% - 24px); z-index: 10;
  background: rgba(8, 14, 27, .97); border: 1px solid #22344f; border-radius: 14px; box-shadow: 0 18px 50px rgba(0,0,0,.55);
  color: #dce7f5; font-size: 12px; line-height: 1.5; overflow-y: auto; padding: 16px 16px 20px; display: none; box-sizing: border-box; }
#gt-panel.open { display: block; }
#gt-panel::-webkit-scrollbar { width: 8px; } #gt-panel::-webkit-scrollbar-thumb { background: #24364f; border-radius: 8px; }
.gt-p-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; margin-bottom: 8px; }
.gt-p-close { background: transparent; border: 1px solid #2a3d59; color: #9fb3d1; border-radius: 8px; width: 26px; height: 26px; cursor: pointer; font-size: 15px; line-height: 1; flex: none; }
.gt-p-close:hover { color: #fff; border-color: #22d3ee; }
.gt-p-title { font-size: 15px; font-weight: 700; color: #f1f6fd; word-break: break-word; }
.gt-p-type { display: inline-flex; align-items: center; gap: 6px; font-size: 10px; text-transform: uppercase; letter-spacing: .08em; margin-bottom: 8px;
  padding: 3px 8px; border-radius: 999px; background: rgba(34, 211, 238, .1); border: 1px solid rgba(34, 211, 238, .3); color: #a5f3fc; }
.gt-p-dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
.gt-p-section { font-size: 10px; text-transform: uppercase; letter-spacing: .1em; color: #7f95b5; margin: 16px 0 6px; font-weight: 700; }
.gt-p-kv { display: grid; grid-template-columns: 112px 1fr; gap: 3px 10px; font-size: 11.5px; }
.gt-p-kv dt { color: #8ea3c0; } .gt-p-kv dd { margin: 0; color: #e6eefb; word-break: break-word; font-family: "JetBrains Mono", ui-monospace, Consolas, monospace; font-size: 11px; }
.gt-p-card { border: 1px solid #1f304a; border-left: 3px solid #22d3ee; border-radius: 8px; padding: 8px 10px; margin-bottom: 8px; background: rgba(14, 24, 43, .8); }
.gt-p-card.rel { border-left-color: #8b5cf6; }
.gt-p-card h4 { margin: 0 0 3px; font-size: 12px; color: #eef4fc; font-weight: 600; }
.gt-p-meta { font-size: 10.5px; color: #8ea3c0; margin-bottom: 4px; }
.gt-p-card p { margin: 0; color: #c3d3e8; font-size: 11.3px; }
.gt-p-card code { display: block; margin-top: 5px; white-space: pre-wrap; word-break: break-word; font-size: 10px; color: #9fb3d1; background: rgba(2, 6, 14, .55); border-radius: 5px; padding: 5px 7px; }
.gt-p-empty { color: #8ea3c0; font-size: 11.5px; font-style: italic; }
.gt-p-hint { margin-top: 10px; font-size: 10.5px; color: #7f95b5; }
"""

_PANEL_DIV = """
<div id="gt-hint">Click a node to inspect its evidence · scroll to zoom · drag to pan</div>
<div id="gt-panel" role="dialog" aria-label="Node evidence"></div>
"""

_PANEL_JS = r"""
(function () {
  var INFO = __NODE_INFO__;
  var panel = document.getElementById("gt-panel");
  function esc(v) {
    return String(v === null || v === undefined ? "" : v)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#039;");
  }
  function fmt(v) {
    if (v === null || v === undefined || v === "") return "—";
    if (typeof v === "object") return JSON.stringify(v);
    return String(v);
  }
  function render(id) {
    var n = INFO[id];
    if (!n) { panel.classList.remove("open"); return; }
    var h = "";
    h += '<div class="gt-p-head"><div class="gt-p-title">' + esc(n.label) + '</div><button class="gt-p-close" id="gt-p-close" title="Close">×</button></div>';
    h += '<div class="gt-p-type"><span class="gt-p-dot" style="background:' + esc(n.color) + '"></span>' + esc(n.group) + ' · confidence ' + esc(n.confidence_label) + (n.confidence !== null && n.confidence !== undefined ? ' (' + esc(n.confidence) + ')' : '') + '</div>';
    h += '<div class="gt-p-kv"><dt>Value</dt><dd>' + esc(n.value) + '</dd>';
    var keys = Object.keys(n.attributes || {});
    for (var i = 0; i < keys.length; i++) {
      h += '<dt>' + esc(keys[i]) + '</dt><dd>' + esc(fmt(n.attributes[keys[i]])) + '</dd>';
    }
    h += '</div>';
    h += '<div class="gt-p-section">Supporting evidence (' + n.findings.length + ')</div>';
    if (!n.findings.length) { h += '<div class="gt-p-empty">No individual finding is attached to this derived entity.</div>'; }
    for (var j = 0; j < n.findings.length; j++) {
      var f = n.findings[j];
      h += '<div class="gt-p-card"><h4>' + esc(f.title) + '</h4>';
      h += '<div class="gt-p-meta">' + esc(f.status_label) + ' · confidence ' + esc(f.confidence_label) + ' · ' + esc(f.source) + ' · ' + esc(String(f.collected_at || "").replace("T", " ")) + '</div>';
      h += '<p>' + esc(f.explanation) + '</p>';
      if (f.evidence) h += '<code>' + esc(f.evidence) + '</code>';
      h += '</div>';
    }
    h += '<div class="gt-p-section">Relationships (' + n.relationships.length + ')</div>';
    if (!n.relationships.length) { h += '<div class="gt-p-empty">This entity has no relationships in this investigation.</div>'; }
    for (var k = 0; k < n.relationships.length; k++) {
      var r = n.relationships[k];
      var arrow = r.direction === "outgoing" ? "→" : "←";
      h += '<div class="gt-p-card rel"><h4>' + (r.direction === "outgoing" ? '' : '← ') + esc(r.label) + (r.direction === "outgoing" ? ' →' : '') + ' ' + esc(r.other) + '</h4>';
      h += '<div class="gt-p-meta">' + (r.inferred ? 'Inferred' : 'Direct') + ' · confidence ' + esc(r.confidence !== null && r.confidence !== undefined ? r.confidence : "n/a") + '</div>';
      h += '<p>' + esc(r.explanation) + '</p></div>';
    }
    h += '<div class="gt-p-hint">Derived entities group findings for readability; every relationship links back to the findings listed here.</div>';
    panel.innerHTML = h;
    panel.classList.add("open");
    var closeBtn = document.getElementById("gt-p-close");
    if (closeBtn) closeBtn.onclick = function () { panel.classList.remove("open"); };
  }
  function bind() {
    if (typeof network === "undefined" || !network || !network.body) { setTimeout(bind, 120); return; }
    network.on("click", function (params) {
      if (params.nodes && params.nodes.length) { render(params.nodes[0]); }
      else { panel.classList.remove("open"); }
    });
    network.once("stabilizationIterationsDone", function () { try { network.fit({ animation: { duration: 350 } }); } catch (e) {} });
  }
  bind();
})();
"""


def generate_graph_html(bundle: dict[str, Any]) -> str:
    """Render the self-contained interactive graph HTML for an investigation."""
    graph_data = build_graph_data(bundle)
    inv = bundle["investigation"]
    net = Network(height="100vh", width="100%", directed=True, bgcolor="#070c17", font_color="#dbe7f5", cdn_resources="in_line")

    for node in graph_data["nodes"]:
        color = node["color"]
        tooltip = _js_safe(f"{node['full_label']} ({node['group']})")
        net.add_node(
            node["id"],
            label=_js_safe(node["label"]),
            title=tooltip,
            shape=node["shape"],
            size=node["size"],
            color={"background": color, "border": "#e6f6ff" if node["root"] else color, "highlight": {"background": color, "border": "#ffffff"}},
            font={"color": "#e8f0fb", "size": 13, "face": "Inter, system-ui, sans-serif", "strokeWidth": 4, "strokeColor": "#070c17"},
            borderWidth=3 if node["root"] else 1.5,
            group=node["type"],
        )
    for edge in graph_data["edges"]:
        inferred = edge["inferred"]
        net.add_edge(
            edge["from"],
            edge["to"],
            label=_js_safe(edge["label"]),
            title=_js_safe(edge["explanation"]),
            dashes=inferred,
            width=1.0 if inferred else 1.4,
            color={"color": "#7c6bd6" if inferred else "#3b5073", "highlight": "#22d3ee", "hover": "#5eead4", "opacity": 0.95},
            arrows={"to": {"enabled": True, "scaleFactor": 0.45}},
            font={"size": 9, "color": "#9fb3d1", "strokeWidth": 4, "strokeColor": "#070c17", "align": "middle"},
            smooth={"enabled": True, "type": "dynamic"},
        )

    options = {
        "nodes": {"borderWidthSelected": 4, "chosen": True},
        "edges": {"selectionWidth": 2, "hoverWidth": 1.8, "arrowStrikethrough": False},
        "physics": {
            "solver": "forceAtlas2Based",
            "forceAtlas2Based": {
                "gravitationalConstant": -62, "centralGravity": 0.008, "springLength": 135,
                "springConstant": 0.06, "damping": 0.5, "avoidOverlap": 0.55,
            },
            "stabilization": {"enabled": True, "iterations": 320, "updateInterval": 30, "fit": True},
            "minVelocity": 0.75,
        },
        "interaction": {"hover": True, "tooltipDelay": 140, "hideEdgesOnDrag": True, "navigationButtons": False, "multiselect": False, "keyboard": {"enabled": False}},
        "layout": {"improvedLayout": True, "randomSeed": 7},
    }
    net.set_options(json.dumps(options))
    html = _strip_external_assets(_sanitise_inline_data(net.generate_html(notebook=False)))

    node_info = json.dumps(_panel_info(bundle, graph_data), ensure_ascii=False, default=str).replace("</", "<\\/")
    script = _PANEL_JS.replace("__NODE_INFO__", node_info)
    title = f"GhostTrace graph — {inv['target']}"
    if inv.get("is_sample"):
        title += " [SAMPLE DATA — not live]"
    title_tag = f"<title>{html_lib.escape(title)}</title>"
    # PyVis 0.3.x emits no <title>; older/newer versions may emit a placeholder.
    if "<title>" in html.lower():
        html = re.sub(r"<title>.*?</title>", lambda _m: title_tag, html, count=1, flags=re.IGNORECASE | re.DOTALL)
    elif '<meta charset="utf-8">' in html:
        html = html.replace('<meta charset="utf-8">', f'<meta charset="utf-8">{title_tag}', 1)
    else:  # pragma: no cover - defensive
        html = title_tag + html
    if "</head>" in html:
        html = html.replace("</head>", f"<style>{_PANEL_CSS}</style></head>", 1)
    else:  # pragma: no cover - defensive
        html = f"<style>{_PANEL_CSS}</style>" + html
    if "</body>" in html:
        html = html.replace("</body>", _PANEL_DIV + f"<script>{script}</script></body>", 1)
    else:  # pragma: no cover - defensive
        html += _PANEL_DIV + f"<script>{script}</script>"
    return html


def graph_file_path(settings: Settings, inv_id: str) -> Path:
    return Path(settings.graph_dir) / f"{inv_id}.html"


def write_graph_html(settings: Settings, inv_id: str, bundle: dict[str, Any]) -> Path:
    path = graph_file_path(settings, inv_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    html = generate_graph_html(bundle)
    temp = path.with_suffix(".html.tmp")
    temp.write_text(html, encoding="utf-8")
    temp.replace(path)
    return path


def ensure_graph_html(settings: Settings, inv_id: str, bundle: dict[str, Any]) -> Path | None:
    try:
        path = graph_file_path(settings, inv_id)
        if path.exists() and path.stat().st_size > 1000:
            return path
        return write_graph_html(settings, inv_id, bundle)
    except Exception:
        return None


def remove_graph_file(settings: Settings, inv_id: str) -> None:
    try:
        path = graph_file_path(settings, inv_id)
        if path.exists():
            path.unlink()
    except OSError:
        pass
