"""Tests for graph generation and report exports (JSON + PDF)."""
from __future__ import annotations

import copy
import json

import pytest

from ghosttrace import db, graph, report
from ghosttrace.sample_data import clear_sample_investigations, seed_sample_data


@pytest.fixture
def seeded(settings):
    result = seed_sample_data(settings)
    return settings, result["seeded"]


def _bundle(settings, inv_id):
    b = report.build_bundle(settings, inv_id)
    assert b is not None
    return b


# =========================================================================== graph
def test_node_styles_cover_required_types():
    for t in ["username", "email", "domain", "profile", "organization", "ip_address", "nameserver", "mail_server", "dns_record", "registrar", "certificate", "breach"]:
        assert t in graph.NODE_STYLES
    colors = [s["color"] for s in graph.NODE_STYLES.values()]
    assert len(set(colors)) >= 9  # distinct node colours for distinct types


def test_build_graph_data_shapes_and_stats(seeded):
    settings, seeded_items = seeded
    domain_item = [i for i in seeded_items if i["type"] == "domain"][0]
    bundle = _bundle(settings, domain_item["id"])
    data = graph.build_graph_data(bundle)
    assert data["stats"]["nodes"] == len(bundle["entities"]) == len(data["nodes"])
    assert data["stats"]["edges"] == len(bundle["relationships"]) == len(data["edges"])
    assert data["stats"]["inferred_edges"] == sum(1 for e in data["edges"] if e["inferred"])
    # The email sample carries a provider inference, so inferred edges are exercised too
    email_item = [i for i in seeded_items if i["type"] == "email"][0]
    email_bundle = _bundle(settings, email_item["id"])
    email_data = graph.build_graph_data(email_bundle)
    assert email_data["stats"]["inferred_edges"] >= 1
    assert email_data["stats"]["inferred_edges"] == sum(1 for e in email_data["edges"] if e["inferred"])
    assert any(e["inferred"] and e["relation"] == "mail_infrastructure_operated_by" for e in email_data["edges"])
    node = data["nodes"][0]
    assert {"id", "label", "full_label", "type", "group", "color", "shape", "size", "root", "value", "confidence", "attributes", "finding_ids"} <= set(node)
    roots = [n for n in data["nodes"] if n["root"]]
    assert len(roots) == 1 and roots[0]["type"] == "domain"
    non_root = [n for n in data["nodes"] if not n["root"]][0]
    assert roots[0]["size"] > graph.NODE_STYLES["domain"]["size"] - 1
    assert non_root["size"] == graph.NODE_STYLES[non_root["type"]]["size"]
    ids = {n["id"] for n in data["nodes"]}
    assert all(e["from"] in ids and e["to"] in ids for e in data["edges"])
    assert all(isinstance(n["label"], str) and len(n["label"]) <= 30 for n in data["nodes"])


def test_build_graph_data_drops_dangling_relationships():
    bundle = {
        "entities": [{"id": "e1", "type": "domain", "label": "example.com", "value": "example.com", "attributes": {"role": "investigation target"}}],
        "relationships": [
            {"id": "r1", "source_id": "e1", "target_id": "missing", "relation": "x", "label": "x"},
            {"id": "r2", "source_id": "e1", "target_id": "e1", "relation": "loop", "label": "loop", "inferred": True, "explanation": "self"},
        ],
        "findings": [],
    }
    data = graph.build_graph_data(bundle)
    assert data["stats"]["nodes"] == 1
    assert data["stats"]["edges"] == 1 and data["stats"]["inferred_edges"] == 1


def test_generate_graph_html_is_self_contained_and_marks_inferred_edges(seeded):
    settings, seeded_items = seeded
    email_item = [i for i in seeded_items if i["type"] == "email"][0]
    bundle = _bundle(settings, email_item["id"])
    html = graph.generate_graph_html(bundle)
    assert html.lstrip().lower().startswith("<!doctype html") or html.lstrip().lower().startswith("<html")
    assert "vis.DataSet" in html and "vis.Network" in html
    # No external CDN resources: vis-network is inlined
    assert "<script src=\"http" not in html and "<script src='http" not in html
    assert "cdn.jsdelivr.net" not in html.replace(" ", "")
    assert "GhostTrace graph" in html and "<title>" in html
    assert "SAMPLE DATA — not live" in html  # sample marker in the document title
    # Click handler + evidence panel ids are present
    assert "gt-graph-panel" in html or "panel" in html.lower()
    assert "addEventListener(\"click\"" in html or "addEventListener('click'" in html
    # Inferred edges rendered as dashed
    assert '"dashes": true' in html
    assert '"dashes": false' in html
    # All node full labels should be embedded (JSON-escaped) in the panel info
    for entity in bundle["entities"][:5]:
        assert entity["id"] in html


def test_generate_graph_html_survives_hostile_labels(settings):
    bundle = {
        "investigation": {"id": "inv_x", "target": "evil.example", "is_sample": False},
        "findings": [],
        "entities": [
            {"id": "e1", "type": "domain", "value": "evil.example", "label": "</script><script>alert('xss')</script>", "confidence": 90,
             "attributes": {"role": "investigation target", "note": "<img src=x onerror=alert(1)>"}},
            {"id": "e2", "type": "organization", "value": "org", "label": "</SCRIPT ><b>bold</b>", "confidence": 80, "attributes": {}},
        ],
        "relationships": [
            {"id": "r1", "source_id": "e1", "target_id": "e2", "relation": "rel", "label": "</script>edge", "confidence": 80, "inferred": False,
             "explanation": "bad </script><script>alert(2)</script>"},
        ],
    }
    html = graph.generate_graph_html(bundle)
    # The literal payload must never appear unescaped inside the generated document.
    assert "</script><script>alert('xss')" not in html
    assert "</script>edge" not in html
    assert "bad </script><script>alert(2)" not in html
    assert "<\\/script>" in html
    # And the document still parses as a single HTML page with expected structure
    assert html.count("<title>") == 1


def test_generate_graph_html_escapes_title(settings):
    bundle = {"investigation": {"id": "inv_x", "target": "a<b>&\"example", "is_sample": False}, "findings": [], "entities": [], "relationships": []}
    html = graph.generate_graph_html(bundle)
    assert "<title>GhostTrace graph — a&lt;b&gt;&amp;&quot;example</title>" in html


def test_write_and_ensure_graph_html(seeded):
    settings, seeded_items = seeded
    inv_id = seeded_items[0]["id"]
    path = graph.graph_file_path(settings, inv_id)
    bundle = _bundle(settings, inv_id)
    written = graph.ensure_graph_html(settings, inv_id, bundle)
    assert written == path and path.exists()
    first_mtime = path.stat().st_mtime_ns
    again = graph.ensure_graph_html(settings, inv_id, bundle)
    assert again == path and path.stat().st_mtime_ns == first_mtime  # cached
    graph.remove_graph_file(settings, inv_id)
    assert not path.exists()
    graph.remove_graph_file(settings, inv_id)  # idempotent, no raise


def test_ensure_graph_html_returns_none_on_failure(seeded, monkeypatch):
    settings, seeded_items = seeded
    inv_id = seeded_items[0]["id"]
    graph.remove_graph_file(settings, inv_id)
    monkeypatch.setattr(graph, "generate_graph_html", lambda b: (_ for _ in ()).throw(RuntimeError("boom")))
    assert graph.ensure_graph_html(settings, inv_id, _bundle(settings, inv_id)) is None


def test_panel_info_contains_evidence_for_clicked_node(seeded):
    settings, seeded_items = seeded
    email_item = [i for i in seeded_items if i["type"] == "email"][0]
    bundle = _bundle(settings, email_item["id"])
    data = graph.build_graph_data(bundle)
    info = graph._panel_info(bundle, data)
    by_finding = {(f["title"], f["source"]): f for f in bundle["findings"]}
    root = [n for n in data["nodes"] if n["root"]][0]
    node_info = info[root["id"]]
    assert node_info["label"]
    # At least one node links to a finding with evidence and a timestamp
    linked = [f for entry in info.values() for f in entry["findings"]]
    assert linked
    first = linked[0]
    f = by_finding[(first["title"], first["source"])]
    assert f["explanation"] and f["source"] and f["collected_at"]
    assert f["title"] in json.dumps(info, default=str)
    # Every entity panel lists its attached findings with status/confidence/source/explanation/evidence
    linked_any = False
    for entry in info.values():
        assert isinstance(entry["findings"], list) and isinstance(entry["relationships"], list)
        for item in entry["findings"]:
            assert {"title", "status_label", "confidence_label", "source", "explanation", "evidence", "collected_at"} <= set(item)
            linked_any = True
        for rel in entry["relationships"]:
            assert set(rel) >= {"direction", "label", "other", "confidence", "inferred", "explanation"}
    assert linked_any


# =========================================================================== report
def test_build_json_report_structure_and_honesty(seeded):
    settings, seeded_items = seeded
    for item in seeded_items:
        bundle = _bundle(settings, item["id"])
        rep = report.build_json_report(bundle)
        assert set(rep) >= {"report", "investigation", "summary", "assessment", "exposure_indicators", "entities", "relationships", "sections", "findings", "sources", "correlation_notes", "limitations"}
        assert rep["report"]["risk_score"] is None
        assert "does not produce an aggregate risk percentage" in rep["report"]["risk_score_note"]
        assert rep["report"]["is_sample"] is True
        assert "NOT LIVE INTELLIGENCE" in rep["report"]["sample_notice"].upper()
        assert rep["investigation"]["is_sample"] is True
        assert rep["investigation"]["type_label"] in {"Username", "Email address", "Domain"}
        assert rep["summary"]["text"].startswith("SAMPLE DATA")
        assert rep["summary"]["footprint"]["entities"] == len(rep["entities"]) > 0
        assert rep["summary"]["footprint"]["relationships"] == len(rep["relationships"]) > 0
        assert rep["assessment"]["evidence_confidence"]["score"] > 0
        assert rep["assessment"]["information_completeness"]["score"] > 0
        # every finding is fully evidenced
        for f in rep["findings"]:
            assert f["source"] and f["collected_at"] and f["explanation"] and f["status_label"] and f["status"]
            assert f["confidence_label"] == ("n/a" if f["confidence"] is None else f["confidence_label"])
        # sections group by status without mixing confirmed and unavailable
        for sec in rep["sections"]:
            for group in sec["groups"]:
                for f in group["findings"]:
                    if group["key"] == "confirmed":
                        assert f["status"] == "confirmed"
                    if group["key"] == "negative":
                        assert f["status"] == "unavailable"
                    if group["key"] == "unresolved":
                        assert f["status"] in {"inconclusive", "informational", "not_configured", "error"}
        assert rep["sources"] and all(s["finding_count"] >= 1 and s["last_collected_at"] for s in rep["sources"])
        assert rep["limitations"]
        assert rep["correlation_notes"]


def test_report_section_order_and_grouping():
    from ghosttrace.models import Finding

    f1 = Finding(collector="dns:a", section="dns", title="A", status="confirmed", source="s", explanation="e", confidence=90, collected_at="2026-01-01T00:00:00Z")
    f2 = Finding(collector="dns:aaaa", section="dns", title="AAAA", status="unavailable", source="s", explanation="e", confidence=88, collected_at="2026-01-01T00:00:00Z")
    f3 = Finding(collector="dns:mx", section="dns", title="MX", status="inconclusive", source="s", explanation="e", confidence=20, collected_at="2026-01-01T00:00:00Z")
    f4 = Finding(collector="tls", section="tls", title="TLS", status="confirmed", source="s", explanation="e", confidence=90, collected_at="2026-01-01T00:00:00Z")
    bundle = {
        "investigation": {"id": "inv_1", "type": "domain", "target": "example.com", "status": "completed", "is_sample": False, "created_at": "2026-01-01T00:00:00Z"},
        "assessment": {"status_counts": {"confirmed": 2, "unavailable": 1, "inconclusive": 1}, "footprint": {"entities": 1, "relationships": 0, "findings": 4}},
        "findings": [f.to_dict() if hasattr(f, "to_dict") else f.__dict__ for f in (f3, f4, f1, f2)],
        "entities": [], "relationships": [], "sources": [], "limitations": [], "correlation_notes": [], "is_sample": False,
    }
    rep = report.build_json_report(bundle)
    assert [s["key"] for s in rep["sections"]] == ["dns", "tls"]
    dns = rep["sections"][0]
    assert [f["title"] for f in dns["groups"][0]["findings"]] == ["A"]
    assert [f["title"] for f in dns["groups"][1]["findings"]] == ["AAAA"]
    assert [f["title"] for f in dns["groups"][2]["findings"]] == ["MX"]
    assert rep["report"]["is_sample"] is False and rep["report"]["sample_notice"] is None
    assert "Sample" not in rep["summary"]["text"]


def test_derive_sources_merges_by_name_and_url():
    findings = [
        {"source": "GitHub REST API", "source_url": "https://api.github.com/users/a", "collected_at": "2026-01-01T00:00:00Z"},
        {"source": "GitHub REST API", "source_url": "https://api.github.com/users/a", "collected_at": "2026-01-02T00:00:00Z"},
        {"source": "RDAP", "source_url": None, "collected_at": "2026-01-01T12:00:00Z"},
    ]
    sources = report.derive_sources(findings)
    assert len(sources) == 2
    gh = [s for s in sources if s["name"] == "GitHub REST API"][0]
    assert gh["finding_count"] == 2 and gh["last_collected_at"] == "2026-01-02T00:00:00Z"
    rdap = [s for s in sources if s["name"] == "RDAP"][0]
    assert rdap["url"] is None and rdap["finding_count"] == 1


def test_json_report_bytes_serialisable(seeded):
    settings, seeded_items = seeded
    raw = report.json_report_bytes(_bundle(settings, seeded_items[1]["id"]))
    parsed = json.loads(raw.decode("utf-8"))
    assert parsed["report"]["format"] == "json"
    assert parsed["investigation"]["id"] == seeded_items[1]["id"]


def test_pdf_report_renders_for_all_samples(seeded):
    settings, seeded_items = seeded
    for item in seeded_items:
        pdf = report.render_pdf_report(_bundle(settings, item["id"]))
        assert pdf[:5] == b"%PDF-"
        assert pdf.rstrip().endswith(b"%%EOF")
        assert len(pdf) > 8_000
    # Different content -> different documents
    a = report.render_pdf_report(_bundle(settings, seeded_items[0]["id"]))
    b = report.render_pdf_report(_bundle(settings, seeded_items[1]["id"]))
    assert a != b


def test_pdf_report_handles_minimal_bundle():
    bundle = {
        "investigation": {"id": "inv_min", "type": "domain", "target": "example.com", "status": "completed", "is_sample": False,
                          "created_at": "2026-01-01T00:00:00Z", "completed_at": "2026-01-01T00:00:05Z", "duration_ms": 5000},
        "assessment": {}, "findings": [], "entities": [], "relationships": [], "sources": [], "limitations": [], "correlation_notes": [], "is_sample": False,
    }
    pdf = report.render_pdf_report(bundle)
    assert pdf[:5] == b"%PDF-"
    rep = report.build_json_report(bundle)
    assert rep["findings"] == [] and rep["sections"] == []


def test_summary_distinguishes_confirmed_and_inconclusive_for_username(seeded):
    settings, seeded_items = seeded
    user_item = [i for i in seeded_items if i["type"] == "username"][0]
    rep = report.build_json_report(_bundle(settings, user_item["id"]))
    text = rep["summary"]["text"]
    assert "Confirmed" in text or "confirmed" in text
    assert "inconclusive" in text.lower() or "not found" in text.lower()
    assert "not" in text.lower()  # explicit caveats


def test_sample_bundles_carry_sample_sources_and_limitations(seeded):
    settings, seeded_items = seeded
    bundle = _bundle(settings, seeded_items[0]["id"])
    assert bundle["is_sample"] is True
    assert bundle["limitations"][0].startswith("SAMPLE DATA")
    non_prefixed = [f for f in bundle["findings"] if "SAMPLE" not in f["source"].upper()]
    assert non_prefixed == [], "every sample finding must keep the synthetic-data source label"
    assert all("SAMPLE DATA" in f["evidence"] or "SAMPLE" in f["source"] for f in bundle["findings"])
