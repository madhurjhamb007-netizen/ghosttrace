"""Application tests: database, orchestrator, REST API, HTML pages, samples and CLI."""
from __future__ import annotations

import json
import sqlite3
from dataclasses import replace
from pathlib import Path

import pytest

from tests.conftest import FakeDns, FakeHttp, FakeTls, http_response, make_ctx, tls_ok
from ghosttrace import create_app, db, graph, investigation
from ghosttrace.collectors import username as username_mod
from ghosttrace.collectors.base import CollectorTask
from ghosttrace.collectors.platforms import PLATFORMS_BY_KEY
from ghosttrace.config import Settings
from ghosttrace.dns_utils import DnssecResult
from ghosttrace.investigation import create_investigation, run_investigation
from ghosttrace.models import Finding, FindingStatus, InvestigationStatus
from ghosttrace.sample_data import clear_sample_investigations, seed_sample_data

SAMPLE_SOURCES = "SAMPLE DATA (synthetic) — not live intelligence"


# --------------------------------------------------------------------------- fakes
def fake_username_ctx(settings):
    http = (
        FakeHttp()
        .add("api.github.com/users/alice", http_response(200, data={"login": "alice", "id": 1, "name": "Alice", "html_url": "https://github.com/alice"}))
        .add("gitlab.com/api/v4/users", http_response(200, data=[]))
        .add("hacker-news.firebaseio.com", http_response(200, text="null"))
    )
    return make_ctx(settings, http=http)


def fake_domain_ctx(settings):
    dns = FakeDns(
        {
            ("example.com", "A"): ["93.184.216.34"],
            ("example.com", "AAAA"): [],
            ("example.com", "NS"): ["a.iana-servers.net.", "b.iana-servers.net."],
            ("example.com", "MX"): ["10 aspmx.l.google.com."],
            ("example.com", "TXT"): ["v=spf1 include:_spf.google.com ~all"],
            ("example.com", "SOA"): ["a.iana-servers.net. nstld.verisign-grs.com. 1 1800 900 604800 86400"],
            ("example.com", "CAA"): ['0 issue "letsencrypt.org"'],
            ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"],
        },
        dnssec={"example.com": DnssecResult("signed_validated", "1.1.1.1", "AD")},
    )
    html = "<html><head><title>Example Domain</title><meta name='description' content='Test site'></head><body>hi</body></html>"
    http = (
        FakeHttp()
        .add("https://example.com/", http_response(200, text=html, url="https://example.com/", headers={"Content-Type": "text/html", "Server": "ExampleServer"}))
        .add("rdap.test/domain/", http_response(200, data={
            "handle": "D1", "ldhName": "example.com", "status": ["client transfer prohibited"],
            "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"}, {"eventAction": "expiration", "eventDate": "2035-08-13T04:00:00Z"}],
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar, Inc."]]]}],
            "nameservers": [{"ldhName": "A.IANA-SERVERS.NET."}],
            "secureDNS": {"delegatedSigned": False},
        }))
    )
    tls = FakeTls(tls_ok("example.com", sans=["example.com", "www.example.com", "cdn.example.net"]))
    return make_ctx(settings, http=http, dns=dns, tls=tls)


def fake_email_ctx(settings):
    dns = FakeDns(
        {
            ("example.com", "MX"): ["10 aspmx.l.google.com."],
            ("example.com", "TXT"): ["v=spf1 -all"],
        }
    )
    http = FakeHttp().add("rdap.test/domain/example.com", http_response(404))
    return make_ctx(settings, http=http, dns=dns, tls=FakeTls())


def sync_app_with(settings, ctx_factory):
    def runner(app_obj, inv_id):
        run_investigation(settings, inv_id, ctx=ctx_factory(settings))

    application = create_app(settings, start_runner=runner)
    application.config.update(TESTING=True)
    return application


# =========================================================================== database
def test_db_init_and_empty_stats(settings):
    db.init_db(settings.db_path)
    stats = db.get_stats(settings.db_path)
    assert stats["total_investigations"] == 0 and stats["completed"] == 0 and stats["sample_count"] == 0
    assert stats["by_type"] == {"username": 0, "email": 0, "domain": 0}
    assert stats["avg_evidence_confidence"] is None and stats["avg_completeness"] is None
    assert stats["exposure_counts"] == {"high": 0, "medium": 0, "low": 0, "info": 0}


def test_db_create_get_list_update_delete(settings):
    db.init_db(settings.db_path)
    inv_id = db.create_investigation(settings.db_path, "username", "alice", "Alice")
    inv = db.get_investigation(settings.db_path, inv_id)
    assert inv["status"] == "queued" and inv["target"] == "alice" and inv["is_sample"] is False
    assert inv["progress"]["total"] == 0 and inv["progress"]["percent"] == 0
    assert db.get_investigation(settings.db_path, "inv_missing") is None
    assert db.create_investigation(settings.db_path, "email", "a@b.test", is_sample=True) != inv_id

    items, total = db.list_investigations(settings.db_path)
    assert total == 2 and {i["id"] for i in items} == {inv_id, items[0]["id"]}
    live, ltotal = db.list_investigations(settings.db_path, include_sample=False)
    assert ltotal == 1 and live[0]["id"] == inv_id
    filtered, ftotal = db.list_investigations(settings.db_path, q="ali")
    assert ftotal == 1 and filtered[0]["id"] == inv_id
    assert db.list_investigations(settings.db_path, q="%")[1] == 0  # wildcard escaped
    assert db.list_investigations(settings.db_path, inv_type="email")[1] == 1
    assert db.list_investigations(settings.db_path, status="completed")[1] == 0
    paged, _ = db.list_investigations(settings.db_path, limit=1, offset=1)
    assert len(paged) == 1

    db.set_progress(settings.db_path, inv_id, done=2, total=5, stage="stage")
    db.update_investigation(settings.db_path, inv_id, status="running")
    inv = db.get_investigation(settings.db_path, inv_id)
    assert inv["status"] == "running" and inv["progress"]["done"] == 2 and inv["progress"]["percent"] == 40

    assert db.delete_investigation(settings.db_path, inv_id) is True
    assert db.delete_investigation(settings.db_path, inv_id) is False
    assert db.get_investigation(settings.db_path, inv_id) is None


def test_db_mark_interrupted(settings):
    db.init_db(settings.db_path)
    q = db.create_investigation(settings.db_path, "username", "q")
    r = db.create_investigation(settings.db_path, "domain", "running.test")
    c = db.create_investigation(settings.db_path, "domain", "done.test")
    db.update_investigation(settings.db_path, r, status="running")
    db.update_investigation(settings.db_path, c, status="completed")
    assert db.mark_interrupted_investigations(settings.db_path) == 2
    assert db.get_investigation(settings.db_path, q)["status"] == "failed"
    assert db.get_investigation(settings.db_path, r)["error"]
    assert db.get_investigation(settings.db_path, c)["status"] == "completed"
    assert db.mark_interrupted_investigations(settings.db_path) == 0


def test_db_findings_and_graph_roundtrip(settings):
    db.init_db(settings.db_path)
    inv_id = db.create_investigation(settings.db_path, "domain", "example.com")
    f = Finding(collector="dns:a", section="dns", title="A", status="confirmed", source="DNS", source_url=None, explanation="e", evidence="93.184.216.34", confidence=96, raw={"records": ["93.184.216.34"]}, collected_at="2026-01-01T00:00:00Z")
    db.add_findings(settings.db_path, inv_id, [f])
    rows = db.get_findings(settings.db_path, inv_id)
    assert len(rows) == 1 and rows[0]["raw"] == {"records": ["93.184.216.34"]} and rows[0]["confidence"] == 96
    assert rows[0]["confidence_label"] == "High" and rows[0]["status_label"] == "Confirmed"
    assert db.count_findings(settings.db_path, inv_id) == 1
    models = db.get_finding_models(settings.db_path, inv_id)
    assert len(models) == 1 and isinstance(models[0], Finding) and models[0].raw["records"] == ["93.184.216.34"]

    db.replace_graph(settings.db_path, inv_id, [{"id": "e1", "type": "domain", "label": "example.com", "value": "example.com", "attributes": {"a": 1}, "confidence": 100, "finding_ids": [f.id]}], [])
    assert db.get_entities(settings.db_path, inv_id)[0]["attributes"] == {"a": 1}
    db.replace_graph(settings.db_path, inv_id, [], [])
    assert db.get_entities(settings.db_path, inv_id) == []


def test_db_database_error_is_raised_for_unusable_path(tmp_path):
    bad = tmp_path / "not-a-db" / "x.db"
    bad.parent.mkdir()
    bad.write_text("this is not a SQLite database file")
    with pytest.raises(db.DatabaseError):
        db.init_db(bad)
    # Missing parent directories are created automatically.
    good = tmp_path / "missing-dir" / "sub" / "ghost.db"
    db.init_db(good)
    assert good.exists()


# =========================================================================== orchestrator
def test_run_investigation_username_end_to_end(settings):
    db.init_db(settings.db_path)
    inv_id = create_investigation(settings, "username", "Alice")
    bundle = run_investigation(settings, inv_id, ctx=fake_username_ctx(settings))
    inv = db.get_investigation(settings.db_path, inv_id)
    assert inv["status"] == "completed" and inv["completed_at"] and inv["error"] is None
    assert inv["progress"]["done"] == inv["progress"]["total"] == 11
    assert inv["progress"]["percent"] == 100 and inv["progress"]["stage"] == "Completed"
    assert bundle["investigation"]["id"] == inv_id
    findings = db.get_findings(settings.db_path, inv_id)
    by_collector = {f["collector"]: f for f in findings}
    assert by_collector["platform:github"]["status"] == "confirmed"
    assert by_collector["platform:gitlab"]["status"] == "unavailable"
    assert by_collector["platform:hackernews"]["status"] == "unavailable"
    assert by_collector["platform:reddit"]["status"] == "inconclusive"
    # seq ordering is deterministic by collector order
    assert [f["seq"] for f in sorted(findings, key=lambda x: x["seq"])] == sorted(f["seq"] for f in findings)
    a = inv["assessment"]
    assert a["evidence_confidence"]["score"] > 0 and a["information_completeness"]["score"] > 0
    assert a["status_counts"]["confirmed"] == 1
    assert a["footprint"]["confirmed_profiles"] == 1
    assert a["footprint"]["entities"] == len(bundle["entities"]) > 0
    ents = db.get_entities(settings.db_path, inv_id)
    assert {e["type"] for e in ents} == {"username", "profile", "domain"}
    rels = db.get_relationships(settings.db_path, inv_id)
    assert {r["relation"] for r in rels} == {"has_public_profile", "hosted_on"}
    assert all(r["inferred"] is False for r in rels)
    assert graph.graph_file_path(settings, inv_id).exists()
    assert inv["limitations"] and inv["correlation_notes"]
    # stats only count this live run
    stats = db.get_stats(settings.db_path)
    assert stats["total_investigations"] == 1 and stats["completed"] == 1 and stats["by_type"]["username"] == 1
    assert stats["confirmed_profiles"] == 1 and stats["sample_count"] == 0
    assert stats["active"] == 0 and stats["failed"] == 0
    assert 0 < stats["avg_evidence_confidence"] <= 100
    assert 0 < stats["avg_completeness"] <= 100


def test_run_investigation_domain_end_to_end(settings):
    db.init_db(settings.db_path)
    inv_id = create_investigation(settings, "domain", "https://Example.com/path")
    bundle = run_investigation(settings, inv_id, ctx=fake_domain_ctx(settings))
    inv = db.get_investigation(settings.db_path, inv_id)
    assert inv["status"] == "completed" and inv["target"] == "example.com"
    by_collector = {}
    for f in bundle["findings"]:
        by_collector.setdefault(f["collector"], []).append(f)
    assert by_collector["dns:a"][0]["status"] == "confirmed"
    assert by_collector["dns:spf"][0]["status"] == "confirmed"
    assert by_collector["tls"][0]["status"] == "confirmed"
    assert by_collector["web"][0]["status"] == "confirmed"
    assert by_collector["rdap"][0]["raw"]["kind"] == "registrar"
    assert by_collector["dns:dnssec"][0]["raw"]["state"] == "signed_validated"
    ents = db.get_entities(settings.db_path, inv_id)
    types = {e["type"] for e in ents}
    assert {"domain", "ip_address", "nameserver", "mail_server", "registrar", "certificate", "organization", "dns_record"} <= types
    rels = db.get_relationships(settings.db_path, inv_id)
    assert any(r["relation"] == "certificate_also_covers" and r["inferred"] for r in rels)
    assert any(r["relation"] == "secured_by" and not r["inferred"] for r in rels)
    stats = db.get_stats(settings.db_path)
    assert stats["domains_analyzed"] == 1 and stats["by_type"]["domain"] == 1


def test_run_investigation_email_without_breach_key_and_with_fake_key(settings):
    db.init_db(settings.db_path)
    inv_id = create_investigation(settings, "email", "Alice@Example.com")
    bundle = run_investigation(settings, inv_id, ctx=fake_email_ctx(settings))
    inv = db.get_investigation(settings.db_path, inv_id)
    assert inv["status"] == "completed" and inv["target"] == "alice@example.com"
    breach = [f for f in bundle["findings"] if f["section"] == "breach"][0]
    assert breach["status"] == "not_configured" and breach["confidence"] is None
    assert "not a clean result" in " ".join(bundle["limitations"]).lower()
    assert bundle["assessment"]["footprint"]["breaches_found"] == 0

    # With an authorized key configured, breaches flow through scoring & graph
    s2 = replace(settings, db_path=settings.db_path.parent / "hibp.db", data_dir=settings.data_dir, graph_dir=settings.data_dir / "graphs2",
                 breach_provider="hibp", hibp_api_key="test-key")
    db.init_db(s2.db_path)
    inv2 = create_investigation(s2, "email", "alice@example.com")
    http = FakeHttp().add("rdap.test/domain/example.com", http_response(404)).add(
        "haveibeenpwned.com/api/v3/breachedaccount/",
        http_response(200, data=[{"Name": "Dropbox", "Title": "Dropbox", "BreachDate": "2012-07-01", "Domain": "dropbox.com", "DataClasses": ["Email addresses", "Passwords"], "PwnCount": 68648009, "IsVerified": True}]),
    )
    ctx = make_ctx(s2, http=http, dns=FakeDns({("example.com", "MX"): ["10 aspmx.l.google.com."], ("example.com", "TXT"): ["v=spf1 -all"]}))
    b2 = run_investigation(s2, inv2, ctx=ctx)
    breach2 = [f for f in b2["findings"] if f["section"] == "breach"][0]
    assert breach2["status"] == "confirmed" and breach2["raw"]["found"] is True
    assert b2["assessment"]["footprint"]["breaches_found"] == 1
    assert b2["assessment"]["exposure"]["counts"]["high"] == 1
    assert any(e["type"] == "breach" and e["label"] == "Dropbox" for e in b2["entities"])
    # Key is never persisted into the DB or bundle
    assert "test-key" not in json.dumps(b2, default=str)


def test_collector_exception_becomes_error_finding_and_investigation_completes(settings, monkeypatch):
    db.init_db(settings.db_path)
    inv_id = create_investigation(settings, "username", "alice")

    def boom(c):
        raise RuntimeError("collector exploded with secret=TOPSECRET")

    def fake_tasks(ctx, inv_type, target):
        return [
            CollectorTask("platform:github", "GitHub", "profiles", 1, lambda c: [username_mod.check_platform(c, PLATFORMS_BY_KEY["github"], target)]),
            CollectorTask("platform:broken", "Broken", "profiles", 2, boom),
        ]

    monkeypatch.setattr(investigation, "build_tasks", fake_tasks)
    bundle = run_investigation(settings, inv_id, ctx=fake_username_ctx(settings))
    inv = db.get_investigation(settings.db_path, inv_id)
    assert inv["status"] == "completed"
    err = [f for f in bundle["findings"] if f["collector"] == "platform:broken"][0]
    assert err["status"] == "error" and err["confidence"] is None
    assert "RuntimeError" in err["explanation"]
    assert "TOPSECRET" not in json.dumps(bundle, default=str)  # exception text is never surfaced
    assert "1 collector(s) failed with errors (platform:broken)" in " ".join(bundle["limitations"])


def test_investigation_level_failure_is_recorded_safely(settings, monkeypatch):
    db.init_db(settings.db_path)
    inv_id = create_investigation(settings, "username", "alice")

    def explode(ctx, inv_type, target):
        raise RuntimeError("kaboom secret=LEAKME")

    monkeypatch.setattr(investigation, "build_tasks", explode)
    bundle = run_investigation(settings, inv_id, ctx=fake_username_ctx(settings))
    inv = db.get_investigation(settings.db_path, inv_id)
    assert inv["status"] == "failed" and inv["completed_at"]
    assert inv["error"].startswith("Investigation failed (RuntimeError)")
    assert "LEAKME" not in (inv["error"] or "")
    assert bundle is not None and bundle["investigation"]["status"] == "failed"
    assert db.get_stats(settings.db_path)["failed"] == 1


def test_run_investigation_missing_id_returns_none(settings):
    db.init_db(settings.db_path)
    assert run_investigation(settings, "inv_missing", ctx=fake_username_ctx(settings)) is None


def test_create_investigation_validation(settings):
    db.init_db(settings.db_path)
    with pytest.raises(Exception):
        create_investigation(settings, "phone", "123")
    with pytest.raises(Exception):
        create_investigation(settings, "domain", "127.0.0.1")
    inv_id = create_investigation(settings, "domain", "Example.COM")
    assert db.get_investigation(settings.db_path, inv_id)["target"] == "example.com"


# =========================================================================== API (no-op runner -> queued state)
def test_api_meta_and_validation(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.get_json() == {"status": "ok", "database": "ok", "version": "1.0.0"}
    cfg = client.get("/api/config").get_json()
    assert cfg["version"] == "1.0.0"
    assert cfg["integrations"]["breach_api"]["configured"] is False
    # Config exposes only safe flags/details, never secret values or key fields.
    assert set(cfg) == {"version", "integrations"}
    assert set(cfg["integrations"]["breach_api"]) == {"configured", "provider", "label", "detail"}
    assert set(cfg["integrations"]["github_token"]) == {"configured", "label", "detail"}
    assert "secret" not in json.dumps(cfg).lower()
    stats = client.get("/api/stats").get_json()
    assert stats["total_investigations"] == 0

    ok = client.post("/api/validate", json={"type": "username", "value": " @Alice "}).get_json()
    assert ok == {"valid": True, "normalized": "alice", "type": "username"}
    bad = client.post("/api/validate", json={"type": "domain", "value": "http://127.0.0.1/"}).get_json()
    assert bad["valid"] is False and bad["error"] and bad["field"] == "value"
    bad_type = client.post("/api/validate", json={"type": "phone", "value": "1"}).get_json()
    assert bad_type["valid"] is False and bad_type["field"] == "type"
    no_body = client.post("/api/validate", data="not json", content_type="text/plain").get_json()
    assert no_body["valid"] is False


def test_api_create_queues_and_returns_202(client, started_ids):
    r = client.post("/api/investigations", json={"type": "username", "value": "Alice"})
    assert r.status_code == 202
    data = r.get_json()
    assert data["status"] == "queued" and data["id"].startswith("inv_")
    assert data["url"] == f"/investigations/{data['id']}" and data["api_url"] == f"/api/investigations/{data['id']}"
    assert started_ids == [data["id"]]
    prog = client.get(f"/api/investigations/{data['id']}/progress").get_json()
    assert prog["status"] == "queued" and prog["findings_count"] == 0 and prog["assessment_ready"] is False
    # A queued/running investigation cannot be deleted through the API
    blocked = client.delete(f"/api/investigations/{data['id']}")
    assert blocked.status_code == 409 and "still running" in blocked.get_json()["error"]
    assert client.get(f"/api/investigations/{data['id']}").status_code == 200
    bundle = client.get(f"/api/investigations/{data['id']}").get_json()
    assert bundle["investigation"]["target"] == "alice" and bundle["status_groups"] and bundle["section_titles"]
    # Page shows the live progress panel for queued work
    page = client.get(data["url"])
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "progress-panel" in html and "/progress" in html
    # Running re-run is rejected
    assert client.post(f"/api/investigations/{data['id']}/rerun").status_code == 409


def test_api_create_rejects_invalid_payloads(client, started_ids):
    cases = [
        (None, 400),
        ({"type": "phone", "value": "x"}, 400),
        ({"type": "domain", "value": ""}, 400),
        ({"type": "domain", "value": "   "}, 400),
        ({"type": "domain"}, 400),
        ({"type": "domain", "value": ["example.com"]}, 400),
        ({"type": "domain", "value": "http://169.254.169.254/"}, 400),
        ({"type": "email", "value": "not-an-email"}, 400),
        ({"type": "username", "value": "bad name!"}, 400),
    ]
    for payload, status in cases:
        if payload is None:
            r = client.post("/api/investigations", data="x", content_type="application/json")
        else:
            r = client.post("/api/investigations", json=payload)
        assert r.status_code == status, payload
        assert "error" in r.get_json()
    assert started_ids == []


def test_api_cross_origin_guard(client, started_ids):
    r = client.post("/api/investigations", json={"type": "username", "value": "alice"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and started_ids == []
    r = client.post("/api/investigations", json={"type": "username", "value": "alice"}, headers={"Origin": "null"})
    assert r.status_code == 403
    r = client.post("/api/investigations", json={"type": "username", "value": "alice"}, headers={"Origin": "http://localhost"})
    assert r.status_code == 202 and len(started_ids) == 1


def test_api_404s_and_methods(client):
    for path in [
        "/api/investigations/inv_nope", "/api/investigations/inv_nope/progress", "/api/investigations/inv_nope/graph",
        "/api/investigations/inv_nope/graph/html", "/api/investigations/inv_nope/report.json", "/api/investigations/inv_nope/report.pdf",
    ]:
        r = client.get(path)
        assert r.status_code == 404 and r.get_json()["error"], path
    assert client.delete("/api/investigations/inv_nope").status_code == 404
    assert client.post("/api/investigations/inv_nope/rerun").status_code == 404
    assert client.put("/api/investigations").status_code == 405
    r = client.get("/api/does-not-exist")
    assert r.status_code == 404 and r.get_json()["error"] == "Not found."


def test_api_list_filters_errors(client):
    assert client.get("/api/investigations?limit=abc").status_code == 400
    assert client.get("/api/investigations?type=phone").status_code == 400
    assert client.get("/api/investigations?status=weird").status_code == 400
    r = client.get("/api/investigations?limit=9999&offset=-5")
    assert r.status_code == 200 and r.get_json()["limit"] == 100 and r.get_json()["offset"] == 0


def test_api_same_origin_keeps_runner(client, started_ids):
    r = client.post("/api/investigations", json={"type": "domain", "value": "example.com"}, headers={"Origin": "http://localhost"})
    assert r.status_code == 202
    assert len(started_ids) == 1


# =========================================================================== API with synchronous runner
def test_api_full_lifecycle_with_sync_domain_runner(settings):
    app = sync_app_with(settings, fake_domain_ctx)
    c = app.test_client()

    r = c.post("/api/investigations", json={"type": "domain", "value": "example.com"})
    assert r.status_code == 202
    inv_id = r.get_json()["id"]
    progress = c.get(f"/api/investigations/{inv_id}/progress").get_json()
    assert progress["status"] == "completed" and progress["assessment_ready"] is True and progress["findings_count"] >= 15

    bundle = c.get(f"/api/investigations/{inv_id}").get_json()
    assert bundle["investigation"]["status"] == "completed" and bundle["is_sample"] is False
    assert bundle["assessment"]["evidence_confidence"]["score"] > 0
    assert len(bundle["entities"]) > 5 and len(bundle["relationships"]) > 5

    gd = c.get(f"/api/investigations/{inv_id}/graph").get_json()
    assert gd["stats"]["nodes"] == len(bundle["entities"])
    assert any(e["inferred"] for e in gd["edges"])
    assert gd["nodes"][0]["color"].startswith("#")

    gh = c.get(f"/api/investigations/{inv_id}/graph/html")
    assert gh.status_code == 200 and gh.mimetype == "text/html"
    assert "vis.Network" in gh.get_data(as_text=True)
    assert graph.graph_file_path(settings, inv_id).exists()

    rj = c.get(f"/api/investigations/{inv_id}/report.json")
    assert rj.status_code == 200 and rj.mimetype == "application/json"
    assert "attachment" in rj.headers["Content-Disposition"] and f"ghosttrace-report-{inv_id}.json" in rj.headers["Content-Disposition"]
    rep = json.loads(rj.get_data(as_text=True))
    assert rep["report"]["schema"] == "ghosttrace.report.v1" and rep["report"]["risk_score"] is None
    assert rep["investigation"]["id"] == inv_id and rep["investigation"]["target"] == "example.com"
    assert rep["report"]["is_sample"] is False
    assert rep["findings"] and rep["sections"] and rep["sources"] and rep["limitations"]
    rji = c.get(f"/api/investigations/{inv_id}/report.json?inline=1")
    assert "inline" in rji.headers["Content-Disposition"]

    rp = c.get(f"/api/investigations/{inv_id}/report.pdf")
    assert rp.status_code == 200 and rp.mimetype == "application/pdf"
    assert rp.data[:5] == b"%PDF-" and "attachment" in rp.headers["Content-Disposition"]
    assert c.get(f"/api/investigations/{inv_id}/report.pdf?inline=1").headers["Content-Disposition"].startswith("inline")
    assert c.get("/api/investigations?type=domain&status=completed").get_json()["total"] == 1

    # Rerun creates a fresh investigation and records lineage
    rr = c.post(f"/api/investigations/{inv_id}/rerun")
    assert rr.status_code == 202
    new_id = rr.get_json()["id"]
    assert new_id != inv_id and rr.get_json()["rerun_of"] == inv_id

    # Delete removes DB rows and cached graph
    assert c.delete(f"/api/investigations/{inv_id}").status_code == 200
    assert not graph.graph_file_path(settings, inv_id).exists()
    assert c.get(f"/api/investigations/{inv_id}").status_code == 404
    assert c.get(f"/api/investigations/{new_id}").get_json()["investigation"]["status"] == "completed"


def test_api_full_lifecycle_username_sync(settings):
    app = sync_app_with(settings, fake_username_ctx)
    c = app.test_client()
    inv_id = c.post("/api/investigations", json={"type": "username", "value": "Alice"}).get_json()["id"]
    stats = c.get("/api/stats").get_json()
    assert stats["total_investigations"] == 1 and stats["confirmed_profiles"] == 1
    prog = c.get(f"/api/investigations/{inv_id}/progress").get_json()
    assert prog["progress"]["percent"] == 100
    gh = c.get(f"/api/investigations/{inv_id}/graph/html").get_data(as_text=True)
    assert "alice on GitHub" in gh or "alice" in gh.lower()


# =========================================================================== pages
def test_pages_empty_states(client):
    for path in ["/", "/investigate", "/history", "/graph", "/reports"]:
        r = client.get(path)
        assert r.status_code == 200, path
        html = r.get_data(as_text=True)
        assert "<html" in html.lower() and "GhostTrace" in html
        assert 'href="/static/css/app.css"' in html and 'src="/static/js/app.js"' in html
    assert "No completed investigations to graph yet" in client.get("/graph").get_data(as_text=True)
    assert "No completed investigations yet" in client.get("/reports").get_data(as_text=True)
    r = client.get("/history")
    assert r.status_code == 200
    assert "No investigations" in r.get_data(as_text=True) or "no investigations" in r.get_data(as_text=True).lower()


def test_static_assets_served(client):
    for path in ["/static/css/app.css", "/static/js/app.js", "/static/vendor/bootstrap.min.css", "/static/vendor/bootstrap.bundle.min.js"]:
        r = client.get(path)
        assert r.status_code == 200 and len(r.data) > 500, path
    css = client.get("/static/css/app.css").get_data(as_text=True)
    assert "double: none" not in css and ".gt-icon-14" in css
    assert ".gt-graph-frame-wrap" in css and ".gt-finding" in css and ".gt-badge" in css


def test_error_pages(client):
    r = client.get("/nope")
    assert r.status_code == 404
    html = r.get_data(as_text=True)
    assert "Page not found" in html and "404" in html
    r = client.get("/investigations/inv_missing")
    assert r.status_code == 404 and "Page not found" in r.get_data(as_text=True)
    r = client.get("/reports/inv_missing")
    assert r.status_code == 404
    r = client.post("/api/health")
    assert r.status_code == 405 and r.get_json()["error"] == "Method not allowed."


def test_pages_with_samples_render_dashboard_history_graph_reports(settings):
    seeded = seed_sample_data(settings)
    app = create_app(settings)
    c = app.test_client()
    dash = c.get("/")
    assert dash.status_code == 200
    dhtml = dash.get_data(as_text=True)
    assert "Sample" in dhtml and "Total investigations" in dhtml or "Investigation" in dhtml
    # Dashboard statistics exclude sample rows (no live investigations yet)
    stats = c.get("/api/stats").get_json()
    assert stats["total_investigations"] == 0 and stats["sample_count"] == 3

    hist = c.get("/history").get_data(as_text=True)
    for item in seeded["seeded"]:
        assert item["id"] in hist
    assert "SAMPLE" in hist.upper() or "sample" in hist

    hist_live = c.get("/history?q=researcher").get_data(as_text=True)
    assert "researcher@sample-mail.example" in hist_live
    hist_filtered = c.get("/history?type=domain").get_data(as_text=True)
    assert "sample-studio.example" in hist_filtered and "sample_researcher" not in hist_filtered
    hist_bad = c.get("/history?type=phone&status=weird&page=abc")
    assert hist_bad.status_code == 200

    for item in seeded["seeded"]:
        inv_id = item["id"]
        page = c.get(f"/investigations/{inv_id}")
        assert page.status_code == 200
        html = page.get_data(as_text=True)
        assert "SAMPLE DATA" in html and "NOT LIVE INTELLIGENCE" in html
        assert "Evidence confidence" in html and "Information completeness" in html and "Potential exposure indicators" in html
        assert "Confirmed" in html
        assert "Re-run" in html
        assert f"/api/investigations/{inv_id}/report.pdf" in html
        assert f"/api/investigations/{inv_id}/report.json" in html
        assert f"/graph?investigation={inv_id}" in html
        assert "{{" not in html and "{%" not in html

        rep = c.get(f"/reports/{inv_id}")
        assert rep.status_code == 200
        rhtml = rep.get_data(as_text=True)
        assert "Digital Footprint Intelligence Report" in rhtml
        assert "SAMPLE DATA" in rhtml and "NOT LIVE INTELLIGENCE" in rhtml.upper()
        assert "Investigation summary" in rhtml and "Assessment" in rhtml and "Findings" in rhtml
        assert "Relationships (intelligence graph)" in rhtml and "Sources &amp; timestamps" in rhtml and "limitations" in rhtml.lower()
        assert "Download PDF" in rhtml

        pdf = c.get(f"/api/investigations/{inv_id}/report.pdf")
        assert pdf.status_code == 200 and pdf.data[:5] == b"%PDF-"
        rj = c.get(f"/api/investigations/{inv_id}/report.json?inline=1")
        assert rj.status_code == 200 and json.loads(rj.get_data(as_text=True))["investigation"]["id"] == inv_id
        gh = c.get(f"/api/investigations/{inv_id}/graph/html")
        assert gh.status_code == 200 and "SAMPLE DATA — not live" in gh.get_data(as_text=True)

    gh_page = c.get("/graph")
    ghtml = gh_page.get_data(as_text=True)
    assert "<iframe" in ghtml and "/graph/html" in ghtml
    assert "Node legend" in ghtml and "Reading the graph" in ghtml
    assert "Sample data · not live" in ghtml
    for item in seeded["seeded"]:
        assert item["id"] in c.get(f"/graph?investigation={item['id']}").get_data(as_text=True)
    # Unknown investigation id falls back to the newest completed one rather than erroring
    assert c.get("/graph?investigation=inv_unknown").status_code == 200

    reps = c.get("/reports").get_data(as_text=True)
    for item in seeded["seeded"]:
        assert item["id"] in reps
    assert "Sample · not live" in reps and "PDF" in reps


def test_pages_for_failed_and_running_investigations(settings):
    db.init_db(settings.db_path)
    failed_id = db.create_investigation(settings.db_path, "domain", "fail.example")
    db.update_investigation(settings.db_path, failed_id, status="failed", error="Investigation failed (RuntimeError). Check the application log for details, then re-run the investigation.", completed_at="2026-01-01T00:00:00Z")
    app = create_app(settings)
    c = app.test_client()
    html = c.get(f"/investigations/{failed_id}").get_data(as_text=True)
    assert "did not complete" in html and "Re-run" in html
    assert "RuntimeError" in html

    running_id = db.create_investigation(settings.db_path, "username", "bob")
    db.update_investigation(settings.db_path, running_id, status="running")
    db.set_progress(settings.db_path, running_id, done=3, total=12, stage="GitHub — done (3/12)")
    db.add_findings(settings.db_path, running_id, [Finding(collector="platform:github", section="profiles", title="GitHub profile found", status="confirmed", source="GitHub API", explanation="Confirmed", evidence="login='bob'", confidence=94, collected_at="2026-01-01T00:00:00Z")])
    html = c.get(f"/investigations/{running_id}").get_data(as_text=True)
    assert "progress-panel" in html and "/progress" in html and "3/12" in html and "GitHub profile found" in html and "25" in html
    assert "Assessment" not in html  # assessment shown only when completed


def test_secrets_are_not_exposed_in_pages_or_api(settings):
    s = replace(settings, hibp_api_key="HIBP-SUPER-SECRET-XYZ", leakcheck_api_key="LC-SECRET-ABC", github_token="fake-github-token-for-tests", breach_provider="hibp")
    app = create_app(s)
    c = app.test_client()
    for path in ["/", "/investigate", "/history", "/graph", "/reports", "/api/config", "/api/health", "/api/stats"]:
        body = c.get(path).get_data(as_text=True)
        for secret in ["HIBP-SUPER-SECRET-XYZ", "LC-SECRET-ABC", "fake-github-token-for-tests"]:
            assert secret not in body, (path, secret)
    cfg = c.get("/api/config").get_json()["integrations"]
    assert cfg["breach_api"] == {"configured": True, "provider": "hibp", "label": "HIBP", "detail": "Authorized breach intelligence API key detected."}
    assert cfg["github_token"]["configured"] is True
    # Template integration status should show configured state without key values
    html = c.get("/investigate").get_data(as_text=True)
    assert "HIBP" in html


def test_sample_seed_is_idempotent_and_excluded_from_stats(settings):
    first = seed_sample_data(settings)
    assert len(first["seeded"]) == 3 and first["removed_previous_samples"] == 0
    second = seed_sample_data(settings)
    assert len(second["seeded"]) == 3 and second["removed_previous_samples"] == 3
    items, total = db.list_investigations(settings.db_path)
    assert total == 3 and all(i["is_sample"] for i in items)
    stats = db.get_stats(settings.db_path)
    assert stats["total_investigations"] == 0 and stats["completed"] == 0 and stats["sample_count"] == 3
    assert stats["exposure_indicators"] == 0 and stats["breaches_found"] == 0
    # Reserved example identifiers only
    assert {i["target"] for i in items} == {"sample_researcher", "sample-studio.example", "researcher@sample-mail.example"}
    for i in items:
        bundle = __import__("ghosttrace.report", fromlist=["build_bundle"]).build_bundle(settings, i["id"])
        assert bundle["is_sample"] is True
        assert all(SAMPLE_SOURCES in f["source"] for f in bundle["findings"])
    assert clear_sample_investigations(settings) == 3
    assert db.list_investigations(settings.db_path)[1] == 0
    assert all(not graph.graph_file_path(settings, i["id"]).exists() for i in items)


def test_live_stats_combine_with_samples_excluded(settings):
    app = sync_app_with(settings, fake_username_ctx)
    c = app.test_client()
    live_id = c.post("/api/investigations", json={"type": "username", "value": "alice"}).get_json()["id"]
    seed_sample_data(settings)
    stats = c.get("/api/stats").get_json()
    assert stats["total_investigations"] == 1 and stats["completed"] == 1 and stats["sample_count"] == 3
    assert stats["confirmed_profiles"] == 1
    listed = c.get("/api/investigations").get_json()
    assert listed["total"] == 4
    live_only = c.get("/api/investigations?include_sample=0").get_json()
    assert live_only["total"] == 1 and live_only["items"][0]["id"] == live_id
    # History page marks samples and keeps the live investigation visible
    hist = c.get("/history").get_data(as_text=True)
    assert "alice" in hist.lower() and "SAMPLE" in hist.upper()


def test_api_handles_database_error(settings, monkeypatch):
    app = create_app(settings)
    c = app.test_client()

    def broken(_db_path):
        raise db.DatabaseError("simulated failure")

    monkeypatch.setattr(db, "get_stats", broken)
    r = c.get("/api/health")
    assert r.status_code == 503 and r.get_json()["status"] == "degraded"
    r = c.get("/api/stats")
    assert r.status_code == 503 and r.get_json()["error"] == "A database error occurred. The request could not be completed."


# =========================================================================== CLI
def test_cli_smoke(settings, tmp_path, monkeypatch, capsys):
    from ghosttrace import cli

    env_db = tmp_path / "cli" / "ghost.db"
    monkeypatch.setenv("GHOSTTRACE_DATA_DIR", str(tmp_path / "cli"))
    monkeypatch.setenv("GHOSTTRACE_DB_PATH", str(env_db))
    monkeypatch.setenv("GHOSTTRACE_BREACH_PROVIDER", "auto")
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.delenv("LEAKCHECK_API_KEY", raising=False)

    assert cli.main(["init-db"]) == 0
    assert env_db.exists()
    assert cli.main(["seed-sample"]) == 0
    out = capsys.readouterr().out
    assert "Seeded 3 SAMPLE" in out and "excluded from dashboard statistics" in out
    assert cli.main(["list"]) == 0
    out = capsys.readouterr().out
    assert "[SAMPLE]" in out and "3 investigation(s)" in out
    assert cli.main(["list", "--live-only"]) == 0
    assert "0 investigation(s)" in capsys.readouterr().out

    items, _ = db.list_investigations(env_db)
    inv_id = items[0]["id"]
    json_out = tmp_path / "r.json"
    pdf_out = tmp_path / "r.pdf"
    assert cli.main(["export", inv_id, "--format", "json", "--out", str(json_out)]) == 0
    assert json.loads(json_out.read_text())["investigation"]["id"] == inv_id
    assert cli.main(["export", inv_id, "--format", "pdf", "--out", str(pdf_out)]) == 0
    assert pdf_out.read_bytes()[:5] == b"%PDF-"
    assert cli.main(["export", "inv_missing"]) != 0
    assert cli.main(["clear-sample"]) == 0
    assert "Removed 3" in capsys.readouterr().out
    assert cli.main(["investigate", "domain", "not a domain"]) == 2
    assert "Invalid input" in capsys.readouterr().err


def test_settings_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("GHOSTTRACE_DATA_DIR", str(tmp_path / "d"))
    monkeypatch.setenv("GHOSTTRACE_PORT", "6123")
    monkeypatch.setenv("GHOSTTRACE_BREACH_PROVIDER", "leakcheck")
    monkeypatch.setenv("LEAKCHECK_API_KEY", "lc-key")
    monkeypatch.setenv("HIBP_API_KEY", "hibp-key")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token-for-tests")
    monkeypatch.setenv("GHOSTTRACE_WEB_PROBE", "0")
    monkeypatch.setenv("GHOSTTRACE_DNS_RESOLVERS", "9.9.9.9, 1.1.1.1")
    monkeypatch.setenv("GHOSTTRACE_MAX_WORKERS", "999")
    s = Settings.from_env(base_dir=tmp_path)
    assert s.port == 6123 and s.data_dir == tmp_path / "d" and s.db_path == tmp_path / "d" / "ghosttrace.db"
    assert s.resolved_breach_provider == "leakcheck" and s.breach_provider == "leakcheck"
    assert s.github_token == "fake-token-for-tests" and s.web_probe_enabled is False
    assert s.dns_resolvers == ("9.9.9.9", "1.1.1.1") and s.max_workers == 16
    # Placeholder secrets are ignored and fall back to the local development key.
    monkeypatch.setenv("GHOSTTRACE_SECRET_KEY", "change-me-to-a-long-random-string")
    assert Settings.from_env(base_dir=tmp_path).secret_key == "ghosttrace-local-development-key"
    monkeypatch.setenv("GHOSTTRACE_SECRET_KEY", "a-real-generated-secret")
    assert Settings.from_env(base_dir=tmp_path).secret_key == "a-real-generated-secret"

    # Placeholder values are ignored; an explicit provider with no usable key resolves to none.
    monkeypatch.setenv("LEAKCHECK_API_KEY", "changeme")
    assert Settings.from_env(base_dir=tmp_path).resolved_breach_provider == "none"
    monkeypatch.setenv("GHOSTTRACE_BREACH_PROVIDER", "auto")
    assert Settings.from_env(base_dir=tmp_path).resolved_breach_provider == "hibp"
    monkeypatch.delenv("HIBP_API_KEY")
    assert Settings.from_env(base_dir=tmp_path).resolved_breach_provider == "none"
    monkeypatch.setenv("GHOSTTRACE_BREACH_PROVIDER", "none")
    assert Settings.from_env(base_dir=tmp_path).resolved_breach_provider == "none"
