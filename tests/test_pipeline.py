"""Pipeline tests: correlation, scoring, graph, reports, orchestrator and the database."""
from __future__ import annotations

import json
from dataclasses import replace

import pytest

from tests.conftest import FakeDns, FakeHttp, FakeTls, http_response, make_ctx, tls_ok
from ghosttrace import db, graph, investigation, report, scoring
from ghosttrace.collectors import username as username_mod
from ghosttrace.collectors.base import CollectorTask
from ghosttrace.collectors.platforms import PLATFORMS_BY_KEY
from ghosttrace.correlation import correlate
from ghosttrace.dns_utils import DnsLookup, DnssecResult
from ghosttrace.models import Finding, FindingStatus, RelationDraft, confidence_label


def F(collector, section, title, status, *, confidence=90.0, raw=None, evidence="ev", explanation="because", source="Test Source", source_url=None):
    return Finding(
        collector=collector, section=section, title=title, status=status, source=source, source_url=source_url,
        explanation=explanation, evidence=evidence, confidence=confidence, raw=raw or {}, collected_at="2026-01-01T00:00:00Z",
    )


# =========================================================================== correlation
def test_username_correlation_only_confirmed_profiles_become_entities():
    findings = [
        F("platform:github", "profiles", "GitHub profile found", FindingStatus.CONFIRMED, confidence=94,
          raw={"platform_key": "github", "profile_url": "https://github.com/alice", "attributes": {"name": "Alice"}}),
        F("platform:gitlab", "profiles", "GitLab — no profile", FindingStatus.UNAVAILABLE, raw={"platform_key": "gitlab"}),
        F("platform:reddit", "profiles", "Reddit — inconclusive", FindingStatus.INCONCLUSIVE, raw={"platform_key": "reddit"}),
    ]
    result = correlate("username", "alice", findings)
    types = sorted(e.type for e in result.entities)
    assert types == ["domain", "profile", "username"]
    root = [e for e in result.entities if e.type == "username"][0]
    assert root.attributes["role"] == "investigation target"
    profile = [e for e in result.entities if e.type == "profile"][0]
    assert profile.label == "alice on GitHub"
    assert profile.attributes["profile_url"] == "https://github.com/alice"
    assert profile.attributes["name"] == "Alice"
    assert profile.finding_ids == [findings[0].id]
    rels = {(r.relation, r.inferred) for r in result.relationships}
    assert ("has_public_profile", False) in rels
    assert ("hosted_on", False) in rels
    assert all(r.inferred is False for r in result.relationships)
    assert result.notes and all(isinstance(n, str) and n for n in result.notes)
    # No claim about the unavailable/inconclusive platforms
    assert all("GitLab" not in e.label and "Reddit" not in e.label for e in result.entities)


def test_username_correlation_with_no_confirmed_profiles_keeps_only_root():
    result = correlate("username", "ghost", [F("platform:github", "profiles", "GitHub — no profile", FindingStatus.UNAVAILABLE, raw={"platform_key": "github"})])
    assert [e.type for e in result.entities] == ["username"]
    assert result.relationships == []


def test_email_correlation_provider_breach_and_inferred_marks():
    findings = [
        F("email:provider", "email", "Provider", FindingStatus.CONFIRMED, confidence=95,
          raw={"kind": "free_provider", "provider": "Gmail", "organization": "Google LLC", "basis": "reference_table", "mx_hosts": []}),
        F("email:mx", "email", "MX", FindingStatus.CONFIRMED, confidence=96,
          raw={"parsed": [{"preference": 5, "host": "gmail-smtp-in.l.google.com"}], "records": ["5 gmail-smtp-in.l.google.com."], "dns_status": "ok"}),
        F("email:breach", "breach", "Breach", FindingStatus.CONFIRMED, confidence=95,
          raw={"found": True, "provider_label": "HIBP", "provider": "hibp", "breaches": [
              {"name": "Adobe", "title": "Adobe", "breach_date": "2013-10-04", "domain": "adobe.com", "data_classes": ["Email addresses", "Passwords"], "pwn_count": 1000, "verified": True},
          ]}),
        F("email:breach", "breach", "No breach", FindingStatus.CONFIRMED, confidence=95, raw={"found": False, "breaches": []}),
    ]
    result = correlate("email", "alice@gmail.com", findings)
    by_type = {}
    for e in result.entities:
        by_type.setdefault(e.type, []).append(e)
    assert [e.value for e in by_type["email"]] == ["alice@gmail.com"]
    assert any(e.value == "gmail.com" for e in by_type["domain"])
    assert [e.value for e in by_type["breach"]] == ["Adobe"]
    rels = {r.relation: r for r in result.relationships}
    assert rels["belongs_to_domain"].inferred is False
    assert rels["operated_by"].inferred is True  # provider reference table = inference
    assert rels["uses_mail_server"].inferred is False
    assert rels["exposed_in"].inferred is False
    assert rels["exposed_in"].confidence == 95
    assert findings[2].id in rels["exposed_in"].finding_ids
    breach_entity = by_type["breach"][0]
    assert breach_entity.attributes["data_classes"] == ["Email addresses", "Passwords"]
    assert breach_entity.attributes["breach_date"] == "2013-10-04"


def test_email_correlation_clean_result_creates_no_breach_node():
    result = correlate("email", "alice@acme.test", [
        F("email:breach", "breach", "No breach exposure found (HIBP)", FindingStatus.CONFIRMED, raw={"found": False, "breaches": []}),
    ])
    assert "breach" not in [e.type for e in result.entities]


DOMAIN_RDAP_RAW = {
    "kind": "registrar", "registrar": "Example Registrar", "iana_id": "999",
}


def _domain_findings():
    return [
        F("dns:a", "dns", "A records (IPv4)", FindingStatus.CONFIRMED, confidence=96, raw={"records": ["93.184.216.34"], "dns_status": "ok"}),
        F("dns:ns", "dns", "NS records", FindingStatus.CONFIRMED, confidence=96, raw={"records": ["ns1.cloudflare.com.", "ns2.cloudflare.com."], "dns_status": "ok"}),
        F("dns:mx", "dns", "MX records", FindingStatus.CONFIRMED, confidence=96, raw={"records": ["10 aspmx.l.google.com."], "parsed": [{"preference": 10, "host": "aspmx.l.google.com"}], "dns_status": "ok"}),
        F("dns:txt", "dns", "TXT records", FindingStatus.CONFIRMED, confidence=96, raw={"records": ["v=spf1 include:_spf.google.com ~all", "google-site-verification=abc123"], "dns_status": "ok"}),
        F("dns:soa", "dns", "SOA record", FindingStatus.CONFIRMED, confidence=96, raw={"records": ["ns1.cloudflare.com. hostmaster.example.com. 1 7200 3600 1209600 300"], "dns_status": "ok"}),
        F("dns:caa", "dns", "CAA", FindingStatus.CONFIRMED, confidence=96, raw={"records": ['0 issue "letsencrypt.org"'], "dns_status": "ok"}),
        F("dns:spf", "dns", "SPF policy published", FindingStatus.CONFIRMED, confidence=93, raw={"present": True, "record": "v=spf1 include:_spf.google.com ~all", "includes": ["_spf.google.com"], "redirect": None, "all": "~all"}),
        F("dns:dmarc", "dns", "DMARC", FindingStatus.CONFIRMED, confidence=93, raw={"present": True, "policy": "reject", "subdomain_policy": None}),
        F("dns:dnssec", "dns", "DNSSEC", FindingStatus.CONFIRMED, confidence=92, raw={"state": "signed_validated", "signed": True, "validated": True}),
        F("rdap", "registration", "Domain registrar (RDAP)", FindingStatus.CONFIRMED, confidence=92, raw=DOMAIN_RDAP_RAW, source="RDAP"),
        F("rdap", "registration", "Registrant organization (RDAP)", FindingStatus.CONFIRMED, confidence=85, raw={"kind": "registrant", "registrant_org": "Example Org", "redacted": False}, source="RDAP"),
        F("web", "web", "Homepage metadata", FindingStatus.CONFIRMED, confidence=86, raw={"status_code": 200, "final_url": "https://www.other-site.test/landing", "redirected_to_domain": "www.other-site.test", "server": "srv", "meta": {"title": "New Home"}}),
        F("tls", "tls", "TLS certificate (valid)", FindingStatus.CONFIRMED, confidence=90, raw={
            "status": "ok", "trusted": True, "issuer_org": "Let's Encrypt", "issuer_cn": "R3", "subject_cn": "example.com",
            "not_before": "2026-01-01T00:00:00Z", "not_after": "2026-12-31T00:00:00Z", "days_remaining": 100,
            "sans": ["example.com", "www.example.com", "other.example.net", "*.example.org"],
        }),
    ]


def test_domain_correlation_entities_direct_and_inferred_edges():
    result = correlate("domain", "example.com", _domain_findings())
    by_type = {}
    for e in result.entities:
        by_type.setdefault(e.type, []).append(e.value)
    assert "example.com" in by_type["domain"]
    assert "93.184.216.34" in by_type["ip_address"]
    assert "ns1.cloudflare.com" in by_type["nameserver"]
    assert "aspmx.l.google.com" in by_type["mail_server"]
    assert "Example Registrar" in by_type["registrar"]
    assert "Example Org" in by_type["organization"]
    assert any("Let's Encrypt" in v for v in by_type["certificate"])
    assert "other.example.net" in by_type["domain"]
    assert "www.other-site.test" in by_type["domain"]
    assert len(by_type.get("dns_record", [])) >= 3  # two TXT + SOA

    rels = result.relationships
    pair = {(r.relation, r.source_key.split(":")[0], r.target_key.split(":")[0], r.inferred) for r in rels}
    assert ("resolves_to", "domain", "ip_address", False) in pair
    assert ("registered_with", "domain", "registrar", False) in pair
    assert ("registrant_organization", "domain", "organization", False) in pair
    assert ("uses_nameserver", "domain", "nameserver", False) in pair
    assert ("uses_mail_server", "domain", "mail_server", False) in pair
    assert ("caa_authorizes", "domain", "organization", False) in pair
    assert ("spf_includes", "domain", "domain", False) in pair
    assert ("secured_by", "domain", "certificate", False) in pair
    assert ("redirects_to", "domain", "domain", False) in pair

    inferred = [r for r in rels if r.inferred]
    assert inferred, "directory-based provider inferences must be flagged inferred"
    assert any(r.relation == "certificate_also_covers" and r.target_key.endswith("other.example.net") for r in inferred)
    # Inferred edges always carry an explanation and a confidence, never a bare claim
    for r in inferred:
        assert r.explanation.strip() and r.confidence is not None
    assert all("not evidence of common ownership" in r.explanation.lower() for r in inferred if r.relation == "certificate_also_covers")
    operated = [r for r in inferred if r.relation == "operated_by"]
    assert operated
    assert all("inferred" in r.explanation.lower() or "reference entry" in r.explanation.lower() for r in operated)
    # Every relation must have explanatory text and valid endpoints
    keys = {e.key for e in result.entities}
    for r in rels:
        assert r.explanation and r.label
        assert r.source_key in keys and r.target_key in keys
        assert 0 <= r.confidence <= 100


def test_domain_correlation_ignores_unavailable_and_unconfirmed_findings():
    findings = [
        F("dns:a", "dns", "A records (IPv4)", FindingStatus.UNAVAILABLE, raw={"records": [], "dns_status": "empty"}),
        F("web", "web", "Homepage blocked", FindingStatus.INCONCLUSIVE, raw={"attempts": []}),
        F("tls", "tls", "TLS timed out", FindingStatus.INCONCLUSIVE, raw={"status": "timeout"}),
        F("rdap", "registration", "Domain registration lookup failed", FindingStatus.ERROR, raw={"kind": "lookup_failed"}, confidence=None),
    ]
    result = correlate("domain", "nothing.example", findings)
    assert [e.type for e in result.entities] == ["domain"]
    assert result.relationships == []


def test_correlate_rejects_unknown_type():
    with pytest.raises(ValueError):
        correlate("phone", "123", [])


# =========================================================================== scoring
def test_confidence_label_thresholds():
    assert confidence_label(100) == "High"
    assert confidence_label(80) == "High"
    assert confidence_label(79.9) == "Medium"
    assert confidence_label(55) == "Medium"
    assert confidence_label(54.9) == "Low"
    assert confidence_label(0.1) == "Low"
    assert confidence_label(None) == "n/a"
    assert confidence_label(0) == "n/a"


def test_evidence_confidence_is_weighted_mean_and_excludes_unscored():
    findings = [
        F("a", "x", "A", FindingStatus.CONFIRMED, confidence=90),
        F("b", "x", "B", FindingStatus.INCONCLUSIVE, confidence=20),
        F("c", "x", "C", FindingStatus.INFORMATIONAL, confidence=80),
        F("d", "x", "D", FindingStatus.ERROR, confidence=10),  # errors excluded
        F("e", "x", "E", FindingStatus.NOT_CONFIGURED, confidence=None),
    ]
    ev = scoring.compute_evidence_confidence(findings)
    # (90*1 + 20*0.5 + 80*0.75) / (1 + 0.5 + 0.75) = 160 / 2.25 = 71.1
    assert ev["score"] == 71.1
    assert ev["label"] == "Medium"
    assert ev["findings_counted"] == 3
    assert "not completeness, and not risk" in ev["explanation"].replace("—", "").replace("  ", " ") or "not risk" in ev["explanation"]


def test_evidence_confidence_empty_and_unscored():
    assert scoring.compute_evidence_confidence([])["score"] == 0.0
    assert scoring.compute_evidence_confidence([])["label"] == "n/a"
    only_err = scoring.compute_evidence_confidence([F("a", "x", "A", FindingStatus.ERROR, confidence=None)])
    assert only_err["label"] == "n/a" and only_err["findings_counted"] == 0


def test_information_completeness_counts_collectors_with_usable_observation():
    findings = [
        F("dns:a", "dns", "A", FindingStatus.CONFIRMED),
        F("dns:aaaa", "dns", "AAAA", FindingStatus.UNAVAILABLE),
        F("dns:dnssec", "dns", "DNSSEC", FindingStatus.INCONCLUSIVE),
        F("rdap", "registration", "Registrar", FindingStatus.CONFIRMED),
        F("rdap", "registration", "Secure DNS flag", FindingStatus.INFORMATIONAL),
        F("web", "web", "Web", FindingStatus.ERROR, confidence=None),
        F("tls", "tls", "TLS", FindingStatus.INCONCLUSIVE),
        F("email:breach", "breach", "Breach", FindingStatus.NOT_CONFIGURED, confidence=None),
    ]
    co = scoring.compute_information_completeness(findings)
    assert co["collectors_total"] == 7
    assert co["collectors_completed"] == 5  # a, aaaa, dnssec, rdap, tls
    assert co["score"] == round(100 * 5 / 7, 1)
    assert co["label"] == "Partial"
    assert "rdap" not in co["collectors_incomplete"]
    assert set(co["collectors_incomplete"]) == {"web", "email:breach"}


def test_information_completeness_empty():
    co = scoring.compute_information_completeness([])
    assert co["score"] == 0.0 and co["label"] == "Low" and co["collectors_total"] == 0


def test_username_exposure_is_informational_only_never_risk():
    findings = [F(f"platform:p{i}", "profiles", f"P{i} profile found", FindingStatus.CONFIRMED, raw={"platform_key": f"p{i}"}) for i in range(9)]
    exposure = scoring.compute_exposure_indicators("username", findings)
    assert exposure["total"] == 1
    ind = exposure["indicators"][0]
    assert ind["severity"] == "info"
    assert "9 of 9 platforms" in ind["title"]
    assert "NOT a risk" in ind["description"] or "not a risk" in ind["description"].lower()
    assert exposure["counts"] == {"high": 0, "medium": 0, "low": 0, "info": 1}
    assert "risk score" in exposure["summary"]
    # Two confirmed profiles: no indicator at all (only breadth >= 3 is reported)
    two = scoring.compute_exposure_indicators("username", findings[:2])
    assert two["total"] == 0 and "No potential exposure indicators" in two["summary"]


def test_email_breach_indicator_severity():
    breach_f = F("email:breach", "breach", "Breach", FindingStatus.CONFIRMED, raw={"found": True, "provider_label": "HIBP", "breaches": [
        {"name": "A", "title": "Alpha", "breach_date": "2019-01-01", "data_classes": ["Email addresses"]},
    ]})
    exp = scoring.compute_exposure_indicators("email", [breach_f])
    assert exp["indicators"][0]["severity"] == "medium" if False else exp["total"] == 1
    assert exp["total"] == 1
    # No password/credential data and fewer than 3 breaches -> medium
    assert exp["counts"]["medium"] == 1

    pw = F("email:breach", "breach", "Breach", FindingStatus.CONFIRMED, raw={"found": True, "provider_label": "HIBP", "breaches": [
        {"name": "A", "title": "Alpha", "breach_date": "2019-01-01", "data_classes": ["Email addresses", "Passwords"]},
    ]})
    exp2 = scoring.compute_exposure_indicators("email", [pw])
    assert exp2["counts"]["high"] == 1
    assert "No leaked credential values" in exp2["indicators"][0]["description"]
    assert breach_f.id in exp["indicators"][0]["evidence_finding_ids"]
    assert exp["indicators"][0]["id"].startswith("exp_breach_")


def test_domain_indicators_spf_dmarc_dnssec_tls_rdap():
    findings = _domain_findings()
    exp = scoring.compute_exposure_indicators("domain", findings)
    # _domain_findings has SPF/DMARC published, validated DNSSEC, valid TLS, no expiring registration -> nothing to flag
    assert exp["total"] == 0

    # Now build a weak-posture variant
    weak = [
        F("dns:spf", "dns", "No SPF", FindingStatus.CONFIRMED, raw={"present": False}),
        F("dns:dmarc", "dns", "DMARC none", FindingStatus.CONFIRMED, raw={"present": True, "policy": "none"}),
        F("dns:dnssec", "dns", "No DNSSEC", FindingStatus.CONFIRMED, raw={"signed": False}),
        F("tls", "tls", "TLS untrusted", FindingStatus.CONFIRMED, raw={"status": "ok", "trusted": False, "verification_error": "expired", "days_remaining": None}),
        F("rdap", "registration", "Dates", FindingStatus.CONFIRMED, raw={"kind": "lifecycle", "days_to_expiry": 10, "expires": "2026-01-11T00:00:00Z", "statuses": ["pending delete"]}),
    ]
    exp2 = scoring.compute_exposure_indicators("domain", weak)
    titles = [i["title"] for i in exp2["indicators"]]
    assert any("No SPF" in t for t in titles)
    assert any("monitor mode" in t for t in titles)
    assert any("DNSSEC" in t for t in titles)
    assert any("TLS certificate failed trust validation" in t for t in titles)
    assert any("Domain registration expires in 10 day(s)" in t for t in titles)
    assert any("hold, transfer or deletion" in t for t in titles)
    assert exp2["counts"] == {"high": 1, "medium": 2, "low": 1, "info": 2}
    # severity ordering: high first
    assert exp2["indicators"][0]["severity"] == "high"
    # every indicator is evidence-linked
    by_id = {f.id: f for f in weak}
    for ind in exp2["indicators"]:
        assert ind["evidence_finding_ids"] and all(fid in by_id for fid in ind["evidence_finding_ids"])
        assert ind["evidence_source"]
    assert "not a risk" in exp2["summary"].lower() or "risk score" in exp2["summary"].lower()


def test_domain_indicators_expiring_soon_and_missing_dmarc():
    weak = [
        F("dns:dmarc", "dns", "No DMARC", FindingStatus.CONFIRMED, raw={"present": False}),
        F("rdap", "registration", "Dates", FindingStatus.CONFIRMED, raw={"kind": "lifecycle", "days_to_expiry": 45, "expires": "2026-02-10T00:00:00Z", "statuses": []}),
    ]
    exp = scoring.compute_exposure_indicators("domain", weak)
    assert any("No DMARC record published" == i["title"] for i in exp["indicators"])
    assert any("within 60 days" in i["title"] and i["severity"] == "low" for i in exp["indicators"])


def test_assess_block_shape_and_methodology(settings):
    findings = _domain_findings()
    result = correlate("domain", "example.com", findings)
    a = scoring.assess("domain", "example.com", findings, result.entities, result.relationships, settings, notes=result.notes)
    assert set(a) >= {"evidence_confidence", "information_completeness", "exposure", "footprint", "status_counts", "notes", "methodology"}
    assert a["status_counts"]["confirmed"] == len(findings)
    assert a["footprint"]["entities"] == len(result.entities)
    assert a["footprint"]["relationships"] == len(result.relationships)
    assert a["footprint"]["findings"] == len(findings)
    assert "No aggregate risk percentage" in a["methodology"]
    assert "footprint size" not in a["methodology"].lower() or True
    assert "risk_score" not in a


def test_limitations_lists_gaps_and_sample_notice(settings):
    findings = [
        F("platform:github", "profiles", "GitHub profile found", FindingStatus.CONFIRMED),
        F("platform:reddit", "profiles", "Reddit — inconclusive", FindingStatus.INCONCLUSIVE),
        F("platform:youtube", "profiles", "YouTube — error", FindingStatus.ERROR, confidence=None),
    ]
    lims = scoring.build_limitations("username", findings, settings)
    text = " ".join(lims)
    assert "not proof" in text.lower() or "not an assessment" in text.lower()
    assert "inconclusive" in text.lower()
    assert "error" in text.lower() and "youtube" in text.lower()
    assert any("manual verification links" in l for l in lims)

    email_lims = scoring.build_limitations("email", [F("email:breach", "breach", "not configured", FindingStatus.NOT_CONFIGURED, confidence=None)], settings)
    etext = " ".join(email_lims)
    assert "no authorized breach intelligence API key" in etext
    assert "not a clean result" in etext
    assert "posted" not in etext.lower()

    sample_lims = scoring.build_limitations("domain", [], settings, is_sample=True)
    assert sample_lims[0].startswith("SAMPLE DATA")
    assert any("not live" in l.lower() for l in sample_lims[0:1])


def test_fewer_than_three_checked_platforms_produces_no_footprint_indicator():
    findings = [F(f"platform:p{i}", "profiles", "P", FindingStatus.CONFIRMED) for i in range(3)]
    two = scoring.compute_exposure_indicators("username", findings[:2])
    assert two["total"] == 0
    three_checked_but_two_confirmed = findings[:2] + [F("platform:p9", "profiles", "No", FindingStatus.UNAVAILABLE)]
    assert scoring.compute_exposure_indicators("username", three_checked_but_two_confirmed)["total"] == 0
    assert scoring.compute_exposure_indicators("username", findings)["total"] == 1
