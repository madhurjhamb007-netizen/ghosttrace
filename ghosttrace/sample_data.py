"""Explicitly-labelled synthetic demonstration data.

Nothing in this module touches the network. Sample investigations exist only so
that the dashboard, graph and report exports can be demonstrated offline. They
are seeded on request via ``python -m ghosttrace.cli seed-sample`` (never
automatically), are stored with ``is_sample = 1``, are excluded from dashboard
statistics, and every source string and report carries a SAMPLE DATA notice.
The identifiers use reserved names (``.example``) and are entirely fictional.
"""
from __future__ import annotations

import time
from typing import Any

from . import db
from .config import Settings
from .investigation import finalize_investigation
from .models import Finding, FindingStatus

SAMPLE_SOURCE_PREFIX = "SAMPLE DATA (synthetic) — not live intelligence"
SAMPLE_COLLECTED_AT = "2026-01-15T09:30:00Z"


class _Builder:
    def __init__(self, prefix: str = SAMPLE_SOURCE_PREFIX) -> None:
        self.prefix = prefix
        self.findings: list[Finding] = []
        self._seq = 0

    def add(
        self,
        collector: str,
        section: str,
        title: str,
        status: str,
        source: str,
        explanation: str,
        *,
        evidence: str = "",
        confidence: float | None = 90,
        raw: dict[str, Any] | None = None,
        source_url: str | None = None,
        order: int | None = None,
        index: int = 0,
    ) -> None:
        seq = (order * 100 + index) if order is not None else self._seq
        self._seq = max(self._seq + 1, seq + 1)
        self.findings.append(
            Finding(
                collector=collector,
                section=section,
                title=title,
                status=status,
                source=f"{self.prefix} · {source}",
                source_url=source_url,
                explanation=explanation,
                evidence=evidence,
                confidence=confidence,
                raw=raw or {},
                collected_at=SAMPLE_COLLECTED_AT,
                elapsed_ms=40,
                seq=seq,
            )
        )

    @property
    def task_count(self) -> int:
        return len({f.collector for f in self.findings})


# ============================================================================
# Sample 1 — username
# ============================================================================
def _username_sample() -> tuple[str, str, str, list[Finding]]:
    target = "sample_researcher"
    b = _Builder()
    platforms = [
        # (order, key, name, host, profile_path, status, confidence, extra attrs)
        (1, "github", "GitHub", "github.com", "https://github.com/sample_researcher", FindingStatus.CONFIRMED, 98,
         {"name": "Sample Researcher", "public_repos": 12, "followers": 34}),
        (2, "gitlab", "GitLab", "gitlab.com", "https://gitlab.com/sample_researcher", FindingStatus.UNAVAILABLE, 96, {}),
        (3, "reddit", "Reddit", "www.reddit.com", "https://www.reddit.com/user/sample_researcher/", FindingStatus.INCONCLUSIVE, 20, {}),
        (4, "hackernews", "Hacker News", "news.ycombinator.com", "https://news.ycombinator.com/user?id=sample_researcher", FindingStatus.UNAVAILABLE, 97, {}),
        (5, "keybase", "Keybase", "keybase.io", "https://keybase.io/sample_researcher", FindingStatus.UNAVAILABLE, 96, {}),
        (6, "mastodon", "Mastodon (mastodon.social)", "mastodon.social", "https://mastodon.social/@sample_researcher", FindingStatus.CONFIRMED, 95,
         {"display_name": "Sample Researcher"}),
        (7, "dockerhub", "Docker Hub", "hub.docker.com", "https://hub.docker.com/u/sample_researcher", FindingStatus.UNAVAILABLE, 95, {}),
        (8, "devto", "DEV Community", "dev.to", "https://dev.to/sample_researcher", FindingStatus.CONFIRMED, 96,
         {"name": "Sample Researcher"}),
        (9, "codeberg", "Codeberg", "codeberg.org", "https://codeberg.org/sample_researcher", FindingStatus.UNAVAILABLE, 95, {}),
        (10, "telegram", "Telegram", "t.me", "https://t.me/sample_researcher", FindingStatus.UNAVAILABLE, 92, {}),
        (11, "youtube", "YouTube", "www.youtube.com", "https://www.youtube.com/@sample_researcher", FindingStatus.CONFIRMED, 94,
         {"channel_title": "Sample Researcher — Synthetic Channel"}),
    ]
    for order, key, name, host, url, status, confidence, attrs in platforms:
        if status == FindingStatus.CONFIRMED:
            evidence = f"profile_url={url} · synthetic confirmation signal"
            if key == "github":
                evidence += " · name='Sample Researcher' · public_repos=12"
            raw = {
                "platform_key": key,
                "platform": name,
                "profile_url": url,
                "attributes": attrs,
                "synthetic": True,
            }
            explanation = (
                f"[SAMPLE] A public {name} profile for '{target}' is shown in this synthetic dataset at {url}. "
                "The real collector confirms profiles only from platform-specific public signals, never from a generic HTTP 200. "
                "This does not establish who operates the account."
            )
            evidence = "SAMPLE DATA · " + evidence
        elif status == FindingStatus.UNAVAILABLE:
            raw = {"platform_key": key, "platform": name, "profile_url": url, "synthetic": True}
            explanation = (
                f"[SAMPLE] In this synthetic dataset, {name} reports that no public profile exists for '{target}'. "
                "This is a negative observation for this platform at collection time, not proof the person has no account there."
            )
            evidence = f"SAMPLE DATA · checked {url} · explicit not-found signal (synthetic)"
        else:
            raw = {"platform_key": key, "platform": name, "profile_url": url, "synthetic": True}
            explanation = (
                f"[SAMPLE] The synthetic {name} check for '{target}' returns an ambiguous/rate-limited response, "
                "so it is reported as inconclusive. Information gap, not evidence of absence."
            )
            evidence = "SAMPLE DATA · ambiguous response (rate limited) (synthetic)"
        b.add(
            f"platform:{key}", "profiles",
            (f"{name} profile found" if status == FindingStatus.CONFIRMED else f"{name} profile not found" if status == FindingStatus.UNAVAILABLE else f"{name} check inconclusive"),
            status, f"Public {name} profile page (synthetic)", explanation, evidence=evidence, confidence=confidence,
            raw=raw, source_url=url, order=order,
        )
    return target, "username", "sample_researcher", b.findings


# ============================================================================
# Sample 2 — domain
# ============================================================================
def _domain_sample() -> tuple[str, str, str, list[Finding]]:
    domain = "sample-studio.example"
    b = _Builder()
    src = "synthetic DNS zone for reserved .example domain"

    b.add("dns:a", "dns", "A records (IPv4)", FindingStatus.CONFIRMED, src,
          "[SAMPLE] The synthetic zone publishes one IPv4 address (from the documentation range) for the web host.",
          evidence="198.51.100.24", confidence=96,
          raw={"name": domain, "rdtype": "A", "records": ["198.51.100.24"], "dns_status": "ok"}, order=1)
    b.add("dns:aaaa", "dns", "AAAA records (IPv6)", FindingStatus.UNAVAILABLE, src,
          "[SAMPLE] No IPv6 address is published in this synthetic zone.", evidence="DNS status: empty answer (NOERROR, 0 records)",
          confidence=88, raw={"name": domain, "rdtype": "AAAA", "records": [], "dns_status": "empty"}, order=2)
    b.add("dns:ns", "dns", "NS records (authoritative nameservers)", FindingStatus.CONFIRMED, src,
          "[SAMPLE] The zone is delegated to two fictional nameservers in this synthetic dataset.",
          evidence="ns1.sample-dns.example; ns2.sample-dns.example", confidence=96,
          raw={"name": domain, "rdtype": "NS", "records": ["ns1.sample-dns.example.", "ns2.sample-dns.example."], "dns_status": "ok"}, order=3)
    b.add("dns:mx", "dns", "MX records (mail exchangers)", FindingStatus.CONFIRMED, src,
          "[SAMPLE] One mail exchanger handles email for the domain in this synthetic dataset.",
          evidence="10 mx1.sample-studio.example", confidence=96,
          raw={"name": domain, "rdtype": "MX", "records": ["10 mx1.sample-studio.example."], "dns_status": "ok",
               "parsed": [{"preference": 10, "host": "mx1.sample-studio.example"}]}, order=4)
    b.add("dns:txt", "dns", "TXT records", FindingStatus.CONFIRMED, src,
          "[SAMPLE] The synthetic zone contains an SPF record and a fictional site-verification token.",
          evidence="v=spf1 include:_spf.sample-mail.example ~all; sample-verify=ghosttrace-demo-token-0000", confidence=95,
          raw={"name": domain, "rdtype": "TXT", "records": [
              "v=spf1 include:_spf.sample-mail.example ~all",
              "sample-verify=ghosttrace-demo-token-0000",
          ], "dns_status": "ok"}, order=5)
    b.add("dns:soa", "dns", "SOA record (zone authority)", FindingStatus.CONFIRMED, src,
          "[SAMPLE] SOA record for the synthetic zone.",
          evidence="ns1.sample-dns.example. hostmaster.sample-studio.example. 2026011501 7200 3600 1209600 300", confidence=94,
          raw={"name": domain, "rdtype": "SOA", "records": [
              "ns1.sample-dns.example. hostmaster.sample-studio.example. 2026011501 7200 3600 1209600 300"
          ], "dns_status": "ok"}, order=6)
    b.add("dns:caa", "dns", "CAA records (allowed certificate authorities)", FindingStatus.CONFIRMED, src,
          "[SAMPLE] The synthetic zone restricts certificate issuance to one fictional CA.",
          evidence='0 issue "sample-ca.example"', confidence=94,
          raw={"name": domain, "rdtype": "CAA", "records": ['0 issue "sample-ca.example"'], "dns_status": "ok"}, order=7)
    b.add("dns:spf", "dns", "SPF email-authentication policy", FindingStatus.CONFIRMED, src,
          "[SAMPLE] An SPF policy is published in the synthetic dataset, listing one include and a soft-fail catch-all (~all). "
          "This is a domain email-posture observation and says nothing about the intent of the domain owner.",
          evidence="v=spf1 include:_spf.sample-mail.example ~all", confidence=93,
          raw={"present": True, "record": "v=spf1 include:_spf.sample-mail.example ~all",
               "records": ["v=spf1 include:_spf.sample-mail.example ~all"],
               "includes": ["_spf.sample-mail.example"], "redirect": None, "all": "~all", "dns_status": "ok"}, order=8)
    b.add("dns:dmarc", "dns", "DMARC policy published (p=quarantine)", FindingStatus.CONFIRMED, src,
          "[SAMPLE] The synthetic zone publishes a DMARC record requesting quarantine for failing mail.",
          evidence="v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@sample-studio.example", confidence=93,
          raw={"present": True, "record": "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@sample-studio.example",
               "records": ["v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@sample-studio.example"],
               "policy": "quarantine", "subdomain_policy": None, "percentage": None,
               "aggregate_reports": "mailto:dmarc-reports@sample-studio.example", "forensic_reports": None, "dns_status": "ok"}, order=9)
    b.add("dns:dnssec", "dns", "DNSSEC: no signature detected", FindingStatus.CONFIRMED, "synthetic DNSSEC validation result",
          "[SAMPLE] In this synthetic dataset the zone is not DNSSEC-signed. DNSSEC is optional; its absence is not a vulnerability.",
          evidence="AD flag unset, no RRSIG · resolver=sample-resolver (synthetic)", confidence=88,
          raw={"state": "unsigned", "resolver": "sample-resolver (synthetic)", "signed": False, "validated": False}, order=10)

    # RDAP synthetic
    b.add("rdap", "registration", "Domain registrar identified (RDAP)", FindingStatus.CONFIRMED,
          "synthetic RDAP registry record", "[SAMPLE] A fictional registrar is listed for the synthetic domain.",
          evidence="registrar=Sample Registrar LLC · IANA ID 0000", confidence=94,
          raw={"kind": "registrar", "registrar": "Sample Registrar LLC", "iana_id": "0000", "handle": "SAMPLE-REG"}, order=11, index=0)
    b.add("rdap", "registration", "Registration lifecycle dates", FindingStatus.CONFIRMED,
          "synthetic RDAP registry record", "[SAMPLE] Synthetic registration created 2021-03-14, expiring 2027-03-14.",
          evidence="created=2021-03-14 · expires=2027-03-14 · last_changed=2026-01-02", confidence=93,
          raw={"kind": "lifecycle", "registered": "2021-03-14T00:00:00Z", "expires": "2027-03-14T00:00:00Z",
               "last_changed": "2026-01-02T00:00:00Z", "statuses": ["client transfer prohibited"], "days_to_expiry": 423}, order=11, index=1)
    b.add("rdap", "registration", "Registrant details redacted (privacy)", FindingStatus.INFORMATIONAL,
          "synthetic RDAP registry record", "[SAMPLE] Registrant details are redacted in the synthetic dataset. Individual registrant names are never collected.",
          evidence="registrant organization: REDACTED FOR PRIVACY", confidence=None,
          raw={"kind": "registrant", "registrant_org": None, "redacted": True}, order=11, index=2)
    b.add("rdap", "registration", "Registry secure-DNS flag", FindingStatus.INFORMATIONAL,
          "synthetic RDAP registry record", "[SAMPLE] The synthetic registry record does not indicate delegation signing.",
          evidence="delegationSigned=false", confidence=None,
          raw={"kind": "secure_dns", "delegation_signed": False}, order=11, index=3)

    b.add("web", "web", "Homepage metadata (public web)", FindingStatus.CONFIRMED, "synthetic homepage HTML",
          "[SAMPLE] The synthetic homepage returns HTTP 200 with a fictional title and description. Only public HTML is read; no login areas or private paths.",
          evidence="final_url=https://sample-studio.example/ · HTTP 200 · title='Sample Studio — Fictional Portfolio' · description='Synthetic demonstration site' · server='SampleServer'",
          confidence=86, source_url="https://sample-studio.example/",
          raw={"initial_url": "https://sample-studio.example/", "final_url": "https://sample-studio.example/", "status_code": 200,
               "redirect_chain": ["https://sample-studio.example/"], "redirected_to_domain": None, "content_type": "text/html",
               "server": "SampleServer", "powered_by": None,
               "meta": {"title": "Sample Studio — Fictional Portfolio", "meta_description": "Synthetic demonstration site",
                        "meta_generator": "SampleStaticSite 1.0"}}, order=12)
    b.add("tls", "tls", "TLS certificate (valid)", FindingStatus.CONFIRMED, "synthetic TLS handshake result",
          "[SAMPLE] Port 443 presents a fictional certificate issued by Sample CA. It passed standard trust and hostname validation in the synthetic dataset.",
          evidence="issuer=Sample CA · subject=sample-studio.example · valid_from=2025-11-01 · valid_to=2026-10-31 · days_remaining=289 · san_count=2 · trusted=true",
          confidence=90,
          raw={"status": "ok", "trusted": True, "verification_error": None, "subject_cn": domain, "issuer_cn": "Sample CA",
               "issuer_org": "Sample CA", "sans": [domain, "www.sample-studio.example"], "not_before": "2025-11-01T00:00:00Z",
               "not_after": "2026-10-31T00:00:00Z", "days_remaining": 289, "port": 443}, order=13)
    return domain, "domain", domain, b.findings


# ============================================================================
# Sample 3 — email
# ============================================================================
def _email_sample() -> tuple[str, str, str, list[Finding]]:
    email = "researcher@sample-mail.example"
    domain = "sample-mail.example"
    b = _Builder()

    b.add("email:syntax", "email", "Email address syntax is valid", FindingStatus.CONFIRMED,
          "syntax validation (RFC 5322 / DNS domain rules)", "[SAMPLE] The synthetic address is syntactically valid and uses a reserved .example domain.",
          evidence=f"normalized={email} · domain={domain}", confidence=99,
          raw={"normalized": email, "domain": domain, "local_part_length": 10}, order=1)
    b.add("email:provider", "email", "Email domain identified: Sample Mail Services", FindingStatus.CONFIRMED,
          "synthetic provider reference entry", "[SAMPLE] In this synthetic dataset the domain's mail exchangers match the fictional provider 'Sample Mail Services'. "
          "This identifies the mail platform, not the mailbox owner.",
          evidence="mx_hosts=mx1.sample-mail.example, mx2.sample-mail.example · provider=SampleMail · organization=Sample Mail Services",
          confidence=88,
          raw={"domain": domain, "kind": "custom_domain", "provider": "SampleMail", "organization": "Sample Mail Services",
               "basis": "mx_reference_table", "mx_hosts": ["mx1.sample-mail.example", "mx2.sample-mail.example"]}, order=2)
    b.add("email:mx", "email", "MX records (mail exchangers)", FindingStatus.CONFIRMED,
          "synthetic DNS zone for reserved .example domain", "[SAMPLE] Two fictional mail exchangers accept mail for the address's domain.",
          evidence="10 mx1.sample-mail.example; 20 mx2.sample-mail.example", confidence=95,
          raw={"name": domain, "rdtype": "MX", "records": ["10 mx1.sample-mail.example.", "20 mx2.sample-mail.example."], "dns_status": "ok",
               "parsed": [{"preference": 10, "host": "mx1.sample-mail.example"}, {"preference": 20, "host": "mx2.sample-mail.example"}]}, order=3)
    b.add("email:breach", "breach", "Email address appears in 2 known public breaches", FindingStatus.CONFIRMED,
          "authorized breach API (SYNTHETIC sample records — no live provider was queried)",
          "[SAMPLE] The synthetic breach dataset lists this fictional address in two fictional breach records. Only metadata is shown; "
          "no leaked credential values are stored or displayed. Breach records describe historical exposure, not current compromise.",
          evidence="Sample Forum Incident (2021-06-18; Email addresses, Passwords); Sample Newsletter Leak (2023-02-04; Email addresses, Names)",
          confidence=95,
          raw={"provider": "sample", "provider_label": "Synthetic sample dataset (no live API)", "configured": True, "found": True, "breach_count": 2,
               "http_status": None,
               "breaches": [
                   {"name": "SampleForum2021", "title": "Sample Forum Incident", "breach_date": "2021-06-18", "domain": "forum.sample.example",
                    "data_classes": ["Email addresses", "Passwords"], "pwn_count": 12000, "verified": True},
                   {"name": "SampleNewsletter2023", "title": "Sample Newsletter Leak", "breach_date": "2023-02-04", "domain": "news.sample.example",
                    "data_classes": ["Email addresses", "Names"], "pwn_count": 4500, "verified": True},
               ]}, order=4)
    b.add("email:registration", "registration", "Registration lookup skipped for known consumer email domain", FindingStatus.INFORMATIONAL,
          "synthetic registration policy note", "[SAMPLE] This sample uses a custom-domain mailbox, so registration data would normally be looked up for its domain.",
          evidence="sample mailbox domain is fictional", confidence=None, raw={"skipped": True, "reason": "sample_dataset"}, order=5)
    return email, "email", email, b.findings


SAMPLES = [
    ("username", _username_sample),
    ("domain", _domain_sample),
    ("email", _email_sample),
]


# ============================================================================
# Seeding
# ============================================================================
def clear_sample_investigations(settings: Settings) -> int:
    """Delete all investigations flagged as samples. Returns count deleted."""
    from . import graph

    items, _ = db.list_investigations(settings.db_path, limit=1000, include_sample=True)
    removed = 0
    for item in items:
        if item.get("is_sample"):
            if db.delete_investigation(settings.db_path, item["id"]):
                graph.remove_graph_file(settings, item["id"])
                removed += 1
    return removed


def seed_sample_data(settings: Settings, *, reset: bool = True) -> dict[str, Any]:
    """Seed the three synthetic sample investigations through the real pipeline.

    Findings are written directly (no network calls), then the standard
    correlation → graph → assessment → report finalisation runs on them.
    Existing sample rows can be cleared first with ``reset=True``.
    """
    db.init_db(settings.db_path)
    removed = clear_sample_investigations(settings) if reset else 0
    seeded: list[dict[str, str]] = []
    for inv_type, builder in SAMPLES:
        target, _, display, findings = builder()
        inv_id = db.create_investigation(settings.db_path, inv_type, target, display, is_sample=True)
        # Keep the synthetic identifier clean: samples do not go through live validation.
        db.add_findings(settings.db_path, inv_id, findings)
        task_count = len({f.collector for f in findings})
        db.update_investigation(
            settings.db_path, inv_id,
            status="running", started_at=SAMPLE_COLLECTED_AT, progress_done=task_count,
            progress_total=task_count, progress_stage="Synthetic sample dataset",
        )
        finalize_investigation(settings, inv_id, started_monotonic=time.monotonic() - 1.2)
        seeded.append({"id": inv_id, "type": inv_type, "target": display})
    return {"seeded": seeded, "removed_previous_samples": removed}
