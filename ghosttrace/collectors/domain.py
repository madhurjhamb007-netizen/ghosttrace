"""Domain investigation collectors: DNS records, email posture, DNSSEC, RDAP,
public homepage metadata and TLS certificate information."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from ..integrations.rdap import lookup_domain
from ..models import Finding, FindingStatus
from ..tls_probe import TlsResult
from .base import CollectorContext, CollectorTask, describe_http_failure
from .dns_records import dns_lookup_finding
from .registration import rdap_findings

_SPF_INCLUDE_RE = re.compile(r"include:([^\s]+)", re.IGNORECASE)
_SPF_ALL_RE = re.compile(r"(?:^|\s)([+\-~?]?all)(?:\s|$)", re.IGNORECASE)
_SPF_REDIRECT_RE = re.compile(r"redirect=([^\s]+)", re.IGNORECASE)


# ------------------------------------------------------------------ plain DNS
def _record_task(rdtype: str, title: str, order: int, domain: str, ctx: CollectorContext) -> list[Finding]:
    return [
        dns_lookup_finding(
            ctx,
            name=domain,
            rdtype=rdtype,
            title=title,
            collector=f"dns:{rdtype.lower()}",
            section="dns",
            with_mx_parsing=(rdtype == "MX"),
        )
    ]


# ------------------------------------------------------------------ SPF / DMARC
def _spf_task(domain: str, ctx: CollectorContext) -> list[Finding]:
    collected_at = ctx.now_iso()
    lookup = ctx.dns.query(domain, "TXT")
    source = "Public DNS TXT records"
    if lookup.status in ("timeout", "error"):
        return [
            Finding(
                collector="dns:spf", section="dns", title="SPF policy — lookup inconclusive", status=FindingStatus.INCONCLUSIVE,
                source=source, explanation=f"The TXT lookup needed to evaluate SPF did not complete ({lookup.error or lookup.status}). No conclusion can be drawn.",
                evidence="", confidence=25, raw={"present": None, "dns_status": lookup.status}, collected_at=collected_at,
            )
        ]
    records = list(lookup.records)
    spf_records = [r for r in records if r.strip().lower().startswith("v=spf1")]
    if spf_records:
        record = spf_records[0].strip()
        includes = _SPF_INCLUDE_RE.findall(record)
        redirect = _SPF_REDIRECT_RE.findall(record)
        all_match = _SPF_ALL_RE.search(record)
        raw = {
            "present": True,
            "record": record,
            "records": spf_records,
            "includes": includes,
            "redirect": redirect[0] if redirect else None,
            "all": all_match.group(1) if all_match else None,
            "dns_status": lookup.status,
        }
        return [
            Finding(
                collector="dns:spf", section="dns", title="SPF policy published", status=FindingStatus.CONFIRMED, source=source,
                explanation=(
                    "A Sender Policy Framework (SPF) record is published in public DNS. It lists the mail systems authorised to send email "
                    "on behalf of this domain. This is a domain email-posture observation and says nothing about the intent of the domain owner."
                ),
                evidence=record[:700], confidence=93, raw=raw, collected_at=collected_at,
            )
        ]
    return [
        Finding(
            collector="dns:spf", section="dns", title="No SPF record published", status=FindingStatus.CONFIRMED, source=source,
            explanation=(
                "No TXT record beginning with 'v=spf1' was found for this domain. Without SPF, receiving mail servers have no published list "
                "of authorised senders, which weakens email authentication. This is a domain configuration observation, not evidence of malicious activity."
            ),
            evidence=f"Checked {len(records)} TXT record(s) for {domain}; none is an SPF policy",
            confidence=92, raw={"present": False, "record": None, "records": [], "includes": [], "redirect": None, "all": None, "dns_status": lookup.status},
            collected_at=collected_at,
        )
    ]


def _dmarc_task(domain: str, ctx: CollectorContext) -> list[Finding]:
    collected_at = ctx.now_iso()
    name = f"_dmarc.{domain}"
    lookup = ctx.dns.query(name, "TXT")
    source = "Public DNS TXT record at _dmarc." + domain
    if lookup.status in ("timeout", "error"):
        return [
            Finding(
                collector="dns:dmarc", section="dns", title="DMARC policy — lookup inconclusive", status=FindingStatus.INCONCLUSIVE,
                source=source, explanation=f"The DMARC TXT lookup at {name} did not complete ({lookup.error or lookup.status}). No conclusion can be drawn.",
                evidence="", confidence=25, raw={"present": None, "record": None, "dns_status": lookup.status}, collected_at=collected_at,
            )
        ]
    records = [r.strip() for r in lookup.records if r.strip().lower().startswith("v=dmarc1")]
    if not records:
        return [
            Finding(
                collector="dns:dmarc", section="dns", title="No DMARC record published", status=FindingStatus.CONFIRMED, source=source,
                explanation=(
                    "No DMARC policy (TXT record starting with 'v=DMARC1') was found at _dmarc." + domain + ". Without DMARC, receiving servers have no "
                    "published policy for handling mail that fails SPF/DKIM alignment. This is a domain email-posture observation, not evidence of malicious activity."
                ),
                evidence=f"TXT lookup at {name} returned no DMARC record (status: {lookup.status})",
                confidence=91, raw={"present": False, "record": None, "records": [], "dns_status": lookup.status}, collected_at=collected_at,
            )
        ]
    record = records[0]
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" in part:
            key, _, value = part.partition("=")
            tags[key.strip().lower()] = value.strip()
    policy = tags.get("p")
    raw = {
        "present": True,
        "record": record,
        "records": records,
        "policy": policy,
        "subdomain_policy": tags.get("sp"),
        "percentage": tags.get("pct"),
        "aggregate_reports": tags.get("rua"),
        "forensic_reports": tags.get("ruf"),
        "tags": tags,
        "dns_status": lookup.status,
    }
    return [
        Finding(
            collector="dns:dmarc", section="dns", title=f"DMARC policy published (p={policy or 'unspecified'})", status=FindingStatus.CONFIRMED, source=source,
            explanation=(
                f"A DMARC record is published for {domain}. The requested handling for failing mail is 'p={policy or 'unspecified'}'"
                + (f", with subdomain policy 'sp={tags.get('sp')}'" if tags.get("sp") else "")
                + ". DMARC tells receiving servers how to treat mail that fails alignment checks."
            ),
            evidence=record[:700], confidence=93, raw=raw, collected_at=collected_at,
        )
    ]


# ------------------------------------------------------------------ DNSSEC
def _dnssec_task(domain: str, ctx: CollectorContext) -> list[Finding]:
    collected_at = ctx.now_iso()
    result = ctx.dns.dnssec(domain)
    raw = {"state": result.state, "resolver": result.resolver, "signed": result.state.startswith("signed"), "validated": result.state == "signed_validated"}
    source = "DNSSEC validation via public recursive resolver (AD flag)"
    if result.state == "signed_validated":
        return [Finding(
            collector="dns:dnssec", section="dns", title="DNSSEC: zone is signed and validated", status=FindingStatus.CONFIRMED, source=source,
            explanation="A DNSSEC-validating resolver returned the Authenticated Data (AD) flag for the zone's SOA record, meaning the response carried a valid DNSSEC signature chain.",
            evidence=f"AD flag set · resolver={result.resolver}", confidence=92, raw=raw, collected_at=collected_at,
        )]
    if result.state == "signed_unvalidated":
        return [Finding(
            collector="dns:dnssec", section="dns", title="DNSSEC: signature detected but not validated", status=FindingStatus.CONFIRMED, source=source,
            explanation="DNSSEC signatures (RRSIG) were returned for the zone, but the resolver did not assert full validation. The zone appears to be signed, but the chain could not be confirmed from this vantage point.",
            evidence=f"RRSIG present, AD flag not set · resolver={result.resolver}", confidence=70, raw=raw, collected_at=collected_at,
        )]
    if result.state == "unsigned":
        return [Finding(
            collector="dns:dnssec", section="dns", title="DNSSEC: no signature detected", status=FindingStatus.CONFIRMED, source=source,
            explanation="The DNSSEC-validating resolver did not authenticate the zone's SOA record (no AD flag, no RRSIG), so the zone does not appear to be DNSSEC-signed. DNSSEC is optional and its absence is not by itself a vulnerability.",
            evidence=f"AD flag unset, no RRSIG · resolver={result.resolver}", confidence=88, raw=raw, collected_at=collected_at,
        )]
    return [Finding(
        collector="dns:dnssec", section="dns", title="DNSSEC status could not be determined", status=FindingStatus.INCONCLUSIVE, source=source,
        explanation=f"No DNSSEC conclusion can be drawn: {result.detail or 'no validating resolver could be reached'}.",
        evidence="", confidence=30, raw=raw, collected_at=collected_at,
    )]


# ------------------------------------------------------------------ homepage
def _extract_meta(html: str) -> dict:
    meta: dict = {}
    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:
        return meta

    def clean(value, limit=240):
        if value is None:
            return None
        text = " ".join(str(value).split())
        return text[:limit] if text else None

    title_tag = soup.find("title")
    if title_tag is not None:
        meta["title"] = clean(title_tag.get_text(" ", strip=True))
    for key in ("description", "generator", "keywords"):
        tag = soup.find("meta", attrs={"name": re.compile(f"^{key}$", re.I)})
        if tag is not None and tag.get("content"):
            meta[f"meta_{key}"] = clean(tag.get("content"))
    og_title = soup.find("meta", attrs={"property": "og:title"})
    if og_title is not None and og_title.get("content"):
        meta["og_title"] = clean(og_title.get("content"))
    og_site = soup.find("meta", attrs={"property": "og:site_name"})
    if og_site is not None and og_site.get("content"):
        meta["og_site_name"] = clean(og_site.get("content"))
    return {k: v for k, v in meta.items() if v}


def _web_task(domain: str, ctx: CollectorContext) -> list[Finding]:
    collected_at = ctx.now_iso()
    if not ctx.settings.web_probe_enabled:
        return [Finding(
            collector="web", section="web", title="Homepage metadata probe disabled by configuration", status=FindingStatus.NOT_CONFIGURED,
            source="GhostTrace homepage probe", explanation="Homepage metadata collection is disabled (GHOSTTRACE_WEB_PROBE=0). No web metadata was collected.",
            evidence="", confidence=None, raw={"enabled": False}, collected_at=collected_at,
        )]

    attempts: list[dict] = []
    first_url = f"https://{domain}/"
    resp = ctx.http(first_url, headers={"Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"}, allow_redirects=True, max_redirects=4, max_bytes=700_000)
    used_url = first_url
    if resp.error:
        attempts.append({"url": first_url, "error_kind": resp.error_kind, "error": resp.error})
        if resp.error_kind == "blocked":
            return [Finding(
                collector="web", section="web", title="Homepage metadata — blocked by outbound request policy", status=FindingStatus.INCONCLUSIVE,
                source="GhostTrace homepage probe (SSRF-protected)", explanation=f"The homepage could not be requested: {resp.error}",
                evidence="", confidence=15, raw={"attempts": attempts}, collected_at=collected_at,
            )]
        fallback_url = f"http://{domain}/"
        resp = ctx.http(fallback_url, headers={"Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"}, allow_redirects=True, max_redirects=4, max_bytes=700_000)
        used_url = fallback_url
        if resp.error:
            attempts.append({"url": fallback_url, "error_kind": resp.error_kind, "error": resp.error})
            return [Finding(
                collector="web", section="web", title="Homepage metadata — could not be retrieved", status=FindingStatus.INCONCLUSIVE,
                source="GhostTrace homepage probe", explanation=(
                    "Neither HTTPS nor HTTP homepage could be retrieved (" + "; ".join(f"{a['url']}: {a['error']}" for a in attempts) + "). "
                    "This does not indicate that the domain is unused; it may block automated clients or not host a website."
                ),
                evidence="", confidence=30, raw={"attempts": attempts}, collected_at=collected_at,
            )]

    status = resp.status_code or 0
    final_url = resp.url
    chain = list(resp.redirect_chain) + [final_url]
    try:
        final_host = (urlsplit(final_url).hostname or "").lower()
    except ValueError:
        final_host = ""
    redirected_to_domain = final_host if final_host and final_host != domain else None
    content_type = resp.header("Content-Type")
    server = resp.header("Server") or None
    powered_by = resp.header("X-Powered-By") or None
    is_html = ("html" in content_type.lower()) or (not content_type and "<html" in resp.text[:2000].lower())
    meta = _extract_meta(resp.text) if is_html and resp.text else {}

    raw = {
        "initial_url": used_url,
        "final_url": final_url,
        "status_code": status,
        "redirect_chain": chain,
        "redirected_to_domain": redirected_to_domain,
        "content_type": content_type or None,
        "server": server,
        "powered_by": powered_by,
        "meta": meta,
        "attempts": attempts,
    }
    if 200 <= status < 300:
        title = meta.get("title") or meta.get("og_title") or ""
        evidence_parts = [f"final_url={final_url}", f"HTTP {status}"]
        if title:
            evidence_parts.append(f"title={title!r}")
        if meta.get("meta_description"):
            evidence_parts.append(f"description={meta['meta_description']!r}")
        if meta.get("meta_generator"):
            evidence_parts.append(f"generator={meta['meta_generator']!r}")
        if server:
            evidence_parts.append(f"server={server!r}")
        if powered_by:
            evidence_parts.append(f"x-powered-by={powered_by!r}")
        if len(chain) > 1:
            evidence_parts.append("redirects=" + " → ".join(chain))
        return [Finding(
            collector="web", section="web", title="Homepage metadata (public web)", status=FindingStatus.CONFIRMED,
            source="Public website homepage (HTTP GET, no authentication)", source_url=final_url,
            explanation=(
                "The domain serves a public website. Title, description and server metadata were extracted from the final HTTP response"
                + (" after following redirects" if len(chain) > 1 else "")
                + ". Only publicly served HTML is read; no login areas or private paths are accessed."
            ),
            evidence=" · ".join(evidence_parts)[:800], confidence=86 if meta else 80, raw=raw, collected_at=collected_at,
        )]

    return [Finding(
        collector="web", section="web", title=f"Homepage returned HTTP {status}", status=FindingStatus.CONFIRMED,
        source="Public website homepage (HTTP GET, no authentication)", source_url=final_url,
        explanation=f"The homepage request completed, but the server responded with HTTP {status}. No page metadata is reported for error responses.",
        evidence=f"final_url={final_url} · HTTP {status}" + (f" · server={server!r}" if server else ""),
        confidence=84, raw=raw, collected_at=collected_at,
    )]


# ------------------------------------------------------------------ TLS
def _tls_task(domain: str, ctx: CollectorContext) -> list[Finding]:
    collected_at = ctx.now_iso()
    result: TlsResult = ctx.tls_inspect(domain, port=443, timeout=ctx.settings.tls_timeout, connect_timeout=ctx.settings.connect_timeout)
    source = "TLS handshake with public host on port 443"
    base_raw = {
        "status": result.status, "trusted": result.trusted, "verification_error": result.verification_error,
        "subject_cn": result.subject_cn, "issuer_cn": result.issuer_cn, "issuer_org": result.issuer_org,
        "sans": list(result.sans[:40]), "not_before": result.not_before, "not_after": result.not_after,
        "days_remaining": result.days_remaining, "port": 443,
    }
    if result.status == "blocked":
        return [Finding(
            collector="tls", section="tls", title="TLS certificate — connection blocked by outbound policy", status=FindingStatus.INCONCLUSIVE,
            source=source, explanation=f"The TLS check was not performed: {result.error or 'target is not a public address'}.",
            evidence="", confidence=15, raw=base_raw, collected_at=collected_at,
        )]
    if result.status == "timeout":
        return [Finding(
            collector="tls", section="tls", title="TLS certificate — connection timed out", status=FindingStatus.INCONCLUSIVE,
            source=source, explanation="The TLS handshake on port 443 timed out. No conclusion about TLS configuration can be drawn.",
            evidence="", confidence=25, raw=base_raw, collected_at=collected_at,
        )]
    if result.status == "connection":
        return [Finding(
            collector="tls", section="tls", title="TLS certificate — port 443 not reachable", status=FindingStatus.INCONCLUSIVE,
            source=source, explanation=f"Port 443 could not be reached ({result.error or 'connection failed'}). No conclusion about TLS configuration can be drawn.",
            evidence="", confidence=30, raw=base_raw, collected_at=collected_at,
        )]
    if result.status != "ok":
        return [Finding(
            collector="tls", section="tls", title="TLS certificate inspection failed", status=FindingStatus.ERROR,
            source=source, explanation=f"TLS inspection did not complete: {result.error or 'unexpected error'}.",
            evidence="", confidence=None, raw=base_raw, collected_at=collected_at,
        )]

    issuer = result.issuer_org or result.issuer_cn or "unknown issuer"
    subject = result.subject_cn or domain
    sans = list(result.sans)
    base_raw["sans"] = sans[:40]
    evidence_parts = [
        f"issuer={issuer}",
        f"subject={subject}",
        f"valid_from={_date(result.not_before)}",
        f"valid_to={_date(result.not_after)}",
        f"days_remaining={result.days_remaining if result.days_remaining is not None else 'unknown'}",
        f"san_count={len(sans)}",
        f"trusted={'true' if result.trusted else 'false'}",
    ]
    if result.verification_error:
        evidence_parts.append(f"validation_error={result.verification_error!r}")
    if result.trusted:
        return [Finding(
            collector="tls", section="tls", title="TLS certificate (valid)", status=FindingStatus.CONFIRMED, source=source,
            explanation=(
                f"Port 443 presents a certificate for '{subject}' issued by {issuer}. It passed standard trust and hostname validation, "
                f"and is valid until {_date(result.not_after)}."
            ),
            evidence=" · ".join(evidence_parts)[:800], confidence=90, raw=base_raw, collected_at=collected_at,
        )]
    return [Finding(
        collector="tls", section="tls", title="TLS certificate presented but failed validation", status=FindingStatus.CONFIRMED, source=source,
        explanation=(
            f"Port 443 presents a certificate for '{subject}' issued by {issuer}, but it failed standard trust validation "
            f"({result.verification_error or 'validation error'}). It may be expired, self-signed, issued for another hostname, or otherwise untrusted."
        ),
        evidence=" · ".join(evidence_parts)[:800], confidence=80, raw=base_raw, collected_at=collected_at,
    )]


def _date(value: str | None) -> str:
    return (value or "unknown")[:10]


# ------------------------------------------------------------------ task list
def build_domain_tasks(ctx: CollectorContext, domain: str) -> list[CollectorTask]:
    record_specs = [
        ("dns:a", "A records (IPv4)", 1, lambda c: _record_task("A", "A records (IPv4)", 1, domain, c), "dns"),
        ("dns:aaaa", "AAAA records (IPv6)", 2, lambda c: _record_task("AAAA", "AAAA records (IPv6)", 2, domain, c), "dns"),
        ("dns:ns", "NS records (authoritative nameservers)", 3, lambda c: _record_task("NS", "NS records (authoritative nameservers)", 3, domain, c), "dns"),
        ("dns:mx", "MX records (mail exchangers)", 4, lambda c: _record_task("MX", "MX records (mail exchangers)", 4, domain, c), "dns"),
        ("dns:txt", "TXT records", 5, lambda c: _record_task("TXT", "TXT records", 5, domain, c), "dns"),
        ("dns:soa", "SOA record (zone authority)", 6, lambda c: _record_task("SOA", "SOA record (zone authority)", 6, domain, c), "dns"),
        ("dns:caa", "CAA records (allowed certificate authorities)", 7, lambda c: _record_task("CAA", "CAA records (allowed certificate authorities)", 7, domain, c), "dns"),
        ("dns:spf", "SPF email-authentication policy", 8, lambda c: _spf_task(domain, c), "dns"),
        ("dns:dmarc", "DMARC email-authentication policy", 9, lambda c: _dmarc_task(domain, c), "dns"),
        ("dns:dnssec", "DNSSEC signature status", 10, lambda c: _dnssec_task(domain, c), "dns"),
        ("rdap", "Domain registration (RDAP)", 11, lambda c: rdap_findings(c, domain, lookup_domain(c, domain), section="registration"), "registration"),
        ("web", "Public homepage metadata", 12, lambda c: _web_task(domain, c), "web"),
        ("tls", "TLS certificate on port 443", 13, lambda c: _tls_task(domain, c), "tls"),
    ]
    return [CollectorTask(key, title, section, order, fn) for key, title, order, fn, section in record_specs]
