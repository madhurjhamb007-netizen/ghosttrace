"""Email investigation collectors: syntax, provider, MX, breach API, registration."""
from __future__ import annotations

from ..integrations import breach as breach_api
from ..integrations.breach import BreachResult
from ..integrations.rdap import lookup_domain
from ..models import Finding, FindingStatus
from ..providers import identify_mail_provider, lookup_free_email_provider
from ..validation import split_email
from .base import CollectorContext, CollectorTask
from .dns_records import dns_lookup_finding
from .registration import rdap_findings

EMAIL_SECTION = "email"
BREACH_SECTION = "breach"


def _syntax_task(email: str, ctx: CollectorContext) -> list[Finding]:
    local, domain = split_email(email)
    return [
        Finding(
            collector="email:syntax",
            section=EMAIL_SECTION,
            title="Email address syntax valid",
            status=FindingStatus.CONFIRMED,
            source="GhostTrace input validator (RFC 5322 syntax, IDN normalisation)",
            explanation=(
                "The input passed email syntax validation and was normalised to lowercase for collection. "
                "Syntax validity says nothing about whether the mailbox exists or who operates it."
            ),
            evidence=f"normalized={email} · local_part_length={len(local)} · domain={domain}",
            confidence=100,
            raw={"normalized": email, "domain": domain, "local_part_length": len(local)},
            collected_at=ctx.now_iso(),
        )
    ]


def _mx_task(email: str, ctx: CollectorContext) -> list[Finding]:
    _, domain = split_email(email)
    return [
        dns_lookup_finding(
            ctx,
            name=domain,
            rdtype="MX",
            title="MX records (mail exchangers)",
            collector="email:mx",
            section="email",
            empty_explanation=(
                f"Public DNS returned no MX records for {domain}. The domain may not be configured to receive mail, "
                "or may use an A/AAAA fallback (deprecated by modern mail standards)."
            ),
            with_mx_parsing=True,
        )
    ]


def _provider_task(email: str, ctx: CollectorContext) -> list[Finding]:
    _, domain = split_email(email)
    collected_at = ctx.now_iso()
    free = lookup_free_email_provider(domain)
    if free:
        service, org = free
        return [
            Finding(
                collector="email:provider",
                section=EMAIL_SECTION,
                title=f"Email provider identified: {service}",
                status=FindingStatus.CONFIRMED,
                source="GhostTrace consumer email provider reference table",
                explanation=(
                    f"The domain '{domain}' is a well-known consumer email domain operated by {org}. "
                    "This identifies the email service, not the individual mailbox owner, and is based on a static reference table of public domains."
                ),
                evidence=f"domain={domain} · service={service} · organization={org} · basis=known consumer email domain",
                confidence=95,
                raw={"domain": domain, "kind": "free_provider", "provider": service, "organization": org, "basis": "reference_table", "mx_hosts": []},
                collected_at=collected_at,
            )
        ]

    lookup = ctx.dns.query(domain, "MX")
    hosts: list[str] = []
    if lookup.status == "ok":
        from ..dns_utils import parse_mx

        hosts = [parse_mx(record)[1] for record in sorted(lookup.records, key=lambda r: parse_mx(r)[0])]
    matched = None
    for host in hosts:
        ident = identify_mail_provider(host)
        if ident:
            matched = (host, ident[0], ident[1])
            break

    if matched:
        host, provider, org = matched
        return [
            Finding(
                collector="email:provider",
                section=EMAIL_SECTION,
                title=f"Custom email domain — mail infrastructure: {provider}",
                status=FindingStatus.CONFIRMED,
                source="Public MX records + GhostTrace mail provider reference table",
                explanation=(
                    f"The domain '{domain}' is not a known consumer email domain. Its public MX records point to infrastructure "
                    f"associated with {org} ({provider}). This indicates the mail platform used by the domain, not the identity of the mailbox owner."
                ),
                evidence=f"mx_hosts={', '.join(hosts[:5])} · matched_suffix_provider={provider} · organization={org}",
                confidence=86,
                raw={"domain": domain, "kind": "custom_domain", "provider": provider, "organization": org, "basis": "mx_reference_table", "mx_hosts": hosts},
                collected_at=collected_at,
            )
        ]

    if lookup.status in ("timeout", "error"):
        return [
            Finding(
                collector="email:provider",
                section=EMAIL_SECTION,
                title="Email provider could not be determined",
                status=FindingStatus.INCONCLUSIVE,
                source="GhostTrace consumer email provider reference table + public DNS",
                explanation=(
                    f"The domain '{domain}' is not in the consumer email provider reference table, and the MX lookup needed to identify "
                    f"its mail infrastructure did not complete ({lookup.error or lookup.status}). No provider conclusion can be drawn."
                ),
                evidence="",
                confidence=28,
                raw={"domain": domain, "kind": "custom_domain", "provider": None, "organization": None, "basis": "mx_reference_table", "mx_hosts": []},
                collected_at=collected_at,
            )
        ]

    return [
        Finding(
            collector="email:provider",
            section=EMAIL_SECTION,
            title="Custom email domain identified",
            status=FindingStatus.CONFIRMED,
            source="GhostTrace consumer email provider reference table + public DNS",
            explanation=(
                f"The domain '{domain}' is not a known consumer email domain, so the address belongs to a custom domain. "
                "Its MX hosts did not match the mail-provider reference table, so no provider or organisation is asserted."
                + (" No MX records were found, so the domain may not receive mail." if not hosts else "")
            ),
            evidence=f"domain={domain} · mx_hosts={', '.join(hosts[:5]) if hosts else '(none)'} · reference_table_match=none",
            confidence=84,
            raw={"domain": domain, "kind": "custom_domain", "provider": None, "organization": None, "basis": "reference_table", "mx_hosts": hosts},
            collected_at=collected_at,
        )
    ]


def breach_finding(ctx: CollectorContext, result: BreachResult) -> Finding:
    """Convert a BreachResult into an evidence-backed finding."""
    collected_at = ctx.now_iso()

    def base(**kwargs) -> Finding:
        return Finding(collector="email:breach", section=BREACH_SECTION, collected_at=collected_at, **kwargs)

    if result.status == "not_configured":
        return base(
            title="Breach exposure check — not configured",
            status=FindingStatus.NOT_CONFIGURED,
            source="Authorized breach intelligence API (not configured)",
            source_url=None,
            explanation=(
                result.message
                + " GhostTrace only checks breach exposure through an authorized API and never fabricates breach results."
            ),
            evidence="No authorized breach API key present in the environment.",
            confidence=None,
            raw={"provider": "none", "configured": False},
        )

    provider_label = "HIBP" if result.provider == "hibp" else "LeakCheck" if result.provider == "leakcheck" else result.provider
    base_conf = 95 if result.provider == "hibp" else 88

    if result.status == "ok":
        breaches = [b.to_dict() for b in result.breaches]
        raw = {
            "provider": result.provider,
            "provider_label": provider_label,
            "configured": True,
            "found": bool(breaches),
            "breach_count": len(breaches),
            "breaches": breaches,
            "http_status": result.http_status,
        }
        if breaches:
            titles = "; ".join(
                f"{b.title or b.name} ({b.breach_date or 'date unknown'}; {', '.join(b.data_classes[:6]) if b.data_classes else 'data classes not listed'})"
                for b in result.breaches[:10]
            )
            return base(
                title=f"Email address appears in {len(breaches)} known public breach{'es' if len(breaches) != 1 else ''}",
                status=FindingStatus.CONFIRMED,
                source=result.source_name,
                source_url=result.source_url,
                explanation=(
                    f"The authorized breach intelligence API returned {len(breaches)} breach record(s) in which this email address appears. "
                    "Only breach metadata (name, date, domain, exposed data classes) is stored; leaked credential values are never requested, stored or displayed. "
                    "Breach records describe historical exposure and do not by themselves indicate current compromise."
                ),
                evidence=titles[:800],
                confidence=base_conf,
                raw=raw,
            )
        return base(
            title=f"No breach exposure found ({provider_label})",
            status=FindingStatus.CONFIRMED,
            source=result.source_name,
            source_url=result.source_url,
            explanation=(
                f"The authorized breach intelligence API reported no recorded breaches for this email address. "
                "Coverage is limited to breaches known to this provider; a clean result is not a guarantee of safety."
            ),
            evidence=f"API result: no matching breach records (HTTP {result.http_status or 200})",
            confidence=base_conf,
            raw=raw,
        )

    if result.status == "rate_limited":
        return base(
            title="Breach exposure check — rate limited",
            status=FindingStatus.INCONCLUSIVE,
            source=result.source_name,
            source_url=result.source_url,
            explanation=(
                f"{result.message} No breach conclusion can be drawn. "
                + (f"The API asked clients to retry after {result.retry_after} seconds." if result.retry_after else "Retry later.")
            ),
            evidence=f"HTTP {result.http_status or 429}",
            confidence=20,
            raw={"provider": result.provider, "configured": True, "found": None, "breaches": [], "http_status": result.http_status},
        )

    # unauthorized or generic error
    return base(
        title=f"Breach exposure check failed ({provider_label})",
        status=FindingStatus.ERROR,
        source=result.source_name,
        source_url=result.source_url,
        explanation=(
            f"{result.message} No breach conclusion can be drawn; this is a collection failure, not a clean result."
        ),
        evidence=f"HTTP {result.http_status}" if result.http_status else "",
        confidence=None,
        raw={"provider": result.provider, "configured": True, "found": None, "breaches": [], "http_status": result.http_status},
    )


def _breach_task(email: str, ctx: CollectorContext) -> list[Finding]:
    result = breach_api.check_email(ctx, email)
    return [breach_finding(ctx, result)]


def _registration_task(email: str, ctx: CollectorContext) -> list[Finding]:
    _, domain = split_email(email)
    free = lookup_free_email_provider(domain)
    if free:
        service, org = free
        return [
            Finding(
                collector="email:registration",
                section="registration",
                title="Domain registration not collected (consumer email provider domain)",
                status=FindingStatus.INFORMATIONAL,
                source="RDAP (skipped by design)",
                explanation=(
                    f"The email domain '{domain}' belongs to the consumer email provider {org} ({service}). Registry registration data for that "
                    "domain describes the provider, not the mailbox owner, so it is not collected for email investigations."
                ),
                evidence=f"domain={domain} · owner_of_domain={org}",
                confidence=None,
                raw={"skipped": True, "reason": "known_consumer_email_domain", "domain": domain, "organization": org},
                collected_at=ctx.now_iso(),
            )
        ]
    result = lookup_domain(ctx, domain)
    return rdap_findings(ctx, domain, result, section="registration")


def build_email_tasks(ctx: CollectorContext, email: str) -> list[CollectorTask]:
    return [
        CollectorTask("email:syntax", "Email syntax validation", EMAIL_SECTION, 1, lambda c: _syntax_task(email, c)),
        CollectorTask("email:provider", "Email provider & domain identification", EMAIL_SECTION, 2, lambda c: _provider_task(email, c)),
        CollectorTask("email:mx", "Mail exchanger (MX) lookup", EMAIL_SECTION, 3, lambda c: _mx_task(email, c)),
        CollectorTask("email:breach", "Breach exposure check (authorized API)", BREACH_SECTION, 4, lambda c: _breach_task(email, c)),
        CollectorTask("email:registration", "Email domain registration (RDAP)", "registration", 5, lambda c: _registration_task(email, c)),
    ]
