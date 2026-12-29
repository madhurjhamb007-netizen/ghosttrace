"""Findings built from public DNS queries (shared by email and domain modules)."""
from __future__ import annotations

from ..dns_utils import parse_mx
from ..models import Finding, FindingStatus
from .base import CollectorContext


def dns_source_label(ctx: CollectorContext) -> str:
    resolvers = getattr(ctx.settings, "dns_resolvers", ()) or ()
    if resolvers:
        return "Public DNS (recursive resolvers: " + ", ".join(resolvers) + ")"
    return "Public DNS (system resolver)"


def dns_lookup_finding(
    ctx: CollectorContext,
    *,
    name: str,
    rdtype: str,
    title: str,
    collector: str,
    section: str = "dns",
    empty_explanation: str | None = None,
    confidence_found: float = 96,
    confidence_absent: float = 88,
    with_mx_parsing: bool = False,
) -> Finding:
    """Run a DNS query via the context's DNS client and wrap it as a finding."""
    collected_at = ctx.now_iso()
    lookup = ctx.dns.query(name, rdtype)
    source = dns_source_label(ctx)
    raw = {"name": name, "rdtype": rdtype, "records": list(lookup.records), "dns_status": lookup.status}
    if lookup.error:
        raw["error"] = lookup.error

    if lookup.status == "ok" and lookup.records:
        parsed = []
        if with_mx_parsing:
            parsed = [{"preference": pref, "host": host} for pref, host in (parse_mx(r) for r in lookup.records)]
            raw["parsed"] = parsed
        evidence = "; ".join(lookup.records)
        if len(evidence) > 800:
            evidence = evidence[:799] + "…"
        if with_mx_parsing:
            evidence = "; ".join(f"{p['preference']} {p['host']}" for p in parsed)
        return Finding(
            collector=collector,
            section=section,
            title=title,
            status=FindingStatus.CONFIRMED,
            source=source,
            source_url=None,
            explanation=f"Public DNS returned {len(lookup.records)} {rdtype} record(s) for {name}.",
            evidence=evidence,
            confidence=confidence_found,
            raw=raw,
            collected_at=collected_at,
        )

    if lookup.status == "nxdomain":
        return Finding(
            collector=collector,
            section=section,
            title=f"{title} — name does not exist (NXDOMAIN)",
            status=FindingStatus.UNAVAILABLE,
            source=source,
            source_url=None,
            explanation=f"Public DNS returned NXDOMAIN for {name}: the name does not exist in the DNS hierarchy, so no {rdtype} record can exist.",
            evidence=f"DNS status NXDOMAIN for {name} IN {rdtype}",
            confidence=90,
            raw=raw,
            collected_at=collected_at,
        )

    if lookup.status == "empty":
        explanation = empty_explanation or f"Public DNS returned a successful answer with no {rdtype} records for {name}."
        return Finding(
            collector=collector,
            section=section,
            title=f"No {rdtype} records found" if title.lower().startswith(("a ", "aaaa ", "ns ", "mx ", "txt ", "soa ", "caa ")) else f"{title} — none found",
            status=FindingStatus.UNAVAILABLE,
            source=source,
            source_url=None,
            explanation=explanation,
            evidence=f"DNS status NOERROR/NoAnswer for {name} IN {rdtype}",
            confidence=confidence_absent,
            raw=raw,
            collected_at=collected_at,
        )

    # timeout or error
    return Finding(
        collector=collector,
        section=section,
        title=f"{title} — lookup inconclusive",
        status=FindingStatus.INCONCLUSIVE,
        source=source,
        source_url=None,
        explanation=f"The DNS query for {name} IN {rdtype} did not complete ({lookup.error or lookup.status}). No conclusion can be drawn.",
        evidence="",
        confidence=25,
        raw=raw,
        collected_at=collected_at,
    )
