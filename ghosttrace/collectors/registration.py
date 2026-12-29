"""Turn an RDAP lookup result into evidence-backed findings."""
from __future__ import annotations

from datetime import datetime, timezone

from ..integrations.rdap import RdapResult
from ..models import Finding, FindingStatus, parse_iso
from .base import CollectorContext

RDAP_SOURCE = "RDAP (public domain registration data)"


def _date_only(value: str | None) -> str | None:
    if not value:
        return None
    return str(value)[:10]


def _days_until(value: str | None) -> int | None:
    dt = parse_iso(value)
    if dt is None:
        return None
    return int((dt - datetime.now(timezone.utc)).total_seconds() // 86400)


def rdap_findings(ctx: CollectorContext, domain: str, result: RdapResult, section: str = "registration") -> list[Finding]:
    """Convert an :class:`RdapResult` into one or more findings."""
    collected_at = ctx.now_iso()

    def make(title: str, status: str, explanation: str, evidence: str = "", confidence: float | None = None, raw: dict | None = None) -> Finding:
        return Finding(
            collector="rdap",
            section=section,
            title=title,
            status=status,
            source=RDAP_SOURCE,
            source_url=result.source_url,
            explanation=explanation,
            evidence=evidence,
            confidence=confidence,
            raw=raw or {},
            collected_at=collected_at,
        )

    if result.status == "not_found":
        return [
            make(
                "Domain not found in RDAP",
                FindingStatus.UNAVAILABLE,
                "The RDAP service has no registration record for this domain. It may be unregistered, reserved, or the TLD may not operate public RDAP.",
                f"HTTP 404 from {result.source_url}",
                88,
                {"kind": "not_found", "http_status": 404},
            )
        ]
    if result.status in ("timeout", "blocked"):
        return [
            make(
                "Domain registration lookup — inconclusive",
                FindingStatus.INCONCLUSIVE,
                f"Registration data could not be retrieved: {result.error or 'request failed'}.",
                ""
                ,
                25,
                {"kind": "lookup_failed", "error": result.error},
            )
        ]
    if result.status != "ok" or not result.data:
        return [
            make(
                "Domain registration lookup failed",
                FindingStatus.ERROR,
                f"Registration data could not be retrieved: {result.error or 'RDAP service error'}.",
                "",
                None,
                {"kind": "lookup_failed", "error": result.error, "http_status": result.http_status},
            )
        ]

    data = result.data
    findings: list[Finding] = []
    events = data.get("events") or {}

    # --- registrar ---------------------------------------------------------
    registrar = data.get("registrar")
    iana_id = data.get("registrar_iana_id")
    if registrar:
        evidence = f"registrar={registrar}" + (f" · IANA ID={iana_id}" if iana_id else "")
        findings.append(
            make(
                "Domain registrar (RDAP)",
                FindingStatus.CONFIRMED,
                f"Public registry data lists '{registrar}' as the registrar for {domain}. The registrar is the commercial intermediary used to register the domain, not necessarily the domain holder.",
                evidence,
                92,
                {"kind": "registrar", "registrar": registrar, "iana_id": iana_id, "handle": data.get("handle")},
            )
        )
    else:
        findings.append(
            make(
                "Registrar not listed in RDAP response",
                FindingStatus.INFORMATIONAL,
                "The RDAP response did not include a registrar entity, so the registrar could not be identified from public registration data.",
                "No registrar entity present",
                None,
                {"kind": "registrar", "registrar": None},
            )
        )

    # --- lifecycle ---------------------------------------------------------
    registered = events.get("registered")
    expires = events.get("expires")
    last_changed = events.get("last_changed", events.get("last_transfer"))
    if registered or expires or last_changed:
        parts = []
        if registered:
            parts.append(f"registered={_date_only(registered)}")
        if expires:
            parts.append(f"expires={_date_only(expires)}")
        if last_changed:
            parts.append(f"last_changed={_date_only(last_changed)}")
        statuses = data.get("statuses") or []
        if statuses:
            parts.append("status=" + ", ".join(str(s) for s in statuses[:6]))
        days = _days_until(expires)
        findings.append(
            make(
                "Domain registration dates (RDAP)",
                FindingStatus.CONFIRMED,
                "Public registry events show when the domain registration was created, last changed and when it is due to expire."
                + (f" The registration expires in {days} day(s)." if days is not None else ""),
                " · ".join(parts),
                90,
                {
                    "kind": "lifecycle",
                    "registered": registered,
                    "expires": expires,
                    "last_changed": last_changed,
                    "statuses": [str(s) for s in statuses],
                    "days_to_expiry": days,
                },
            )
        )
    else:
        findings.append(
            make(
                "Registration dates not listed in RDAP response",
                FindingStatus.INFORMATIONAL,
                "The RDAP response did not include registration or expiration events.",
                "No lifecycle events present",
                None,
                {"kind": "lifecycle", "registered": None, "expires": None, "last_changed": None, "statuses": data.get("statuses") or [], "days_to_expiry": None},
            )
        )

    # --- registrant organisation ------------------------------------------
    org = data.get("registrant_org")
    if org:
        findings.append(
            make(
                "Registrant organization (RDAP)",
                FindingStatus.CONFIRMED,
                f"Public registration data lists '{org}' in the registrant organisation field. This may be the domain holder, a privacy/proxy provider or an agent, so it is not proof that the organisation operates the domain or owns any related account.",
                f"registrant_org={org}",
                85,
                {"kind": "registrant", "registrant_org": org, "redacted": False},
            )
        )
    else:
        findings.append(
            make(
                "Registrant organization not publicly disclosed",
                FindingStatus.INFORMATIONAL,
                "Registrant details are redacted or withheld in the public RDAP record (common under privacy regulations or proxy services). Individual registrant names are deliberately not collected.",
                "registrant_org not present or redacted"
                if data.get("registrant_redacted")
                else "registrant_org not present",
                None,
                {"kind": "registrant", "registrant_org": None, "redacted": bool(data.get("registrant_redacted"))},
            )
        )

    # --- secure DNS flag (auxiliary) ---------------------------------------
    if data.get("delegation_signed") is not None:
        findings.append(
            make(
                "Registry DNSSEC delegation flag (RDAP)",
                FindingStatus.INFORMATIONAL,
                "RDAP reports whether the registry holds a DNSSEC delegation (DS) record for the domain. The authoritative DNSSEC finding comes from the live DNS check."
                + (" The registry reports the domain as signed." if data.get("delegation_signed") else " The registry does not report a signed delegation."),
                f"delegationSigned={str(bool(data.get('delegation_signed'))).lower()}",
                80,
                {"kind": "secure_dns", "delegation_signed": bool(data.get("delegation_signed"))},
            )
        )
    return findings
