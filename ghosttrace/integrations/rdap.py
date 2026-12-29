"""RDAP client for publicly accessible domain registration data.

RDAP (Registration Data Access Protocol) is the structured successor to WHOIS
and is served publicly by domain registries and registrars. GhostTrace queries
``rdap.org`` which redirects to the authoritative RDAP server for the TLD.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from ..collectors.base import CollectorContext, describe_http_failure

_REDACTION_MARKERS = (
    "redacted",
    "gdpr",
    "data protected",
    "not disclosed",
    "withheld",
    "statutory masking",
    "non-public",
    "privacy",
    "proxy",
    "whoisguard",
    "identity protect",
    "private",
    "anonymi",
    "masked",
)

_EVENT_KEYS = {
    "registration": "registered",
    "expiration": "expires",
    "last changed": "last_changed",
    "last update of rdap database": "rdap_database_updated",
    "transfer": "last_transfer",
    "reregistration": "reregistered",
    "registrar expiration": "registrar_expires",
}


@dataclass
class RdapResult:
    status: str  # ok | not_found | error | timeout | blocked
    domain: str
    source_url: str
    data: dict[str, Any] | None = None
    error: str | None = None
    http_status: int | None = None


def _vcard_entries(entity: dict) -> dict[str, list[str]]:
    """Extract vCard fields (fn, org, country...) from an RDAP entity."""
    values: dict[str, list[str]] = {}
    vcard = entity.get("vcardArray")
    if not (isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list)):
        return values
    for prop in vcard[1]:
        if not (isinstance(prop, list) and len(prop) >= 4):
            continue
        name = str(prop[0]).lower()
        value = prop[3]
        if isinstance(value, list):
            value = " ".join(str(v) for v in value if v)
        text = str(value).strip()
        if text:
            values.setdefault(name, []).append(text)
    return values


def _is_redacted(value: str | None) -> bool:
    if not value:
        return True
    lowered = value.lower()
    return any(marker in lowered for marker in _REDACTION_MARKERS)


def _registrar_from(entities: list[dict]) -> tuple[str | None, str | None]:
    for entity in entities:
        roles = [str(r).lower() for r in (entity.get("roles") or [])]
        if "registrar" not in roles:
            continue
        fields = _vcard_entries(entity)
        name = (fields.get("fn") or fields.get("org") or [None])[0]
        iana_id = None
        for public_id in entity.get("publicIds") or []:
            if isinstance(public_id, dict) and str(public_id.get("type", "")).lower().startswith("iana"):
                iana_id = str(public_id.get("identifier")) if public_id.get("identifier") is not None else None
        if name:
            return name.strip(), iana_id
    return None, None


def _registrant_org_from(entities: list[dict]) -> tuple[str | None, bool]:
    """Return ``(public organisation, redacted_flag)`` for registrant entities.

    Only organisation names are captured; individual registrant names are
    deliberately ignored to minimise storage of personal data.
    """
    redacted = False
    for entity in entities:
        roles = [str(r).lower() for r in (entity.get("roles") or [])]
        if "registrant" not in roles:
            continue
        fields = _vcard_entries(entity)
        org = (fields.get("org") or [None])[0]
        if org and not _is_redacted(org):
            return org.strip(), False
        redacted = True
    return None, redacted


def parse_rdap_domain(payload: dict, domain: str) -> dict[str, Any]:
    """Normalise an RDAP domain object into a compact dictionary."""
    if not isinstance(payload, dict):
        raise ValueError("RDAP payload is not an object")
    events: dict[str, str] = {}
    for event in payload.get("events") or []:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction", "")).strip().lower()
        date = event.get("eventDate")
        if action and date:
            events[_EVENT_KEYS.get(action, action.replace(" ", "_"))] = str(date)

    entities = [e for e in (payload.get("entities") or []) if isinstance(e, dict)]
    registrar, iana_id = _registrar_from(entities)
    registrant_org, registrant_redacted = _registrant_org_from(entities)

    nameservers: list[str] = []
    for ns in payload.get("nameservers") or []:
        if isinstance(ns, dict):
            name = ns.get("ldhName") or ns.get("unicodeName")
            if name:
                nameservers.append(str(name).rstrip(".").lower())
    nameservers = sorted(set(nameservers))

    statuses: list[str] = []
    for status in payload.get("status") or []:
        text = str(status).strip()
        if text:
            statuses.append(text)

    secure_dns = payload.get("secureDNS") if isinstance(payload.get("secureDNS"), dict) else {}

    return {
        "handle": payload.get("handle"),
        "ldh_name": (payload.get("ldhName") or domain).rstrip(".").lower(),
        "statuses": statuses,
        "events": events,
        "registrar": registrar,
        "registrar_iana_id": iana_id,
        "registrant_org": registrant_org,
        "registrant_redacted": registrant_redacted,
        "nameservers": nameservers,
        "delegation_signed": bool(secure_dns.get("delegationSigned")) if secure_dns else None,
    }


def lookup_domain(ctx: CollectorContext, domain: str) -> RdapResult:
    """Query RDAP for a domain. Never raises for network/parse problems."""
    url = f"{ctx.settings.rdap_base}/domain/{quote(domain, safe='')}"
    resp = ctx.http(url, headers={"Accept": "application/rdap+json"}, max_bytes=500_000, timeout=max(ctx.settings.http_timeout, 10.0), max_redirects=5)
    if resp.error:
        status = "timeout" if resp.error_kind == "timeout" else "blocked" if resp.error_kind == "blocked" else "error"
        return RdapResult(status, domain, url, None, describe_http_failure(resp), resp.status_code)
    if resp.status_code == 404:
        return RdapResult("not_found", domain, resp.url, None, "No RDAP record exists for this domain (it may be unregistered).", 404)
    if resp.status_code != 200:
        return RdapResult("error", domain, resp.url, None, f"RDAP service responded with HTTP {resp.status_code}.", resp.status_code)
    try:
        payload = resp.json() if hasattr(resp, "json") else None
        if payload is None:
            import json

            payload = json.loads(resp.text)
        data = parse_rdap_domain(payload, domain)
    except Exception:
        return RdapResult("error", domain, resp.url, None, "RDAP response could not be parsed.", resp.status_code)
    return RdapResult("ok", domain, resp.url, data, None, 200)
