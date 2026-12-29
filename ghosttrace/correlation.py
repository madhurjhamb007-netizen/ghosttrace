"""Intelligence correlation engine.

Turns evidence-backed findings into a typed entity/relationship graph. Every
edge is traceable to one or more findings and carries a confidence value and a
plain-language explanation. The engine deliberately avoids identity claims: it
links what public records show, and marks table-based organisation inference as
"inferred".
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from .dns_utils import parse_caa, parse_mx, parse_soa, strip_trailing_dot
from .models import (
    DECISIVE_STATUSES,
    EntityDraft,
    Finding,
    FindingStatus,
    RelationDraft,
    TargetType,
    confidence_label,
)
from .providers import (
    identify_caa_issuer,
    identify_dns_provider,
    identify_mail_provider,
    identify_txt_verification,
)
from .validation import root_domain, split_email

# Leading underscores are allowed so service hosts such as ``_spf.google.com``
# (common SPF include targets) are recognised as domain-like.
_DOMAIN_LIKE_RE = re.compile(r"^(?=.{4,253}$)(?:_?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
_MAX_TXT_ENTITIES = 15
_MAX_SAN_ENTITIES = 6
_MAX_SPF_INCLUDES = 6
_MAX_MX_ENTITIES = 8


def _clean_value(value: Any) -> Any:
    if isinstance(value, str):
        text = value.strip()
        return text if len(text) <= 600 else text[:599] + "…"
    if isinstance(value, (list, tuple)):
        items = [_clean_value(v) for v in value[:20]]
        return [v for v in items if v not in (None, "")]
    if isinstance(value, dict):
        return {str(k): _clean_value(v) for k, v in list(value.items())[:25] if v not in (None, "", [], {})}
    return value


def _clean_attrs(attrs: dict[str, Any] | None) -> dict[str, Any]:
    if not attrs:
        return {}
    cleaned: dict[str, Any] = {}
    for key, value in attrs.items():
        if value is None or value == "" or value == [] or value == {}:
            continue
        cleaned[str(key)] = _clean_value(value)
    return cleaned


@dataclass
class CorrelationResult:
    entities: list[EntityDraft] = field(default_factory=list)
    relationships: list[RelationDraft] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


class _GraphBuilder:
    def __init__(self) -> None:
        self.entities: dict[str, EntityDraft] = {}
        self.relations: dict[tuple[str, str, str], RelationDraft] = {}

    # ------------------------------------------------------------- entities
    def entity(
        self,
        etype: str,
        value: str,
        *,
        label: str | None = None,
        attrs: dict[str, Any] | None = None,
        confidence: float | None = None,
        finding: Finding | None = None,
        key_suffix: str = "",
    ) -> str:
        value = str(value).strip()
        key = f"{etype}:{value.lower()}{('|' + key_suffix) if key_suffix else ''}"
        cleaned = _clean_attrs(attrs)
        if key not in self.entities:
            draft = EntityDraft(
                key=key,
                type=etype,
                label=label or value,
                value=value,
                attributes=cleaned,
                confidence=confidence,
                finding_ids=[finding.id] if finding else [],
                collectors=[finding.collector] if finding else [],
            )
            self.entities[key] = draft
            return key
        existing = self.entities[key]
        for attr_key, attr_value in cleaned.items():
            if attr_key not in existing.attributes or existing.attributes[attr_key] in (None, "", [], {}):
                existing.attributes[attr_key] = attr_value
        if confidence is not None:
            existing.confidence = confidence if existing.confidence is None else max(existing.confidence, confidence)
        if finding is not None:
            if finding.id not in existing.finding_ids:
                existing.finding_ids.append(finding.id)
            if finding.collector not in existing.collectors:
                existing.collectors.append(finding.collector)
        return key

    def has_entity(self, key: str) -> bool:
        return key in self.entities

    def entity_key(self, etype: str, value: str) -> str:
        return f"{etype}:{str(value).strip().lower()}"

    # --------------------------------------------------------- relationships
    def link(
        self,
        source_key: str,
        target_key: str,
        relation: str,
        label: str,
        confidence: float | None,
        inferred: bool,
        explanation: str,
        findings: Iterable[Finding] = (),
    ) -> None:
        if source_key not in self.entities or target_key not in self.entities:
            return
        if source_key == target_key:
            return
        finding_ids = [f.id for f in findings if f is not None]
        dedupe_key = (source_key, target_key, relation)
        if dedupe_key in self.relations:
            existing = self.relations[dedupe_key]
            for fid in finding_ids:
                if fid not in existing.finding_ids:
                    existing.finding_ids.append(fid)
            if confidence is not None:
                existing.confidence = confidence if existing.confidence is None else max(existing.confidence, confidence)
            # A relation supported by direct evidence is no longer purely inferred.
            existing.inferred = existing.inferred and inferred
            return
        self.relations[dedupe_key] = RelationDraft(
            source_key=source_key,
            target_key=target_key,
            relation=relation,
            label=label,
            confidence=confidence,
            inferred=inferred,
            explanation=explanation,
            finding_ids=finding_ids,
        )


# ============================================================================
# Username
# ============================================================================
def _correlate_username(g: _GraphBuilder, username: str, findings: list[Finding]) -> None:
    from .collectors.platforms import PLATFORMS_BY_KEY

    root = g.entity("username", username, attrs={"role": "investigation target"}, confidence=100)
    for f in findings:
        if f.section != "profiles" or f.status != FindingStatus.CONFIRMED:
            continue
        raw = f.raw or {}
        attrs = raw.get("attributes") if isinstance(raw.get("attributes"), dict) else {}
        platform_key = raw.get("platform_key") or f.collector.split(":", 1)[-1]
        platform = PLATFORMS_BY_KEY.get(platform_key)
        platform_name = platform.name if platform else platform_key.replace("-", " ").title()
        host = platform.host if platform else None
        profile_url = raw.get("profile_url") or (platform.profile_url.format(u=username) if platform else None)

        entity_attrs = {"platform": platform_name, "username": username, "profile_url": profile_url}
        for key, value in attrs.items():
            if key not in entity_attrs:
                entity_attrs[key] = value
        profile_key = g.entity(
            "profile",
            f"{platform_name}:{username}",
            label=f"{username} on {platform_name}",
            attrs=entity_attrs,
            confidence=f.confidence,
            finding=f,
        )
        g.link(
            root, profile_key, "has_public_profile", "has public profile", f.confidence, False,
            f"A publicly accessible {platform_name} profile was confirmed for '{username}' using {f.source}. "
            f"Confidence ({confidence_label(f.confidence)}, {f.confidence}) reflects the strength of the platform's confirmation signal.",
            [f],
        )
        if host:
            host_key = g.entity("domain", host, attrs={"role": "platform public domain"}, confidence=95, finding=f)
            g.link(
                profile_key, host_key, "hosted_on", "hosted on", 95, False,
                f"The public {platform_name} profile URL is hosted on {host}.",
                [f],
            )


# ============================================================================
# Domain helpers
# ============================================================================
def _rdap_entities(g: _GraphBuilder, domain_key: str, findings: list[Finding]) -> None:
    for f in findings:
        if f.collector != "rdap" or f.status != FindingStatus.CONFIRMED:
            continue
        raw = f.raw or {}
        kind = raw.get("kind")
        if kind == "registrar" and raw.get("registrar"):
            registrar = str(raw["registrar"])
            attrs = {"iana_id": raw.get("iana_id")} if raw.get("iana_id") else {}
            reg_key = g.entity("registrar", registrar, attrs=attrs, confidence=f.confidence, finding=f)
            g.link(
                domain_key, reg_key, "registered_with", "registered with", f.confidence, False,
                f"Public RDAP registration data lists '{registrar}' as the domain's registrar (the commercial intermediary used to register it).",
                [f],
            )
        elif kind == "lifecycle":
            lifecycle = {k: raw.get(k) for k in ("registered", "expires", "last_changed", "days_to_expiry") if raw.get(k) is not None}
            statuses = raw.get("statuses") or []
            if statuses:
                lifecycle["registration_status"] = list(statuses)[:8]
            if lifecycle:
                g.entity("domain", g.entities[domain_key].value, attrs=lifecycle, finding=f)
        elif kind == "registrant" and raw.get("registrant_org"):
            org = str(raw["registrant_org"])
            org_key = g.entity("organization", org, attrs={"role": "RDAP registrant organisation"}, confidence=f.confidence, finding=f)
            g.link(
                domain_key, org_key, "registrant_organization", "registrant organization (RDAP)", f.confidence, False,
                f"Public RDAP registration data lists '{org}' in the registrant organisation field. This may be the domain holder, "
                "a privacy/proxy provider or an agent, so it does not prove who operates the domain.",
                [f],
            )


def _dns_entities(g: _GraphBuilder, domain_key: str, domain: str, findings: list[Finding], include_dns_details: bool = True) -> None:
    if not include_dns_details:
        return
    for f in findings:
        raw = f.raw or {}
        collector = f.collector

        # ---------------------------------------------------------- addresses
        if collector in ("dns:a", "dns:aaaa") and f.status == FindingStatus.CONFIRMED:
            rdtype = "A" if collector == "dns:a" else "AAAA"
            for ip in raw.get("records") or []:
                if not isinstance(ip, str):
                    continue
                ip_key = g.entity("ip_address", ip, attrs={"address_family": "IPv6" if ":" in ip else "IPv4"}, confidence=f.confidence, finding=f)
                g.link(
                    domain_key, ip_key, "resolves_to", f"resolves to ({rdtype})", f.confidence, False,
                    f"Public {rdtype} record for {domain} points to {ip}.",
                    [f],
                )

        # --------------------------------------------------------- nameservers
        elif collector == "dns:ns" and f.status == FindingStatus.CONFIRMED:
            for record in raw.get("records") or []:
                host = strip_trailing_dot(str(record)).lower()
                if not host:
                    continue
                ns_key = g.entity("nameserver", host, attrs={"role": "authoritative nameserver"}, confidence=f.confidence, finding=f)
                g.link(
                    domain_key, ns_key, "uses_nameserver", "uses nameserver", f.confidence, False,
                    f"Public NS record for {domain} delegates the zone to {host}.",
                    [f],
                )
                provider = identify_dns_provider(host)
                if provider:
                    provider_name, org = provider
                    org_key = g.entity("organization", org, attrs={"dns_provider": provider_name}, confidence=85, finding=f)
                    g.link(
                        ns_key, org_key, "operated_by", "operated by", 85, True,
                        f"Nameserver hostname '{host}' matches the public DNS-provider reference entry for {provider_name} ({org}). "
                        "The organisation is inferred from the hostname, not from a direct ownership record.",
                        [f],
                    )

        # ----------------------------------------------------------------- MX
        elif collector in ("dns:mx", "email:mx") and f.status == FindingStatus.CONFIRMED:
            parsed = raw.get("parsed")
            if not isinstance(parsed, list) or not parsed:
                parsed = [{"preference": pref, "host": host} for pref, host in (parse_mx(r) for r in (raw.get("records") or []))]
            for item in parsed[:_MAX_MX_ENTITIES]:
                if not isinstance(item, dict):
                    continue
                host = str(item.get("host") or "").rstrip(".").lower()
                if not host:
                    continue
                mx_key = g.entity(
                    "mail_server", host, attrs={"preference": item.get("preference"), "role": "mail exchanger"},
                    confidence=f.confidence, finding=f,
                )
                g.link(
                    domain_key, mx_key, "uses_mail_server", "uses mail server", f.confidence, False,
                    f"Public MX record for {domain} lists {host} as a mail exchanger"
                    + (f" (preference {item.get('preference')})." if item.get("preference") is not None else "."),
                    [f],
                )
                provider = identify_mail_provider(host)
                if provider:
                    provider_name, org = provider
                    org_key = g.entity("organization", org, attrs={"mail_platform": provider_name}, confidence=85, finding=f)
                    g.link(
                        mx_key, org_key, "operated_by", "operated by", 85, True,
                        f"MX hostname '{host}' matches the public mail-provider reference entry for {provider_name} ({org}). "
                        "The organisation is inferred from the hostname.",
                        [f],
                    )

        # ---------------------------------------------------------------- TXT
        elif collector == "dns:txt" and f.status == FindingStatus.CONFIRMED:
            for record in (raw.get("records") or [])[:_MAX_TXT_ENTITIES]:
                record = str(record).strip()
                if not record:
                    continue
                label = record if len(record) <= 56 else record[:55] + "…"
                txt_key = g.entity(
                    "dns_record", f"TXT {record}", label=f"TXT: {label}",
                    attrs={"record_type": "TXT", "domain": domain, "role": "TXT record"},
                    confidence=f.confidence, finding=f, key_suffix="txt",
                )
                g.link(
                    domain_key, txt_key, "has_txt_record", "has TXT record", f.confidence, False,
                    f"TXT record published in public DNS for {domain}.",
                    [f],
                )
                verification = identify_txt_verification(record)
                if verification:
                    org, description = verification
                    org_key = g.entity("organization", org, attrs={"role": "domain verification (TXT)"}, confidence=80, finding=f)
                    g.link(
                        txt_key, org_key, "domain_verification_for", "verification record for", 80, True,
                        f"This TXT record matches the publicly documented {org} verification format ({description}). "
                        f"It indicates the domain was verified with {org}; it does not identify who controls that account.",
                        [f],
                    )

        # ---------------------------------------------------------------- SOA
        elif collector == "dns:soa" and f.status == FindingStatus.CONFIRMED and raw.get("records"):
            soa = parse_soa(str(raw["records"][0]))
            mname = soa.get("mname")
            soa_key = g.entity(
                "dns_record", f"SOA {domain}", label="SOA record",
                attrs={"record_type": "SOA", "role": "zone authority", **{k: v for k, v in soa.items() if k != "raw"}},
                confidence=f.confidence, finding=f, key_suffix="soa",
            )
            g.link(
                domain_key, soa_key, "has_soa_record", "has SOA record", f.confidence, False,
                f"Public SOA record for {domain}: primary nameserver {mname or 'unknown'}, serial {soa.get('serial', 'n/a')}.",
                [f],
            )
            if mname and _looks_like_domain(mname):
                ns_key = g.entity("nameserver", mname, attrs={"role": "SOA primary nameserver (MNAME)"}, confidence=90, finding=f)
                g.link(
                    domain_key, ns_key, "soa_primary_nameserver", "SOA primary nameserver", 90, False,
                    f"The SOA MNAME field names {mname} as the primary (master) nameserver for the zone.",
                    [f],
                )

        # ---------------------------------------------------------------- CAA
        elif collector == "dns:caa" and f.status == FindingStatus.CONFIRMED:
            for record in raw.get("records") or []:
                caa = parse_caa(str(record))
                if caa.get("tag") not in ("issue", "issuewild"):
                    continue
                org = identify_caa_issuer(str(caa.get("value") or ""))
                if not org:
                    continue
                org_key = g.entity(
                    "organization", org, attrs={"role": "certificate authority (CAA)"}, confidence=88, finding=f,
                )
                g.link(
                    domain_key, org_key, "caa_authorizes", "CAA authorizes", 88, False,
                    f"CAA record '{caa.get('raw')}' authorises the certificate authority '{caa.get('value')}' "
                    f"({caa.get('tag')}) to issue certificates for this domain.",
                    [f],
                )

        # ---------------------------------------------------------------- SPF
        elif collector == "dns:spf":
            if isinstance(raw.get("present"), bool):
                g.entity(
                    "domain", g.entities[domain_key].value,
                    attrs={"spf_published": raw.get("present"), "spf_all_mechanism": raw.get("all")},
                    finding=f,
                )
            if f.status == FindingStatus.CONFIRMED and raw.get("present"):
                include_hosts: list[str] = []
                for inc in raw.get("includes") or []:
                    host = str(inc).strip().rstrip(".").lower()
                    if host and _looks_like_domain(host) and host not in include_hosts:
                        include_hosts.append(host)
                if raw.get("redirect") and _looks_like_domain(str(raw["redirect"]).rstrip(".").lower()):
                    redirect_host = str(raw["redirect"]).rstrip(".").lower()
                    if redirect_host not in include_hosts:
                        include_hosts.append(redirect_host)
                for host in include_hosts[:_MAX_SPF_INCLUDES]:
                    inc_key = g.entity(
                        "domain", host, attrs={"role": "SPF include / redirect target"}, confidence=90, finding=f,
                    )
                    g.link(
                        domain_key, inc_key, "spf_includes", "SPF includes", 90, False,
                        f"The SPF record for {domain} references '{host}', authorising the mail systems it represents to send mail for the domain.",
                        [f],
                    )
                    provider = identify_mail_provider(host)
                    if provider:
                        provider_name, org = provider
                        org_key = g.entity("organization", org, attrs={"mail_platform": provider_name}, confidence=85, finding=f)
                        g.link(
                            inc_key, org_key, "operated_by", "operated by", 85, True,
                            f"SPF include host '{host}' matches the public mail-provider reference entry for {provider_name} ({org}).",
                            [f],
                        )

        # -------------------------------------------------------------- DMARC
        elif collector == "dns:dmarc" and isinstance(raw.get("present"), bool):
            attrs = {"dmarc_published": raw.get("present"), "dmarc_policy": raw.get("policy")}
            if raw.get("subdomain_policy"):
                attrs["dmarc_subdomain_policy"] = raw.get("subdomain_policy")
            g.entity("domain", g.entities[domain_key].value, attrs=attrs, finding=f)

        # ------------------------------------------------------------- DNSSEC
        elif collector == "dns:dnssec" and raw.get("state"):
            g.entity(
                "domain", g.entities[domain_key].value,
                attrs={"dnssec_state": raw.get("state"), "dnssec_signed": raw.get("signed"), "dnssec_validated": raw.get("validated")},
                finding=f,
            )


def _looks_like_domain(value: str) -> bool:
    if not value:
        return False
    host = value.strip().rstrip(".").lower()
    if " " in host or "/" in host:
        return False
    return bool(_DOMAIN_LIKE_RE.match(host))


def _web_entities(g: _GraphBuilder, domain_key: str, domain: str, findings: list[Finding]) -> None:
    for f in findings:
        if f.collector != "web" or f.section != "web" or f.status != FindingStatus.CONFIRMED:
            continue
        raw = f.raw or {}
        meta = raw.get("meta") if isinstance(raw.get("meta"), dict) else {}
        attrs: dict[str, Any] = {}
        if raw.get("status_code") is not None:
            attrs["website_http_status"] = raw.get("status_code")
        if raw.get("final_url"):
            attrs["website_url"] = raw.get("final_url")
        title = meta.get("title") or meta.get("og_title")
        if title:
            attrs["website_title"] = title
        if meta.get("meta_description"):
            attrs["website_description"] = meta.get("meta_description")
        if meta.get("meta_generator"):
            attrs["website_generator"] = meta.get("meta_generator")
        if raw.get("server"):
            attrs["website_server"] = raw.get("server")
        if attrs:
            g.entity("domain", g.entities[domain_key].value, attrs=attrs, finding=f)

        target = raw.get("redirected_to_domain")
        if target and str(target).lower() != domain:
            target = str(target).lower().rstrip(".")
            if _looks_like_domain(target):
                target_key = g.entity("domain", target, attrs={"role": "homepage redirect target"}, confidence=88, finding=f)
                g.link(
                    domain_key, target_key, "redirects_to", "redirects to", 88, False,
                    f"Requests to the {domain} homepage redirect to {raw.get('final_url') or target}. "
                    "Redirect targets may be CDN, parking or third-party hosting infrastructure.",
                    [f],
                )


def _tls_entities(g: _GraphBuilder, domain_key: str, domain: str, findings: list[Finding]) -> None:
    for f in findings:
        if f.collector != "tls" or f.status != FindingStatus.CONFIRMED:
            continue
        raw = f.raw or {}
        if raw.get("status") != "ok":
            continue
        issuer = raw.get("issuer_org") or raw.get("issuer_cn") or "unknown issuer"
        subject = raw.get("subject_cn") or domain
        not_before = raw.get("not_before")
        not_after = raw.get("not_after")
        sans = [str(s) for s in (raw.get("sans") or [])]
        cert_value = f"{issuer} · valid to {str(not_after or 'unknown')[:10]}"
        cert_key = g.entity(
            "certificate", f"{domain}:{cert_value}",
            label=f"TLS certificate — {issuer}",
            attrs={
                "issuer": issuer,
                "issuer_cn": raw.get("issuer_cn"),
                "subject_cn": subject,
                "not_before": not_before,
                "not_after": not_after,
                "days_remaining": raw.get("days_remaining"),
                "trusted": raw.get("trusted"),
                "san_count": len(sans),
                "port": 443,
            },
            confidence=f.confidence, finding=f, key_suffix="tls",
        )
        g.link(
            domain_key, cert_key, "secured_by", "TLS certificate", f.confidence, False,
            f"TLS certificate presented on {domain}:443, issued by {issuer} to '{subject}'"
            + (f", valid {str(not_before)[:10]} → {str(not_after)[:10]}" if not_after else "")
            + ("; it passed standard trust validation." if raw.get("trusted") else "; it failed standard trust validation."),
            [f],
        )

        # SANs → related hostnames (clearly marked as non-ownership inference)
        seen: set[str] = set()
        extra: list[str] = []
        for san in sans:
            host = san.strip().lower().rstrip(".")
            if not host or host.startswith("*.") or "." not in host or host in seen:
                continue
            if host in (domain, f"www.{domain}"):
                continue
            try:
                import ipaddress

                ipaddress.ip_address(host)
                continue
            except ValueError:
                pass
            if not _looks_like_domain(host):
                continue
            seen.add(host)
            extra.append(host)
        for host in sorted(extra)[:_MAX_SAN_ENTITIES]:
            san_key = g.entity("domain", host, attrs={"role": "subject alternative name on TLS certificate"}, confidence=65, finding=f)
            g.link(
                cert_key, san_key, "certificate_also_covers", "certificate also covers", 65, True,
                f"The certificate's Subject Alternative Name list includes '{host}'. Shared certificates (CDN, hosting, wildcard expansions) "
                "can cover unrelated sites, so this is a technical observation and not evidence of common ownership.",
                [f],
            )


# ============================================================================
# Email
# ============================================================================
def _correlate_email(g: _GraphBuilder, email: str, findings: list[Finding]) -> None:
    local, domain = split_email(email)
    root = g.entity("email", email, attrs={"role": "investigation target", "domain": domain}, confidence=100)
    domain_key = g.entity(
        "domain", domain, attrs={"role": "email domain", "root_domain": root_domain(domain)}, confidence=100,
    )
    g.link(
        root, domain_key, "belongs_to_domain", "belongs to domain", 100, False,
        f"The email address uses the domain '{domain}'. The part before '@' is the local part and is not itself an entity here.",
    )

    for f in findings:
        raw = f.raw or {}
        if f.section == "email" and f.collector == "email:provider" and f.status == FindingStatus.CONFIRMED:
            organization = raw.get("organization")
            provider = raw.get("provider")
            kind = raw.get("kind")
            if organization:
                attrs = {"role": "email / mail infrastructure provider"}
                if provider:
                    attrs["service"] = provider
                if raw.get("basis"):
                    attrs["basis"] = raw.get("basis")
                org_key = g.entity("organization", organization, attrs=attrs, confidence=f.confidence, finding=f)
                if kind == "free_provider":
                    g.link(
                        domain_key, org_key, "operated_by", "operated by", f.confidence, True,
                        f"'{domain}' is a well-known consumer email domain operated by {organization} ({provider}), according to GhostTrace's "
                        "provider reference table. The organisation is inferred from the domain, not from a direct statement of ownership.",
                        [f],
                    )
                else:
                    mx_hosts = raw.get("mx_hosts") or []
                    hosts_text = ", ".join(str(h) for h in mx_hosts[:5]) or "its MX hosts"
                    g.link(
                        domain_key, org_key, "mail_infrastructure_operated_by", "mail infrastructure operated by",
                        f.confidence, True,
                        f"Public MX host(s) for '{domain}' ({hosts_text}) match the mail-provider reference entry for {organization} ({provider}). "
                        "This identifies the mail platform, not the mailbox owner.",
                        [f],
                    )

    # DNS-derived MX entities (collector email:mx)
    _dns_entities(g, domain_key, domain, [f for f in findings if f.collector == "email:mx"])
    # RDAP-derived entities for custom email domains
    if any(f.collector == "rdap" for f in findings):
        _rdap_entities(g, domain_key, [f for f in findings if f.collector == "rdap"])

    # Breach records
    for f in findings:
        if f.section != "breach" or f.status != FindingStatus.CONFIRMED:
            continue
        raw = f.raw or {}
        if not raw.get("found"):
            continue
        for breach in raw.get("breaches") or []:
            if not isinstance(breach, dict) or not breach.get("name"):
                continue
            name = str(breach.get("name"))
            title = str(breach.get("title") or name)
            attrs = {
                "breach_date": breach.get("breach_date"),
                "breach_domain": breach.get("domain"),
                "data_classes": breach.get("data_classes") or [],
                "affected_accounts": breach.get("pwn_count"),
                "verified_by_provider": breach.get("verified"),
                "source_provider": raw.get("provider_label") or raw.get("provider"),
            }
            breach_key = g.entity("breach", name, label=title, attrs=attrs, confidence=f.confidence, finding=f)
            date_text = f" ({str(breach.get('breach_date'))[:10]})" if breach.get("breach_date") else ""
            classes = ", ".join(str(c) for c in (breach.get("data_classes") or [])[:8])
            g.link(
                root, breach_key, "exposed_in", "exposed in breach", f.confidence, False,
                f"The authorized breach intelligence provider '{f.source}' lists this email address in the '{title}' breach{date_text}."
                + (f" Exposed data classes reported: {classes}." if classes else "")
                + " A breach record describes historical exposure and does not by itself prove current compromise. No leaked values are stored.",
                [f],
            )


# ============================================================================
# Domain
# ============================================================================
def _correlate_domain(g: _GraphBuilder, domain: str, findings: list[Finding]) -> None:
    root = g.entity("domain", domain, attrs={"role": "investigation target", "root_domain": root_domain(domain)}, confidence=100)
    _rdap_entities(g, root, findings)
    _dns_entities(g, root, domain, findings)
    _web_entities(g, root, domain, findings)
    _tls_entities(g, root, domain, findings)


# ============================================================================
# Public API
# ============================================================================
def correlation_notes(inv_type: str) -> list[str]:
    notes = [
        "Relationships are technical associations observed in public sources at collection time. They do not establish that accounts, domains or infrastructure are controlled by the same person or organisation.",
        "Organisation nodes identified from provider/DNS reference tables, TXT verification prefixes or certificate SAN overlap are marked as inferred (dashed edges in the graph).",
        "No relationship is inferred from name similarity, timing coincidence or shared hosting alone.",
    ]
    if inv_type == TargetType.USERNAME:
        notes.append(
            "Only one username is investigated. A matching username on several platforms does not prove a shared operator; each confirmed profile is linked to the username, not to the others."
        )
    elif inv_type == TargetType.EMAIL:
        notes.append(
            "The email address is linked only to its domain, provider/organisation, public mail exchangers, registration data of a custom domain, and documented breach records returned by an authorized API. No mailbox access, login attempt or password-recovery enumeration is performed."
        )
    elif inv_type == TargetType.DOMAIN:
        notes.append(
            "Shared certificate SANs, nameservers or mail providers are common on CDNs and hosting platforms and are not treated as evidence of common ownership. Registrant organisation data from RDAP may reflect a privacy/proxy service."
        )
    return notes


def correlate(inv_type: str, target: str, findings: list[Finding]) -> CorrelationResult:
    """Build entities and relationships for an investigation."""
    g = _GraphBuilder()
    if inv_type == TargetType.USERNAME:
        _correlate_username(g, target, findings)
    elif inv_type == TargetType.EMAIL:
        _correlate_email(g, target, findings)
    elif inv_type == TargetType.DOMAIN:
        _correlate_domain(g, target, findings)
    else:
        raise ValueError(f"Unsupported investigation type: {inv_type}")

    # Keep only relationships whose endpoints exist (defensive).
    relations = [r for r in g.relations.values() if r.source_key in g.entities and r.target_key in g.entities]
    return CorrelationResult(entities=list(g.entities.values()), relationships=relations, notes=correlation_notes(inv_type))
