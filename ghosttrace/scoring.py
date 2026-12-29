"""Evidence confidence, information completeness and potential-exposure scoring.

Design rules:
  * Evidence confidence and information completeness are separate measures.
  * Exposure is expressed as discrete, evidence-backed indicators, never as an
    aggregate "risk percentage" or security verdict.
  * Footprint size (number of profiles, records, entities) is never treated as
    maliciousness. Breadth indicators are explicitly informational.
"""
from __future__ import annotations

import hashlib
from typing import Any

from .models import (
    RAN_STATUSES,
    Finding,
    FindingStatus,
    TargetType,
    confidence_label,
)

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}
SEVERITY_LABELS = {"high": "High", "medium": "Medium", "low": "Low", "info": "Informational"}


# --------------------------------------------------------------------------- helpers
def _by_collector(findings: list[Finding]) -> dict[str, list[Finding]]:
    grouped: dict[str, list[Finding]] = {}
    for f in findings:
        grouped.setdefault(f.collector, []).append(f)
    return grouped


def _first(findings: list[Finding], collector: str) -> Finding | None:
    for f in findings:
        if f.collector == collector:
            return f
    return None


def _status_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {status: 0 for status in FindingStatus.values()}
    for f in findings:
        counts[f.status] = counts.get(f.status, 0) + 1
    return counts


# --------------------------------------------------------------------------- confidence
def compute_evidence_confidence(findings: list[Finding]) -> dict[str, Any]:
    weights = {
        FindingStatus.CONFIRMED: 1.0,
        FindingStatus.UNAVAILABLE: 1.0,
        FindingStatus.INFORMATIONAL: 0.75,
        FindingStatus.INCONCLUSIVE: 0.5,
    }
    weighted_sum = 0.0
    weight_total = 0.0
    counted = 0
    for f in findings:
        if f.confidence is None or f.status not in weights:
            continue
        weight = weights[f.status]
        weighted_sum += float(f.confidence) * weight
        weight_total += weight
        counted += 1
    score = round(weighted_sum / weight_total, 1) if weight_total else 0.0
    return {
        "score": score,
        "label": confidence_label(score) if counted else "n/a",
        "findings_counted": counted,
        "explanation": (
            f"Weighted mean confidence of {counted} finding(s) that carried a numeric confidence score "
            "(decisive findings weight 1.0, informational 0.75, inconclusive 0.5). "
            "It reflects the strength of the evidence behind what was observed — not completeness, and not risk."
        ),
    }


# --------------------------------------------------------------------------- completeness
def compute_information_completeness(findings: list[Finding]) -> dict[str, Any]:
    grouped = _by_collector(findings)
    total = len(grouped)
    completed: list[str] = []
    incomplete: list[str] = []
    for collector, items in grouped.items():
        if any(item.status in RAN_STATUSES for item in items):
            completed.append(collector)
        else:
            incomplete.append(collector)
    score = round(100.0 * len(completed) / total, 1) if total else 0.0
    if score >= 80:
        label = "High"
    elif score >= 50:
        label = "Partial"
    else:
        label = "Low"
    return {
        "score": score,
        "label": label,
        "collectors_total": total,
        "collectors_completed": len(completed),
        "collectors_incomplete": incomplete,
        "explanation": (
            f"{len(completed)} of {total} planned collector(s) returned a usable observation. "
            "Collectors that were not configured, failed or were blocked reduce completeness; they do not mean the item is absent."
        ),
    }


# --------------------------------------------------------------------------- exposure
def _indicator(category: str, severity: str, title: str, description: str, findings: list[Finding]) -> dict[str, Any]:
    ids = [f.id for f in findings if f is not None]
    source = findings[0].source if findings and findings[0] is not None else ""
    stable = hashlib.md5(f"{category}|{title}".encode("utf-8")).hexdigest()[:8]
    return {
        "id": f"exp_{category}_{stable}",
        "category": category,
        "severity": severity,
        "severity_label": SEVERITY_LABELS.get(severity, severity),
        "title": title,
        "description": description,
        "evidence_finding_ids": ids,
        "evidence_source": source,
    }


def _username_indicators(findings: list[Finding]) -> list[dict[str, Any]]:
    indicators: list[dict[str, Any]] = []
    confirmed = [f for f in findings if f.section == "profiles" and f.status == FindingStatus.CONFIRMED]
    checked = [f for f in findings if f.section == "profiles"]
    n = len(confirmed)
    if n >= 3:
        names: list[str] = []
        for f in confirmed:
            name = (f.raw or {}).get("platform_key") or f.title.replace(" profile found", "")
            names.append(str(name))
        level = "Broad" if n >= 8 else "Moderate"
        indicators.append(
            _indicator(
                "footprint",
                "info",
                f"{level} public profile footprint: {n} of {len(checked)} platforms checked",
                "Public profiles were confirmed on: " + ", ".join(names) + ". "
                "Footprint breadth is informational only: it reflects how widely the username is used in public and is NOT a risk, reputation or malice indicator.",
                confirmed,
            )
        )
    return indicators


def _email_indicators(findings: list[Finding]) -> list[dict[str, Any]]:
    indicators: list[dict[str, Any]] = []
    for f in findings:
        if f.section != "breach" or f.status != FindingStatus.CONFIRMED:
            continue
        raw = f.raw or {}
        breaches = raw.get("breaches") or []
        if not raw.get("found") or not breaches:
            continue
        classes: list[str] = []
        names: list[str] = []
        for b in breaches:
            if not isinstance(b, dict):
                continue
            names.append(str(b.get("title") or b.get("name") or "unknown"))
            classes.extend(str(c) for c in (b.get("data_classes") or []))
        lowered = " ".join(classes).lower()
        password_exposed = any(token in lowered for token in ("password", "credential", "hash"))
        severity = "high" if password_exposed or len(breaches) >= 3 else "medium"
        listing = "; ".join(
            f"{str(b.get('title') or b.get('name'))} ({str(b.get('breach_date') or 'date unknown')[:10]})"
            for b in breaches[:8] if isinstance(b, dict)
        )
        unique_classes = sorted({c for c in classes if c})
        description = (
            f"The configured breach intelligence provider reports this email address in {len(breaches)} public breach record(s): {listing}. "
            + (f"Reported exposed data classes include: {', '.join(unique_classes[:12])}. " if unique_classes else "")
            + "This is documented historical exposure, not proof of current compromise. No leaked credential values are stored or shown."
        )
        indicators.append(
            _indicator(
                "breach",
                severity,
                f"Email address found in {len(breaches)} public breach record{'s' if len(breaches) != 1 else ''}",
                description,
                [f],
            )
        )
    return indicators


def _domain_indicators(findings: list[Finding]) -> list[dict[str, Any]]:
    indicators: list[dict[str, Any]] = []

    spf = _first(findings, "dns:spf")
    if spf and spf.status == FindingStatus.CONFIRMED and (spf.raw or {}).get("present") is False:
        indicators.append(
            _indicator(
                "email_authentication", "low", "No SPF record published",
                "The domain publishes no SPF (Sender Policy Framework) record, so receiving mail servers have no authorised-sender list for email claiming to originate from this domain. "
                "This is a domain configuration observation that can make sender spoofing easier; it does not indicate that the domain actually sends spam or phishing mail.",
                [spf],
            )
        )

    dmarc = _first(findings, "dns:dmarc")
    if dmarc and dmarc.status == FindingStatus.CONFIRMED:
        raw = dmarc.raw or {}
        if raw.get("present") is False:
            indicators.append(
                _indicator(
                    "email_authentication", "low", "No DMARC record published",
                    "No DMARC policy is published at _dmarc.<domain>, so receiving servers have no domain-owner policy for mail that fails SPF/DKIM alignment. "
                    "This is a domain configuration observation, not evidence of malicious activity.",
                    [dmarc],
                )
            )
        elif raw.get("present") is True and str(raw.get("policy") or "").lower() == "none":
            indicators.append(
                _indicator(
                    "email_authentication", "info", "DMARC policy is in monitor mode (p=none)",
                    "A DMARC record is published with p=none. Receiving servers are asked to take no action on mail that fails alignment; reports are still collected if a rua address is set.",
                    [dmarc],
                )
            )

    dnssec = _first(findings, "dns:dnssec")
    if dnssec and dnssec.status == FindingStatus.CONFIRMED and (dnssec.raw or {}).get("signed") is False:
        indicators.append(
            _indicator(
                "dns", "info", "DNSSEC signing not detected",
                "No DNSSEC signature was observed for the zone. DNSSEC is optional; its absence is a configuration observation rather than a vulnerability.",
                [dnssec],
            )
        )

    tls = _first(findings, "tls")
    if tls and tls.status == FindingStatus.CONFIRMED and (tls.raw or {}).get("status") == "ok":
        raw = tls.raw or {}
        days = raw.get("days_remaining")
        if raw.get("trusted") is False:
            indicators.append(
                _indicator(
                    "tls", "high", "TLS certificate failed trust validation",
                    f"Port 443 presents a certificate that failed standard validation ({raw.get('verification_error') or 'validation error'}). "
                    "It may be expired, self-signed, issued for a different hostname or otherwise untrusted, which can expose visitors to interception warnings or man-in-the-middle risk.",
                    [tls],
                )
            )
        elif isinstance(days, (int, float)) and days <= 21:
            indicators.append(
                _indicator(
                    "tls", "medium", f"TLS certificate expires in {int(days)} day(s)",
                    f"The certificate presented on port 443 expires on {str(raw.get('not_after'))[:10]} (in {int(days)} day(s)). "
                    "If it is not renewed in time, visitors will see certificate warnings.",
                    [tls],
                )
            )

    rdap = [f for f in findings if f.collector == "rdap" and f.status == FindingStatus.CONFIRMED]
    lifecycle = next((f for f in rdap if (f.raw or {}).get("kind") == "lifecycle"), None)
    if lifecycle is not None:
        raw = lifecycle.raw or {}
        days = raw.get("days_to_expiry")
        statuses = " ".join(str(s).lower() for s in (raw.get("statuses") or []))
        if isinstance(days, (int, float)) and days <= 30:
            indicators.append(
                _indicator(
                    "domain_registration", "medium", f"Domain registration expires in {int(days)} day(s)",
                    f"Public registry data shows the registration expiry date {str(raw.get('expires'))[:10]} (in {int(days)} day(s)). "
                    "Unless renewed, the domain may lapse and be re-registered by another party.",
                    [lifecycle],
                )
            )
        elif isinstance(days, (int, float)) and days <= 60:
            indicators.append(
                _indicator(
                    "domain_registration", "low", f"Domain registration expires within 60 days ({int(days)} day(s))",
                    f"Public registry data shows the registration expiry date {str(raw.get('expires'))[:10]}.",
                    [lifecycle],
                )
            )
        hold_terms = [term for term in ("pending delete", "redemption period", "client hold", "server hold", "pending transfer") if term in statuses]
        if hold_terms:
            indicators.append(
                _indicator(
                    "domain_registration", "medium", "Registry status indicates hold, transfer or deletion",
                    f"RDAP status values for the domain include: {', '.join(hold_terms)}. Such statuses can interrupt DNS resolution or website and email availability.",
                    [lifecycle],
                )
            )
    return indicators


def compute_exposure_indicators(inv_type: str, findings: list[Finding]) -> dict[str, Any]:
    if inv_type == TargetType.USERNAME:
        indicators = _username_indicators(findings)
    elif inv_type == TargetType.EMAIL:
        indicators = _email_indicators(findings)
    elif inv_type == TargetType.DOMAIN:
        indicators = _domain_indicators(findings)
    else:
        indicators = []
    indicators.sort(key=lambda item: (-SEVERITY_ORDER.get(item["severity"], 0), item["title"]))
    counts = {key: 0 for key in ("high", "medium", "low", "info")}
    for item in indicators:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    substantive = counts["high"] + counts["medium"] + counts["low"]
    if not indicators:
        summary = "No potential exposure indicators were observed in the collected public data. Indicators are discrete, evidence-backed observations — not a risk score."
    elif substantive == 0:
        summary = f"{len(indicators)} informational observation(s); no low, medium or high exposure indicators were observed. Indicators are discrete, evidence-backed observations — not a risk score."
    else:
        summary = (
            f"{substantive} potential exposure indicator(s) observed "
            f"({counts['high']} high, {counts['medium']} medium, {counts['low']} low"
            + (f", {counts['info']} informational" if counts["info"] else "")
            + "). Indicators are discrete, evidence-backed observations about public exposure or configuration — they are not a risk score."
        )
    return {"indicators": indicators, "counts": counts, "total": len(indicators), "summary": summary}


# --------------------------------------------------------------------------- limitations
def build_limitations(inv_type: str, findings: list[Finding], settings: Any, is_sample: bool = False) -> list[str]:
    limitations: list[str] = []
    if is_sample:
        limitations.append(
            "SAMPLE DATA: this investigation was generated from a synthetic demonstration dataset. It is not live intelligence and does not describe any real account, person, domain or breach."
        )
    limitations.extend(
        [
            "Findings reflect publicly accessible sources at the time of collection and may change or disappear.",
            "No authentication bypass, private-account access, credential guessing, password-recovery enumeration or intrusive scanning is performed.",
            "Absence of a finding is not proof that an identity, account or record does not exist; coverage is limited to the sources listed.",
            "This report describes public digital footprints and potential exposure indicators. It is not an assessment of a person's intent, character or risk; footprint size is never treated as maliciousness.",
        ]
    )

    grouped = _by_collector(findings)
    inconclusive_or_failed = [
        c for c, items in grouped.items()
        if not any(item.status in (FindingStatus.CONFIRMED, FindingStatus.UNAVAILABLE) for item in items)
    ]
    errors = [c for c, items in grouped.items() if any(item.status == FindingStatus.ERROR for item in items)]
    not_configured = [c for c, items in grouped.items() if any(item.status == FindingStatus.NOT_CONFIGURED for item in items)]

    if inv_type == TargetType.USERNAME:
        from .collectors.platforms import PLATFORMS

        names = ", ".join(p.name for p in PLATFORMS)
        limitations.append(
            f"Automated username checks cover {len(PLATFORMS)} platforms only ({names}). Platforms without a reliable public, automatable profile signal (e.g., X/Twitter, Instagram, TikTok, Facebook, LinkedIn, Twitch, npm, Pinterest) are provided as manual verification links and were not automatically checked."
        )
        if inconclusive_or_failed:
            limitations.append(
                f"{len(inconclusive_or_failed)} platform check(s) produced no definitive answer and are reported as inconclusive/error ({', '.join(c.replace('platform:', '') for c in inconclusive_or_failed)}). This is an information gap, not evidence of absence."
            )
        limitations.append(
            "Platforms apply their own rules to reserved, renamed, suspended or private accounts and may rate-limit automated requests; results depend on the platform's public response at collection time."
        )
    elif inv_type == TargetType.EMAIL:
        if settings is not None and getattr(settings, "resolved_breach_provider", "none") == "none":
            limitations.append(
                "Breach exposure was NOT checked because no authorized breach intelligence API key is configured (HIBP_API_KEY or LEAKCHECK_API_KEY). This is an information gap, not a clean result."
            )
        else:
            limitations.append(
                "Breach results are limited to records known to the configured authorized provider (HIBP or LeakCheck) and may lag behind recent breaches."
            )
        limitations.append(
            "Email checks do not verify whether the mailbox exists, whether it is accessible, or who controls it. No login, SMTP probing or password-recovery enumeration is performed."
        )
        limitations.append(
            "Gravatar, social-media lookup by email, data-broker records and other email-to-identity correlation services are not queried."
        )
        if inconclusive_or_failed:
            limitations.append(
                f"{len(inconclusive_or_failed)} collector(s) produced no definitive answer ({', '.join(inconclusive_or_failed)})."
            )
    elif inv_type == TargetType.DOMAIN:
        limitations.extend(
            [
                "Registration data (RDAP) is limited to what the registry/registrar publicly discloses; registrant details are frequently redacted, and individual registrant names are intentionally not collected.",
                "Homepage metadata reflects a single public homepage request (following redirects); other paths, subdomains, APIs and services are not enumerated.",
                "Certificate Transparency logs, search-engine dorking and subdomain brute-forcing are not performed. Related hostnames come only from the SAN list of the presented TLS certificate and from DNS/SPF/CAA records.",
                "If the homepage or TLS probes are unreachable or blocked, no conclusion about those services can be drawn.",
            ]
        )
        if inconclusive_or_failed:
            limitations.append(
                f"{len(inconclusive_or_failed)} collector(s) produced no definitive answer ({', '.join(inconclusive_or_failed)})."
            )

    if errors:
        limitations.append(f"{len(errors)} collector(s) failed with errors ({', '.join(errors)}); see findings marked 'Collector error'.")
    if not_configured:
        limitations.append(f"{len(not_configured)} optional collector(s) were not configured ({', '.join(not_configured)}).")
    return limitations


# --------------------------------------------------------------------------- entry point
def assess(
    inv_type: str,
    target: str,
    findings: list[Finding],
    entities: list[Any],
    relationships: list[Any],
    settings: Any = None,
    is_sample: bool = False,
    notes: list[str] | None = None,
) -> dict[str, Any]:
    """Compute the full assessment block stored with an investigation."""
    counts = _status_counts(findings)
    exposure = compute_exposure_indicators(inv_type, findings)
    evidence = compute_evidence_confidence(findings)
    completeness = compute_information_completeness(findings)

    confirmed_profiles = counts[FindingStatus.CONFIRMED] if inv_type == TargetType.USERNAME else 0
    platforms_checked = sum(1 for f in findings if f.section == "profiles")
    breaches_found = sum(
        len((f.raw or {}).get("breaches") or [])
        for f in findings
        if f.section == "breach" and f.status == FindingStatus.CONFIRMED and (f.raw or {}).get("found")
    )
    footprint = {
        "evidence_grade": evidence["label"],
        "confirmed_profiles": confirmed_profiles,
        "platforms_checked": platforms_checked,
        "breaches_found": breaches_found,
        "entities": len(entities),
        "relationships": len(relationships),
        "findings": len(findings),
    }
    return {
        "evidence_confidence": evidence,
        "information_completeness": completeness,
        "exposure": exposure,
        "footprint": footprint,
        "status_counts": counts,
        "notes": list(notes or []),
        "methodology": (
            "Scores are derived only from the findings listed in this report. Evidence confidence is a weighted mean of per-finding "
            "confidence scores; information completeness is the share of planned collectors that returned a usable observation; exposure is "
            "reported as discrete indicators. No aggregate risk percentage or security verdict is produced."
        ),
    }
