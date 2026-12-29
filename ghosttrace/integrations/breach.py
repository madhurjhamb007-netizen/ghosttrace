"""Authorized breach-intelligence API integrations (HIBP and LeakCheck).

GhostTrace only queries breach data through these official, key-authenticated
APIs. If no key is configured, the check reports ``not_configured``; it never
falls back to scraping, credential stuffing, login attempts or fabricated data.

Only breach metadata is stored (breach name, date, domain, exposed data
*classes*). Leaked values themselves are never requested or persisted.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import quote

from ..collectors.base import CollectorContext, describe_http_failure

HIBP_SOURCE_NAME = "Have I Been Pwned (HIBP) v3 API"
HIBP_SOURCE_URL = "https://haveibeenpwned.com/"
LEAKCHECK_SOURCE_NAME = "LeakCheck API v2"
LEAKCHECK_SOURCE_URL = "https://leakcheck.io/"


@dataclass
class BreachRecord:
    name: str
    title: str
    breach_date: str | None = None
    domain: str | None = None
    data_classes: list[str] = field(default_factory=list)
    pwn_count: int | None = None
    verified: bool | None = None

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "title": self.title,
            "breach_date": self.breach_date,
            "domain": self.domain,
            "data_classes": self.data_classes,
            "pwn_count": self.pwn_count,
            "verified": self.verified,
        }


@dataclass
class BreachResult:
    status: str  # ok | not_configured | unauthorized | rate_limited | error
    provider: str  # hibp | leakcheck | none
    source_name: str
    source_url: str
    breaches: list[BreachRecord] = field(default_factory=list)
    message: str = ""
    http_status: int | None = None
    retry_after: str | None = None

    @property
    def configured(self) -> bool:
        return self.status != "not_configured"


def _not_configured(settings) -> BreachResult:
    requested = (settings.breach_provider or "auto").strip().lower()
    if requested == "hibp" and not settings.hibp_api_key:
        message = "Breach provider is set to HIBP, but HIBP_API_KEY is not configured."
    elif requested == "leakcheck" and not settings.leakcheck_api_key:
        message = "Breach provider is set to LeakCheck, but LEAKCHECK_API_KEY is not configured."
    elif requested == "none":
        message = "Breach checks are disabled by configuration (GHOSTTRACE_BREACH_PROVIDER=none)."
    else:
        message = "No breach intelligence API key is configured. Set HIBP_API_KEY or LEAKCHECK_API_KEY to enable this check."
    return BreachResult("not_configured", "none", "Breach intelligence API (not configured)", "", [], message)


def _parse_hibp(records: list) -> list[BreachRecord]:
    parsed: list[BreachRecord] = []
    seen: set[str] = set()
    for item in records:
        if not isinstance(item, dict):
            continue
        name = str(item.get("Name") or item.get("Title") or "").strip()
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        classes = [str(c) for c in (item.get("DataClasses") or []) if isinstance(c, (str, int))]
        pwn = item.get("PwnCount")
        parsed.append(
            BreachRecord(
                name=name,
                title=str(item.get("Title") or name),
                breach_date=str(item.get("BreachDate")) if item.get("BreachDate") else None,
                domain=str(item.get("Domain")) if item.get("Domain") else None,
                data_classes=classes,
                pwn_count=int(pwn) if isinstance(pwn, (int, float)) else None,
                verified=bool(item.get("IsVerified")) if "IsVerified" in item else None,
            )
        )
    return parsed


def _check_hibp(ctx: CollectorContext, email: str) -> BreachResult:
    settings = ctx.settings
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email, safe='')}?truncateResponse=false"
    resp = ctx.http(
        url,
        headers={"hibp-api-key": settings.hibp_api_key or "", "Accept": "application/json"},
        timeout=max(settings.http_timeout, 10.0),
        max_bytes=1_000_000,
    )
    if resp.error:
        return BreachResult("error", "hibp", HIBP_SOURCE_NAME, HIBP_SOURCE_URL, message=describe_http_failure(resp))
    if resp.status_code == 200:
        try:
            import json

            payload = json.loads(resp.text)
            if not isinstance(payload, list):
                raise ValueError("unexpected payload")
            breaches = _parse_hibp(payload)
        except Exception:
            return BreachResult("error", "hibp", HIBP_SOURCE_NAME, HIBP_SOURCE_URL, message="HIBP returned an unexpected response format.", http_status=resp.status_code)
        return BreachResult("ok", "hibp", HIBP_SOURCE_NAME, HIBP_SOURCE_URL, breaches=breaches, http_status=200)
    if resp.status_code == 404:
        return BreachResult("ok", "hibp", HIBP_SOURCE_NAME, HIBP_SOURCE_URL, breaches=[], message="No breach records found for this address.", http_status=404)
    if resp.status_code == 401:
        return BreachResult("unauthorized", "hibp", HIBP_SOURCE_NAME, HIBP_SOURCE_URL, message="HIBP rejected the API key (HTTP 401). Check HIBP_API_KEY.", http_status=401)
    if resp.status_code == 429:
        return BreachResult("rate_limited", "hibp", HIBP_SOURCE_NAME, HIBP_SOURCE_URL, message="HIBP rate limit reached (HTTP 429).", http_status=429, retry_after=resp.header("Retry-After") or None)
    if resp.status_code == 403:
        return BreachResult("error", "hibp", HIBP_SOURCE_NAME, HIBP_SOURCE_URL, message="HIBP refused the request (HTTP 403).", http_status=403)
    return BreachResult("error", "hibp", HIBP_SOURCE_NAME, HIBP_SOURCE_URL, message=f"HIBP responded with HTTP {resp.status_code}.", http_status=resp.status_code)


def _parse_leakcheck(payload: dict) -> list[BreachRecord]:
    records: list[BreachRecord] = []
    seen: set[str] = set()
    result = payload.get("result") or []
    if not isinstance(result, list):
        return records
    for item in result:
        if not isinstance(item, dict):
            continue
        source = item.get("source")
        if isinstance(source, dict):
            name = source.get("name") or source.get("source") or "Unknown source"
            date = source.get("date")
        else:
            name = source or item.get("name") or "Unknown source"
            date = item.get("date")
        name = str(name).strip() or "Unknown source"
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        fields = item.get("fields") or []
        classes = [str(f) for f in fields if isinstance(f, (str, int))]
        records.append(
            BreachRecord(
                name=name,
                title=name,
                breach_date=str(date)[:40] if date else None,
                data_classes=classes,
            )
        )
    return records


def _check_leakcheck(ctx: CollectorContext, email: str) -> BreachResult:
    settings = ctx.settings
    url = f"https://leakcheck.io/api/v2/query/{quote(email, safe='')}"
    resp = ctx.http(
        url,
        headers={"X-API-Key": settings.leakcheck_api_key or "", "Accept": "application/json"},
        timeout=max(settings.http_timeout, 10.0),
        max_bytes=1_500_000,
    )
    if resp.error:
        return BreachResult("error", "leakcheck", LEAKCHECK_SOURCE_NAME, LEAKCHECK_SOURCE_URL, message=describe_http_failure(resp))
    if resp.status_code == 404:
        return BreachResult("ok", "leakcheck", LEAKCHECK_SOURCE_NAME, LEAKCHECK_SOURCE_URL, breaches=[], message="No breach records found for this address.", http_status=404)
    if resp.status_code in (401, 403):
        return BreachResult("unauthorized", "leakcheck", LEAKCHECK_SOURCE_NAME, LEAKCHECK_SOURCE_URL, message=f"LeakCheck rejected the API key (HTTP {resp.status_code}). Check LEAKCHECK_API_KEY.", http_status=resp.status_code)
    if resp.status_code == 429:
        return BreachResult("rate_limited", "leakcheck", LEAKCHECK_SOURCE_NAME, LEAKCHECK_SOURCE_URL, message="LeakCheck rate limit reached (HTTP 429).", http_status=429, retry_after=resp.header("Retry-After") or None)
    if resp.status_code != 200:
        return BreachResult("error", "leakcheck", LEAKCHECK_SOURCE_NAME, LEAKCHECK_SOURCE_URL, message=f"LeakCheck responded with HTTP {resp.status_code}.", http_status=resp.status_code)
    try:
        import json

        payload = json.loads(resp.text)
        if not isinstance(payload, dict):
            raise ValueError("unexpected payload")
        if payload.get("success") is False:
            error_text = str(payload.get("error") or "request was not successful")[:160]
            return BreachResult("error", "leakcheck", LEAKCHECK_SOURCE_NAME, LEAKCHECK_SOURCE_URL, message=f"LeakCheck reported an error: {error_text}", http_status=200)
        breaches = _parse_leakcheck(payload)
    except Exception:
        return BreachResult("error", "leakcheck", LEAKCHECK_SOURCE_NAME, LEAKCHECK_SOURCE_URL, message="LeakCheck returned an unexpected response format.", http_status=resp.status_code)
    return BreachResult("ok", "leakcheck", LEAKCHECK_SOURCE_NAME, LEAKCHECK_SOURCE_URL, breaches=breaches, http_status=200)


def check_email(ctx: CollectorContext, email: str) -> BreachResult:
    """Check an email address against the configured authorized breach API."""
    provider = ctx.settings.resolved_breach_provider
    if provider == "hibp":
        return _check_hibp(ctx, email)
    if provider == "leakcheck":
        return _check_leakcheck(ctx, email)
    return _not_configured(ctx.settings)
