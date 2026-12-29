"""Username enumeration across platforms with explicit public profiles.

Detection philosophy: a profile is only marked *confirmed* when the platform's
own structured response or a platform-specific marker identifies the account.
Everything ambiguous (blocks, rate limits, generic pages, parse failures) is
reported as *inconclusive* and never as confirmed or unavailable.
"""
from __future__ import annotations

import json
import re
from functools import partial
from typing import Any
from urllib.parse import quote

from bs4 import BeautifulSoup

from ..models import Finding, FindingStatus, to_iso, utc_now
from .base import CollectorContext, CollectorTask, describe_http_failure
from .platforms import PLATFORMS, Platform

_YOUTUBE_CHANNEL_RE = re.compile(r'"channelId":"(UC[0-9A-Za-z_-]{20,})"')
_SIMPLE_HOST_RE = re.compile(r"^[a-z0-9.-]+$", re.I)


def _dig(data: Any, dotted: str | None) -> Any:
    if not dotted:
        return None
    current = data
    for part in dotted.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        else:
            return None
    return current


def _short(value: Any, limit: int = 160) -> str:
    text = str(value if value is not None else "").strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _epoch_to_iso(value: Any) -> str | None:
    try:
        return to_iso(utc_now().fromtimestamp(float(value), tz=utc_now().tzinfo))
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _html_text(html: str) -> str:
    try:
        return BeautifulSoup(html, "html.parser").get_text(" ", strip=True)
    except Exception:
        return re.sub(r"<[^>]+>", " ", html)


# ------------------------------------------------------------------ extraction
def _extract_json_attributes(platform: Platform, username: str, data: Any) -> dict[str, Any]:
    key = platform.key
    if key == "github" and isinstance(data, dict):
        return {
            "login": data.get("login"),
            "id": data.get("id"),
            "name": data.get("name"),
            "company": _short(data.get("company"), 120) or None,
            "blog": _short(data.get("blog"), 160) or None,
            "location": _short(data.get("location"), 120) or None,
            "public_repos": data.get("public_repos"),
            "followers": data.get("followers"),
            "created_at": data.get("created_at"),
            "html_url": data.get("html_url") or platform.profile_url.format(u=username),
        }
    if key == "gitlab" and isinstance(data, dict):
        return {
            "username": data.get("username"),
            "id": data.get("id"),
            "name": _short(data.get("name"), 120) or None,
            "state": data.get("state"),
            "created_at": data.get("created_at"),
            "web_url": data.get("web_url") or platform.profile_url.format(u=username),
        }
    if key == "reddit" and isinstance(data, dict):
        inner = data.get("data") if isinstance(data.get("data"), dict) else data
        return {
            "username": inner.get("name"),
            "id": inner.get("id"),
            "created_at": _epoch_to_iso(inner.get("created_utc")),
            "link_karma": inner.get("link_karma"),
            "comment_karma": inner.get("comment_karma"),
        }
    if key == "hackernews" and isinstance(data, dict):
        about = _short(_html_text(str(data.get("about") or "")), 200)
        return {
            "username": data.get("id"),
            "created_at": _epoch_to_iso(data.get("created")),
            "karma": data.get("karma"),
            "about": about or None,
        }
    if key == "keybase" and isinstance(data, dict):
        them = data.get("them")
        first = them[0] if isinstance(them, list) and them else (them if isinstance(them, dict) else {})
        basics = first.get("basics") if isinstance(first, dict) and isinstance(first.get("basics"), dict) else {}
        profile = first.get("profile") if isinstance(first, dict) and isinstance(first.get("profile"), dict) else {}
        return {
            "username": basics.get("username"),
            "uid": basics.get("uid") or first.get("id"),
            "full_name": _short(profile.get("full_name"), 120) or None,
            "ctime": basics.get("ctime"),
        }
    if key == "mastodon" and isinstance(data, dict):
        return {
            "username": data.get("username"),
            "acct": data.get("acct"),
            "display_name": _short(_html_text(str(data.get("display_name") or "")), 120) or None,
            "created_at": data.get("created_at"),
            "url": data.get("url") or platform.profile_url.format(u=username),
            "note": _short(_html_text(str(data.get("note") or "")), 200) or None,
        }
    if key == "dockerhub" and isinstance(data, dict):
        return {
            "username": data.get("username"),
            "full_name": _short(data.get("full_name"), 120) or None,
            "date_joined": data.get("date_joined"),
        }
    if key == "devto" and isinstance(data, dict):
        return {
            "username": data.get("username"),
            "name": _short(data.get("name"), 120) or None,
            "joined_at": data.get("joined_at"),
            "id": data.get("id"),
        }
    if key == "codeberg" and isinstance(data, dict):
        return {
            "username": data.get("login") or data.get("username"),
            "full_name": _short(data.get("full_name"), 120) or None,
            "created_at": data.get("created_at"),
            "id": data.get("id"),
        }
    if isinstance(data, dict):
        safe = {k: v for k, v in data.items() if isinstance(v, (str, int, float, bool)) or v is None}
        return {k: _short(v, 160) for k, v in list(safe.items())[:10]}
    return {}


def _extract_html_attributes(platform: Platform, html: str) -> dict[str, Any]:
    attrs: dict[str, Any] = {}
    if platform.key == "telegram":
        soup = BeautifulSoup(html, "html.parser")
        title_el = soup.select_one(".tgme_page_title")
        extra_el = soup.select_one(".tgme_page_extra")
        desc_el = soup.select_one(".tgme_page_description")
        if title_el is not None:
            attrs["display_name"] = _short(title_el.get_text(" ", strip=True).replace("✔", "").strip(), 120) or None
        if extra_el is not None:
            attrs["extra"] = _short(extra_el.get_text(" ", strip=True), 120) or None
        if desc_el is not None:
            attrs["description"] = _short(desc_el.get_text(" ", strip=True), 200) or None
        og_title = soup.find("meta", attrs={"property": "og:title"})
        if og_title is not None:
            attrs["og_title"] = _short(og_title.get("content"), 160) or None
    elif platform.key == "youtube":
        soup = BeautifulSoup(html, "html.parser")
        og_title = soup.find("meta", attrs={"property": "og:title"})
        if og_title is not None:
            attrs["channel_name"] = _short(og_title.get("content"), 120) or None
        match = _YOUTUBE_CHANNEL_RE.search(html)
        if match:
            attrs["channel_id"] = match.group(1)
        og_desc = soup.find("meta", attrs={"property": "og:description"})
        if og_desc is not None and og_desc.get("content"):
            attrs["description"] = _short(og_desc.get("content"), 200) or None
    return {k: v for k, v in attrs.items() if v not in (None, "")}


# ------------------------------------------------------------------ evidence
def _evidence_for_confirmed(platform: Platform, attrs: dict[str, Any], http_status: int) -> str:
    if platform.mode == "html":
        parts = [f"HTTP {http_status}", f"page contains marker(s) {', '.join(repr(m) for m in platform.present_markers)}"]
        for label in ("display_name", "channel_name", "extra", "channel_id", "og_title"):
            if attrs.get(label):
                parts.append(f"{label}={attrs[label]!r}")
        return " · ".join(parts)
    important_keys = {
        "github": ["login", "id", "name", "created_at", "public_repos", "followers"],
        "gitlab": ["username", "id", "name", "state", "created_at"],
        "reddit": ["username", "id", "created_at", "link_karma", "comment_karma"],
        "hackernews": ["username", "created_at", "karma"],
        "keybase": ["username", "uid", "full_name"],
        "mastodon": ["username", "acct", "display_name", "created_at"],
        "dockerhub": ["username", "full_name", "date_joined"],
        "devto": ["username", "name", "joined_at"],
        "codeberg": ["username", "full_name", "created_at"],
    }.get(platform.key, list(attrs.keys()))
    parts = [f"HTTP {http_status}"]
    if platform.json_field:
        parts.append(f"field '{platform.json_field}' matches username")
    elif platform.kind == "json_object_or_null":
        parts.append("endpoint returned a JSON user object (null indicates no account)")
    elif platform.kind == "json_keybase":
        parts.append("lookup returned a populated 'them' identity object")
    elif platform.kind == "json_list_match":
        parts.append(f"returned user list contains an entry with {platform.match_field}='{attrs.get('username')}'")
    for key in important_keys:
        if attrs.get(key) not in (None, ""):
            parts.append(f"{key}={attrs[key]!r}")
    return " · ".join(parts)[:600]


def _base_raw(platform: Platform, resp_status: int | None, check_url: str, username: str) -> dict[str, Any]:
    return {
        "platform_key": platform.key,
        "check_url": check_url,
        "http_status": resp_status,
        "profile_url": platform.profile_url.format(u=username),
        "detection": platform.kind,
        "attributes": {},
    }


def check_platform(ctx: CollectorContext, platform: Platform, username: str) -> Finding:
    """Check one platform for a username and return a single Finding."""
    collected_at = ctx.now_iso()
    url = platform.check_url.format(u=quote(username, safe=""))
    profile_url = platform.profile_url.format(u=username)
    headers = dict(platform.headers)
    if platform.key == "github" and ctx.settings.github_token:
        headers["Authorization"] = f"Bearer {ctx.settings.github_token}"
        headers.setdefault("Accept", "application/vnd.github+json")

    def inconclusive(explanation: str, confidence: float, raw_extra: dict | None = None, evidence: str = "") -> Finding:
        raw = _base_raw(platform, None, url, username)
        if raw_extra:
            raw.update(raw_extra)
        return Finding(
            collector=f"platform:{platform.key}",
            section="profiles",
            title=f"{platform.name} — check inconclusive",
            status=FindingStatus.INCONCLUSIVE,
            source=platform.source_name,
            source_url=url,
            explanation=explanation,
            evidence=evidence,
            confidence=confidence,
            raw=raw,
            collected_at=collected_at,
        )

    def unavailable(confidence: float, explanation: str, evidence: str, http_status: int | None, raw_extra: dict | None = None) -> Finding:
        raw = _base_raw(platform, http_status, url, username)
        if raw_extra:
            raw.update(raw_extra)
        return Finding(
            collector=f"platform:{platform.key}",
            section="profiles",
            title=f"{platform.name} — no public profile found",
            status=FindingStatus.UNAVAILABLE,
            source=platform.source_name,
            source_url=url,
            explanation=explanation,
            evidence=evidence,
            confidence=confidence,
            raw=raw,
            collected_at=collected_at,
        )

    resp = ctx.http(url, headers=headers, max_bytes=platform.max_bytes)
    if resp.error:
        return inconclusive(
            f"No conclusion could be drawn: {describe_http_failure(resp)} "
            "This means the check could not be completed — it does not mean the account is absent.",
            25 if resp.error_kind != "blocked" else 15,
            {"error_kind": resp.error_kind, "error": resp.error},
        )

    status = resp.status_code or 0

    if status in (404, 410):
        detail = "The platform's public endpoint reported that this account does not exist (HTTP 404)."
        if platform.key == "github":
            detail = "GitHub's public API returned HTTP 404 for this username, which means no account exists with this login."
        return unavailable(
            platform.unavailable_confidence,
            detail,
            f"HTTP {status} from {url}",
            status,
        )
    if status == 429:
        return inconclusive(
            "The platform rate-limited this request (HTTP 429). Existence was not determined; do not treat this as absence.",
            20,
            {"http_status": status, "retry_after": resp.header("Retry-After") or None},
            f"HTTP 429 from {url}",
        )
    if status in (401, 403, 451):
        explanation = f"The platform refused automated access (HTTP {status}). No conclusion can be drawn; this is not evidence of absence."
        if status == 403 and platform.key == "github":
            rate_limited = resp.header("X-RateLimit-Remaining") == "0" or "rate limit" in resp.text.lower()
            if rate_limited:
                explanation = (
                    "GitHub's public API rate limit was exceeded (HTTP 403, unauthenticated limit is 60 requests/hour per IP). "
                    "Configure GITHUB_TOKEN for a higher limit. Existence was not determined."
                )
        elif status == 451:
            explanation = "The platform returned HTTP 451 (Unavailable For Legal Reasons). No conclusion can be drawn."
        return inconclusive(explanation, 20, {"http_status": status}, f"HTTP {status} from {url}")
    if status >= 500:
        return inconclusive(
            f"The platform returned a server error (HTTP {status}). No conclusion can be drawn.",
            20,
            {"http_status": status},
            f"HTTP {status} from {url}",
        )
    if status != 200:
        return inconclusive(
            f"The platform returned an unexpected HTTP {status} response. No conclusion can be drawn.",
            22,
            {"http_status": status},
            f"HTTP {status} from {url}",
        )

    # ------------------------------------------------------------ HTTP 200 cases
    if platform.mode == "json":
        try:
            data = json.loads(resp.text)
        except (ValueError, TypeError):
            return inconclusive(
                "The endpoint returned HTTP 200 but the body was not valid JSON, so existence could not be verified.",
                20,
                {"http_status": status},
                "Invalid JSON response (HTTP 200)",
            )

        confirmed = False
        absent = False
        if platform.kind == "json_field_match":
            value = _dig(data, platform.json_field)
            if value is None or value == "":
                return inconclusive(
                    "The endpoint returned HTTP 200 but the expected identifying field was missing (often a block, error envelope or generic page). Existence was not determined.",
                    22,
                    {"http_status": status},
                    f"HTTP 200 without field '{platform.json_field}'",
                )
            if str(value).strip().lower() == username.lower():
                confirmed = True
            else:
                return inconclusive(
                    f"The endpoint returned HTTP 200 for a different identifier ({str(value)!r}), so existence could not be verified.",
                    25,
                    {"http_status": status},
                    f"HTTP 200 but '{platform.json_field}'={str(value)!r}",
                )
            extracted = data
            if platform.key == "reddit" and isinstance(data, dict) and isinstance(data.get("data"), dict):
                extracted = data["data"]
            attrs = _extract_json_attributes(platform, username, data if platform.key == "reddit" else extracted)
        elif platform.kind == "json_list_match":
            if not isinstance(data, list):
                return inconclusive(
                    "The endpoint returned an unexpected JSON structure, so existence could not be verified.",
                    22,
                    {"http_status": status},
                    "Unexpected JSON structure",
                )
            matched = [
                item for item in data
                if isinstance(item, dict) and str(item.get(platform.match_field or "username", "")).strip().lower() == username.lower()
            ]
            if matched:
                confirmed = True
                attrs = _extract_json_attributes(platform, username, matched[0])
            elif len(data) == 0:
                absent = True
                attrs = {}
            else:
                return unavailable(
                    max(platform.unavailable_confidence - 5, 60),
                    "The user search returned results, but none matched this exact username (usernames are matched case-insensitively and exactly).",
                    f"HTTP 200 from {url}: {len(data)} result(s), none with {platform.match_field}='{username}'",
                    status,
                )
        elif platform.kind == "json_object_or_null":
            if data is None:
                absent = True
                attrs = {}
            elif isinstance(data, dict):
                confirmed = True
                attrs = _extract_json_attributes(platform, username, data)
            else:
                return inconclusive(
                    "The endpoint returned an unexpected JSON structure, so existence could not be verified.",
                    22,
                    {"http_status": status},
                    "Unexpected JSON structure",
                )
        elif platform.kind == "json_keybase":
            status_obj = data.get("status") if isinstance(data, dict) else {}
            status_obj = status_obj if isinstance(status_obj, dict) else {}
            them = data.get("them") if isinstance(data, dict) else None
            if them and (status_obj.get("code") == 0 or str(status_obj.get("name", "")).upper() == "OK"):
                confirmed = True
                attrs = _extract_json_attributes(platform, username, data)
            elif str(status_obj.get("name", "")).upper() == "NOT_FOUND" or status_obj.get("code") == 205:
                absent = True
                attrs = {}
            else:
                return inconclusive(
                    "Keybase returned an unexpected lookup response, so existence could not be verified.",
                    25,
                    {"http_status": status},
                    f"Keybase status: {status_obj.get('name')!r}",
                )
        else:
            return inconclusive("Unsupported detection rule for this platform.", 10, {"http_status": status})

        if absent:
            return unavailable(
                platform.unavailable_confidence,
                "The platform's structured public response reported that no account exists for this username.",
                f"HTTP 200 from {url} reported no matching account",
                status,
            )
        if confirmed:
            raw = _base_raw(platform, status, url, username)
            raw["attributes"] = attrs
            raw["matched_field"] = platform.json_field or platform.match_field
            return Finding(
                collector=f"platform:{platform.key}",
                section="profiles",
                title=f"{platform.name} profile found",
                status=FindingStatus.CONFIRMED,
                source=platform.source_name,
                source_url=url,
                explanation=(
                    f"A publicly accessible {platform.name} account exists for '@{username}'. "
                    "Confirmation is based on the platform's own structured public response matching the username exactly."
                ),
                evidence=_evidence_for_confirmed(platform, attrs, status),
                confidence=platform.confirmed_confidence,
                raw=raw,
                collected_at=collected_at,
            )
        return inconclusive("Detection could not determine account existence.", 22, {"http_status": status})

    # ------------------------------------------------------------- HTML checks
    if platform.kind == "html_marker":
        html = resp.text or ""
        present = all(marker in html for marker in platform.present_markers)
        absent_marker = any(marker in html for marker in platform.absent_markers)
        if present and not absent_marker:
            attrs = _extract_html_attributes(platform, html)
            raw = _base_raw(platform, status, url, username)
            raw["attributes"] = attrs
            raw["markers_matched"] = list(platform.present_markers)
            return Finding(
                collector=f"platform:{platform.key}",
                section="profiles",
                title=f"{platform.name} profile found",
                status=FindingStatus.CONFIRMED,
                source=platform.source_name,
                source_url=url,
                explanation=(
                    f"A public {platform.name} profile page for '@{username}' was found. Confirmation requires the page to contain "
                    f"platform-specific profile markers ({', '.join(platform.present_markers)}), not merely an HTTP 200 response."
                ),
                evidence=_evidence_for_confirmed(platform, attrs, status),
                confidence=platform.confirmed_confidence,
                raw=raw,
                collected_at=collected_at,
            )
        if absent_marker:
            return unavailable(
                platform.unavailable_confidence,
                f"The page was served with an explicit marker indicating that no profile exists at this address.",
                f"HTTP {status} page contains absence marker",
                status,
            )
        if platform.soft_absent:
            return unavailable(
                platform.unavailable_confidence,
                (
                    f"The page returned HTTP 200 but did not contain the {platform.name} profile title block used by existing accounts; "
                    "it is the generic placeholder page served for unused names."
                ),
                f"HTTP {status} placeholder page without marker(s) {', '.join(platform.present_markers)}",
                status,
            )
        return inconclusive(
            f"The page returned HTTP 200 but did not contain the profile markers expected for an existing account (for example a consent, "
            "challenge or error page). Existence was not determined.",
            28,
            {"http_status": status},
            f"HTTP 200 page without expected markers {', '.join(platform.present_markers)}",
        )

    return inconclusive("Unsupported detection rule for this platform.", 10, {"http_status": status})


def build_username_tasks(ctx: CollectorContext, username: str) -> list[CollectorTask]:
    tasks: list[CollectorTask] = []
    for index, platform in enumerate(PLATFORMS):
        tasks.append(
            CollectorTask(
                key=f"platform:{platform.key}",
                title=f"{platform.name} profile check",
                section="profiles",
                order=index + 1,
                run=partial(_run_platform_task, platform, username),
            )
        )
    return tasks


def _run_platform_task(platform: Platform, username: str, ctx: CollectorContext) -> list[Finding]:
    return [check_platform(ctx, platform, username)]
