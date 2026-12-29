"""Definitions of the publicly checkable username platforms.

Each platform uses either a documented public JSON endpoint or a public profile
page with an explicit existence marker. A generic HTTP 200 is never accepted as
proof of an account: confirmation requires a matching structured field or a
platform-specific marker. Endpoints that block automated access produce an
``inconclusive`` result instead of a negative one.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Platform:
    key: str
    name: str
    category: str
    host: str
    check_url: str
    profile_url: str
    source_name: str
    mode: str  # json | html
    kind: str  # json_field_match | json_list_match | json_object_or_null | json_keybase | html_marker
    json_field: str | None = None
    match_field: str | None = None
    present_markers: tuple[str, ...] = ()
    absent_markers: tuple[str, ...] = ()
    soft_absent: bool = False
    confirmed_confidence: float = 90.0
    unavailable_confidence: float = 88.0
    headers: dict[str, str] = field(default_factory=dict)
    max_bytes: int = 1_000_000
    notes: str = ""


PLATFORMS: list[Platform] = [
    Platform(
        key="github",
        name="GitHub",
        category="Developer / code hosting",
        host="github.com",
        check_url="https://api.github.com/users/{u}",
        profile_url="https://github.com/{u}",
        source_name="GitHub REST API (public users endpoint)",
        mode="json",
        kind="json_field_match",
        json_field="login",
        confirmed_confidence=94,
        unavailable_confidence=92,
        headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"},
        max_bytes=300_000,
        notes="Unauthenticated public API allows 60 requests/hour per IP; optional GITHUB_TOKEN raises this.",
    ),
    Platform(
        key="gitlab",
        name="GitLab",
        category="Developer / code hosting",
        host="gitlab.com",
        check_url="https://gitlab.com/api/v4/users?username={u}",
        profile_url="https://gitlab.com/{u}",
        source_name="GitLab REST API (public users endpoint)",
        mode="json",
        kind="json_list_match",
        match_field="username",
        confirmed_confidence=93,
        unavailable_confidence=90,
        max_bytes=500_000,
    ),
    Platform(
        key="reddit",
        name="Reddit",
        category="Community / forum",
        host="reddit.com",
        check_url="https://www.reddit.com/user/{u}/about.json",
        profile_url="https://www.reddit.com/user/{u}/",
        source_name="Reddit public JSON endpoint",
        mode="json",
        kind="json_field_match",
        json_field="data.name",
        confirmed_confidence=88,
        unavailable_confidence=85,
        max_bytes=400_000,
        notes="Reddit frequently blocks datacentre IPs with HTTP 403; blocked checks are reported as inconclusive.",
    ),
    Platform(
        key="hackernews",
        name="Hacker News",
        category="Community / forum",
        host="news.ycombinator.com",
        check_url="https://hacker-news.firebaseio.com/v0/user/{u}.json",
        profile_url="https://news.ycombinator.com/user?id={u}",
        source_name="Hacker News public Firebase API",
        mode="json",
        kind="json_object_or_null",
        confirmed_confidence=93,
        unavailable_confidence=91,
        max_bytes=200_000,
    ),
    Platform(
        key="keybase",
        name="Keybase",
        category="Identity / crypto",
        host="keybase.io",
        check_url="https://keybase.io/_/api/1.0/user/lookup.json?username={u}",
        profile_url="https://keybase.io/{u}",
        source_name="Keybase public API",
        mode="json",
        kind="json_keybase",
        confirmed_confidence=92,
        unavailable_confidence=90,
        max_bytes=400_000,
    ),
    Platform(
        key="mastodon",
        name="Mastodon (mastodon.social)",
        category="Social / federated",
        host="mastodon.social",
        check_url="https://mastodon.social/api/v1/accounts/lookup?acct={u}",
        profile_url="https://mastodon.social/@{u}",
        source_name="mastodon.social public API",
        mode="json",
        kind="json_field_match",
        json_field="username",
        confirmed_confidence=91,
        unavailable_confidence=89,
        max_bytes=400_000,
        notes="Checks the mastodon.social instance only; other Fediverse instances are not covered.",
    ),
    Platform(
        key="dockerhub",
        name="Docker Hub",
        category="Developer / infrastructure",
        host="hub.docker.com",
        check_url="https://hub.docker.com/v2/users/{u}/",
        profile_url="https://hub.docker.com/u/{u}",
        source_name="Docker Hub public API",
        mode="json",
        kind="json_field_match",
        json_field="username",
        confirmed_confidence=92,
        unavailable_confidence=90,
        max_bytes=300_000,
    ),
    Platform(
        key="devto",
        name="DEV Community",
        category="Developer / publishing",
        host="dev.to",
        check_url="https://dev.to/api/users/by_username?url={u}",
        profile_url="https://dev.to/{u}",
        source_name="DEV Community public API",
        mode="json",
        kind="json_field_match",
        json_field="username",
        confirmed_confidence=92,
        unavailable_confidence=90,
        max_bytes=300_000,
    ),
    Platform(
        key="codeberg",
        name="Codeberg",
        category="Developer / code hosting",
        host="codeberg.org",
        check_url="https://codeberg.org/api/v1/users/{u}",
        profile_url="https://codeberg.org/{u}",
        source_name="Codeberg (Gitea) public API",
        mode="json",
        kind="json_field_match",
        json_field="login",
        confirmed_confidence=92,
        unavailable_confidence=90,
        max_bytes=300_000,
    ),
    Platform(
        key="telegram",
        name="Telegram",
        category="Messaging / social",
        host="t.me",
        check_url="https://t.me/{u}",
        profile_url="https://t.me/{u}",
        source_name="Telegram public preview page (t.me)",
        mode="html",
        kind="html_marker",
        present_markers=("tgme_page_title",),
        soft_absent=True,
        confirmed_confidence=82,
        unavailable_confidence=76,
        max_bytes=500_000,
        notes="A public t.me preview exists for every username; only pages containing the profile title block are treated as confirmed.",
    ),
    Platform(
        key="youtube",
        name="YouTube",
        category="Video / social",
        host="youtube.com",
        check_url="https://www.youtube.com/@{u}",
        profile_url="https://www.youtube.com/@{u}",
        source_name="YouTube public channel page",
        mode="html",
        kind="html_marker",
        present_markers=('"channelId"', "og:title"),
        confirmed_confidence=85,
        unavailable_confidence=88,
        max_bytes=2_200_000,
        notes="Handle-based channel URLs return HTTP 404 for unused handles; consent/interstitial pages are treated as inconclusive.",
    ),
]

PLATFORMS_BY_KEY: dict[str, Platform] = {p.key: p for p in PLATFORMS}
