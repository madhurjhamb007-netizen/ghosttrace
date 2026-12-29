"""Shared collector primitives: task descriptors, context and helpers."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable

from ..config import Settings
from ..dns_utils import DnsClient
from ..models import Finding, FindingStatus, to_iso, utc_now
from ..safe_http import HttpResult, safe_get
from ..tls_probe import TlsResult, inspect_tls


@dataclass
class CollectorTask:
    """A single unit of collection shown as one progress step."""

    key: str
    title: str
    section: str
    order: int
    run: Callable[["CollectorContext"], list[Finding]]


@dataclass
class CollectorContext:
    """Everything a collector needs; injectable for tests and offline demos."""

    settings: Settings
    http_get: Callable[..., HttpResult] = safe_get
    dns: Any = None
    tls_inspect: Callable[..., TlsResult] = inspect_tls
    clock: Callable[[], datetime] = utc_now
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.dns is None:
            self.dns = DnsClient(self.settings)

    def now(self) -> datetime:
        dt = self.clock()
        return dt

    def now_iso(self) -> str:
        return to_iso(self.now())

    def http(self, url: str, *, headers: dict[str, str] | None = None, allow_redirects: bool = True,
             max_bytes: int = 1_200_000, max_redirects: int = 4, timeout: float | None = None) -> HttpResult:
        """Call the configured HTTP getter with GhostTrace defaults applied."""
        kwargs = {
            "headers": headers,
            "timeout": timeout if timeout is not None else self.settings.http_timeout,
            "connect_timeout": self.settings.connect_timeout,
            "allow_redirects": allow_redirects,
            "max_bytes": max_bytes,
            "max_redirects": max_redirects,
            "user_agent": self.settings.user_agent,
        }
        return self.http_get(url, **kwargs)


def describe_http_failure(resp: HttpResult) -> str:
    """Human explanation for a transport-level failure (no secrets included)."""
    kind = resp.error_kind or "request"
    if kind == "timeout":
        return f"The request timed out ({resp.error or 'no response in time'})."
    if kind == "connection":
        return "The host could not be reached (connection failed or was reset)."
    if kind == "ssl":
        return "The TLS/SSL handshake failed."
    if kind == "blocked":
        return resp.error or "The request was blocked by the outbound request policy."
    if kind == "redirect":
        return resp.error or "Too many redirects."
    return resp.error or "The request could not be completed."


def make_finding(
    *,
    collector: str,
    section: str,
    title: str,
    status: str,
    source: str,
    explanation: str,
    evidence: str = "",
    confidence: float | None = None,
    source_url: str | None = None,
    raw: dict[str, Any] | None = None,
    collected_at: str,
    elapsed_ms: int | None = None,
) -> Finding:
    return Finding(
        collector=collector,
        section=section,
        title=title,
        status=status,
        source=source,
        explanation=explanation,
        evidence=evidence,
        confidence=confidence,
        source_url=source_url,
        raw=raw or {},
        collected_at=collected_at,
        elapsed_ms=elapsed_ms,
    )


__all__ = [
    "CollectorContext",
    "CollectorTask",
    "FindingStatus",
    "collector_error_finding",
    "describe_http_failure",
    "make_finding",
]


def collector_error_finding(task: CollectorTask, exc: Exception, collected_at: str) -> Finding:
    """Build a safe error finding for an unexpected collector exception."""
    return Finding(
        collector=task.key,
        section=task.section,
        title=f"{task.title} — collector error",
        status=FindingStatus.ERROR,
        source="GhostTrace collector",
        explanation=(
            "The collector raised an unexpected error and produced no evidence. "
            f"Error type: {type(exc).__name__}. This is a collection failure, not a negative finding."
        ),
        evidence="",
        confidence=None,
        raw={"error_type": type(exc).__name__},
        collected_at=collected_at,
    )
