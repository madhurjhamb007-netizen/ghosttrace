"""Shared pytest fixtures and fakes.

All tests run fully offline: network access is replaced by injectable fakes for
HTTP, DNS, TLS and breach APIs. No API keys are required.
"""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable

import pytest

from ghosttrace import create_app
from ghosttrace.collectors.base import CollectorContext
from ghosttrace.config import Settings
from ghosttrace.dns_utils import DnsLookup, DnssecResult
from ghosttrace.investigation import run_investigation
from ghosttrace.safe_http import HttpResult
from ghosttrace.tls_probe import TlsResult


# --------------------------------------------------------------------------- settings
@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    base = Settings(base_dir=tmp_path, data_dir=tmp_path / "data", db_path=tmp_path / "data" / "test.db", graph_dir=tmp_path / "data" / "graphs")
    return replace(
        base,
        secret_key="test-secret-key",
        hibp_api_key=None,
        leakcheck_api_key=None,
        breach_provider="auto",
        github_token=None,
        dns_resolvers=("1.1.1.1",),
        http_timeout=2.0,
        connect_timeout=1.0,
        web_probe_enabled=True,
        rdap_base="https://rdap.test",
        max_workers=4,
        testing=True,
    )


# --------------------------------------------------------------------------- HTTP fake
def http_response(
    status: int = 200,
    *,
    text: str = "",
    data: Any = None,
    url: str = "https://example.test/",
    headers: dict[str, str] | None = None,
    error: str | None = None,
    error_kind: str | None = None,
    redirect_chain: list[str] | None = None,
) -> HttpResult:
    if data is not None:
        text = json.dumps(data)
    return HttpResult(
        status_code=status if error is None else None,
        url=url,
        text=text,
        headers=headers or {},
        elapsed_ms=5,
        error=error,
        error_kind=error_kind,
        redirect_chain=redirect_chain or [],
    )


class FakeHttp:
    """URL-substring routed fake HTTP getter compatible with ``CollectorContext``."""

    def __init__(self, routes: list[tuple[str, Any]] | None = None) -> None:
        self.routes = list(routes or [])
        self.calls: list[dict[str, Any]] = []

    def add(self, needle: str, response: Any) -> "FakeHttp":
        self.routes.append((needle, response))
        return self

    def __call__(self, url: str, **kwargs: Any) -> HttpResult:
        self.calls.append({"url": url, **kwargs})
        for needle, value in self.routes:
            if needle in url:
                result = value(url, **kwargs) if callable(value) else value
                if result.url in ("", "https://example.test/"):
                    result = replace(result, url=url)
                return result
        return HttpResult(None, url, error="Connection failed (offline test fake: no route).", error_kind="connection")


# --------------------------------------------------------------------------- DNS fake
class FakeDns:
    def __init__(self, records: dict[tuple[str, str], Any] | None = None, dnssec: dict[str, Any] | None = None) -> None:
        self.records = records or {}
        self.dnssec_map = dnssec or {}
        self.queries: list[tuple[str, str]] = []

    def query(self, domain: str, rdtype: str) -> DnsLookup:
        rdtype = rdtype.upper()
        self.queries.append((domain, rdtype))
        value = self.records.get((domain, rdtype))
        if value is None:
            return DnsLookup(domain, rdtype, "empty", [])
        if isinstance(value, DnsLookup):
            return value
        if isinstance(value, dict):
            return DnsLookup(domain, rdtype, value.get("status", "ok"), list(value.get("records", [])), value.get("error"))
        return DnsLookup(domain, rdtype, "ok", list(value))

    def dnssec(self, domain: str) -> DnssecResult:
        value = self.dnssec_map.get(domain, DnssecResult("unsigned", "1.1.1.1", "no signature"))
        if isinstance(value, DnssecResult):
            return value
        return DnssecResult(value, "1.1.1.1", "fake")


# --------------------------------------------------------------------------- TLS fake
def tls_ok(host: str = "example.com", **overrides: Any) -> TlsResult:
    base = TlsResult(
        host=host, status="ok", trusted=True, subject_cn=host, issuer_cn="R3", issuer_org="Let's Encrypt",
        sans=[host, f"www.{host}"], not_before="2026-01-01T00:00:00Z", not_after="2026-12-31T00:00:00Z",
        days_remaining=180, verification_error=None, error=None,
    )
    return replace(base, **overrides) if overrides else base


class FakeTls:
    def __init__(self, result: TlsResult | None = None) -> None:
        self.result = result or tls_ok()
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def __call__(self, host: str, **kwargs: Any) -> TlsResult:
        self.calls.append((host, kwargs))
        return replace(self.result, host=host)


# --------------------------------------------------------------------------- context
def make_ctx(settings: Settings, *, http: FakeHttp | None = None, dns: FakeDns | None = None, tls: FakeTls | None = None) -> CollectorContext:
    return CollectorContext(
        settings=settings,
        http_get=http or FakeHttp(),
        dns=dns or FakeDns(),
        tls_inspect=tls or FakeTls(),
    )


def make_ctx_factory(settings: Settings, **kwargs: Any) -> Callable[[], CollectorContext]:
    return lambda: make_ctx(settings, **kwargs)


# --------------------------------------------------------------------------- app fixtures
@pytest.fixture
def started_ids() -> list[str]:
    return []


@pytest.fixture
def app(settings: Settings, started_ids: list[str]):
    def fake_runner(app_obj, inv_id: str) -> None:
        started_ids.append(inv_id)

    application = create_app(settings, start_runner=fake_runner)
    application.config.update(TESTING=True)
    return application


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def sync_app(settings: Settings):
    """App whose runner executes investigations synchronously with offline fakes."""

    def runner(app_obj, inv_id: str) -> None:
        ctx = make_ctx(settings)
        run_investigation(settings, inv_id, ctx=ctx)

    application = create_app(settings, start_runner=runner)
    application.config.update(TESTING=True)
    return application
