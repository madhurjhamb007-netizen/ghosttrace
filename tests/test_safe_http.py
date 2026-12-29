"""Tests for the SSRF-aware HTTP client (no real network used)."""
from __future__ import annotations

from urllib.parse import urlsplit

import pytest
import requests

from ghosttrace import safe_http
from ghosttrace.safe_http import BlockedTargetError, _validate_outbound_url, safe_get


# --------------------------------------------------------------------------- URL policy
@pytest.mark.parametrize(
    "url",
    [
        "",
        "ftp://93.184.216.34/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "http://127.0.0.1/",
        "http://localhost/",
        "http://localhost:5000/",
        "http://10.0.0.5/",
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.1.1/",
        "http://[::1]/",
        "http://0.0.0.0/",
        "http://foo.local/",
        "http://intranet.internal/",
        "http://user:pass@93.184.216.34/",
        "http://93.184.216.34:8080/",
        "http://93.184.216.34:22/",
        "gopher://93.184.216.34/",
        "http:///nohost",
        "http://93.184.216.34/" + "a" * 3000,
    ],
)
def test_validate_outbound_url_blocks(url):
    with pytest.raises(BlockedTargetError):
        _validate_outbound_url(url)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://93.184.216.34/", ("https", "93.184.216.34", 443)),
        ("http://93.184.216.34/", ("http", "93.184.216.34", 80)),
        ("https://93.184.216.34:443/x?y=1", ("https", "93.184.216.34", 443)),
        ("http://93.184.216.34:80/", ("http", "93.184.216.34", 80)),
        ("http://[2606:2800:220:1:248:1893:25c8:1946]/", ("http", "2606:2800:220:1:248:1893:25c8:1946", 80)),
    ],
)
def test_validate_outbound_url_allows_public_literals(url, expected):
    assert _validate_outbound_url(url) == expected


def test_validate_outbound_url_blocks_hostname_resolving_to_private(monkeypatch):
    monkeypatch.setattr(safe_http, "ensure_public_host", lambda host, port: (_ for _ in ()).throw(safe_http.ValidationError("resolves to private")))
    with pytest.raises(BlockedTargetError):
        _validate_outbound_url("https://rebind.example.com/")


def test_validate_outbound_url_blocks_unresolvable(monkeypatch):
    monkeypatch.setattr(safe_http, "ensure_public_host", lambda host, port: (_ for _ in ()).throw(safe_http.ResolutionError("nope")))
    with pytest.raises(BlockedTargetError):
        _validate_outbound_url("https://does-not-exist.example.com/")


# --------------------------------------------------------------------------- fake transport
class FakeResponse:
    def __init__(self, status=200, body=b"", headers=None, encoding="utf-8"):
        self.status_code = status
        self._body = body
        self.headers = headers or {}
        self.encoding = encoding
        self.closed = False

    def iter_content(self, chunk_size=16384):
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i : i + chunk_size]

    def close(self):
        self.closed = True


class FakeSession:
    def __init__(self, routes=None, exc=None):
        self.routes = routes or {}
        self.exc = exc
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.exc is not None:
            raise self.exc
        value = self.routes.get(url)
        if value is None:
            raise requests.exceptions.ConnectionError("no route")
        if callable(value):
            return value(url, kwargs)
        return value


def test_safe_get_returns_body_and_metadata():
    sess = FakeSession({"https://93.184.216.34/a": FakeResponse(200, b"hello world", {"Content-Type": "text/plain"})})
    res = safe_get("https://93.184.216.34/a", session=sess, headers={"Authorization": "Bearer topsecret", "X-Test": "1"})
    assert res.status_code == 200 and res.text == "hello world"
    assert res.error is None and res.error_kind is None
    assert res.headers.get("Content-Type") == "text/plain"
    sent_url, kwargs = sess.calls[0]
    assert kwargs["allow_redirects"] is False
    assert "Authorization" in kwargs["headers"] and kwargs["headers"]["X-Test"] == "1"
    assert kwargs["timeout"] == (4.0, 8.0) or kwargs["timeout"][1] == 8.0
    assert "GhostTrace" in kwargs["headers"]["User-Agent"]


def test_safe_get_blocks_before_transport():
    sess = FakeSession({})
    res = safe_get("http://127.0.0.1:5000/secret", session=sess)
    assert res.status_code is None and res.error_kind == "blocked"
    assert "Blocked" in res.error
    assert sess.calls == []


def test_safe_get_caps_response_size():
    body = b"x" * 5000
    sess = FakeSession({"https://93.184.216.34/big": FakeResponse(200, body)})
    res = safe_get("https://93.184.216.34/big", session=sess, max_bytes=1000)
    assert res.status_code == 200
    assert len(res.text) == 1000


def test_safe_get_follows_redirect_and_drops_sensitive_headers_across_hosts():
    sess = FakeSession(
        {
            "https://93.184.216.34/start": FakeResponse(302, b"", {"Location": "https://93.184.216.35/next"}),
            "https://93.184.216.35/next": FakeResponse(200, b"done"),
        }
    )
    res = safe_get("https://93.184.216.34/start", session=sess, headers={"Authorization": "Bearer topsecret", "Cookie": "sid=1", "X-Keep": "yes"})
    assert res.status_code == 200 and res.text == "done"
    assert res.redirect_chain == ["https://93.184.216.34/start"]
    first_headers = sess.calls[0][1]["headers"]
    second_headers = sess.calls[1][1]["headers"]
    assert "Authorization" in first_headers and "Cookie" in first_headers
    assert "Authorization" not in second_headers and "Cookie" not in second_headers
    assert second_headers.get("X-Keep") == "yes"


def test_safe_get_keeps_sensitive_headers_on_same_host_redirect():
    sess = FakeSession(
        {
            "https://93.184.216.34/a": FakeResponse(301, b"", {"Location": "/b"}),
            "https://93.184.216.34/b": FakeResponse(200, b"ok"),
        }
    )
    res = safe_get("https://93.184.216.34/a", session=sess, headers={"Authorization": "Bearer k"})
    assert res.status_code == 200
    assert sess.calls[1][1]["headers"].get("Authorization") == "Bearer k"


def test_safe_get_refuses_redirect_to_private_host():
    sess = FakeSession({"https://93.184.216.34/evil": FakeResponse(302, b"", {"Location": "http://127.0.0.1/admin"})})
    res = safe_get("https://93.184.216.34/evil", session=sess)
    assert res.status_code is None and res.error_kind == "blocked"
    assert len(sess.calls) == 1
    assert res.redirect_chain == ["https://93.184.216.34/evil"]


def test_safe_get_too_many_redirects():
    routes = {}
    for i in range(6):
        routes[f"https://93.184.216.34/r{i}"] = FakeResponse(302, b"", {"Location": f"https://93.184.216.34/r{i + 1}"})
    sess = FakeSession(routes)
    res = safe_get("https://93.184.216.34/r0", session=sess, max_redirects=2)
    assert res.error_kind == "redirect" and "redirects" in res.error.lower()
    assert len(sess.calls) == 3


@pytest.mark.parametrize(
    ("exc", "kind"),
    [
        (requests.exceptions.Timeout("slow"), "timeout"),
        (requests.exceptions.SSLError("bad cert"), "ssl"),
        (requests.exceptions.ConnectionError("refused"), "connection"),
        (requests.exceptions.RequestException("weird"), "request"),
    ],
)
def test_safe_get_maps_transport_errors(exc, kind):
    sess = FakeSession(exc=exc)
    res = safe_get("https://93.184.216.34/", session=sess)
    assert res.status_code is None and res.error_kind == kind and res.error


def test_safe_get_does_not_follow_redirect_when_disabled():
    sess = FakeSession({"https://93.184.216.34/a": FakeResponse(302, b"", {"Location": "https://93.184.216.35/b"})})
    res = safe_get("https://93.184.216.34/a", session=sess, allow_redirects=False)
    assert res.status_code == 302 and len(sess.calls) == 1


def test_safe_get_decodes_non_utf8():
    sess = FakeSession({"https://93.184.216.34/latin": FakeResponse(200, "café".encode("latin-1"), {"Content-Type": "text/html"}, encoding="latin-1")})
    res = safe_get("https://93.184.216.34/latin", session=sess)
    assert res.text == "café"
