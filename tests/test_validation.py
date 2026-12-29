"""Tests for input validation, normalisation and network-target safety."""
from __future__ import annotations

import pytest

from ghosttrace import validation
from ghosttrace.validation import (
    ResolutionError,
    ValidationError,
    ensure_public_host,
    public_ip_check,
    root_domain,
    split_email,
    validate_domain,
    validate_email,
    validate_target,
    validate_username,
)


# --------------------------------------------------------------------------- username
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Torvalds", "torvalds"),
        ("  @SimonW  ", "simonw"),
        ("user_name-1.2", "user_name-1.2"),
        ("a", "a"),
        ("A" * 39, "a" * 39),
    ],
)
def test_validate_username_accepts_and_normalises(raw, expected):
    assert validate_username(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "bad name",
        "-leading",
        "trailing-",
        ".dotstart",
        "two..dots",
        "has/slash",
        "has@at",
        "emoji😀",
        "A" * 40,
        "x" * 39 + ".",
        "<script>alert(1)</script>",
        "semi;colon",
        123,
        None,
    ],
)
def test_validate_username_rejects_invalid(raw):
    with pytest.raises(ValidationError):
        validate_username(raw)


# --------------------------------------------------------------------------- email
def test_validate_email_normalises():
    assert validate_email("  Researcher@Example.COM ") == "researcher@example.com"
    assert split_email("researcher@example.com") == ("researcher", "example.com")


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "not-an-email",
        "a@b",
        "Name <name@example.com>",
        "name@example.com\nBcc: evil@example.com",
        "two@@example.com",
        "name@-example.com",
        "name@example..com",
        "a" * 250 + "@example.com",
        "user@localhost",
        "name@example.com\nBcc: evil@example.com",
        None,
        42,
    ],
)
def test_validate_email_rejects_invalid(raw):
    with pytest.raises(ValidationError):
        validate_email(raw)


# --------------------------------------------------------------------------- domain
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Example.COM", "example.com"),
        ("  example.com.  ", "example.com"),
        ("https://www.example.com/path?q=1#frag", "www.example.com"),
        ("http://example.com:80/", "example.com"),
        ("example.com/path", "example.com"),
        ("sub.domain.co.uk", "sub.domain.co.uk"),
        ("bücher.de", "xn--bcher-kva.de"),
    ],
)
def test_validate_domain_accepts_and_normalises(raw, expected):
    assert validate_domain(raw) == expected


def test_validate_domain_accepts_unicode_idn():
    # IDN with a real TLD, converted to punycode.
    assert validate_domain("münchen.de") == "xn--mnchen-3ya.de"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "localhost",
        "localhost.localdomain",
        "foo.localhost",
        "127.0.0.1",
        "http://127.0.0.1/",
        "http://[::1]/",
        "10.0.0.1",
        "169.254.169.254",
        "[::1]",
        "example",
        "example..com",
        "-bad.example.com",
        "bad-.example.com",
        "exa mple.com",
        "http://user:pass@example.com/",
        "ftp://example.com/",
        "javascript:alert(1)",
        "user@example.com",
        "http://example.com:99999/",
        "example.invalidtldxyz",
        "a" * 64 + ".com",
        "a." * 130 + "com",
        None,
        ["example.com"],
    ],
)
def test_validate_domain_rejects_invalid(raw):
    with pytest.raises(ValidationError):
        validate_domain(raw)


def test_validate_target_dispatch():
    assert validate_target("username", "Alice") == "alice"
    assert validate_target("email", "A@Example.com") == "a@example.com"
    assert validate_target("domain", "Example.org") == "example.org"
    with pytest.raises(ValidationError) as excinfo:
        validate_target("phone", "123")
    assert excinfo.value.field == "type"


def test_root_domain():
    assert root_domain("www.bbc.co.uk") == "bbc.co.uk"
    assert root_domain("a.b.example.com") == "example.com"
    assert root_domain("sub.example.org") == "example.org"


# --------------------------------------------------------------------------- IP safety
@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0", "100.64.0.1",
        "224.0.0.1", "255.255.255.255", "192.0.2.1", "198.51.100.7", "203.0.113.9", "198.18.0.1",
        "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "2001:db8::1", "ff02::1",
        "::ffff:127.0.0.1", "not-an-ip", "",
    ],
)
def test_public_ip_check_blocks_non_public(ip):
    ok, reason = public_ip_check(ip)
    assert ok is False
    assert reason


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "2606:2800:220:1:248:1893:25c8:1946"])
def test_public_ip_check_allows_public(ip):
    ok, _ = public_ip_check(ip)
    assert ok is True


def test_ensure_public_host_blocks_private_literal():
    with pytest.raises(ValidationError) as excinfo:
        ensure_public_host("127.0.0.1")
    assert "non-public" in excinfo.value.message


def test_ensure_public_host_blocks_hostname_resolving_to_private(monkeypatch):
    monkeypatch.setattr(validation, "resolve_host_ips", lambda host, port=None: ["10.0.0.5", "93.184.216.34"])
    with pytest.raises(ValidationError) as excinfo:
        ensure_public_host("rebind.example.com")
    assert "disallowed address" in excinfo.value.message


def test_ensure_public_host_allows_public(monkeypatch):
    monkeypatch.setattr(validation, "resolve_host_ips", lambda host, port=None: ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"])
    assert ensure_public_host("example.com") == ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]


def test_ensure_public_host_resolution_failure(monkeypatch):
    def fail(host, port=None):
        raise ResolutionError("Could not resolve host 'nope.invalid'")

    monkeypatch.setattr(validation, "resolve_host_ips", fail)
    with pytest.raises(ResolutionError):
        ensure_public_host("nope.invalid")


def test_validation_error_is_value_error_with_field():
    err = ValidationError("bad", field="value")
    assert isinstance(err, ValueError)
    assert err.message == "bad" and err.field == "value"
