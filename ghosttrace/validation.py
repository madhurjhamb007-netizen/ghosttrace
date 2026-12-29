"""Input validation, normalisation and network-target safety helpers.

Everything that accepts user input or resolves a network target passes through
this module. Validation errors carry a human-readable message that is safe to
show in the UI/API.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlsplit

import tldextract
from email_validator import EmailNotValidError, validate_email as _ev_validate_email

from .models import TargetType

# Offline extractor: uses the bundled Public Suffix List snapshot and never makes
# network requests.
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)

USERNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,37}[A-Za-z0-9])?$")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Explicit non-public networks (defence in depth on top of ``ipaddress.is_global``).
_BLOCKED_V4 = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
]
_BLOCKED_V6 = [
    ipaddress.ip_network(n)
    for n in (
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "100::/64",
        "2001:db8::/32",
        "2001:10::/28",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
]


class ValidationError(ValueError):
    """Raised when user-supplied input is not acceptable."""

    def __init__(self, message: str, field: str = "value") -> None:
        super().__init__(message)
        self.message = message
        self.field = field


class ResolutionError(RuntimeError):
    """Raised when a hostname cannot be resolved."""


# --------------------------------------------------------------------- targets
def validate_username(value: object) -> str:
    """Validate and normalise a username. Returns the canonical lowercase form."""
    if not isinstance(value, str):
        raise ValidationError("Username must be text.")
    raw = value.strip()
    if raw.startswith("@"):
        raw = raw[1:]
    if not raw:
        raise ValidationError("Username is required.")
    if len(raw) > 39:
        raise ValidationError("Username must be at most 39 characters long.")
    if ".." in raw:
        raise ValidationError("Username cannot contain consecutive dots.")
    if not USERNAME_RE.match(raw):
        raise ValidationError(
            "Username may contain letters, digits, dots, underscores and hyphens, "
            "and must start and end with a letter or digit."
        )
    return raw.lower()


def validate_email(value: object) -> str:
    """Validate an email address and return its normalised lowercase form."""
    if not isinstance(value, str):
        raise ValidationError("Email address must be text.")
    raw = value.strip()
    if not raw:
        raise ValidationError("Email address is required.")
    if len(raw) > 254:
        raise ValidationError("Email address is too long.")
    if "<" in raw or ">" in raw or " " in raw:
        raise ValidationError("Enter a bare email address, for example name@example.com.")
    try:
        result = _ev_validate_email(raw, check_deliverability=False, allow_smtputf8=False)
    except EmailNotValidError as exc:  # message from the library is user-friendly
        raise ValidationError(str(exc)) from exc
    normalized = result.normalized.lower()
    local, _, domain = normalized.rpartition("@")
    if not local or not domain or "." not in domain:
        raise ValidationError("Email address must include a valid domain (e.g., name@example.com).")
    return normalized


def split_email(email: str) -> tuple[str, str]:
    """Split a normalised email into (local_part, domain)."""
    local, _, domain = email.rpartition("@")
    return local, domain


def validate_domain(value: object) -> str:
    """Validate a domain or URL and return the canonical ASCII (punycode) domain."""
    if not isinstance(value, str):
        raise ValidationError("Domain must be text.")
    raw = value.strip()
    if not raw:
        raise ValidationError("Domain is required.")
    if len(raw) > 512:
        raise ValidationError("Domain is too long.")
    if any(ch.isspace() for ch in raw):
        raise ValidationError("Domain cannot contain spaces.")

    candidate = raw
    if "://" in candidate:
        parsed = urlsplit(candidate)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValidationError("Only domains or http(s):// URLs are accepted.")
        if parsed.username or parsed.password:
            raise ValidationError("URLs containing credentials are not accepted.")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValidationError("URL contains an invalid port.") from exc
        if port is not None and not (1 <= port <= 65535):
            raise ValidationError("URL contains an invalid port.")
        candidate = parsed.hostname or ""
    else:
        if "@" in candidate:
            raise ValidationError("Enter a domain name, not an email address.")
        candidate = candidate.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if ":" in candidate:
            host, _, port = candidate.partition(":")
            if not port.isdigit() or not (1 <= int(port) <= 65535):
                raise ValidationError("Domain contains an invalid port.")
            candidate = host

    candidate = candidate.strip().rstrip(".").lower()
    if not candidate:
        raise ValidationError("Domain is required.")

    # Reject IP literals and bracketed IPv6 addresses.
    literal = candidate.strip("[]")
    try:
        ipaddress.ip_address(literal)
    except ValueError:
        pass
    else:
        raise ValidationError("IP addresses are not accepted; enter a domain name such as example.com.")

    try:
        ascii_domain = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValidationError("Domain contains invalid international characters.") from exc

    if len(ascii_domain) > 253:
        raise ValidationError("Domain must be at most 253 characters long.")
    labels = ascii_domain.split(".")
    if len(labels) < 2:
        raise ValidationError("Enter a full domain name including its TLD (e.g., example.com).")
    for label in labels:
        if not label or len(label) > 63:
            raise ValidationError("Each part of the domain must be 1–63 characters long.")
        if not _LABEL_RE.match(label):
            raise ValidationError("Domain contains an invalid label (letters, digits and hyphens only).")
    if ascii_domain in {"localhost.localdomain"} or ascii_domain.endswith(".localhost"):
        raise ValidationError("Local hostnames are not valid investigation targets.")

    ext = _extract(ascii_domain)
    if not ext.suffix or not ext.domain:
        raise ValidationError("Domain must use a valid public suffix (e.g., .com, .org, .co.uk).")
    return ascii_domain


def validate_target(target_type: str, value: object) -> str:
    """Dispatch validation according to the investigation type."""
    if target_type == TargetType.USERNAME:
        return validate_username(value)
    if target_type == TargetType.EMAIL:
        return validate_email(value)
    if target_type == TargetType.DOMAIN:
        return validate_domain(value)
    raise ValidationError("Investigation type must be one of: username, email, domain.", field="type")


def root_domain(domain: str) -> str:
    """Return the registrable domain (eTLD+1) for a domain."""
    ext = _extract(domain)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return domain


def domain_suffix_matches(host: str, suffix: str) -> bool:
    """True if ``host`` equals ``suffix`` or is a subdomain of it."""
    host = host.rstrip(".").lower()
    suffix = suffix.rstrip(".").lower()
    return host == suffix or host.endswith("." + suffix)


# ------------------------------------------------------------------- IP safety
def public_ip_check(ip_text: str) -> tuple[bool, str]:
    """Return ``(is_public, reason)`` for an IP address string."""
    try:
        addr = ipaddress.ip_address(ip_text.strip("[]").split("%", 1)[0])
    except ValueError:
        return False, "not a valid IP address"
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if isinstance(addr, ipaddress.IPv4Address):
        for net in _BLOCKED_V4:
            if addr in net:
                return False, f"address is in non-public range {net}"
    else:
        for net in _BLOCKED_V6:
            if addr in net:
                return False, f"address is in non-public range {net}"
    if (not addr.is_global) or addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return False, "address is not globally routable"
    return True, ""


def is_public_ip(ip_text: str) -> bool:
    return public_ip_check(ip_text)[0]


def resolve_host_ips(host: str, port: int | None = None) -> list[str]:
    """Resolve a host to its IP addresses using the OS stub resolver."""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return [host.strip("[]")]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError) as exc:
        raise ResolutionError(f"Could not resolve host {host!r}") from exc
    seen: list[str] = []
    for info in infos:
        addr = info[4][0]
        if "%" in addr:
            addr = addr.split("%", 1)[0]
        if addr not in seen:
            seen.append(addr)
    if not seen:
        raise ResolutionError(f"Host {host!r} did not resolve to any address")
    return seen


def ensure_public_host(host: str, port: int | None = None) -> list[str]:
    """Resolve ``host`` and ensure every returned address is public.

    Raises :class:`ResolutionError` on failure and :class:`ValidationError` if
    any resolved address is non-public (SSRF protection).
    """
    if not host:
        raise ValidationError("Host is required.")
    host = host.strip().rstrip(".").lower()
    literal = host.strip("[]")
    try:
        ipaddress.ip_address(literal)
    except ValueError:
        pass
    else:
        ok, reason = public_ip_check(literal)
        if not ok:
            raise ValidationError(f"Blocked non-public network target: {reason}.")
        return [literal]
    try:
        ips = resolve_host_ips(host, port)
    except ResolutionError as exc:
        raise ResolutionError(str(exc)) from exc
    for ip in ips:
        ok, reason = public_ip_check(ip)
        if not ok:
            raise ValidationError(f"Blocked non-public network target: {host} resolves to a disallowed address ({reason}).")
    return ips
