"""SSRF-aware HTTP client used for every outbound web request.

Guarantees provided:
  * only ``http`` / ``https`` URLs, default ports only, no embedded credentials;
  * every hostname (including each redirect hop) must resolve exclusively to
    public, globally routable IP addresses;
  * redirects are followed manually so each hop is re-validated;
  * ``Authorization`` / ``Cookie`` headers are dropped when a redirect crosses
    to a different host;
  * strict connect/read timeouts and a response-size cap;
  * network failures are returned as structured results, never raised raw.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

import requests

from . import __version__
from .validation import ResolutionError, ValidationError, ensure_public_host, public_ip_check

DEFAULT_UA = f"GhostTrace/{__version__} (public OSINT research tool)"
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_SENSITIVE_HEADERS = {"authorization", "cookie", "proxy-authorization"}

_thread_local = threading.local()


class SafeRequestError(Exception):
    """Base class for outbound request policy failures."""


class BlockedTargetError(SafeRequestError):
    """The URL or one of its redirects points at a disallowed destination."""


@dataclass
class HttpResult:
    status_code: int | None
    url: str
    text: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    elapsed_ms: int = 0
    error: str | None = None
    error_kind: str | None = None  # timeout | connection | ssl | blocked | redirect | request
    redirect_chain: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.error is None and self.status_code is not None

    def header(self, name: str, default: str = "") -> str:
        lowered = {k.lower(): v for k, v in self.headers.items()}
        return lowered.get(name.lower(), default)


def _get_session() -> requests.Session:
    session = getattr(_thread_local, "session", None)
    if session is None:
        session = requests.Session()
        session.trust_env = False  # ignore ambient proxy/user-netrc configuration
        _thread_local.session = session
    return session


def _validate_outbound_url(url: str) -> tuple[str, str, int]:
    """Validate an outbound URL. Returns ``(scheme, host, port)`` or raises."""
    if not isinstance(url, str) or not url or len(url) > 2048:
        raise BlockedTargetError("URL is empty or too long.")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise BlockedTargetError("URL could not be parsed.") from exc
    scheme = (parts.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise BlockedTargetError(f"Scheme '{scheme or 'none'}' is not allowed.")
    if parts.username is not None or parts.password is not None:
        raise BlockedTargetError("URLs containing credentials are not allowed.")
    host = (parts.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise BlockedTargetError("URL has no hostname.")
    if " " in host or "%" in host:
        raise BlockedTargetError("URL hostname is malformed.")
    try:
        port = parts.port
    except ValueError as exc:
        raise BlockedTargetError("URL port is invalid.") from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    if port not in {80, 443}:
        raise BlockedTargetError(f"Port {port} is not allowed for outbound web requests.")

    # Literal IP addresses are checked directly; hostnames must resolve only to
    # public addresses.
    try:
        ok, reason = public_ip_check(host)
    except Exception:  # pragma: no cover - defensive
        ok, reason = False, "invalid address"
    if ok:
        return scheme, host, port

    if host in {"localhost", "localhost.localdomain"} or host.endswith((".local", ".localhost", ".internal", ".localdomain", ".home.arpa")):
        raise BlockedTargetError(f"Host '{host}' is a local/private name and is not allowed.")
    try:
        ensure_public_host(host, port)
    except ValidationError as exc:
        raise BlockedTargetError(exc.message) from exc
    except ResolutionError as exc:
        raise BlockedTargetError(f"Host '{host}' could not be resolved to a public address.") from exc
    return scheme, host, port


def _decode(raw: bytes, encoding: str | None) -> str:
    for candidate in (encoding, "utf-8"):
        if candidate:
            try:
                return raw.decode(candidate, errors="replace")
            except (LookupError, UnicodeError):
                continue
    return raw.decode("utf-8", errors="replace")


def prepare_headers(headers: dict[str, str] | None, user_agent: str = DEFAULT_UA) -> dict[str, str]:
    merged = {"User-Agent": user_agent, "Accept": "*/*", "Accept-Language": "en-US,en;q=0.8"}
    if headers:
        merged.update({str(k): str(v) for k, v in headers.items()})
    return merged


def safe_get(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 8.0,
    connect_timeout: float = 4.0,
    allow_redirects: bool = True,
    max_redirects: int = 4,
    max_bytes: int = 1_500_000,
    session: Any = None,
    user_agent: str = DEFAULT_UA,
) -> HttpResult:
    """Perform a guarded GET request and return an :class:`HttpResult`.

    This function never raises for network or policy failures; inspect
    ``result.error_kind`` and ``result.error`` instead.
    """
    started = time.monotonic()

    def elapsed() -> int:
        return int((time.monotonic() - started) * 1000)

    request_headers = prepare_headers(headers, user_agent=user_agent)
    current_url = url
    chain: list[str] = []
    sess = session or _get_session()

    for hop in range(max_redirects + 1):
        try:
            _validate_outbound_url(current_url)
        except BlockedTargetError as exc:
            return HttpResult(
                status_code=None,
                url=current_url,
                error=f"Blocked by outbound request policy: {exc}",
                error_kind="blocked",
                redirect_chain=chain,
                elapsed_ms=elapsed(),
            )

        try:
            response = sess.get(
                current_url,
                headers=request_headers,
                timeout=(connect_timeout, timeout),
                allow_redirects=False,
                stream=True,
            )
        except requests.exceptions.Timeout:
            return HttpResult(None, current_url, error=f"Request timed out after {timeout:g}s.", error_kind="timeout", redirect_chain=chain, elapsed_ms=elapsed())
        except requests.exceptions.SSLError:
            return HttpResult(None, current_url, error="TLS/SSL handshake failed.", error_kind="ssl", redirect_chain=chain, elapsed_ms=elapsed())
        except requests.exceptions.ConnectionError:
            return HttpResult(None, current_url, error="Connection failed (unreachable or reset).", error_kind="connection", redirect_chain=chain, elapsed_ms=elapsed())
        except requests.exceptions.RequestException:
            return HttpResult(None, current_url, error="Request could not be completed.", error_kind="request", redirect_chain=chain, elapsed_ms=elapsed())

        try:
            status = int(response.status_code)
            location = response.headers.get("Location") or response.headers.get("location")
            resp_headers = {k: v for k, v in response.headers.items()}

            if allow_redirects and status in REDIRECT_STATUSES and location and hop < max_redirects:
                next_url = urljoin(current_url, location.strip())
                chain.append(current_url)
                old_host = (urlsplit(current_url).hostname or "").lower()
                new_host = (urlsplit(next_url).hostname or "").lower()
                if new_host and new_host != old_host:
                    request_headers = {k: v for k, v in request_headers.items() if k.lower() not in _SENSITIVE_HEADERS}
                current_url = next_url
                continue

            if allow_redirects and status in REDIRECT_STATUSES and location and hop >= max_redirects:
                return HttpResult(status, current_url, error="Too many redirects.", error_kind="redirect", redirect_chain=chain + [current_url], elapsed_ms=elapsed())

            chunks: list[bytes] = []
            total = 0
            for chunk in response.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                chunks.append(chunk)
                total += len(chunk)
                if total >= max_bytes:
                    break
            raw = b"".join(chunks)[:max_bytes]
            text = _decode(raw, response.encoding)
            return HttpResult(
                status_code=status,
                url=current_url,
                text=text,
                headers=resp_headers,
                elapsed_ms=elapsed(),
                redirect_chain=chain,
            )
        except requests.exceptions.Timeout:
            return HttpResult(None, current_url, error=f"Response timed out after {timeout:g}s.", error_kind="timeout", redirect_chain=chain, elapsed_ms=elapsed())
        except requests.exceptions.RequestException:
            return HttpResult(None, current_url, error="Response could not be read.", error_kind="request", redirect_chain=chain, elapsed_ms=elapsed())
        finally:
            try:
                response.close()
            except Exception:
                pass

    return HttpResult(None, current_url, error="Too many redirects.", error_kind="redirect", redirect_chain=chain, elapsed_ms=elapsed())
