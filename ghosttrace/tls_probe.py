"""TLS certificate inspection for public hosts.

Connects to the first public IP address returned for the host (port 443 only),
retrieves the certificate presented during the TLS handshake and reports its
public metadata (issuer, subject, SANs, validity dates). If the certificate
fails standard validation, a second unverified handshake retrieves the same
public certificate so that expiry/validation problems can be documented.
"""
from __future__ import annotations

import os
import socket
import ssl
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .validation import ResolutionError, ValidationError, ensure_public_host


@dataclass
class TlsResult:
    host: str
    status: str  # ok | blocked | timeout | connection | error
    trusted: bool = False
    subject_cn: str | None = None
    issuer_cn: str | None = None
    issuer_org: str | None = None
    sans: list[str] = field(default_factory=list)
    not_before: str | None = None
    not_after: str | None = None
    days_remaining: int | None = None
    verification_error: str | None = None
    error: str | None = None


def _flatten_name(seq) -> dict:
    result: dict[str, str] = {}
    for rdn in seq or []:
        for pair in rdn:
            if len(pair) == 2:
                result[str(pair[0])] = str(pair[1])
    return result


def _parse_cert(cert: dict) -> dict:
    subject = _flatten_name(cert.get("subject"))
    issuer = _flatten_name(cert.get("issuer"))
    not_before = cert.get("notBefore")
    not_after = cert.get("notAfter")
    days_remaining = None
    nb_iso = na_iso = None
    try:
        if not_before:
            nb_iso = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_before), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if not_after:
            expires_at = ssl.cert_time_to_seconds(not_after)
            na_iso = datetime.fromtimestamp(expires_at, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            days_remaining = int((expires_at - time.time()) // 86400)
    except (ValueError, OverflowError):
        pass
    sans = [str(value) for kind, value in cert.get("subjectAltName", []) if kind == "DNS"]
    return {
        "subject_cn": subject.get("commonName") or subject.get("organizationName"),
        "issuer_cn": issuer.get("commonName") or issuer.get("organizationName"),
        "issuer_org": issuer.get("organizationName"),
        "sans": sans,
        "not_before": nb_iso,
        "not_after": na_iso,
        "days_remaining": days_remaining,
    }


def _decode_der(der: bytes) -> dict:
    """Decode a DER certificate using CPython's stdlib certificate decoder."""
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix=".pem", prefix="ghosttrace-cert-")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(pem)
        decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
        if decoder is None:  # pragma: no cover - depends on CPython internals
            return {}
        return decoder(path)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _handshake(ip: str, host: str, port: int, ctx: ssl.SSLContext, connect_timeout: float, read_timeout: float):
    sock = socket.create_connection((ip, port), timeout=connect_timeout)
    sock.settimeout(read_timeout)
    try:
        ss = ctx.wrap_socket(sock, server_hostname=host)
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise
    try:
        cert = ss.getpeercert()
        der = ss.getpeercert(binary_form=True)
    finally:
        try:
            ss.close()
        except OSError:
            pass
    return cert, der


def inspect_tls(host: str, *, port: int = 443, timeout: float = 6.0, connect_timeout: float = 4.0) -> TlsResult:
    host = host.rstrip(".").lower()
    if port != 443:
        return TlsResult(host=host, status="blocked", error="Only port 443 is allowed for TLS inspection.")
    try:
        ips = ensure_public_host(host, port)
    except ValidationError as exc:
        return TlsResult(host=host, status="blocked", error=exc.message)
    except ResolutionError as exc:
        return TlsResult(host=host, status="connection", error=str(exc))

    ip = ips[0]
    result = TlsResult(host=host, status="error")

    # --- verified handshake first -----------------------------------------
    try:
        ctx = ssl.create_default_context()
        cert, _der = _handshake(ip, host, port, ctx, connect_timeout, timeout)
        parsed = _parse_cert(cert or {})
        result.status = "ok"
        result.trusted = True
        for key, value in parsed.items():
            setattr(result, key, value)
        return result
    except ssl.SSLCertVerificationError as exc:
        result.trusted = False
        result.verification_error = getattr(exc, "verify_message", None) or "certificate verification failed"
    except (socket.timeout, TimeoutError):
        return TlsResult(host=host, status="timeout", error="TLS connection timed out.")
    except (ConnectionError, OSError):
        return TlsResult(host=host, status="connection", error="TLS connection could not be established.")
    except ssl.SSLError as exc:
        result.trusted = False
        result.verification_error = f"TLS handshake error: {getattr(exc, 'reason', None) or 'handshake failed'}"
    except Exception:  # pragma: no cover - defensive
        return TlsResult(host=host, status="error", error="TLS inspection failed.")

    # --- unverified retrieval of the presented certificate ----------------
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        cert, der = _handshake(ip, host, port, ctx, connect_timeout, timeout)
        if not cert and der:
            cert = _decode_der(der)
        parsed = _parse_cert(cert or {})
        result.status = "ok"
        for key, value in parsed.items():
            setattr(result, key, value)
        if not parsed:
            result.error = "Certificate was presented but could not be decoded."
        return result
    except (socket.timeout, TimeoutError):
        return TlsResult(host=host, status="timeout", error="TLS connection timed out.")
    except (ConnectionError, OSError):
        return TlsResult(host=host, status="connection", error="TLS connection could not be established.")
    except ssl.SSLError:
        return TlsResult(host=host, status="error", error=result.verification_error or "TLS handshake failed.")
    except Exception:  # pragma: no cover - defensive
        return TlsResult(host=host, status="error", error="TLS inspection failed.")
