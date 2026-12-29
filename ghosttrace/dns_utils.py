"""Public DNS lookups with structured, non-raising results.

Uses dnspython against configurable public resolvers (default: Cloudflare,
Google and Quad9) so that DNSSEC-validating resolvers can report the
Authenticated Data (AD) flag. No zone-transfer or intrusive queries are made.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rdatatype
import dns.resolver

from .config import Settings

SUPPORTED_TYPES = ("A", "AAAA", "NS", "MX", "TXT", "SOA", "CAA", "DS")


@dataclass
class DnsLookup:
    domain: str
    rdtype: str
    status: str  # ok | empty | nxdomain | timeout | error
    records: list[str] = field(default_factory=list)
    error: str | None = None

    @property
    def found(self) -> bool:
        return self.status == "ok" and bool(self.records)

    @property
    def absent(self) -> bool:
        """True when the name was answered authoritatively with no such record."""
        return self.status in {"empty", "nxdomain"}


@dataclass
class DnssecResult:
    state: str  # signed_validated | signed_unvalidated | unsigned | unknown
    resolver: str | None = None
    detail: str = ""


class DnsClient:
    """Thin wrapper around dnspython with predictable status codes."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.resolver = self._build_resolver(settings.dns_resolvers)

    @staticmethod
    def _build_resolver(nameservers: tuple[str, ...]) -> dns.resolver.Resolver:
        if nameservers:
            resolver = dns.resolver.Resolver(configure=False)
            resolver.nameservers = list(nameservers)
        else:
            resolver = dns.resolver.Resolver(configure=True)
        resolver.timeout = 4.0
        resolver.lifetime = 8.0
        return resolver

    def query(self, domain: str, rdtype: str) -> DnsLookup:
        rdtype = rdtype.upper()
        domain = domain.rstrip(".").lower()
        self.resolver.timeout = self.settings.dns_timeout
        self.resolver.lifetime = self.settings.dns_lifetime
        try:
            answer = self.resolver.resolve(domain, rdtype, search=False)
            records: list[str] = []
            for rdata in answer:
                if rdtype == "TXT":
                    try:
                        records.append(b"".join(rdata.strings).decode("utf-8", errors="replace"))
                    except Exception:
                        records.append(rdata.to_text())
                else:
                    records.append(rdata.to_text())
            if not records:
                return DnsLookup(domain, rdtype, "empty")
            return DnsLookup(domain, rdtype, "ok", records=records)
        except dns.resolver.NXDOMAIN:
            return DnsLookup(domain, rdtype, "nxdomain", error="NXDOMAIN")
        except dns.resolver.NoAnswer:
            return DnsLookup(domain, rdtype, "empty")
        except (dns.resolver.LifetimeTimeout, dns.exception.Timeout):
            return DnsLookup(domain, rdtype, "timeout", error="DNS lookup timed out")
        except dns.resolver.NoNameservers:
            return DnsLookup(domain, rdtype, "error", error="No nameserver answered the query")
        except dns.exception.DNSException as exc:
            return DnsLookup(domain, rdtype, "error", error=f"DNS query failed ({type(exc).__name__})")

    def dnssec(self, domain: str) -> DnssecResult:
        """Check whether the zone is DNSSEC signed using the resolver's AD flag."""
        domain = domain.rstrip(".").lower()
        nameservers = list(self.resolver.nameservers)
        last_error = ""
        for server in nameservers[:4]:
            try:
                query = dns.message.make_query(domain, "SOA", want_dnssec=True)
                response = dns.query.udp(query, server, timeout=min(self.settings.dns_timeout, 4.0))
                rcode = response.rcode()
                if rcode not in (0, 3):  # NOERROR / NXDOMAIN
                    last_error = f"resolver {server} returned RCODE {rcode}"
                    continue
                if response.flags & dns.flags.AD:
                    return DnssecResult("signed_validated", server, "Resolver set the Authenticated Data (AD) flag for the zone's SOA record.")
                has_rrsig = False
                for rrset in response.answer:
                    if any(rr.rdtype == dns.rdatatype.RRSIG for rr in rrset):
                        has_rrsig = True
                if has_rrsig:
                    return DnssecResult("signed_unvalidated", server, "RRSIG present in the answer but the resolver did not assert validation (AD flag unset).")
                return DnssecResult("unsigned", server, "The validating resolver did not set the AD flag and no RRSIG was returned, so no DNSSEC signature was detected.")
            except (dns.exception.Timeout, dns.query.UnexpectedSource, OSError) as exc:
                last_error = f"{type(exc).__name__} from resolver {server}"
                continue
            except dns.exception.DNSException as exc:
                last_error = f"{type(exc).__name__} from resolver {server}"
                continue
        return DnssecResult("unknown", None, f"DNSSEC status could not be determined ({last_error or 'no validating resolver reachable'}).")


def strip_trailing_dot(value: str) -> str:
    return value.rstrip(".")


def parse_mx(record: str) -> tuple[int, str]:
    """Parse a dnspython MX record text into ``(preference, host)``."""
    parts = record.strip().split(None, 1)
    if len(parts) == 2 and parts[0].isdigit():
        return int(parts[0]), strip_trailing_dot(parts[1]).lower()
    return 0, strip_trailing_dot(record).lower()


def parse_soa(record: str) -> dict:
    """Parse SOA record text into named fields (best effort)."""
    parts = record.split()
    result = {"raw": record}
    if len(parts) >= 7:
        result.update(
            {
                "mname": strip_trailing_dot(parts[0]).lower(),
                "rname": parts[1],
                "serial": parts[2],
                "refresh": parts[3],
                "retry": parts[4],
                "expire": parts[5],
                "minimum": parts[6],
            }
        )
    return result


def parse_caa(record: str) -> dict:
    """Parse CAA record text like ``0 issue "letsencrypt.org"``."""
    parts = record.strip().split(None, 2)
    if len(parts) < 3:
        return {"raw": record, "flags": None, "tag": None, "value": None}
    return {
        "raw": record,
        "flags": int(parts[0]) if parts[0].isdigit() else None,
        "tag": parts[1],
        "value": parts[2].strip().strip('"'),
    }
