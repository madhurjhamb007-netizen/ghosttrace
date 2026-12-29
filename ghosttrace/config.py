"""Environment-driven configuration for GhostTrace.

Secrets are read from environment variables (optionally populated from a local
``.env`` file) and are never serialised to templates, API responses or logs.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

VERSION = "1.0.0"
APP_NAME = "GhostTrace"

PACKAGE_DIR = Path(__file__).resolve().parent


def _as_bool(value: str | None, default: bool) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _as_int(value: str | None, default: int, minimum: int = 0, maximum: int | None = None) -> int:
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    parsed = max(minimum, parsed)
    if maximum is not None:
        parsed = min(parsed, maximum)
    return parsed


def _as_float(value: str | None, default: float, minimum: float = 0.1, maximum: float = 120.0) -> float:
    try:
        parsed = float(str(value).strip())
    except (TypeError, ValueError):
        return default
    return min(max(parsed, minimum), maximum)


def _clean_secret(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    if not value or value.lower() in {
        "changeme",
        "change-me",
        "change-me-to-a-long-random-string",
        "none",
        "null",
    }:
        return None
    return value


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings. Create via :meth:`from_env`."""

    base_dir: Path = field(default_factory=lambda: Path.cwd())
    data_dir: Path = field(default_factory=lambda: Path.cwd() / "data")
    db_path: Path = field(default_factory=lambda: Path.cwd() / "data" / "ghosttrace.db")
    graph_dir: Path = field(default_factory=lambda: Path.cwd() / "data" / "graphs")

    secret_key: str = "ghosttrace-local-development-key"
    host: str = "127.0.0.1"
    port: int = 5000
    debug: bool = False

    hibp_api_key: str | None = None
    leakcheck_api_key: str | None = None
    breach_provider: str = "auto"  # auto | hibp | leakcheck | none
    github_token: str | None = None

    dns_resolvers: tuple[str, ...] = ("1.1.1.1", "8.8.8.8", "9.9.9.9")
    http_timeout: float = 8.0
    connect_timeout: float = 4.0
    max_workers: int = 6
    web_probe_enabled: bool = True
    rdap_base: str = "https://rdap.org"
    user_agent: str = "GhostTrace/1.0 (public OSINT research tool)"
    dns_timeout: float = 4.0
    dns_lifetime: float = 7.0
    tls_timeout: float = 6.0

    # Test / development switches
    testing: bool = False

    # ------------------------------------------------------------------ paths
    @property
    def template_dir(self) -> Path:
        return PACKAGE_DIR / "templates"

    @property
    def static_dir(self) -> Path:
        return PACKAGE_DIR / "static"

    # ----------------------------------------------------- derived configuration
    @property
    def resolved_breach_provider(self) -> str:
        """Which breach provider will actually be used (``none`` if no key)."""
        choice = (self.breach_provider or "auto").strip().lower()
        if choice == "hibp":
            return "hibp" if self.hibp_api_key else "none"
        if choice == "leakcheck":
            return "leakcheck" if self.leakcheck_api_key else "none"
        if choice == "auto":
            if self.hibp_api_key:
                return "hibp"
            if self.leakcheck_api_key:
                return "leakcheck"
            return "none"
        return "none"

    def integration_status(self) -> dict:
        """Safe-to-display integration status. Booleans/flags only, never keys."""
        resolved = self.resolved_breach_provider
        return {
            "breach_api": {
                "configured": resolved != "none",
                "provider": resolved,
                "label": {"hibp": "HIBP", "leakcheck": "LeakCheck", "none": "Not configured"}[resolved],
                "detail": (
                    "Authorized breach intelligence API key detected."
                    if resolved != "none"
                    else "Set HIBP_API_KEY or LEAKCHECK_API_KEY to enable breach exposure checks."
                ),
            },
            "github_token": {
                "configured": bool(self.github_token),
                "label": "Configured" if self.github_token else "Not configured",
                "detail": (
                    "Higher GitHub public API rate limit."
                    if self.github_token
                    else "Optional: public GitHub lookups work without a token at a lower rate limit."
                ),
            },
            "dns": {
                "configured": True,
                "label": "Public DNS",
                "detail": "Resolvers: " + (", ".join(self.dns_resolvers) if self.dns_resolvers else "system default"),
            },
            "rdap": {
                "configured": True,
                "label": "RDAP",
                "detail": f"Registration data via {self.rdap_base}",
            },
            "web_probe": {
                "configured": self.web_probe_enabled,
                "label": "Homepage probe" if self.web_probe_enabled else "Disabled",
                "detail": "Fetches public homepage metadata over HTTP(S)." if self.web_probe_enabled else "Homepage probe disabled by configuration.",
            },
        }

    # ---------------------------------------------------------------- factories
    @classmethod
    def from_env(cls, base_dir: str | Path | None = None, env_file: str | Path | None = None) -> "Settings":
        base = Path(base_dir).resolve() if base_dir else Path.cwd().resolve()
        load_dotenv(env_file or (base / ".env"), override=False)

        data_dir = Path(os.environ.get("GHOSTTRACE_DATA_DIR", str(base / "data"))).expanduser()
        if not data_dir.is_absolute():
            data_dir = (base / data_dir).resolve()
        db_path = Path(os.environ.get("GHOSTTRACE_DB_PATH", str(data_dir / "ghosttrace.db"))).expanduser()
        if not db_path.is_absolute():
            db_path = (base / db_path).resolve()
        graph_dir = data_dir / "graphs"

        raw_resolvers = os.environ.get("GHOSTTRACE_DNS_RESOLVERS", "1.1.1.1,8.8.8.8,9.9.9.9")
        resolvers = tuple(r.strip() for r in raw_resolvers.split(",") if r.strip())

        provider = os.environ.get("GHOSTTRACE_BREACH_PROVIDER", "auto").strip().lower() or "auto"
        if provider not in {"auto", "hibp", "leakcheck", "none"}:
            provider = "auto"

        return cls(
            base_dir=base,
            data_dir=data_dir,
            db_path=db_path,
            graph_dir=graph_dir,
            # Placeholder/empty secrets fall back to the local development default
            # rather than signing sessions with a publicly known sample value.
            secret_key=_clean_secret(os.environ.get("GHOSTTRACE_SECRET_KEY")) or "ghosttrace-local-development-key",
            host=os.environ.get("GHOSTTRACE_HOST", "127.0.0.1"),
            port=_as_int(os.environ.get("GHOSTTRACE_PORT"), 5000, 1, 65535),
            debug=_as_bool(os.environ.get("GHOSTTRACE_DEBUG"), False),
            hibp_api_key=_clean_secret(os.environ.get("HIBP_API_KEY")),
            leakcheck_api_key=_clean_secret(os.environ.get("LEAKCHECK_API_KEY")),
            breach_provider=provider,
            github_token=_clean_secret(os.environ.get("GITHUB_TOKEN")),
            dns_resolvers=resolvers,
            http_timeout=_as_float(os.environ.get("GHOSTTRACE_HTTP_TIMEOUT"), 8.0, 1.0, 60.0),
            connect_timeout=_as_float(os.environ.get("GHOSTTRACE_CONNECT_TIMEOUT"), 4.0, 0.5, 30.0),
            max_workers=_as_int(os.environ.get("GHOSTTRACE_MAX_WORKERS"), 6, 1, 16),
            web_probe_enabled=_as_bool(os.environ.get("GHOSTTRACE_WEB_PROBE"), True),
            rdap_base=(os.environ.get("GHOSTTRACE_RDAP_BASE", "https://rdap.org").strip().rstrip("/") or "https://rdap.org"),
            user_agent=os.environ.get("GHOSTTRACE_USER_AGENT", "GhostTrace/1.0 (public OSINT research tool)"),
        )
