"""Runtime configuration from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

DEFAULT_REDIRECT_URIS = (
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
)

# Google consent cookie ("reject all"), required for requests from EU IPs.
DEFAULT_CONSENT_COOKIE = "SOCS=CAESEwgDEgk0ODE3Nzk3MjQaAmVuIAEaBgiA_LyaBg"


def _bool(value: str | None, default: bool = False) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    return int(raw) if raw else default


def _list(raw: str | None, default: tuple[str, ...]) -> tuple[str, ...]:
    if not raw:
        return default
    return tuple(item.strip() for item in raw.split(",") if item.strip())


@dataclass(frozen=True)
class Settings:
    public_url: str
    auth_password_hash: str
    data_dir: Path = Path("/data")
    allowed_redirect_uris: tuple[str, ...] = DEFAULT_REDIRECT_URIS
    allow_localhost_redirects: bool = False
    access_token_ttl: int = 3600
    refresh_token_ttl: int = 90 * 24 * 3600
    default_currency: str = "EUR"
    default_language: str = "de"
    scrape_proxy: str | None = None
    consent_cookie: str = DEFAULT_CONSENT_COOKIE
    cache_ttl: int = 900
    max_concurrent_scrapes: int = 2
    host: str = "0.0.0.0"
    port: int = 8000
    forwarded_allow_ips: str = "*"
    log_level: str = "INFO"
    max_clients: int = 50
    extra_allowed_hosts: tuple[str, ...] = field(default_factory=tuple)

    @property
    def issuer_url(self) -> str:
        return self.public_url

    @property
    def resource_url(self) -> str:
        return f"{self.public_url}/mcp"

    @property
    def public_host(self) -> str:
        return urlparse(self.public_url).netloc

    @property
    def db_path(self) -> Path:
        return self.data_dir / "oauth.sqlite3"

    @classmethod
    def from_env(cls) -> Settings:
        public_url = os.environ.get("PUBLIC_URL", "").strip().rstrip("/")
        if not public_url:
            raise RuntimeError("PUBLIC_URL is required (e.g. https://flights.example.com)")
        parsed = urlparse(public_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.path not in {"", "/"}:
            raise RuntimeError("PUBLIC_URL must be an origin like https://flights.example.com (no path)")
        password_hash = os.environ.get("AUTH_PASSWORD_HASH", "").strip()
        if not password_hash:
            raise RuntimeError(
                "AUTH_PASSWORD_HASH is required; generate one with: python -m flights_mcp hash-password"
            )
        return cls(
            public_url=public_url,
            auth_password_hash=password_hash,
            data_dir=Path(os.environ.get("DATA_DIR", "/data")),
            allowed_redirect_uris=_list(os.environ.get("ALLOWED_REDIRECT_URIS"), DEFAULT_REDIRECT_URIS),
            allow_localhost_redirects=_bool(os.environ.get("ALLOW_LOCALHOST_REDIRECTS")),
            access_token_ttl=_int("ACCESS_TOKEN_TTL", 3600),
            refresh_token_ttl=_int("REFRESH_TOKEN_TTL", 90 * 24 * 3600),
            default_currency=os.environ.get("DEFAULT_CURRENCY", "EUR").strip().upper() or "EUR",
            default_language=os.environ.get("DEFAULT_LANGUAGE", "de").strip() or "de",
            scrape_proxy=os.environ.get("SCRAPE_PROXY", "").strip() or None,
            consent_cookie=os.environ.get("CONSENT_COOKIE", "").strip() or DEFAULT_CONSENT_COOKIE,
            cache_ttl=_int("CACHE_TTL", 900),
            max_concurrent_scrapes=max(1, _int("MAX_CONCURRENT_SCRAPES", 2)),
            host=os.environ.get("HOST", "0.0.0.0"),
            port=_int("PORT", 8000),
            forwarded_allow_ips=os.environ.get("FORWARDED_ALLOW_IPS", "*"),
            log_level=os.environ.get("LOG_LEVEL", "INFO").upper(),
            max_clients=_int("MAX_CLIENTS", 50),
            extra_allowed_hosts=_list(os.environ.get("EXTRA_ALLOWED_HOSTS"), ()),
        )
