"""Application assembly: MCP server + OAuth + login + health check."""

from __future__ import annotations

import logging

from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from . import __version__
from .auth.login import register_login_routes
from .auth.passwords import validate_hash_format
from .auth.provider import SCOPE, OwnerOAuthProvider
from .auth.store import Store
from .config import Settings
from .scraper import FlightScraper
from .tools import INSTRUCTIONS, register_tools

log = logging.getLogger(__name__)


def build_server(settings: Settings, store: Store | None = None) -> tuple[MCPServer, OwnerOAuthProvider]:
    validate_hash_format(settings.auth_password_hash)
    store = store or Store(settings.db_path)
    provider = OwnerOAuthProvider(settings, store)
    server = MCPServer(
        name="google-flights",
        title="Google Flights",
        instructions=INSTRUCTIONS,
        version=__version__,
        auth_server_provider=provider,
        auth=AuthSettings(
            issuer_url=settings.issuer_url,
            resource_server_url=settings.resource_url,
            client_registration_options=ClientRegistrationOptions(
                enabled=True, valid_scopes=[SCOPE], default_scopes=[SCOPE]
            ),
            revocation_options=RevocationOptions(enabled=True),
            required_scopes=[SCOPE],
            validate_token_resource=True,
        ),
        log_level=settings.log_level,  # type: ignore[arg-type]
    )
    scraper = FlightScraper(
        consent_cookie=settings.consent_cookie,
        proxy=settings.scrape_proxy,
        cache_ttl=settings.cache_ttl,
        max_concurrent=settings.max_concurrent_scrapes,
    )
    register_tools(server, scraper, settings)
    register_login_routes(server, provider, settings)

    @server.custom_route("/healthz", methods=["GET"], include_in_schema=False)
    async def healthz(_: Request) -> Response:
        return JSONResponse({"status": "ok", "version": __version__})

    return server, provider


def transport_security(settings: Settings) -> TransportSecuritySettings:
    hosts = [settings.public_host, *settings.extra_allowed_hosts]
    origins = [settings.public_url, "https://claude.ai", "https://claude.com"]
    if settings.allow_localhost_redirects:
        hosts += ["localhost", "127.0.0.1", "localhost:*", "127.0.0.1:*"]
        origins += ["http://localhost:*", "http://127.0.0.1:*"]
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(dict.fromkeys(hosts)),
        allowed_origins=list(dict.fromkeys(origins)),
    )


def build_app(settings: Settings, store: Store | None = None) -> Starlette:
    server, _ = build_server(settings, store)
    return server.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        transport_security=transport_security(settings),
        host=settings.host,
    )


def serve(settings: Settings) -> None:
    import uvicorn

    logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    app = build_app(settings)
    log.info("Serving MCP on %s:%s (public %s)", settings.host, settings.port, settings.resource_url)
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        proxy_headers=True,
        forwarded_allow_ips=settings.forwarded_allow_ips,
        log_level=settings.log_level.lower(),
        server_header=False,
    )
