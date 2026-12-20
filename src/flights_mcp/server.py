"""Application assembly: MCP server + OAuth + public pages, the admin console, and serving."""

from __future__ import annotations

import logging
import signal
from dataclasses import dataclass
from typing import Any

import anyio
from mcp.server.auth.handlers.revoke import RevocationHandler
from mcp.server.auth.middleware.client_auth import ClientAuthenticator
from mcp.server.auth.routes import REVOCATION_PATH, cors_middleware
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import RequestBodyLimitMiddleware, TransportSecuritySettings
from starlette.applications import Starlette
from starlette.datastructures import FormData
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from . import __version__
from .access import AccessControl
from .admin.app import build_admin_app
from .admin.store import AdminStore
from .auth.provider import SCOPE, UserOAuthProvider
from .auth.store import Store
from .config import Settings
from .db import Database
from .public.pages import register_public_pages
from .scraper import FlightScraper
from .throttle import SlidingWindow, network_of
from .tools import INSTRUCTIONS, register_tools
from .users import UserStore
from .web import MAX_BODY_BYTES, Renderer, static_mount

log = logging.getLogger(__name__)


@dataclass
class Components:
    settings: Settings
    db: Database
    store: Store
    users: UserStore
    admins: AdminStore
    provider: UserOAuthProvider
    access: AccessControl
    renderer: Renderer


def build_components(settings: Settings, db: Database | None = None) -> Components:
    db = db or Database(settings.db_path)
    store = Store(db)
    users = UserStore(db, timezone=settings.timezone, default_quota=settings.default_daily_quota)
    return Components(
        settings=settings,
        db=db,
        store=store,
        users=users,
        admins=AdminStore(db),
        provider=UserOAuthProvider(settings, store, users),
        access=AccessControl(users),
        renderer=Renderer(settings.timezone),
    )


def build_server(c: Components) -> MCPServer:
    s = c.settings
    server = MCPServer(
        name="google-flights",
        title="Google Flights",
        instructions=INSTRUCTIONS,
        version=__version__,
        auth_server_provider=c.provider,
        auth=AuthSettings(
            issuer_url=s.issuer_url,
            resource_server_url=s.resource_url,
            client_registration_options=ClientRegistrationOptions(enabled=True, valid_scopes=[SCOPE], default_scopes=[SCOPE]),
            revocation_options=RevocationOptions(enabled=True),
            required_scopes=[SCOPE],
            validate_token_resource=True,
        ),
        middleware=[c.access],
        log_level=s.log_level,  # type: ignore[arg-type]
    )
    scraper = FlightScraper(
        consent_cookie=s.consent_cookie,
        proxy=s.scrape_proxy,
        cache_ttl=s.cache_ttl,
        max_concurrent=s.max_concurrent_scrapes,
    )
    register_tools(server, scraper, s, c.access)
    register_public_pages(server, settings=s, provider=c.provider, store=c.store, users=c.users, renderer=c.renderer)

    @server.custom_route("/healthz", methods=["GET"], include_in_schema=False)
    async def healthz(_: Request) -> Response:
        return JSONResponse({"status": "ok", "version": __version__})

    return server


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


class RegisterRateLimit:
    """Per-IP limit on unauthenticated dynamic client registration."""

    def __init__(self, app: ASGIApp, limit: int = 20, window: int = 3600) -> None:
        self.app = app
        self.window = SlidingWindow(limit=limit, window=window)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["path"] == "/register" and scope["method"] == "POST":
            network = network_of((scope.get("client") or ("unknown", 0))[0])
            if not self.window.try_acquire(network):
                await PlainTextResponse("Too many registrations", status_code=429)(scope, receive, send)
                return
        await self.app(scope, receive, send)


class _RevocationRequest(Request):
    """Adds the empty client_secret that the SDK's form model demands even from public clients."""

    async def form(self, **kwargs: Any) -> FormData:  # type: ignore[override]
        form = await super().form(**kwargs)
        return form if "client_secret" in form else FormData([*form.multi_items(), ("client_secret", "")])


def revocation_route(provider: UserOAuthProvider) -> Route:
    handler = RevocationHandler(provider, ClientAuthenticator(provider))

    async def revoke(request: Request) -> Response:
        return await handler.handle(_RevocationRequest(request.scope, request.receive))

    methods = ["POST", "OPTIONS"]
    return Route(REVOCATION_PATH, endpoint=cors_middleware(revoke, methods), methods=methods)


def build_public_app(c: Components) -> ASGIApp:
    app: Starlette = build_server(c).streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        transport_security=transport_security(c.settings),
        host=c.settings.host,
    )
    app.router.routes.insert(0, revocation_route(c.provider))  # takes precedence over the SDK's own route
    app.router.routes.append(static_mount())
    app.add_middleware(RequestBodyLimitMiddleware, max_body_size=MAX_BODY_BYTES)
    return RegisterRateLimit(app)


def build_app(settings: Settings, db: Database | None = None) -> ASGIApp:
    """Public app only (used by tests and when ADMIN_URL is unset)."""
    return build_public_app(build_components(settings, db))


def build_apps(settings: Settings, db: Database | None = None) -> tuple[Components, ASGIApp, ASGIApp | None]:
    c = build_components(settings, db)
    public = build_public_app(c)
    admin = (
        build_admin_app(settings=settings, users=c.users, oauth_store=c.store, admins=c.admins, renderer=c.renderer)
        if settings.admin_url
        else None
    )
    return c, public, admin


def serve(settings: Settings) -> None:
    import uvicorn

    logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    for warning in settings.legacy_warnings():
        log.warning(warning)
    c, public, admin = build_apps(settings)

    class Server(uvicorn.Server):
        # Signals are handled once below for both servers.
        def install_signal_handlers(self) -> None:  # uvicorn < 0.29
            pass

        def capture_signals(self):  # uvicorn >= 0.29
            import contextlib

            return contextlib.nullcontext()

    def make(app: ASGIApp, port: int) -> Server:
        return Server(
            uvicorn.Config(
                app,
                host=settings.host,
                port=port,
                proxy_headers=True,
                forwarded_allow_ips=settings.forwarded_allow_ips,
                log_level=settings.log_level.lower(),
                server_header=False,
                lifespan="on",
            )
        )

    servers = [make(public, settings.port)]
    log.info("Public MCP endpoint on :%s → %s", settings.port, settings.resource_url)
    if admin is not None:
        servers.append(make(admin, settings.admin_port))
        log.info("Admin console on :%s → %s", settings.admin_port, settings.admin_url)
    else:
        log.info("Admin console disabled (set ADMIN_URL to enable)")

    async def housekeeping() -> None:
        while True:
            try:
                c.store.purge_expired()
                removed = c.users.prune_activity(settings.activity_retention_days)
                if removed:
                    log.info("Pruned %d old activity entries", removed)
            except Exception:
                log.exception("Housekeeping failed")
            await anyio.sleep(6 * 3600)

    def stop() -> None:
        for srv in servers:
            srv.should_exit = True

    async def watch(srv: Server) -> None:
        await srv.serve()
        if not all(other.should_exit for other in servers):
            log.error("A server stopped unexpectedly; shutting down the process")
            stop()

    async def main() -> None:
        async with anyio.create_task_group() as tg:

            async def signals() -> None:
                with anyio.open_signal_receiver(signal.SIGTERM, signal.SIGINT) as received:
                    async for _ in received:
                        log.info("Shutting down")
                        stop()
                        return

            async def run_servers() -> None:
                async with anyio.create_task_group() as inner:
                    for srv in servers:
                        inner.start_soon(watch, srv)
                tg.cancel_scope.cancel()  # all servers stopped: end housekeeping and signal tasks

            tg.start_soon(signals)
            tg.start_soon(housekeeping)
            tg.start_soon(run_servers)

    try:
        anyio.run(main)
    except KeyboardInterrupt:
        pass
