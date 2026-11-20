"""Password login page that completes the OAuth authorization step."""

from __future__ import annotations

import html
import logging
import time
from collections import defaultdict, deque

import anyio
from mcp.server.mcpserver import MCPServer
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from ..config import Settings
from .passwords import verify_password
from .provider import OwnerOAuthProvider

log = logging.getLogger(__name__)

MAX_FAILURES = 5
WINDOW_SECONDS = 15 * 60

_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Flights MCP – sign in</title>
<style>
 body{{font-family:system-ui,sans-serif;background:#f4f4f5;margin:0;display:grid;place-items:center;min-height:100vh}}
 main{{background:#fff;padding:2rem;border-radius:12px;box-shadow:0 2px 12px #0001;width:min(360px,90vw)}}
 h1{{font-size:1.2rem;margin:0 0 .5rem}} p{{color:#555;font-size:.9rem}}
 input{{width:100%;box-sizing:border-box;padding:.7rem;font-size:1rem;margin:.5rem 0 1rem;border:1px solid #ccc;border-radius:8px}}
 button{{width:100%;padding:.7rem;font-size:1rem;border:0;border-radius:8px;background:#1a73e8;color:#fff}}
 .err{{color:#b00020}}
</style></head><body><main>
<h1>Flights MCP</h1>
<p><strong>{client}</strong> wants access to flight search.<br>You will be returned to <code>{host}</code>.</p>
{error}
<form method="post" action="/login">
<input type="hidden" name="req" value="{req}">
<label for="pw">Password</label>
<input id="pw" name="password" type="password" autocomplete="current-password" autofocus required>
<button type="submit">Allow access</button>
</form></main></body></html>"""

_EXPIRED = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Flights MCP</title></head>
<body style="font-family:system-ui,sans-serif;padding:2rem"><h1>Sign-in link expired</h1>
<p>Start the connection again from the Claude app.</p></body></html>"""


class LoginThrottle:
    """Per-IP failure counter (in memory)."""

    def __init__(self, max_failures: int = MAX_FAILURES, window: int = WINDOW_SECONDS) -> None:
        self.max_failures = max_failures
        self.window = window
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, ip: str, now: float) -> deque[float]:
        bucket = self._failures[ip]
        while bucket and bucket[0] < now - self.window:
            bucket.popleft()
        if not bucket:
            self._failures.pop(ip, None)
            return deque()
        return bucket

    def blocked(self, ip: str) -> bool:
        return len(self._prune(ip, time.monotonic())) >= self.max_failures

    def fail(self, ip: str) -> None:
        now = time.monotonic()
        self._prune(ip, now)
        self._failures[ip].append(now)

    def reset(self, ip: str) -> None:
        self._failures.pop(ip, None)


def _headers(redirect_origin: str | None = None) -> dict[str, str]:
    form_action = "'self'" + (f" {redirect_origin}" if redirect_origin else "")
    return {
        "Cache-Control": "no-store",
        "Pragma": "no-cache",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": (
            f"default-src 'none'; style-src 'unsafe-inline'; form-action {form_action}; frame-ancestors 'none'"
        ),
    }


def _render(req: str, info: dict[str, str], error: str | None = None, status: int = 200) -> HTMLResponse:
    body = _PAGE.format(
        client=html.escape(info["client_name"]),
        host=html.escape(info["redirect_host"]),
        req=html.escape(req, quote=True),
        error=f'<p class="err">{html.escape(error)}</p>' if error else "",
    )
    return HTMLResponse(body, status_code=status, headers=_headers(info["redirect_origin"]))


def register_login_routes(server: MCPServer, provider: OwnerOAuthProvider, settings: Settings) -> LoginThrottle:
    throttle = LoginThrottle()

    @server.custom_route("/login", methods=["GET"], include_in_schema=False)
    async def login_form(request: Request) -> Response:
        req = request.query_params.get("req", "")
        info = provider.pending_for_display(req) if req else None
        if not info:
            return HTMLResponse(_EXPIRED, status_code=400, headers=_headers())
        return _render(req, info)

    @server.custom_route("/login", methods=["POST"], include_in_schema=False)
    async def login_submit(request: Request) -> Response:
        ip = request.client.host if request.client else "unknown"
        form = await request.form()
        req = str(form.get("req", ""))
        password = str(form.get("password", ""))
        info = provider.pending_for_display(req) if req else None
        if not info:
            return HTMLResponse(_EXPIRED, status_code=400, headers=_headers())
        if throttle.blocked(ip):
            log.warning("Login throttled for %s", ip)
            return _render(req, info, "Too many failed attempts. Try again in 15 minutes.", status=429)
        ok = await anyio.to_thread.run_sync(verify_password, password, settings.auth_password_hash)
        if not ok:
            throttle.fail(ip)
            log.warning("Failed login from %s", ip)
            return _render(req, info, "Wrong password.", status=401)
        throttle.reset(ip)
        redirect = provider.complete_authorization(req)
        if not redirect:
            return HTMLResponse(_EXPIRED, status_code=400, headers=_headers())
        log.info("Login succeeded from %s for client %s", ip, info["client_name"])
        return RedirectResponse(redirect, status_code=302, headers={"Cache-Control": "no-store"})

    return throttle
