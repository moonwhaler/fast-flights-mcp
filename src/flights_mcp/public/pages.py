"""Public pages: OAuth sign-in (/login) and invite / password-reset links (/invite/<token>)."""

from __future__ import annotations

import logging

from mcp.server.mcpserver import MCPServer
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response

from ..auth.provider import UserOAuthProvider
from ..auth.store import Store
from ..config import Settings
from ..security.passwords import USER_MIN_LENGTH, hash_password_async, password_problems, verify_password_async
from ..throttle import LoginThrottle
from ..users import UserStore
from ..web import Renderer

log = logging.getLogger(__name__)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def register_public_pages(
    server: MCPServer,
    *,
    settings: Settings,
    provider: UserOAuthProvider,
    store: Store,
    users: UserStore,
    renderer: Renderer,
) -> None:
    throttle = LoginThrottle()
    hsts = settings.public_url.startswith("https://")

    def expired() -> Response:
        return renderer.render(
            "message.html",
            {
                "eyebrow": "Sign-in link expired",
                "title": "Start again from Claude",
                "text": "This sign-in page is only valid for 10 minutes. Go back to Claude and select Connect again.",
            },
            status=400,
            hsts=hsts,
        )

    def login_page(req: str, info: dict, *, username: str = "", error: str | None = None, status: int = 200) -> Response:
        return renderer.render(
            "public/login.html",
            {
                "req": req,
                "client_name": info["client_name"],
                "redirect_host": info["redirect_host"],
                "username": username,
                "error": error,
                "gate": settings.public_host,
            },
            status=status,
            # Browsers apply form-action to the redirect after submit, so the client's origin must be allowed.
            form_action=f"'self' {info['redirect_origin']}",
            hsts=hsts,
        )

    @server.custom_route("/login", methods=["GET"], include_in_schema=False)
    async def login_form(request: Request) -> Response:
        req = request.query_params.get("req", "")
        info = provider.pending_for_display(req) if req else None
        return login_page(req, info) if info else expired()

    @server.custom_route("/login", methods=["POST"], include_in_schema=False)
    async def login_submit(request: Request) -> Response:
        ip = client_ip(request)
        form = await request.form()
        req = str(form.get("req", ""))[:200]
        username = str(form.get("username", "")).strip().lower()[:64]
        password = str(form.get("password", ""))[:512]
        info = provider.pending_for_display(req) if req else None
        if not info:
            return expired()
        if not throttle.admit(ip):
            log.warning("Login throttled for %s", ip)
            return login_page(
                req, info, username=username, status=429,
                error="Too many failed attempts from your network. Wait 15 minutes and try again.",
            )

        user = users.by_username(username) if username else None
        ok = await verify_password_async(password, user.password_hash if user else None)
        if not ok or user is None:
            await throttle.failed(username)
            users.log(actor=username or "?", kind="login_fail", status="error", user=user, summary=info["client_name"], ip=ip)
            log.warning("Failed login for %r from %s", username, ip)
            return login_page(req, info, username=username, error="Wrong username or password.", status=401)

        throttle.succeeded(ip, username)
        if not user.can_sign_in():
            reason = "has expired" if user.is_expired() else "is disabled"
            users.log(actor=user.username, kind="login_fail", status="denied", user=user, summary=f"account {reason}", ip=ip)
            return login_page(
                req, info, username=username, status=403,
                error=f"Your access {reason}. Ask the person who runs this server.",
            )

        redirect = provider.complete_authorization(req, user)
        if not redirect:
            return expired()
        users.log(actor=user.username, kind="login_ok", status="ok", user=user, summary=info["client_name"], ip=ip)
        log.info("Login: %s via %s from %s", user.username, info["client_name"], ip)
        return RedirectResponse(redirect, status_code=302, headers={"Cache-Control": "no-store"})

    # -- invites / password reset ---------------------------------------------

    def invite_invalid() -> Response:
        return renderer.render(
            "message.html",
            {
                "eyebrow": "Link not valid",
                "title": "This link no longer works",
                "text": "Invite and reset links work once and expire after a few days. Ask the person who runs this server for a new one.",
            },
            status=404,
            hsts=hsts,
        )

    def invite_page(token: str, user, purpose: str, expires_at: int, errors: list[str] | None = None, status: int = 200) -> Response:
        return renderer.render(
            "public/invite.html",
            {
                "token": token,
                "user": user,
                "purpose": purpose,
                "expires_at": expires_at,
                "errors": errors or [],
                "min_length": USER_MIN_LENGTH,
            },
            status=status,
            hsts=hsts,
        )

    @server.custom_route("/invite/{token}", methods=["GET"], include_in_schema=False)
    async def invite_form(request: Request) -> Response:
        token = request.path_params["token"][:200]
        found = users.get_invite(token)
        if not found:
            return invite_invalid()
        user, purpose, expires_at = found
        return invite_page(token, user, purpose, expires_at)

    @server.custom_route("/invite/{token}", methods=["POST"], include_in_schema=False)
    async def invite_submit(request: Request) -> Response:
        token = request.path_params["token"][:200]
        found = users.get_invite(token)
        if not found:
            return invite_invalid()
        user, purpose, expires_at = found
        form = await request.form()
        password = str(form.get("password", ""))[:512]
        confirm = str(form.get("confirm", ""))[:512]
        problems = password_problems(password, username=user.username)
        if password != confirm:
            problems.append("The two passwords don't match.")
        if problems:
            return invite_page(token, user, purpose, expires_at, problems, status=400)
        password_hash = await hash_password_async(password)
        if not users.consume_invite(token):
            return invite_invalid()
        users.set_password(user.id, password_hash)
        if purpose == "reset":
            store.revoke_user_families(user.id)
        users.log(
            actor=user.username, kind="invite_accepted", status="ok", user=user,
            summary="password reset" if purpose == "reset" else "invite accepted", ip=client_ip(request),
        )
        fresh = users.get(user.id)
        return renderer.render(
            "public/invite_done.html",
            {"user": fresh, "connector_url": settings.connector_url},
            hsts=hsts,
        )
