"""Admin console (separate port): users, tool permissions, devices, activity.

Security layers, outermost first:
  1. Host header must equal ADMIN_URL's host (421 otherwise).
  2. Every POST must come from ADMIN_URL's exact origin (Origin, else Referer) — 403 otherwise.
  3. Server-side sessions (hashed id in an HttpOnly, Secure, SameSite=Strict, __Host- cookie),
     30 min idle / 12 h absolute.
  4. Per-session CSRF token on every authenticated POST.
  5. Login = username + password + TOTP in one form; TOTP replay protection; throttles.
  6. Strict CSP and security headers on every response.
"""

from __future__ import annotations

import hmac
import logging
from collections.abc import Awaitable, Callable
from datetime import date, datetime, time as dtime
from functools import wraps
from typing import Any
from urllib.parse import urlencode, urlparse

from mcp.server.transport_security import RequestBodyLimitMiddleware
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from ..auth.store import Store
from ..config import Settings
from ..security import totp
from ..security.passwords import (
    ADMIN_MIN_LENGTH,
    hash_password_async,
    password_problems,
    verify_password_async,
)
from ..throttle import LoginThrottle
from ..users import ALL_TOOLS, User, UserError, UserStore
from ..web import MAX_BODY_BYTES, Renderer, security_headers, static_mount
from .store import SESSION_ABSOLUTE, AdminStore, Session

log = logging.getLogger(__name__)

ISSUER = "Flights for Claude"

Endpoint = Callable[[Request], Awaitable[Response]]


class HostAndOriginGuard:
    """ASGI middleware: exact Host check, and same-origin check for unsafe methods."""

    def __init__(self, app: ASGIApp, *, host: str, origin: str) -> None:
        self.app = app
        self.host = host
        self.origin = origin

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        if headers.get("host", "") != self.host:
            await PlainTextResponse("Misdirected request", status_code=421)(scope, receive, send)
            return
        if scope["method"] not in ("GET", "HEAD", "OPTIONS"):
            origin = headers.get("origin")
            if origin is None or origin == "null":
                referer = headers.get("referer", "")
                parsed = urlparse(referer)
                origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else None
            if origin != self.origin:
                await PlainTextResponse("Cross-origin request blocked", status_code=403)(scope, receive, send)
                return
        await self.app(scope, receive, send)


def build_admin_app(
    *,
    settings: Settings,
    users: UserStore,
    oauth_store: Store,
    admins: AdminStore,
    renderer: Renderer,
) -> ASGIApp:
    assert settings.admin_url and settings.admin_host
    secure = settings.admin_url.startswith("https://")
    cookie_name = "__Host-admin" if secure else "admin_session"
    throttle = LoginThrottle()

    def ip_of(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def render(template: str, context: dict[str, Any] | None = None, status: int = 200) -> Response:
        return renderer.render(template, context, status=status, hsts=secure)

    def session_of(request: Request) -> Session | None:
        return admins.load_session(request.cookies.get(cookie_name, ""))

    def to_login() -> Response:
        return RedirectResponse("/login", status_code=303)

    def signed_out() -> Response:
        response = to_login()
        response.delete_cookie(cookie_name, path="/", secure=secure, httponly=True, samesite="strict")
        return response

    # Endpoint decorators: `view` passes the session, `action` also the form, `with_user` the user from the path.

    def view(handler: Callable[..., Awaitable[Response]]) -> Endpoint:
        @wraps(handler)
        async def endpoint(request: Request) -> Response:
            session = session_of(request)
            return await handler(request, session) if session else to_login()

        return endpoint

    def action(handler: Callable[..., Awaitable[Response]]) -> Endpoint:
        @wraps(handler)
        async def endpoint(request: Request) -> Response:
            session = session_of(request)
            if session is None:
                return to_login()
            form = await request.form()
            if not hmac.compare_digest(str(form.get("csrf", "")).encode(), session.csrf_token.encode()):
                return PlainTextResponse("Invalid or missing CSRF token. Reload the page and try again.", status_code=403)
            return await handler(request, session, form)

        return endpoint

    def with_user(handler: Callable[..., Awaitable[Response]]) -> Callable[..., Awaitable[Response]]:
        @wraps(handler)
        async def endpoint(request: Request, session: Session, *form: Any) -> Response:
            user = users.get(request.path_params["user_id"])
            if user is None:
                return PlainTextResponse("User not found", status_code=404)
            return await handler(request, session, user, *form)

        return endpoint

    def page(session: Session, template: str, nav: str, status: int = 200, **context: Any) -> Response:
        return render(template, {"admin": session.admin, "csrf": session.csrf_token, "nav": nav, **context}, status)

    def audit(request: Request, session: Session, summary: str, user: User | None = None) -> None:
        users.log(
            actor=f"admin:{session.admin.username}", kind="admin_action", status="ok", user=user,
            summary=summary, ip=ip_of(request),
        )

    def check_code(session: Session, code: str) -> bool:
        admin = session.admin
        step = totp.verify(admin.totp_secret or "", code, last_step=admin.totp_last_step)
        return step is not None and admins.consume_totp_step(admin.id, step)

    def tz_date_to_ts(value: str) -> int | None:
        value = value.strip()
        if not value:
            return None
        try:
            day = date.fromisoformat(value)
        except ValueError as exc:
            raise UserError("Expiry date must be a valid date.") from exc
        return int(datetime.combine(day, dtime(23, 59, 59), users.tz).timestamp())

    def ts_to_date(ts: int | None) -> str:
        return datetime.fromtimestamp(ts, users.tz).date().isoformat() if ts else ""

    def parse_user_form(form: Any) -> dict[str, Any]:
        try:
            quota = int(str(form.get("daily_quota", "")).strip() or users.default_quota)
        except ValueError as exc:
            raise UserError("Daily quota must be a whole number.") from exc
        return {
            "display_name": str(form.get("display_name", ""))[:60],
            "tools": {t for t in form.getlist("tools") if t in ALL_TOOLS},
            "daily_quota": quota,
            "expires_at": tz_date_to_ts(str(form.get("expires", ""))),
        }

    def link_page(session: Session, user: User, token: str, purpose: str) -> Response:
        invite = users.pending_invite(user.id)
        return page(
            session, "admin/link.html", "users",
            user=user, purpose=purpose,
            link=f"{settings.public_url}/invite/{token}",
            expires_at=invite["expires_at"] if invite else None,
        )

    # -- auth -------------------------------------------------------------------

    async def login_get(request: Request) -> Response:
        if session_of(request):
            return RedirectResponse("/users", status_code=303)
        return render("admin/login.html", {"error": None, "username": "", "gate": settings.admin_host})

    async def login_post(request: Request) -> Response:
        ip = ip_of(request)
        form = await request.form()
        username = str(form.get("username", "")).strip().lower()[:64]
        password = str(form.get("password", ""))[:512]
        code = str(form.get("code", ""))[:12]

        def fail(message: str = "Those details don't match. Check username, password and code.", status: int = 401) -> Response:
            return render("admin/login.html", {"error": message, "username": username, "gate": settings.admin_host}, status)

        if not throttle.admit(ip):
            return fail("Too many failed attempts. Wait 15 minutes and try again.", 429)
        admin = admins.by_username(username) if username else None
        usable = admin if admin and admin.status == "active" else None
        ok = await verify_password_async(password, usable.password_hash if usable else None)
        step = totp.verify(usable.totp_secret or "", code, last_step=usable.totp_last_step) if (ok and usable) else None
        if not (ok and usable and step is not None and admins.consume_totp_step(usable.id, step)):
            await throttle.failed(username)
            users.log(actor=f"admin:{username or '?'}", kind="login_fail", status="error", summary="admin console", ip=ip)
            log.warning("Failed admin login for %r from %s", username, ip)
            return fail()
        throttle.succeeded(ip, username)
        sid = admins.create_session(usable.id, ip, request.headers.get("user-agent", ""))
        admins.mark_login(usable.id)
        users.log(actor=f"admin:{usable.username}", kind="login_ok", status="ok", summary="admin console", ip=ip)
        response = RedirectResponse("/users", status_code=303)
        response.set_cookie(
            cookie_name, sid, max_age=SESSION_ABSOLUTE, path="/", secure=secure, httponly=True, samesite="strict"
        )
        return response

    @action
    async def logout(request: Request, session: Session, form: Any) -> Response:
        admins.delete_session(request.cookies.get(cookie_name, ""))
        audit(request, session, "signed out")
        return signed_out()

    def setup_context(token: str, admin, secret: str, error: list[str] | None = None) -> dict[str, Any]:
        uri = totp.provisioning_uri(secret, admin.username, f"{ISSUER} ({settings.admin_host})")
        return {
            "token": token, "admin_name": admin.username, "secret": secret, "qr": totp.qr_data_uri(uri),
            "errors": error or [], "min_length": ADMIN_MIN_LENGTH, "gate": settings.admin_host,
        }

    async def setup_get(request: Request) -> Response:
        token = request.path_params["token"][:200]
        found = admins.get_setup(token)
        if not found:
            return render("message.html", {"eyebrow": "Setup link", "title": "This setup link no longer works",
                                           "text": "Create a new one on the server with: python -m flights_mcp reset-admin <name>"}, 404)
        admin, secret, _ = found
        return render("admin/setup.html", setup_context(token, admin, secret))

    async def setup_post(request: Request) -> Response:
        token = request.path_params["token"][:200]
        found = admins.get_setup(token)
        if not found:
            return await setup_get(request)
        admin, secret, _ = found
        form = await request.form()
        password = str(form.get("password", ""))[:512]
        problems = password_problems(password, username=admin.username, min_length=ADMIN_MIN_LENGTH)
        if password != str(form.get("confirm", "")):
            problems.append("The two passwords don't match.")
        step = totp.verify(secret, str(form.get("code", "")), last_step=None)
        if step is None:
            problems.append("The 6-digit code is not valid. Check the time on your phone and try the current code.")
        if problems:
            return render("admin/setup.html", setup_context(token, admin, secret, problems), 400)
        if not admins.complete_setup(token, await hash_password_async(password), secret, step):
            return await setup_get(request)
        users.log(actor=f"admin:{admin.username}", kind="admin_action", status="ok", summary="completed admin setup", ip=ip_of(request))
        return render("message.html", {"eyebrow": "Admin ready", "title": "Setup complete",
                                       "text": "Your password and authenticator are set. Sign in to manage access.",
                                       "link_href": "/login", "link_text": "Sign in", "stub_status": "Active"})

    # -- users ------------------------------------------------------------------------

    async def home(request: Request) -> Response:
        return RedirectResponse("/users" if session_of(request) else "/login", status_code=303)

    @view
    async def users_list(request: Request, session: Session) -> Response:
        return page(session, "admin/users.html", "users", users=users.list(), usage=users.usage_map(),
                    notice=request.query_params.get("notice", ""))

    @view
    async def user_new_get(request: Request, session: Session) -> Response:
        return page(session, "admin/user_new.html", "users", errors=[], values={
            "username": "", "display_name": "", "tools": set(ALL_TOOLS), "daily_quota": users.default_quota, "expires": ""})

    @action
    async def user_new_post(request: Request, session: Session, form: Any) -> Response:
        values = {"username": str(form.get("username", ""))[:64], "display_name": str(form.get("display_name", ""))[:60],
                  "tools": set(form.getlist("tools")), "daily_quota": form.get("daily_quota", ""), "expires": str(form.get("expires", ""))}
        try:
            user = users.create(values["username"], **parse_user_form(form))
        except UserError as exc:
            return page(session, "admin/user_new.html", "users", 400, errors=[str(exc)], values=values)
        token = users.create_invite(user.id, "invite")
        audit(request, session, "created user, invite link issued", user)
        return link_page(session, user, token, "invite")

    def user_page(session: Session, user: User, *, error: str | None = None, notice: str = "") -> Response:
        activity, _ = users.activity(user_id=user.id, limit=12)
        return page(
            session, "admin/user_detail.html", "users", 400 if error else 200,
            user=user, devices=oauth_store.list_families(user.id), activity=activity,
            used=users.usage_today(user.id), invite=users.pending_invite(user.id),
            expires_value=ts_to_date(user.expires_at), errors=[error] if error else [], notice=notice,
        )

    def back_to(user: User, notice: str) -> Response:
        return RedirectResponse(f"/users/{user.id}?{urlencode({'notice': notice})}", status_code=303)

    @view
    @with_user
    async def user_detail(request: Request, session: Session, user: User) -> Response:
        return user_page(session, user, notice=request.query_params.get("notice", ""))

    @action
    @with_user
    async def user_update(request: Request, session: Session, user: User, form: Any) -> Response:
        try:
            users.update(user.id, **parse_user_form(form))
        except UserError as exc:
            return user_page(session, user, error=str(exc))
        audit(request, session, "updated access", user)
        return back_to(user, "Changes saved.")

    @action
    @with_user
    async def user_status(request: Request, session: Session, user: User, form: Any) -> Response:
        choice = str(form.get("action", ""))
        if choice == "disable":
            users.set_status(user.id, "disabled")
            oauth_store.revoke_user_families(user.id)
            audit(request, session, "disabled user and signed out all devices", user)
            return back_to(user, "Access disabled. All devices were signed out.")
        if choice == "enable":
            users.set_status(user.id, "active" if user.password_hash else "invited")
            audit(request, session, "enabled user", user)
            return back_to(user, "Access enabled.")
        return back_to(user, "Nothing changed.")

    @action
    @with_user
    async def user_link(request: Request, session: Session, user: User, form: Any) -> Response:
        purpose = "invite" if user.password_hash is None else "reset"
        if purpose == "reset" and not check_code(session, str(form.get("code", ""))):
            return user_page(session, user, error="Enter a current authenticator code to create a password-reset link.")
        token = users.create_invite(user.id, purpose)
        audit(request, session, f"issued {'password-reset' if purpose == 'reset' else 'invite'} link", user)
        return link_page(session, user, token, purpose)

    @action
    @with_user
    async def device_revoke(request: Request, session: Session, user: User, form: Any) -> Response:
        family = request.path_params["family_id"]
        if family in {d["family_id"] for d in oauth_store.list_families(user.id)}:
            oauth_store.revoke_family(family)
            audit(request, session, "signed out a device", user)
        return back_to(user, "Device signed out.")

    @action
    @with_user
    async def user_delete(request: Request, session: Session, user: User, form: Any) -> Response:
        if not check_code(session, str(form.get("code", ""))):
            return user_page(session, user, error="Enter a current authenticator code to delete this user.")
        oauth_store.revoke_user_families(user.id)
        users.delete(user.id)
        audit(request, session, f"deleted user {user.username}")
        return RedirectResponse(f"/users?{urlencode({'notice': f'{user.username} was deleted.'})}", status_code=303)

    # -- activity & account ------------------------------------------------------------

    @view
    async def activity_page(request: Request, session: Session) -> Response:
        q = request.query_params
        try:
            user_id = int(q["user"]) if q.get("user") else None
            page_no = max(1, int(q.get("page", "1")))
        except ValueError:
            user_id, page_no = None, 1
        kind = q.get("kind") if q.get("kind") in {"tool", "login_ok", "login_fail", "admin_action", "invite_accepted"} else None
        status = q.get("status") if q.get("status") in {"ok", "error", "denied", "quota"} else None
        per_page = 50
        rows, total = users.activity(user_id=user_id, kind=kind, status=status, limit=per_page, offset=(page_no - 1) * per_page)
        base = {k: v for k, v in {"user": user_id, "kind": kind, "status": status}.items() if v}
        return page(
            session, "admin/activity.html", "activity",
            rows=rows, total=total, users=users.list(), filters={"user": user_id, "kind": kind, "status": status},
            page_no=page_no, pages=max(1, -(-total // per_page)),
            prev_q=urlencode({**base, "page": page_no - 1}), next_q=urlencode({**base, "page": page_no + 1}),
        )

    def account_page(session: Session, errors: list[str]) -> Response:
        return page(session, "admin/account.html", "account", 400 if errors else 200, errors=errors,
                    min_length=ADMIN_MIN_LENGTH, session_started=session.created_at)

    @view
    async def account_get(request: Request, session: Session) -> Response:
        return account_page(session, [])

    @action
    async def account_password(request: Request, session: Session, form: Any) -> Response:
        admin = session.admin
        errors: list[str] = []
        if not await verify_password_async(str(form.get("current", ""))[:512], admin.password_hash):
            errors.append("Your current password is not correct.")
        new = str(form.get("password", ""))[:512]
        errors += password_problems(new, username=admin.username, min_length=ADMIN_MIN_LENGTH)
        if new != str(form.get("confirm", "")):
            errors.append("The two new passwords don't match.")
        if not errors and not check_code(session, str(form.get("code", ""))):
            errors.append("The authenticator code is not valid.")
        if errors:
            return account_page(session, errors)
        admins.set_password(admin.id, await hash_password_async(new))
        admins.delete_sessions(admin.id)
        audit(request, session, "changed admin password")
        return signed_out()

    @action
    async def account_signout_all(request: Request, session: Session, form: Any) -> Response:
        admins.delete_sessions(session.admin.id)
        audit(request, session, "signed out all own sessions")
        return signed_out()

    async def not_found(request: Request, exc: Exception) -> Response:
        return PlainTextResponse("Not found", status_code=404, headers=security_headers(hsts=secure))

    routes = [
        Route("/", home),
        Route("/login", login_get, methods=["GET"]),
        Route("/login", login_post, methods=["POST"]),
        Route("/logout", logout, methods=["POST"]),
        Route("/setup/{token}", setup_get, methods=["GET"]),
        Route("/setup/{token}", setup_post, methods=["POST"]),
        Route("/users", users_list, methods=["GET"]),
        Route("/users/new", user_new_get, methods=["GET"]),
        Route("/users/new", user_new_post, methods=["POST"]),
        Route("/users/{user_id:int}", user_detail, methods=["GET"]),
        Route("/users/{user_id:int}", user_update, methods=["POST"]),
        Route("/users/{user_id:int}/status", user_status, methods=["POST"]),
        Route("/users/{user_id:int}/link", user_link, methods=["POST"]),
        Route("/users/{user_id:int}/devices/{family_id}/revoke", device_revoke, methods=["POST"]),
        Route("/users/{user_id:int}/delete", user_delete, methods=["POST"]),
        Route("/activity", activity_page, methods=["GET"]),
        Route("/account", account_get, methods=["GET"]),
        Route("/account/password", account_password, methods=["POST"]),
        Route("/account/signout-all", account_signout_all, methods=["POST"]),
        static_mount(),
    ]
    app = Starlette(
        routes=routes,
        exception_handlers={404: not_found},
        middleware=[Middleware(RequestBodyLimitMiddleware, max_body_size=MAX_BODY_BYTES)],
    )
    return HostAndOriginGuard(app, host=settings.admin_host, origin=settings.admin_url)
