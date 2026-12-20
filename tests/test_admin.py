"""Admin console: setup, login with TOTP, CSRF/origin/host checks, user management."""

import asyncio
import re
import time

import httpx
import pytest

from flights_mcp.security import totp
from tests.conftest import ADMIN, INIT, PUBLIC, bearer, connect

pytestmark = pytest.mark.anyio

ADMIN_PW = "a very long admin passphrase"


def csrf_of(html: str) -> str:
    match = re.search(r'name="csrf" value="([^"]+)"', html)
    assert match, "csrf token not found"
    return match.group(1)


async def setup_admin(env, name="captain") -> str:
    token = env.c.admins.create_admin(name)
    _, secret, _ = env.c.admins.get_setup(token)
    page = await env.admin.get(f"/setup/{token}")
    assert page.status_code == 200 and "data:image/svg+xml" in page.text
    resp = await env.admin.post(
        f"/setup/{token}", data={"password": ADMIN_PW, "confirm": ADMIN_PW, "code": totp.code_at(secret)}
    )
    assert resp.status_code == 200 and "Setup complete" in resp.text
    return secret


def fresh_step(env, name="captain"):
    """Allow another TOTP use in the same 30 s window (tests only)."""
    env.c.db.execute("UPDATE admins SET totp_last_step = NULL WHERE username = ?", (name,))


async def login(env, secret, name="captain"):
    fresh_step(env, name)
    resp = await env.admin.post("/login", data={"username": name, "password": ADMIN_PW, "code": totp.code_at(secret)})
    assert resp.status_code == 303, resp.text
    cookie = resp.headers["set-cookie"]
    assert cookie.startswith("__Host-admin=") and "HttpOnly" in cookie and "Secure" in cookie and "SameSite=strict" in cookie
    return resp


async def test_host_and_origin_guards(env):
    wrong_host = await env.admin.get("/login", headers={"Host": "evil.example"})
    assert wrong_host.status_code == 421
    no_origin = await env.admin.post("/login", data={}, headers={"Origin": "https://evil.example"})
    assert no_origin.status_code == 403
    page = await env.admin.get("/login")
    assert page.status_code == 200
    assert "form-action 'self'" in page.headers["content-security-policy"]
    assert page.headers["strict-transport-security"].startswith("max-age=")


async def test_setup_link_single_use_and_login_requires_totp(env):
    secret = await setup_admin(env)
    bad = await env.admin.post("/login", data={"username": "captain", "password": ADMIN_PW, "code": "000000"})
    assert bad.status_code == 401
    no_code = await env.admin.post("/login", data={"username": "captain", "password": ADMIN_PW, "code": ""})
    assert no_code.status_code == 401
    await login(env, secret)
    users = await env.admin.get("/users")
    assert users.status_code == 200 and "No one on board yet" in users.text


async def test_totp_replay_is_rejected(env):
    secret = await setup_admin(env)
    await login(env, secret)
    env.admin.cookies.clear()
    replay = await env.admin.post("/login", data={"username": "captain", "password": ADMIN_PW, "code": totp.code_at(secret)})
    assert replay.status_code == 401


async def test_unauthenticated_pages_redirect_and_csrf_required(env):
    assert (await env.admin.get("/users")).headers["location"] == "/login"
    secret = await setup_admin(env)
    await login(env, secret)
    no_csrf = await env.admin.post("/users/new", data={"username": "dora"})
    assert no_csrf.status_code == 403


async def test_create_user_invite_connect_disable_delete(env):
    secret = await setup_admin(env)
    await login(env, secret)
    form = await env.admin.get("/users/new")
    csrf = csrf_of(form.text)
    created = await env.admin.post(
        "/users/new",
        data={"csrf": csrf, "username": "dora", "display_name": "Dora", "tools": ["find_airport", "search_flights"],
              "daily_quota": "25", "expires": ""},
    )
    assert created.status_code == 200 and "Invite link for Dora" in created.text
    link = re.search(rf"{PUBLIC}/invite/[A-Za-z0-9_\-]+", created.text).group(0)
    token = link.rsplit("/", 1)[1]
    done = await env.public.post(f"/invite/{token}", data={"password": "sails at noon daily", "confirm": "sails at noon daily"})
    assert done.status_code == 200
    tokens = await connect(env.public, "dora", "sails at noon daily")
    dora = env.c.users.by_username("dora")
    assert dora.tools == {"find_airport", "search_flights"} and dora.daily_quota == 25

    detail = await env.admin.get(f"/users/{dora.id}")
    assert detail.status_code == 200 and "Connected devices" in detail.text and "Claude" in detail.text

    disable = await env.admin.post(f"/users/{dora.id}/status", data={"csrf": csrf, "action": "disable"})
    assert disable.status_code == 303
    assert (await env.public.post("/mcp", json=INIT, headers=bearer(tokens["access_token"]))).status_code == 401

    no_code = await env.admin.post(f"/users/{dora.id}/delete", data={"csrf": csrf, "code": "123456"})
    assert no_code.status_code == 400 and env.c.users.get(dora.id) is not None
    fresh_step(env)
    gone = await env.admin.post(f"/users/{dora.id}/delete", data={"csrf": csrf, "code": totp.code_at(secret)})
    assert gone.status_code == 303 and env.c.users.get(dora.id) is None

    activity = await env.admin.get("/activity")
    assert activity.status_code == 200 and "deleted user dora" in activity.text


async def test_update_access_and_device_revoke(env):
    secret = await setup_admin(env)
    await login(env, secret)
    alice = env.add_user("alice")
    tokens = await connect(env.public)
    page = await env.admin.get(f"/users/{alice.id}")
    csrf = csrf_of(page.text)
    saved = await env.admin.post(
        f"/users/{alice.id}",
        data={"csrf": csrf, "display_name": "Alice A.", "tools": ["find_airport"], "daily_quota": "3", "expires": "2099-12-31"},
    )
    assert saved.status_code == 303
    alice = env.c.users.get(alice.id)
    assert alice.tools == {"find_airport"} and alice.daily_quota == 3 and alice.expires_at
    [device] = env.c.store.list_families(alice.id)
    revoked = await env.admin.post(f"/users/{alice.id}/devices/{device['family_id']}/revoke", data={"csrf": csrf})
    assert revoked.status_code == 303
    assert (await env.public.post("/mcp", json=INIT, headers=bearer(tokens["access_token"]))).status_code == 401


async def test_reset_link_requires_totp(env):
    secret = await setup_admin(env)
    await login(env, secret)
    alice = env.add_user("alice")
    csrf = csrf_of((await env.admin.get(f"/users/{alice.id}")).text)
    denied = await env.admin.post(f"/users/{alice.id}/link", data={"csrf": csrf, "code": "000000"})
    assert denied.status_code == 400
    fresh_step(env)
    ok = await env.admin.post(f"/users/{alice.id}/link", data={"csrf": csrf, "code": totp.code_at(secret)})
    assert ok.status_code == 200 and "Reset link for Alice" in ok.text


async def test_session_idle_timeout_and_logout(env):
    secret = await setup_admin(env)
    await login(env, secret)
    env.c.db.execute("UPDATE admin_sessions SET last_seen_at = ?", (int(time.time()) - 31 * 60,))
    assert (await env.admin.get("/users")).status_code == 303
    await login(env, secret)
    csrf = csrf_of((await env.admin.get("/users")).text)
    out = await env.admin.post("/logout", data={"csrf": csrf})
    assert out.status_code == 303
    assert (await env.admin.get("/users")).status_code == 303


async def test_admin_login_throttle(env):
    await setup_admin(env)
    for _ in range(5):
        await env.admin.post("/login", data={"username": "captain", "password": "wrong-password-x", "code": "000000"})
    blocked = await env.admin.post("/login", data={"username": "captain", "password": ADMIN_PW, "code": "000000"})
    assert blocked.status_code == 429


async def test_xss_in_client_name_is_escaped(env):
    secret = await setup_admin(env)
    await login(env, secret)
    alice = env.add_user("alice")
    from tests.conftest import login_request, register

    client_id = (await register(env.public, name="<script>alert(1)</script>")).json()["client_id"]
    req, _ = await login_request(env.public, client_id)
    page = await env.public.get("/login", params={"req": req})
    assert "<script>alert(1)</script>" not in page.text and "&lt;script&gt;" in page.text
    await env.public.post("/login", data={"req": req, "username": "alice", "password": "correct-horse-battery-staple"})
    detail = await env.admin.get(f"/users/{alice.id}")
    assert "<script>alert(1)</script>" not in detail.text


def test_admin_url_must_differ(monkeypatch, tmp_path):
    from flights_mcp.config import Settings

    monkeypatch.setenv("PUBLIC_URL", "https://flights.example.com")
    monkeypatch.setenv("ADMIN_URL", "https://flights.example.com")
    with pytest.raises(RuntimeError):
        Settings.from_env()
    assert ADMIN.startswith("https://")


async def test_parallel_admin_logins_are_throttled(env):
    await setup_admin(env)
    form = {"username": "captain", "password": "wrong-password-x", "code": "000000"}
    responses = await asyncio.gather(*(env.admin.post("/login", data=form) for _ in range(20)))
    assert sorted(r.status_code for r in responses) == [401] * 5 + [429] * 15


async def test_failures_elsewhere_do_not_lock_out_the_admin(env, monkeypatch):
    monkeypatch.setattr("flights_mcp.throttle.account_delay", lambda failures: 0)
    secret = await setup_admin(env)
    form = {"username": "captain", "password": "wrong-password-x", "code": "000000"}
    for host in ("192.0.2.1", "192.0.2.2", "192.0.2.3"):
        transport = httpx.ASGITransport(app=env.admin_app, client=(host, 1))
        async with httpx.AsyncClient(transport=transport, base_url=ADMIN, headers={"Origin": ADMIN}) as attacker:
            for _ in range(5):
                assert (await attacker.post("/login", data=form)).status_code == 401
    await login(env, secret)


async def test_sign_outs_are_audited_and_odd_csrf_is_rejected(env):
    secret = await setup_admin(env)
    await login(env, secret)
    assert (await env.admin.post("/logout", data={"csrf": "ü"})).status_code == 403
    csrf = csrf_of((await env.admin.get("/users")).text)
    await env.admin.post("/logout", data={"csrf": csrf})
    await login(env, secret)
    csrf = csrf_of((await env.admin.get("/account")).text)
    await env.admin.post("/account/signout-all", data={"csrf": csrf})
    assert (await env.admin.get("/users")).status_code == 303
    rows, _ = env.c.users.activity(kind="admin_action")
    assert [r["summary"] for r in rows[:2]] == ["signed out all own sessions", "signed out"]


async def test_change_admin_password(env):
    secret = await setup_admin(env)
    await login(env, secret)
    csrf = csrf_of((await env.admin.get("/account")).text)
    new = "another long admin passphrase"
    form = {"csrf": csrf, "current": "wrong", "password": new, "confirm": new, "code": totp.code_at(secret)}
    wrong = await env.admin.post("/account/password", data=form)
    assert wrong.status_code == 400 and "current password is not correct" in wrong.text
    fresh_step(env)
    changed = await env.admin.post("/account/password", data={**form, "current": ADMIN_PW})
    assert changed.status_code == 303 and changed.headers["location"] == "/login"
    assert (await env.admin.get("/users")).status_code == 303


async def test_unknown_user_and_oversized_body(env):
    secret = await setup_admin(env)
    await login(env, secret)
    assert (await env.admin.get("/users/999")).status_code == 404
    assert (await env.admin.post("/login", data={"username": "a" * 300_000})).status_code == 413


@pytest.mark.parametrize("value", ["https://Admin.Example.com/", "https://admin.example.com:443"])
def test_admin_url_is_normalized(monkeypatch, value):
    from flights_mcp.config import Settings

    monkeypatch.setenv("PUBLIC_URL", "https://flights.example.com")
    monkeypatch.setenv("ADMIN_URL", value)
    assert Settings.from_env().admin_url == "https://admin.example.com"
