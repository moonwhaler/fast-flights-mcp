"""End-to-end OAuth 2.1 flow with per-user accounts (no network)."""

import asyncio
import time
from urllib.parse import parse_qs, urlparse

import pytest

from tests.conftest import (
    INIT,
    MCP_HEADERS,
    PASSWORD,
    REDIRECT,
    RESOURCE,
    bearer,
    connect,
    login_request,
    pkce,
    register,
    start_authorize,
)

pytestmark = pytest.mark.anyio


async def test_unauthenticated_mcp_is_rejected_with_metadata_pointer(env):
    resp = await env.public.post("/mcp", json=INIT, headers=MCP_HEADERS)
    assert resp.status_code == 401
    assert "resource_metadata" in resp.headers.get("www-authenticate", "")
    meta = await env.public.get("/.well-known/oauth-protected-resource/mcp")
    assert meta.json()["resource"].rstrip("/") == RESOURCE
    asm = await env.public.get("/.well-known/oauth-authorization-server")
    assert asm.json()["registration_endpoint"].endswith("/register")


async def test_full_flow_refresh_rotation_and_replay(env):
    env.add_user("alice")
    tokens = await connect(env.public)
    init = await env.public.post("/mcp", json=INIT, headers=bearer(tokens["access_token"]))
    assert init.status_code == 200 and "google-flights" in init.text

    refresh = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": tokens["client_id"]}
    first = await env.public.post("/token", data=refresh)
    assert first.status_code == 200, first.text
    assert first.json()["refresh_token"] != tokens["refresh_token"]
    assert (await env.public.post("/token", data=refresh)).status_code == 400  # replay

    # still one device (same family) after refresh
    user = env.c.users.by_username("alice")
    assert len(env.c.store.list_families(user.id)) == 1


async def test_login_page_design_and_csp(env):
    env.add_user("alice")
    client_id = (await register(env.public)).json()["client_id"]
    req, _ = await login_request(env.public, client_id)
    page = await env.public.get("/login", params={"req": req})
    assert page.status_code == 200
    assert "Sign in to search flights" in page.text and "/static/app.css" in page.text
    csp = page.headers["content-security-policy"]
    assert "form-action 'self' https://claude.ai" in csp  # redirect after submit must be allowed
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp
    css = await env.public.get("/static/app.css")
    assert css.status_code == 200 and ".pass-stub" in css.text


async def test_wrong_password_unknown_user_and_ip_throttle(env):
    env.add_user("alice")
    client_id = (await register(env.public)).json()["client_id"]
    req, _ = await login_request(env.public, client_id)
    bad = await env.public.post("/login", data={"req": req, "username": "nobody", "password": PASSWORD})
    assert bad.status_code == 401 and "Wrong username or password" in bad.text
    for _ in range(4):
        r = await env.public.post("/login", data={"req": req, "username": "alice", "password": "nope-nope-nope"})
        assert r.status_code == 401
    blocked = await env.public.post("/login", data={"req": req, "username": "alice", "password": PASSWORD})
    assert blocked.status_code == 429
    rows, _ = env.c.users.activity(kind="login_fail")
    assert len(rows) == 5


async def test_disabled_user_loses_access_immediately(env):
    alice = env.add_user("alice")
    tokens = await connect(env.public)
    env.c.users.set_status(alice.id, "disabled")
    assert (await env.public.post("/mcp", json=INIT, headers=bearer(tokens["access_token"]))).status_code == 401
    refresh = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": tokens["client_id"]}
    assert (await env.public.post("/token", data=refresh)).status_code == 400
    client_id = (await register(env.public)).json()["client_id"]
    req, _ = await login_request(env.public, client_id)
    denied = await env.public.post("/login", data={"req": req, "username": "alice", "password": PASSWORD})
    assert denied.status_code == 403 and "disabled" in denied.text


async def test_expired_user_is_rejected(env):
    alice = env.add_user("alice")
    tokens = await connect(env.public)
    env.c.users.update(alice.id, display_name="", tools=set(alice.tools), daily_quota=5, expires_at=int(time.time()) - 1)
    assert (await env.public.post("/mcp", json=INIT, headers=bearer(tokens["access_token"]))).status_code == 401


async def test_device_revoke_kills_access_and_refresh(env):
    alice = env.add_user("alice")
    tokens = await connect(env.public)
    # rotate once so an older access token exists in the same family
    refresh = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": tokens["client_id"]}
    newer = (await env.public.post("/token", data=refresh)).json()
    [device] = env.c.store.list_families(alice.id)
    assert device["client_name"] == "Claude"
    env.c.store.revoke_family(device["family_id"])
    for access in (tokens["access_token"], newer["access_token"]):
        assert (await env.public.post("/mcp", json=INIT, headers=bearer(access))).status_code == 401
    again = {**refresh, "refresh_token": newer["refresh_token"]}
    assert (await env.public.post("/token", data=again)).status_code == 400


async def test_registration_rules(env):
    resp = await register(env.public, "https://evil.example.com/callback")
    assert resp.status_code == 400 and resp.json()["error"] == "invalid_redirect_uri"
    client_id = (await register(env.public)).json()["client_id"]
    _, challenge = pkce()
    wrong = await start_authorize(env.public, client_id, challenge, resource="https://other.example.com/mcp")
    assert "error=invalid_target" in wrong.headers["location"]


async def test_register_rate_limit(env):
    statuses = [(await register(env.public)).status_code for _ in range(22)]
    assert statuses.count(201) <= 20 and statuses[-1] == 429


async def test_missing_resource_still_yields_usable_token(env):
    env.add_user("alice")
    client_id = (await register(env.public)).json()["client_id"]
    req, verifier = await login_request(env.public, client_id, resource=None)
    done = await env.public.post("/login", data={"req": req, "username": "alice", "password": PASSWORD})
    code = parse_qs(urlparse(done.headers["location"]).query)["code"][0]
    tok = await env.public.post(
        "/token",
        data={"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "client_id": client_id, "code_verifier": verifier},
    )
    assert tok.status_code == 200
    assert (await env.public.post("/mcp", json=INIT, headers=bearer(tok.json()["access_token"]))).status_code == 200


async def test_invite_flow_sets_password(env):
    user = env.c.users.create("bob", display_name="Bob")
    token = env.c.users.create_invite(user.id)
    page = await env.public.get(f"/invite/{token}")
    assert page.status_code == 200 and "Welcome aboard, Bob" in page.text
    weak = await env.public.post(f"/invite/{token}", data={"password": "password123", "confirm": "password123"})
    assert weak.status_code == 400 and "at least 12" in weak.text
    mismatch = await env.public.post(f"/invite/{token}", data={"password": "a quiet harbour at dawn", "confirm": "x"})
    assert mismatch.status_code == 400 and "match" in mismatch.text
    ok = await env.public.post(f"/invite/{token}", data={"password": "a quiet harbour at dawn", "confirm": "a quiet harbour at dawn"})
    assert ok.status_code == 200 and "You're all set" in ok.text and RESOURCE in ok.text
    assert (await env.public.get(f"/invite/{token}")).status_code == 404  # single use
    assert env.c.users.by_username("bob").status == "active"
    await connect(env.public, "bob", "a quiet harbour at dawn")


async def test_password_reset_signs_out_devices(env):
    alice = env.add_user("alice")
    tokens = await connect(env.public)
    token = env.c.users.create_invite(alice.id, "reset")
    ok = await env.public.post(f"/invite/{token}", data={"password": "new harbour lights 42", "confirm": "new harbour lights 42"})
    assert ok.status_code == 200
    assert (await env.public.post("/mcp", json=INIT, headers=bearer(tokens["access_token"]))).status_code == 401


async def test_foreign_host_and_healthz(env):
    resp = await env.public.post("/mcp", json=INIT, headers={**MCP_HEADERS, "Host": "evil.example.com"})
    assert resp.status_code in (401, 421)
    health = await env.public.get("/healthz")
    assert health.status_code == 200 and health.json()["status"] == "ok"


async def test_parallel_logins_cannot_bypass_the_throttle(env):
    env.add_user("alice")
    client_id = (await register(env.public)).json()["client_id"]
    req, _ = await login_request(env.public, client_id)
    passwords = [f"wrong-{i}" for i in range(19)] + [PASSWORD]
    responses = await asyncio.gather(
        *(env.public.post("/login", data={"req": req, "username": "alice", "password": p}) for p in passwords)
    )
    assert sorted(r.status_code for r in responses) == [401] * 5 + [429] * 15


async def test_successful_logins_do_not_count_as_failures(env):
    env.add_user("alice")
    for _ in range(7):
        await connect(env.public)


async def test_late_replay_signs_out_the_connection(env):
    alice = env.add_user("alice")
    tokens = await connect(env.public)
    refresh = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": tokens["client_id"]}
    newer = (await env.public.post("/token", data=refresh)).json()
    assert (await env.public.post("/token", data=refresh)).status_code == 400
    assert len(env.c.store.list_families(alice.id)) == 1  # an immediate retry is harmless
    env.c.db.execute("UPDATE refresh_tokens SET used_at = used_at - 60 WHERE used_at IS NOT NULL")
    assert (await env.public.post("/token", data=refresh)).status_code == 400
    assert env.c.store.list_families(alice.id) == []
    assert (await env.public.post("/mcp", json=INIT, headers=bearer(newer["access_token"]))).status_code == 401


@pytest.mark.parametrize("kind", ["access_token", "refresh_token"])
async def test_public_client_can_revoke_its_connection(env, kind):
    alice = env.add_user("alice")
    tokens = await connect(env.public)
    resp = await env.public.post("/revoke", data={"token": tokens[kind], "client_id": tokens["client_id"]})
    assert resp.status_code == 200, resp.text
    assert env.c.store.list_families(alice.id) == []


async def test_client_cannot_revoke_tokens_of_another_client(env):
    alice = env.add_user("alice")
    tokens = await connect(env.public)
    other = (await register(env.public)).json()["client_id"]
    await env.public.post("/revoke", data={"token": tokens["access_token"], "client_id": other})
    assert len(env.c.store.list_families(alice.id)) == 1


async def test_oversized_body_is_rejected(env):
    resp = await env.public.post("/login", data={"req": "a" * 300_000})
    assert resp.status_code == 413
