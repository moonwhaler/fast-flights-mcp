"""End-to-end OAuth 2.1 flow against the ASGI app (no network)."""

import base64
import hashlib
import re
import secrets
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from flights_mcp.auth.store import Store
from flights_mcp.server import build_app
from tests.conftest import PASSWORD

pytestmark = pytest.mark.anyio

REDIRECT = "https://claude.ai/api/mcp/auth_callback"
RESOURCE = "http://localhost:8000/mcp"
MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}},
}


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, challenge


@pytest.fixture
async def client(settings):
    store = Store(settings.db_path)
    app = build_app(settings, store)
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app, client=("203.0.113.7", 1234))
            async with httpx.AsyncClient(transport=transport, base_url="http://localhost:8000") as c:
                yield c
    finally:
        store.close()


async def register(client, redirect=REDIRECT) -> httpx.Response:
    return await client.post(
        "/register",
        json={
            "redirect_uris": [redirect],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "client_name": "Claude",
        },
    )


async def start_authorize(client, client_id, challenge, resource=RESOURCE) -> httpx.Response:
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": REDIRECT,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "state-123",
        "scope": "flights",
    }
    if resource:
        params["resource"] = resource
    return await client.get("/authorize", params=params)


async def login(client, client_id) -> tuple[str, str]:
    """Run register-less authorize + login; return (code, verifier)."""
    verifier, challenge = pkce()
    resp = await start_authorize(client, client_id, challenge)
    assert resp.status_code == 302, resp.text
    login_url = resp.headers["location"]
    assert login_url.startswith("http://localhost:8000/login?req=")
    req = parse_qs(urlparse(login_url).query)["req"][0]
    page = await client.get("/login", params={"req": req})
    assert page.status_code == 200
    assert "Claude" in page.text and "claude.ai" in page.text
    assert page.headers["x-frame-options"] == "DENY"
    done = await client.post("/login", data={"req": req, "password": PASSWORD})
    assert done.status_code == 302, done.text
    target = urlparse(done.headers["location"])
    assert f"{target.scheme}://{target.netloc}{target.path}" == REDIRECT
    query = parse_qs(target.query)
    assert query["state"] == ["state-123"]
    return query["code"][0], verifier


async def token(client, client_id, code, verifier) -> httpx.Response:
    return await client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT,
            "client_id": client_id,
            "code_verifier": verifier,
            "resource": RESOURCE,
        },
    )


async def test_unauthenticated_mcp_is_rejected_with_metadata_pointer(client):
    resp = await client.post("/mcp", json=INIT, headers=MCP_HEADERS)
    assert resp.status_code == 401
    assert "resource_metadata" in resp.headers.get("www-authenticate", "")
    meta = await client.get("/.well-known/oauth-protected-resource/mcp")
    assert meta.status_code == 200
    assert meta.json()["resource"].rstrip("/") == RESOURCE
    asm = await client.get("/.well-known/oauth-authorization-server")
    assert asm.json()["registration_endpoint"].endswith("/register")


async def test_full_flow_and_refresh_rotation(client):
    reg = await register(client)
    assert reg.status_code == 201, reg.text
    client_id = reg.json()["client_id"]

    code, verifier = await login(client, client_id)
    tok = await token(client, client_id, code, verifier)
    assert tok.status_code == 200, tok.text
    tokens = tok.json()
    assert tokens["token_type"] == "Bearer" and tokens["refresh_token"]

    # code is single-use
    again = await token(client, client_id, code, verifier)
    assert again.status_code == 400

    auth = {**MCP_HEADERS, "Authorization": f"Bearer {tokens['access_token']}"}
    init = await client.post("/mcp", json=INIT, headers=auth)
    assert init.status_code == 200, init.text
    assert "google-flights" in init.text

    listed = await client.post(
        "/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, headers=auth
    )
    assert listed.status_code == 200
    for name in ("search_flights", "cheapest_dates", "multi_city", "find_airport"):
        assert name in listed.text

    found = await client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "find_airport", "arguments": {"query": "München"}},
        },
        headers=auth,
    )
    assert found.status_code == 200 and "MUC" in found.text

    bad = await client.post("/mcp", json=INIT, headers={**MCP_HEADERS, "Authorization": "Bearer nope"})
    assert bad.status_code == 401

    refresh = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id}
    first = await client.post("/token", data=refresh)
    assert first.status_code == 200, first.text
    new_tokens = first.json()
    assert new_tokens["refresh_token"] != tokens["refresh_token"]
    replay = await client.post("/token", data=refresh)
    assert replay.status_code == 400

    ok = await client.post(
        "/mcp", json=INIT, headers={**MCP_HEADERS, "Authorization": f"Bearer {new_tokens['access_token']}"}
    )
    assert ok.status_code == 200


async def test_registration_rejects_foreign_redirect(client):
    resp = await register(client, "https://evil.example.com/callback")
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_redirect_uri"


async def test_wrong_resource_is_rejected(client):
    client_id = (await register(client)).json()["client_id"]
    _, challenge = pkce()
    resp = await start_authorize(client, client_id, challenge, resource="https://other.example.com/mcp")
    assert resp.status_code == 302
    assert "error=invalid_target" in resp.headers["location"]


async def test_missing_resource_still_yields_usable_token(client):
    client_id = (await register(client)).json()["client_id"]
    verifier, challenge = pkce()
    resp = await start_authorize(client, client_id, challenge, resource=None)
    req = parse_qs(urlparse(resp.headers["location"]).query)["req"][0]
    done = await client.post("/login", data={"req": req, "password": PASSWORD})
    code = parse_qs(urlparse(done.headers["location"]).query)["code"][0]
    tok = await client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT,
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )
    assert tok.status_code == 200
    init = await client.post(
        "/mcp", json=INIT, headers={**MCP_HEADERS, "Authorization": f"Bearer {tok.json()['access_token']}"}
    )
    assert init.status_code == 200


async def test_wrong_password_and_throttle(client):
    client_id = (await register(client)).json()["client_id"]
    _, challenge = pkce()
    resp = await start_authorize(client, client_id, challenge)
    req = parse_qs(urlparse(resp.headers["location"]).query)["req"][0]
    for _ in range(5):
        bad = await client.post("/login", data={"req": req, "password": "wrong-password!"})
        assert bad.status_code == 401
    blocked = await client.post("/login", data={"req": req, "password": PASSWORD})
    assert blocked.status_code == 429


async def test_expired_or_unknown_login_request(client):
    resp = await client.get("/login", params={"req": "does-not-exist"})
    assert resp.status_code == 400
    resp = await client.post("/login", data={"req": "does-not-exist", "password": PASSWORD})
    assert resp.status_code == 400


async def test_foreign_host_header_is_rejected(client):
    resp = await client.post("/mcp", json=INIT, headers={**MCP_HEADERS, "Host": "evil.example.com"})
    assert resp.status_code in (401, 421)


async def test_healthz(client):
    resp = await client.get("/healthz")
    assert resp.status_code == 200 and resp.json()["status"] == "ok"
    assert re.match(r"\d+\.\d+\.\d+", resp.json()["version"])
