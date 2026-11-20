import base64
import hashlib
import secrets
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from flights_mcp.config import Settings
from flights_mcp.db import Database
from flights_mcp.security.passwords import hash_password
from flights_mcp.server import build_apps

PUBLIC = "http://localhost:8000"
ADMIN = "https://admin.example.test"
REDIRECT = "https://claude.ai/api/mcp/auth_callback"
RESOURCE = f"{PUBLIC}/mcp"
PASSWORD = "correct-horse-battery-staple"
MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}},
}


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(public_url=PUBLIC, data_dir=tmp_path, cache_ttl=0, admin_url=ADMIN)


class Env:
    def __init__(self, components, public, admin, public_client, admin_client):
        self.c = components
        self.public_app = public
        self.admin_app = admin
        self.public = public_client
        self.admin = admin_client

    def add_user(self, username="alice", *, tools=None, quota=None, password=PASSWORD, expires_at=None):
        user = self.c.users.create(username, display_name=username.title(), tools=tools, daily_quota=quota, expires_at=expires_at)
        self.c.users.set_password(user.id, hash_password(password))
        return self.c.users.get(user.id)


@pytest.fixture
async def env(settings):
    db = Database(settings.db_path)
    components, public, admin = build_apps(settings, db)
    starlette_app = public.app  # unwrap RegisterRateLimit for lifespan
    try:
        async with starlette_app.router.lifespan_context(starlette_app):
            pt = httpx.ASGITransport(app=public, client=("203.0.113.7", 1234))
            at = httpx.ASGITransport(app=admin, client=("198.51.100.9", 4321))
            async with httpx.AsyncClient(transport=pt, base_url=PUBLIC) as pc, httpx.AsyncClient(
                transport=at, base_url=ADMIN, headers={"Origin": ADMIN}
            ) as ac:
                yield Env(components, public, admin, pc, ac)
    finally:
        db.close()


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, challenge


async def register(client, redirect=REDIRECT, name="Claude") -> httpx.Response:
    return await client.post(
        "/register",
        json={
            "redirect_uris": [redirect],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "client_name": name,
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


async def login_request(client, client_id, resource=RESOURCE) -> tuple[str, str]:
    verifier, challenge = pkce()
    resp = await start_authorize(client, client_id, challenge, resource)
    assert resp.status_code == 302, resp.text
    req = parse_qs(urlparse(resp.headers["location"]).query)["req"][0]
    return req, verifier


async def connect(client, username="alice", password=PASSWORD) -> dict:
    """Full OAuth flow for a user; returns token response + client_id."""
    client_id = (await register(client)).json()["client_id"]
    req, verifier = await login_request(client, client_id)
    done = await client.post("/login", data={"req": req, "username": username, "password": password})
    assert done.status_code == 302, done.text
    code = parse_qs(urlparse(done.headers["location"]).query)["code"][0]
    tok = await client.post(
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
    assert tok.status_code == 200, tok.text
    return {**tok.json(), "client_id": client_id}


def bearer(token: str) -> dict:
    return {**MCP_HEADERS, "Authorization": f"Bearer {token}"}


async def rpc(client, token, method, params=None, id_=2):
    return await client.post(
        "/mcp", json={"jsonrpc": "2.0", "id": id_, "method": method, "params": params or {}}, headers=bearer(token)
    )
