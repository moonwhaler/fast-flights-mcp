"""Per-user tool permissions, quota and activity logging on /mcp (no network)."""

import json

import pytest

from tests.conftest import bearer, connect, rpc

pytestmark = pytest.mark.anyio

MODERN = "2026-07-28"


def payload(resp) -> dict:
    text = resp.text
    if text.lstrip().startswith("{"):
        return json.loads(text)
    data = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
    return json.loads(data[-1])


async def modern(client, token, method, params=None, id_=7):
    body = {
        "jsonrpc": "2.0",
        "id": id_,
        "method": method,
        "params": {
            **(params or {}),
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": MODERN,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "0"},
            },
        },
    }
    headers = {**bearer(token), "MCP-Protocol-Version": MODERN, "Mcp-Method": method}
    if method == "tools/call":
        headers["Mcp-Name"] = params["name"]
    return await client.post("/mcp", json=body, headers=headers)


async def test_tools_list_is_filtered_per_user(env):
    env.add_user("alice", tools=["find_airport", "search_flights"])
    tok = (await connect(env.public))["access_token"]
    names = {t["name"] for t in payload(await rpc(env.public, tok, "tools/list"))["result"]["tools"]}
    assert names == {"find_airport", "search_flights"}


async def test_tools_list_filtered_on_modern_protocol(env):
    env.add_user("alice", tools=["find_airport"])
    tok = (await connect(env.public))["access_token"]
    resp = await modern(env.public, tok, "tools/list")
    assert resp.status_code == 200, resp.text
    names = {t["name"] for t in payload(resp)["result"]["tools"]}
    assert names == {"find_airport"}
    call = await modern(env.public, tok, "tools/call", {"name": "cheapest_dates", "arguments": {}})
    body = payload(call)
    assert body.get("result", {}).get("isError") or "error" in body


async def test_forbidden_tool_is_denied_and_logged(env):
    env.add_user("alice", tools=["find_airport"])
    tok = (await connect(env.public))["access_token"]
    resp = await rpc(env.public, tok, "tools/call", {"name": "cheapest_dates", "arguments": {}})
    result = payload(resp)["result"]
    assert result["isError"] and "don't have access" in result["content"][0]["text"]
    rows, _ = env.c.users.activity(kind="tool")
    assert rows[0]["status"] == "denied" and rows[0]["tool"] == "cheapest_dates"


async def test_allowed_tool_works_and_is_logged(env):
    env.add_user("alice", tools=["find_airport"])
    tok = (await connect(env.public))["access_token"]
    resp = await rpc(env.public, tok, "tools/call", {"name": "find_airport", "arguments": {"query": "München"}})
    result = payload(resp)["result"]
    assert not result["isError"] and "MUC" in json.dumps(result)
    rows, _ = env.c.users.activity(kind="tool")
    assert rows[0]["status"] == "ok" and "München" in rows[0]["summary"] and "match" in rows[0]["summary"]
    assert env.c.users.usage_today(env.c.users.by_username("alice").id) == 0  # airport lookup is free


async def test_quota_blocks_before_scraping(env):
    env.add_user("alice", quota=0)
    tok = (await connect(env.public))["access_token"]
    resp = await rpc(
        env.public, tok, "tools/call",
        {"name": "search_flights", "arguments": {"origin": "FRA", "destination": "LIS", "departure_date": "2099-01-01"}},
    )
    result = payload(resp)["result"]
    assert result["isError"]  # 2099 is invalid → validation error, costs nothing
    from datetime import date, timedelta

    day = (date.today() + timedelta(days=30)).isoformat()
    resp = await rpc(
        env.public, tok, "tools/call",
        {"name": "search_flights", "arguments": {"origin": "FRA", "destination": "LIS", "departure_date": day}},
    )
    result = payload(resp)["result"]
    assert result["isError"] and "Daily limit reached" in result["content"][0]["text"]
    rows, _ = env.c.users.activity(kind="tool", status="quota")
    assert len(rows) == 1


async def test_cheapest_dates_charges_per_day(env):
    alice = env.add_user("alice", quota=2)
    tok = (await connect(env.public))["access_token"]
    from datetime import date, timedelta

    start = date.today() + timedelta(days=30)
    resp = await rpc(
        env.public, tok, "tools/call",
        {"name": "cheapest_dates", "arguments": {"origin": "FRA", "destination": "LIS",
                                                 "start_date": start.isoformat(), "end_date": (start + timedelta(days=2)).isoformat()}},
    )
    result = payload(resp)["result"]
    assert result["isError"] and "needs 3 searches" in result["content"][0]["text"]
    assert env.c.users.usage_today(alice.id) == 0


def test_try_charge_is_atomic_and_bounded(settings):
    from flights_mcp.db import Database
    from flights_mcp.users import UserStore

    db = Database(settings.db_path)
    users = UserStore(db, default_quota=5)
    user = users.create("carol")
    results = [users.try_charge(user.id, 2)[0] for _ in range(4)]
    assert results == [True, True, False, False]
    assert users.usage_today(user.id) == 4
    assert users.try_charge(user.id, 1) == (True, 5, 5)
    db.close()
