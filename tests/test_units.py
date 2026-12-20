import time
from datetime import date, timedelta

import pytest
from fast_flights.model import Airport, CarbonEmission, Flights, SimpleDatetime, SingleFlight
from mcp.server.mcpserver.exceptions import ToolError

from flights_mcp import airports
from flights_mcp.auth.store import Store
from flights_mcp.db import Database
from flights_mcp.throttle import SlidingWindow, account_delay
from flights_mcp.scraper import normalize, sort_options
from flights_mcp.tools import _airlines, _airport, _date, _passengers
from flights_mcp.users import UserStore


def seg(src, dst, dep, arr, minutes):
    return SingleFlight(
        from_airport=Airport(name=src, code=src),
        to_airport=Airport(name=dst, code=dst),
        departure=SimpleDatetime(date=dep[:3], time=dep[3:]),
        arrival=SimpleDatetime(date=arr[:3], time=arr[3:]),
        duration=minutes,
        plane_type="A320",
    )


def test_normalize_connection_with_overnight_layover():
    flight = Flights(
        type="multi",
        price=248,
        airlines=["Lufthansa", "SWISS"],
        flights=[
            seg("FRA", "ZRH", (2026, 12, 30, 21, 0), (2026, 12, 30, 21, 55), 55),
            seg("ZRH", "LIS", (2026, 12, 31, 9, 35), (2026, 12, 31, 11, 35), 180),
        ],
        carbon=CarbonEmission(typical_on_route=150000, emission=171000),
    )
    out = normalize(flight, "EUR")
    assert out["price"] == 248 and out["currency"] == "EUR"
    assert out["stops"] == 1
    assert out["layovers"] == [{"airport": "ZRH", "minutes": 700}]
    assert out["total_duration_min"] == 55 + 700 + 180
    assert out["departure"] == "2026-12-30T21:00" and out["arrival"] == "2026-12-31T11:35"
    assert out["co2_kg"] == 171 and out["co2_typical_kg"] == 150


def test_normalize_airport_change_flagged():
    flight = Flights(
        type="X",
        price=None,
        airlines=["X"],
        flights=[
            seg("MUC", "LHR", (2026, 12, 1, 8, 0), (2026, 12, 1, 9, 0), 120),
            seg("LGW", "DUB", (2026, 12, 1, 13, 0), (2026, 12, 1, 14, 20), 80),
        ],
        carbon=CarbonEmission(typical_on_route=0, emission=0),
    )
    out = normalize(flight, "EUR")
    assert out["layovers"][0]["airport_change"] == "LHR -> LGW"
    assert out["co2_kg"] is None


def test_sort_by_price_puts_unpriced_last():
    options = [{"price": None, "total_duration_min": 1}, {"price": 300, "total_duration_min": 2}, {"price": 100, "total_duration_min": 3}]
    assert [o["price"] for o in sort_options(options, "price")] == [100, 300, None]
    assert [o["total_duration_min"] for o in sort_options(options, "duration")] == [1, 2, 3]
    assert sort_options(options, "best") == options


def test_airport_search():
    assert airports.search("München")[0].iata == "MUC"
    assert airports.search("lis")[0].iata == "LIS"
    assert {"JFK", "LGA", "EWR"} <= {a.iata for a in airports.search("new york", 6)}
    assert all(a.country_code == "DE" for a in airports.search("berlin", country="DE"))
    assert airports.search("zzzzqqq") == []


def test_validation_helpers():
    assert _airport(" fra ", "origin") == "FRA"
    with pytest.raises(ToolError):
        _airport("Frankfurt", "origin")
    with pytest.raises(ToolError):
        _date("2020-01-01", "d")
    with pytest.raises(ToolError):
        _date((date.today() + timedelta(days=400)).isoformat(), "d")
    assert _date((date.today() - timedelta(days=1)).isoformat(), "d")  # timezone tolerance
    with pytest.raises(ToolError):
        _date("30.12.2026", "d")
    assert _airlines(["lh", "star alliance"]) == ["LH", "STAR_ALLIANCE"]
    with pytest.raises(ToolError):
        _airlines(["Lufthansa"])
    with pytest.raises(ToolError):
        _passengers(1, 0, 0, 2)
    with pytest.raises(ToolError):
        _passengers(5, 5, 0, 0)


def test_throttle_window():
    throttle = SlidingWindow(limit=2, window=1)
    throttle.hit("a")
    assert not throttle.blocked("a")
    throttle.hit("a")
    assert throttle.blocked("a") and not throttle.blocked("b")
    time.sleep(1.1)
    assert not throttle.blocked("a")
    assert account_delay(1) == 0 and 0 < account_delay(4) <= 8 and account_delay(50) == 8


def test_store_client_cap_evicts_only_idle_clients(tmp_path):
    db = Database(tmp_path / "db.sqlite3")
    store = Store(db)
    user = UserStore(db).create("alice")
    for name in ("connected", "older", "old", "recent"):
        store.add_client(name, {"client_id": name}, max_clients=10)
    store.issue_tokens(
        user_id=user.id, client_id="connected", scopes=["flights"], resource=None,
        access_token="a", access_expires_at=2**40, refresh_token="r", refresh_expires_at=2**40,
    )
    for age, name in ((9000, "connected"), (8000, "older"), (7000, "old")):
        db.execute("UPDATE clients SET last_used_at = last_used_at - ? WHERE client_id = ?", (age, name))

    def remaining():
        return {r["client_id"] for r in db.all("SELECT client_id FROM clients")}

    store.add_client("new1", {"client_id": "new1"}, max_clients=4)
    assert remaining() == {"connected", "old", "recent", "new1"}
    store.add_client("new2", {"client_id": "new2"}, max_clients=2)
    assert remaining() == {"connected", "recent", "new1", "new2"}
    db.close()
