"""MCP search tools end to end with a fake Google (no network)."""

from dataclasses import replace
from datetime import date, timedelta

import pytest
from fast_flights.model import Airport, CarbonEmission, Flights, SimpleDatetime, SingleFlight

from flights_mcp.scraper import FlightScraper, ScrapeError
from flights_mcp.tools import _passengers
from tests.conftest import connect, rpc
from tests.test_access import payload

pytestmark = pytest.mark.anyio

START = date.today() + timedelta(days=30)


@pytest.fixture
def settings(settings):
    return replace(settings, cache_ttl=900)


def flight(price, src="FRA", dst="LIS") -> Flights:
    segment = SingleFlight(
        from_airport=Airport(name=src, code=src),
        to_airport=Airport(name=dst, code=dst),
        departure=SimpleDatetime(date=(2027, 1, 30), time=(9, 0)),
        arrival=SimpleDatetime(date=(2027, 1, 30), time=(11, 0)),
        duration=180,
        plane_type="A320",
    )
    return Flights(
        type="LH", price=price, airlines=["Lufthansa"], flights=[segment],
        carbon=CarbonEmission(typical_on_route=150000, emission=171000),
    )


@pytest.fixture
def google(monkeypatch):
    """Answers each search with the price set for its first date; an exception is raised instead."""
    answers: dict[str, object] = {}
    searched: list[str] = []

    def fetch(self, query):
        day = query.flight_data[0].date
        searched.append(day)
        answer = answers.get(day, 100)
        if isinstance(answer, Exception):
            raise answer
        return [flight(answer + 50), flight(None), flight(answer)]

    monkeypatch.setattr(FlightScraper, "_fetch_sync", fetch)
    return answers, searched


async def call(env, token, tool, **arguments):
    return payload(await rpc(env.public, token, "tools/call", {"name": tool, "arguments": arguments}))["result"]


def day(offset: int) -> str:
    return (START + timedelta(days=offset)).isoformat()


async def test_search_flights_sorts_limits_and_serves_repeats_for_free(env, google):
    alice = env.add_user("alice")
    token = (await connect(env.public))["access_token"]
    args = {"origin": "FRA", "destination": "LIS", "departure_date": day(0), "return_date": day(7), "sort": "price", "limit": 2}
    for _ in range(2):
        result = (await call(env, token, "search_flights", **args))["structuredContent"]
        assert result["total_found"] == 3 and [o["price"] for o in result["options"]] == [100, 150]
        assert "round-trip totals" in result["notes"][0]
    assert len(google[1]) == 1 and env.c.users.usage_today(alice.id) == 1


async def test_failed_search_is_refunded(env, google):
    alice = env.add_user("alice")
    token = (await connect(env.public))["access_token"]
    google[0][day(0)] = ScrapeError("Google is down")
    result = await call(env, token, "search_flights", origin="FRA", destination="LIS", departure_date=day(0))
    assert result["isError"] and "Google is down" in result["content"][0]["text"]
    assert env.c.users.usage_today(alice.id) == 0


async def test_cheapest_dates_reports_failed_days(env, google):
    alice = env.add_user("alice")
    token = (await connect(env.public))["access_token"]
    google[0].update({day(0): 300, day(1): ScrapeError("blocked"), day(2): 200})
    result = (await call(
        env, token, "cheapest_dates", origin="FRA", destination="LIS", start_date=day(0), end_date=day(2), trip_length_days=5,
    ))["structuredContent"]
    assert [d["date"] for d in result["dates"]] == [day(0), day(1), day(2)]
    assert result["dates"][1] == {"date": day(1), "return_date": day(6), "error": "blocked"}
    assert result["cheapest"]["date"] == day(2) and result["cheapest"]["price"] == 200
    assert env.c.users.usage_today(alice.id) == 2


async def test_multi_city_totals_legs(env, google):
    alice = env.add_user("alice")
    token = (await connect(env.public))["access_token"]
    google[0].update({day(0): 100, day(3): 70})
    legs = [{"origin": "FRA", "destination": "LIS", "date": day(0)}, {"origin": "OPO", "destination": "FRA", "date": day(3)}]
    result = (await call(env, token, "multi_city", legs=legs))["structuredContent"]
    assert result["cheapest_separate_tickets_total"] == 170
    assert [(leg["leg"], leg["origin"], leg["cheapest_price"]) for leg in result["legs"]] == [(1, "FRA", 100), (2, "OPO", 70)]
    assert env.c.users.usage_today(alice.id) == 2


async def test_find_airport_rejects_long_queries(env):
    env.add_user("alice")
    token = (await connect(env.public))["access_token"]
    assert (await call(env, token, "find_airport", query="lorem ipsum " * 100))["isError"]


def test_infants_use_the_codes_google_expects():
    # Google: 1 = adult, 2 = child, 3 = infant on lap, 4 = infant in own seat
    assert _passengers(2, 1, 0, 2).pb() == [1, 1, 2, 3, 3]
    assert _passengers(1, 0, 2, 0).pb() == [1, 4, 4]
