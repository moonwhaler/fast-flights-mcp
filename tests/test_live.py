"""Live smoke test against Google Flights. Run with: uv run pytest -m live"""

from datetime import date, timedelta

import pytest
from fast_flights import FlightQuery, create_query

from flights_mcp.config import DEFAULT_CONSENT_COOKIE
from flights_mcp.scraper import FlightScraper

pytestmark = [pytest.mark.live, pytest.mark.anyio]


@pytest.mark.parametrize("round_trip", [False, True])
async def test_live_search(round_trip):
    out = date.today() + timedelta(days=40)
    legs = [FlightQuery(date=out.isoformat(), from_airport="FRA", to_airport="LIS")]
    if round_trip:
        legs.append(FlightQuery(date=(out + timedelta(days=7)).isoformat(), from_airport="LIS", to_airport="FRA"))
    query = create_query(
        flights=legs, trip="round-trip" if round_trip else "one-way", language="de", currency="EUR"
    )
    scraper = FlightScraper(consent_cookie=DEFAULT_CONSENT_COOKIE, cache_ttl=0)
    flights = await scraper.search(query)
    assert any(f.price for f in flights), "expected at least one priced itinerary"
