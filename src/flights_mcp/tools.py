"""MCP tool definitions."""

import re
import typing
from datetime import date, timedelta
from functools import partial
from typing import Annotated, Any, Literal

import anyio
from fast_flights import FlightQuery, Passengers, create_query
from fast_flights.querying import Query
from fast_flights.types import Currency, Language
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import ToolAnnotations
from pydantic import BaseModel, Field

from . import airports
from .access import AccessControl
from .config import Settings
from .scraper import FlightScraper, ScrapeError, normalize, sort_options

SeatClass = Literal["economy", "premium-economy", "business", "first"]
SortOrder = Literal["best", "price", "duration"]

MAX_DAYS_AHEAD = 331
MAX_DATE_SCAN = 7
VALID_LANGUAGES = frozenset(typing.get_args(Language))
VALID_CURRENCIES = frozenset(typing.get_args(Currency))
_IATA = re.compile(r"^[A-Z]{3}$")
_AIRLINE = re.compile(r"^([A-Z0-9]{2}|ONEWORLD|SKYTEAM|STAR_ALLIANCE)$")

READ_ONLY = ToolAnnotations(readOnlyHint=True, openWorldHint=True, idempotentHint=True)
LOCAL_READ_ONLY = ToolAnnotations(readOnlyHint=True, openWorldHint=False, idempotentHint=True)

INSTRUCTIONS = """\
Google Flights search (scraped via fast-flights).
- Airports must be 3-letter IATA codes. If the user names a city, call find_airport first
  (it works best with English or local city names, e.g. "Munich", "Lisboa").
- Dates are ISO (YYYY-MM-DD). Prices are in the currency stated in each result.
- Round-trip results list outbound flights only; the price is the round-trip total.
- Always give the user the google_flights_url so they can verify and book.
"""

# -- validation helpers -------------------------------------------------------


def _airport(code: str, field: str) -> str:
    value = code.strip().upper()
    if not _IATA.match(value):
        raise ToolError(f"{field} must be a 3-letter IATA airport code (got {code!r}). Use find_airport.")
    return value


def _date(value: str, field: str) -> date:
    try:
        parsed = date.fromisoformat(value.strip())
    except ValueError as exc:
        raise ToolError(f"{field} must be an ISO date YYYY-MM-DD (got {value!r})") from exc
    today = date.today()
    if parsed < today - timedelta(days=1):
        raise ToolError(f"{field} {parsed} is in the past")
    if parsed > today + timedelta(days=MAX_DAYS_AHEAD):
        raise ToolError(f"{field} {parsed} is more than {MAX_DAYS_AHEAD} days ahead; Google Flights has no fares yet")
    return parsed


def _hour(value: int | None, field: str) -> int | None:
    if value is not None and not 0 <= value <= 23:
        raise ToolError(f"{field} must be between 0 and 23")
    return value


def _airlines(values: list[str] | None) -> list[str] | None:
    if not values:
        return None
    cleaned = [v.strip().upper().replace(" ", "_") for v in values if v.strip()]
    for value in cleaned:
        if not _AIRLINE.match(value):
            raise ToolError(
                f"Invalid airline {value!r}: use 2-character IATA airline codes (e.g. LH, TP) "
                "or ONEWORLD / SKYTEAM / STAR_ALLIANCE"
            )
    return cleaned or None


class GooglePassengers(Passengers):
    """Passengers with the codes Google uses; fast-flights swaps the two infant codes."""

    ADULT, CHILD, INFANT_ON_LAP, INFANT_IN_SEAT = 1, 2, 3, 4

    def pb(self) -> list[int]:
        return [
            *[self.ADULT] * self.adults,
            *[self.CHILD] * self.children,
            *[self.INFANT_ON_LAP] * self.infants_on_lap,
            *[self.INFANT_IN_SEAT] * self.infants_in_seat,
        ]


def _passengers(adults: int, children: int, infants_in_seat: int, infants_on_lap: int) -> Passengers:
    counts = (adults, children, infants_in_seat, infants_on_lap)
    if any(c < 0 for c in counts):
        raise ToolError("Passenger counts cannot be negative")
    if adults < 1:
        raise ToolError("At least one adult is required")
    if sum(counts) > 9:
        raise ToolError("At most 9 passengers per search")
    if infants_on_lap > adults:
        raise ToolError("Each infant on lap needs one adult")
    return GooglePassengers(
        adults=adults, children=children, infants_in_seat=infants_in_seat, infants_on_lap=infants_on_lap
    )


def _legs(
    src: str,
    dst: str,
    out: date,
    ret: date | None,
    *,
    earliest_departure_hour: int | None = None,
    latest_departure_hour: int | None = None,
    **filters: Any,
) -> list[FlightQuery]:
    """Outbound leg plus, with `ret`, the return leg. Departure hours apply to the outbound leg only."""
    legs = [
        FlightQuery(
            date=out.isoformat(), from_airport=src, to_airport=dst,
            earliest_departure_hour=earliest_departure_hour, latest_departure_hour=latest_departure_hour, **filters,
        )
    ]
    if ret:
        legs.append(FlightQuery(date=ret.isoformat(), from_airport=dst, to_airport=src, **filters))
    return legs


class Locale:
    def __init__(self, settings: Settings, currency: str | None, language: str | None) -> None:
        self.currency = (currency or settings.default_currency).strip().upper()
        self.language = (language or settings.default_language).strip()
        if self.currency not in VALID_CURRENCIES:
            raise ToolError(f"Unsupported currency {self.currency!r}")
        if self.language not in VALID_LANGUAGES:
            raise ToolError(f"Unsupported language {self.language!r}; examples: de, en-GB, en-US, fr, es")


def _unknown_airport_notes(*codes: str) -> list[str]:
    known = airports.iata_codes()
    return [
        f"{code} is not in the bundled airport list; double-check the code."
        for code in dict.fromkeys(codes)
        if code not in known
    ]


def _search_summary(**kwargs: Any) -> dict[str, Any]:
    return {k: v for k, v in kwargs.items() if v not in (None, [], False)}


class Leg(BaseModel):
    origin: Annotated[str, Field(description="IATA code of the departure airport")]
    destination: Annotated[str, Field(description="IATA code of the arrival airport")]
    date: Annotated[str, Field(description="Departure date YYYY-MM-DD")]


# -- registration --------------------------------------------------------------


def register_tools(server: MCPServer, scraper: FlightScraper, settings: Settings, access: AccessControl) -> None:
    async def search_all(queries: list[Query]) -> list[list[dict[str, Any]] | ScrapeError]:
        """Run searches concurrently. Only searches that Google answers count against the quota."""
        access.charge(sum(not scraper.is_cached(query) for query in queries))
        outcomes: list[list[dict[str, Any]] | ScrapeError] = [[] for _ in queries]

        async def run(index: int, query: Query) -> None:
            try:
                outcomes[index] = [normalize(f, query.currency) for f in await scraper.search(query)]
            except ScrapeError as exc:
                access.refund(1)
                outcomes[index] = exc

        async with anyio.create_task_group() as tg:
            for index, query in enumerate(queries):
                tg.start_soon(run, index, query)
        return outcomes

    @server.tool(
        title="Search flights",
        description=(
            "Search Google Flights for one-way or round-trip flights between two airports. "
            "Returns priced itineraries plus a Google Flights link for booking."
        ),
        annotations=READ_ONLY,
    )
    async def search_flights(
        origin: Annotated[str, Field(description="Departure airport IATA code, e.g. FRA")],
        destination: Annotated[str, Field(description="Arrival airport IATA code, e.g. LIS")],
        departure_date: Annotated[str, Field(description="Outbound date YYYY-MM-DD")],
        return_date: Annotated[str | None, Field(description="Return date YYYY-MM-DD; omit for one-way")] = None,
        adults: Annotated[int, Field(ge=1, le=9)] = 1,
        children: Annotated[int, Field(ge=0, le=8)] = 0,
        infants_in_seat: Annotated[int, Field(ge=0, le=8)] = 0,
        infants_on_lap: Annotated[int, Field(ge=0, le=8)] = 0,
        seat: SeatClass = "economy",
        max_stops: Annotated[int | None, Field(ge=0, le=2, description="0 = nonstop only")] = None,
        airlines: Annotated[
            list[str] | None,
            Field(description="Only these airlines/alliances: IATA codes (LH, TP) or ONEWORLD/SKYTEAM/STAR_ALLIANCE"),
        ] = None,
        earliest_departure_hour: Annotated[int | None, Field(description="Outbound: earliest local departure hour 0-23")] = None,
        latest_departure_hour: Annotated[int | None, Field(description="Outbound: latest local departure hour 0-23")] = None,
        max_duration_minutes: Annotated[int | None, Field(ge=30, description="Max total travel time per direction")] = None,
        max_price: Annotated[int | None, Field(ge=1, description="Max price in the selected currency")] = None,
        carry_on_bags: Annotated[int, Field(ge=0, le=1)] = 0,
        checked_bags: Annotated[int, Field(ge=0, le=2)] = 0,
        exclude_basic_economy: bool = False,
        currency: Annotated[str | None, Field(description=f"ISO currency, default {settings.default_currency}")] = None,
        language: Annotated[str | None, Field(description=f"Result language, default {settings.default_language}")] = None,
        sort: Annotated[SortOrder, Field(description="best = Google's ranking")] = "best",
        limit: Annotated[int, Field(ge=1, le=30)] = 10,
    ) -> dict[str, Any]:
        src = _airport(origin, "origin")
        dst = _airport(destination, "destination")
        if src == dst:
            raise ToolError("origin and destination must differ")
        out_date = _date(departure_date, "departure_date")
        ret_date = _date(return_date, "return_date") if return_date else None
        if ret_date and ret_date < out_date:
            raise ToolError("return_date must not be before departure_date")
        locale = Locale(settings, currency, language)
        pax = _passengers(adults, children, infants_in_seat, infants_on_lap)
        carriers = _airlines(airlines)

        legs = _legs(
            src, dst, out_date, ret_date,
            earliest_departure_hour=_hour(earliest_departure_hour, "earliest_departure_hour"),
            latest_departure_hour=_hour(latest_departure_hour, "latest_departure_hour"),
            max_stops=max_stops, airlines=carriers, max_duration_minutes=max_duration_minutes,
        )
        query = create_query(
            flights=legs,
            seat=seat,
            trip="round-trip" if ret_date else "one-way",
            passengers=pax,
            language=locale.language,
            currency=locale.currency,
            max_price=max_price,
            carry_on_bags=carry_on_bags,
            checked_bags=checked_bags,
            exclude_basic_economy=exclude_basic_economy,
        )
        [outcome] = await search_all([query])
        if isinstance(outcome, ScrapeError):
            raise ToolError(str(outcome)) from outcome
        options = sort_options(outcome, sort)
        notes = _unknown_airport_notes(src, dst)
        if ret_date:
            notes.append(
                "Round trip: prices are round-trip totals; only outbound flights are listed. "
                "Choose the return flight on Google Flights via google_flights_url."
            )
        if not options:
            notes.append("No flights found for these criteria.")
        return {
            "search": _search_summary(
                origin=src,
                destination=dst,
                departure_date=out_date.isoformat(),
                return_date=ret_date.isoformat() if ret_date else None,
                passengers=_search_summary(
                    adults=adults, children=children, infants_in_seat=infants_in_seat, infants_on_lap=infants_on_lap
                ),
                seat=seat,
                currency=locale.currency,
                sort=sort,
            ),
            "google_flights_url": query.url(),
            "total_found": len(options),
            "options": options[:limit],
            "notes": notes,
        }

    @server.tool(
        title="Cheapest dates",
        description=(
            f"Compare prices across up to {MAX_DATE_SCAN} departure dates for one route "
            "(optionally round-trip with a fixed trip length) and return the cheapest option per date."
        ),
        annotations=READ_ONLY,
    )
    async def cheapest_dates(
        origin: Annotated[str, Field(description="Departure airport IATA code")],
        destination: Annotated[str, Field(description="Arrival airport IATA code")],
        start_date: Annotated[str, Field(description="First departure date YYYY-MM-DD")],
        end_date: Annotated[str, Field(description=f"Last departure date YYYY-MM-DD (max {MAX_DATE_SCAN} days in range)")],
        trip_length_days: Annotated[
            int | None, Field(ge=1, le=60, description="If set: round trip returning this many days later")
        ] = None,
        adults: Annotated[int, Field(ge=1, le=9)] = 1,
        seat: SeatClass = "economy",
        max_stops: Annotated[int | None, Field(ge=0, le=2)] = None,
        airlines: list[str] | None = None,
        max_duration_minutes: Annotated[int | None, Field(ge=30)] = None,
        exclude_basic_economy: bool = False,
        currency: str | None = None,
        language: str | None = None,
    ) -> dict[str, Any]:
        src = _airport(origin, "origin")
        dst = _airport(destination, "destination")
        if src == dst:
            raise ToolError("origin and destination must differ")
        first = _date(start_date, "start_date")
        last = _date(end_date, "end_date")
        if last < first:
            raise ToolError("end_date must not be before start_date")
        span = (last - first).days + 1
        if span > MAX_DATE_SCAN:
            raise ToolError(f"Date range covers {span} days; at most {MAX_DATE_SCAN} are allowed per call")
        if trip_length_days and last + timedelta(days=trip_length_days) > date.today() + timedelta(days=MAX_DAYS_AHEAD):
            raise ToolError("Return dates would be too far in the future")
        locale = Locale(settings, currency, language)
        pax = _passengers(adults, 0, 0, 0)
        carriers = _airlines(airlines)
        build = partial(
            create_query, seat=seat, trip="round-trip" if trip_length_days else "one-way", passengers=pax,
            language=locale.language, currency=locale.currency, exclude_basic_economy=exclude_basic_economy,
        )
        days = [first + timedelta(days=offset) for offset in range(span)]
        returns = [day + timedelta(days=trip_length_days) if trip_length_days else None for day in days]
        queries = [
            build(flights=_legs(
                src, dst, day, ret, max_stops=max_stops, airlines=carriers, max_duration_minutes=max_duration_minutes,
            ))
            for day, ret in zip(days, returns)
        ]

        def entry_for(day: date, ret: date | None, query: Query, outcome: list[dict[str, Any]] | ScrapeError) -> dict[str, Any]:
            entry: dict[str, Any] = {"date": day.isoformat()}
            if ret:
                entry["return_date"] = ret.isoformat()
            if isinstance(outcome, ScrapeError):
                return {**entry, "error": str(outcome)}
            priced = [o for o in outcome if o["price"] is not None]
            if priced:
                best = min(priced, key=lambda o: o["price"])
                fields = ("price", "airlines", "stops", "departure", "arrival", "total_duration_min")
                entry.update({field: best[field] for field in fields})
            else:
                entry["price"] = None
            return {**entry, "options_found": len(priced), "google_flights_url": query.url()}

        dates = [entry_for(*item) for item in zip(days, returns, queries, await search_all(queries))]
        priced_dates = [d for d in dates if d.get("price") is not None]
        cheapest = min(priced_dates, key=lambda d: d["price"]) if priced_dates else None
        errors = [d for d in dates if "error" in d]
        if errors and len(errors) == len(dates):
            raise ToolError(f"All searches failed: {errors[0]['error']}")
        notes = _unknown_airport_notes(src, dst)
        if trip_length_days:
            notes.append("Prices are round-trip totals.")
        return {
            "search": _search_summary(
                origin=src, destination=dst, start_date=first.isoformat(), end_date=last.isoformat(),
                trip_length_days=trip_length_days, adults=adults, seat=seat, currency=locale.currency,
            ),
            "cheapest": cheapest,
            "dates": dates,
            "notes": notes,
        }

    @server.tool(
        title="Multi-city search",
        description=(
            "Search a multi-city itinerary (2-6 legs). Each leg is searched separately as a one-way ticket; "
            "also returns a Google Flights link for the combined multi-city ticket."
        ),
        annotations=READ_ONLY,
    )
    async def multi_city(
        legs: Annotated[list[Leg], Field(min_length=2, max_length=6, description="Ordered legs of the trip")],
        adults: Annotated[int, Field(ge=1, le=9)] = 1,
        children: Annotated[int, Field(ge=0, le=8)] = 0,
        seat: SeatClass = "economy",
        max_stops: Annotated[int | None, Field(ge=0, le=2)] = None,
        airlines: list[str] | None = None,
        exclude_basic_economy: bool = False,
        currency: str | None = None,
        language: str | None = None,
        sort: SortOrder = "price",
        per_leg_limit: Annotated[int, Field(ge=1, le=10)] = 5,
    ) -> dict[str, Any]:
        locale = Locale(settings, currency, language)
        pax = _passengers(adults, children, 0, 0)
        carriers = _airlines(airlines)
        parsed: list[tuple[str, str, date]] = []
        for index, leg in enumerate(legs, start=1):
            src = _airport(leg.origin, f"legs[{index}].origin")
            dst = _airport(leg.destination, f"legs[{index}].destination")
            if src == dst:
                raise ToolError(f"Leg {index}: origin and destination must differ")
            day = _date(leg.date, f"legs[{index}].date")
            if parsed and day < parsed[-1][2]:
                raise ToolError(f"Leg {index} departs before leg {index - 1}")
            parsed.append((src, dst, day))

        build = partial(
            create_query, seat=seat, passengers=pax,
            language=locale.language, currency=locale.currency, exclude_basic_economy=exclude_basic_economy,
        )
        flights = [_legs(src, dst, day, None, max_stops=max_stops, airlines=carriers) for src, dst, day in parsed]
        combined = build(flights=[leg for [leg] in flights], trip="multi-city")
        queries = [build(flights=leg, trip="one-way") for leg in flights]

        results: list[dict[str, Any]] = []
        for index, ((src, dst, day), query, outcome) in enumerate(zip(parsed, queries, await search_all(queries)), start=1):
            entry: dict[str, Any] = {"leg": index, "origin": src, "destination": dst, "date": day.isoformat()}
            if isinstance(outcome, ScrapeError):
                entry["error"] = str(outcome)
            else:
                options = sort_options(outcome, sort)
                entry["cheapest_price"] = min((o["price"] for o in options if o["price"] is not None), default=None)
                entry["total_found"] = len(options)
                entry["options"] = options[:per_leg_limit]
                entry["google_flights_url"] = query.url()
            results.append(entry)

        if all("error" in r for r in results):
            raise ToolError(f"All leg searches failed: {results[0]['error']}")
        cheapest = [r.get("cheapest_price") for r in results]
        total = sum(cheapest) if all(c is not None for c in cheapest) else None  # type: ignore[arg-type]
        notes = _unknown_airport_notes(*(code for p in parsed for code in p[:2]))
        notes.append(
            "Leg prices are separate one-way tickets. A single multi-city ticket may cost more or less; "
            "check google_flights_url for the combined fare."
        )
        return {
            "search": _search_summary(
                legs=[{"origin": s, "destination": d, "date": day.isoformat()} for s, d, day in parsed],
                adults=adults, children=children, seat=seat, currency=locale.currency,
            ),
            "google_flights_url": combined.url(),
            "cheapest_separate_tickets_total": total,
            "currency": locale.currency,
            "legs": results,
            "notes": notes,
        }

    @server.tool(
        title="Find airport",
        description=(
            "Look up IATA airport codes by city, airport name or code (offline list of airports with "
            "scheduled service). Use before searching when the user gives a city name."
        ),
        annotations=LOCAL_READ_ONLY,
    )
    async def find_airport(
        query: Annotated[str, Field(min_length=2, max_length=80, description="City, airport name or IATA code, e.g. 'Munich'")],
        country: Annotated[str | None, Field(max_length=80, description="Optional country name or ISO code filter, e.g. 'DE'")] = None,
        limit: Annotated[int, Field(ge=1, le=25)] = 10,
    ) -> dict[str, Any]:
        access.charge(0)  # no Google request; still requires a valid user
        matches = airports.search(query, limit=limit, country=country)
        result: dict[str, Any] = {"query": query, "airports": [a.as_dict() for a in matches]}
        if not matches:
            result["notes"] = ["No match. Try the English or local city name, or the airport name."]
        return result
