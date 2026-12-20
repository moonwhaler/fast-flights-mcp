"""Google Flights scraping on top of fast-flights, with EU consent handling,
caching, concurrency limiting and result normalization."""

from __future__ import annotations

import json
import logging
import random
import re
import threading
import time
from collections import OrderedDict
from datetime import datetime
from typing import Any

import anyio
from fast_flights import FlightsNotFound
from fast_flights.model import Flights, SimpleDatetime
from fast_flights.parser import parse
from fast_flights.querying import Query
from primp import Client

log = logging.getLogger(__name__)

GOOGLE_FLIGHTS_URL = "https://www.google.com/travel/flights"
MAX_ATTEMPTS = 3
RETRY_BASE_DELAY = 0.5
_RESULT_DATA = re.compile(r"key: 'ds:1'[^<]*?data:([^<]*), sideChannel:")  # "<" is escaped in the data


class ScrapeError(Exception):
    """Google Flights could not be scraped."""


class ScrapeBlocked(ScrapeError):
    """Google answered with a consent page, CAPTCHA or similar instead of results."""


def _dt(value: SimpleDatetime) -> datetime:
    y, m, d = value.date
    hh, mm = value.time
    return datetime(y, m, d, hh, mm)


def _iso(value: SimpleDatetime) -> str:
    return _dt(value).strftime("%Y-%m-%dT%H:%M")


def normalize(flight: Flights, currency: str) -> dict[str, Any]:
    """Turn a fast-flights `Flights` object into a compact, JSON-friendly dict."""
    segments = []
    layovers = []
    for index, seg in enumerate(flight.flights):
        segments.append(
            {
                "from": seg.from_airport.code,
                "from_name": seg.from_airport.name,
                "to": seg.to_airport.code,
                "to_name": seg.to_airport.name,
                "departure": _iso(seg.departure),
                "arrival": _iso(seg.arrival),
                "duration_min": seg.duration,
                "aircraft": seg.plane_type or None,
            }
        )
        if index > 0:
            prev = flight.flights[index - 1]
            minutes = int((_dt(seg.departure) - _dt(prev.arrival)).total_seconds() // 60)
            layover: dict[str, Any] = {"airport": prev.to_airport.code, "minutes": minutes}
            if prev.to_airport.code != seg.from_airport.code:
                layover["airport_change"] = f"{prev.to_airport.code} -> {seg.from_airport.code}"
            layovers.append(layover)

    flight_minutes = sum(seg.duration or 0 for seg in flight.flights)
    layover_minutes = sum(max(0, lay["minutes"]) for lay in layovers)
    carbon = flight.carbon
    return {
        "price": flight.price,
        "currency": currency,
        "airlines": list(flight.airlines),
        "stops": max(0, len(segments) - 1),
        "total_duration_min": flight_minutes + layover_minutes,
        "departure": segments[0]["departure"] if segments else None,
        "arrival": segments[-1]["arrival"] if segments else None,
        "segments": segments,
        "layovers": layovers,
        "co2_kg": round(carbon.emission / 1000) if carbon and carbon.emission else None,
        "co2_typical_kg": round(carbon.typical_on_route / 1000)
        if carbon and carbon.typical_on_route
        else None,
    }


def _is_empty_result(html: str) -> bool:
    """Whether Google answered without any itineraries, a shape that fast-flights can't parse."""
    match = _RESULT_DATA.search(html)
    if match is None:
        return False
    payload = json.loads(match[1])
    return payload == [] or (len(payload) > 3 and payload[2] is None and payload[3] is None)


def sort_options(options: list[dict[str, Any]], sort: str) -> list[dict[str, Any]]:
    """`best` keeps Google's ranking; `price` sorts ascending, unpriced last.
    `duration` sorts by total travel time."""
    if sort == "price":
        return sorted(options, key=lambda o: (o["price"] is None, o["price"] or 0))
    if sort == "duration":
        return sorted(options, key=lambda o: o["total_duration_min"])
    return options


class FlightScraper:
    def __init__(
        self,
        *,
        consent_cookie: str,
        proxy: str | None = None,
        cache_ttl: int = 900,
        max_concurrent: int = 2,
        cache_size: int = 256,
    ) -> None:
        self._consent_cookie = consent_cookie
        self._proxy = proxy
        self._cache_ttl = cache_ttl
        self._cache_size = cache_size
        self._cache: OrderedDict[str, tuple[float, list[Flights]]] = OrderedDict()
        self._cache_lock = threading.Lock()
        self._limiter = anyio.CapacityLimiter(max_concurrent)

    # -- cache -------------------------------------------------------------

    @staticmethod
    def _cache_key(query: Query) -> str:
        return f"{query.to_str()}|{query.language}|{query.currency}"

    def _cache_get(self, key: str) -> list[Flights] | None:
        with self._cache_lock:
            hit = self._cache.get(key)
            if hit is None:
                return None
            expires, value = hit
            if expires < time.monotonic():
                del self._cache[key]
                return None
            self._cache.move_to_end(key)
            return value

    def _cache_put(self, key: str, value: list[Flights]) -> None:
        if self._cache_ttl <= 0:
            return
        with self._cache_lock:
            self._cache[key] = (time.monotonic() + self._cache_ttl, value)
            self._cache.move_to_end(key)
            while len(self._cache) > self._cache_size:
                self._cache.popitem(last=False)

    def is_cached(self, query: Query) -> bool:
        return self._cache_get(self._cache_key(query)) is not None

    # -- fetching ----------------------------------------------------------

    def _new_client(self) -> Client:
        return Client(
            impersonate="chrome_145",
            impersonate_os="macos",
            referer=True,
            cookie_store=True,
            proxy=self._proxy,
            headers={"Cookie": self._consent_cookie},
        )

    def _fetch_html(self, query: Query) -> str:
        """Fetch the results page. Network errors and Google's intermittent
        "Verifying..." interstitial (/sgsync) are retried with a fresh session."""
        problem = "unknown error"
        for attempt in range(1, MAX_ATTEMPTS + 1):
            if attempt > 1:
                time.sleep(RETRY_BASE_DELAY * attempt + random.random())
            try:
                response = self._new_client().get(GOOGLE_FLIGHTS_URL, params=query.params())
            except Exception as exc:  # network-level errors from primp
                problem = f"Could not reach Google Flights: {exc}"
                log.warning("Google Flights request failed (attempt %d): %s", attempt, exc)
                continue
            final_url = str(getattr(response, "url", ""))
            if "consent.google" in final_url:
                raise ScrapeBlocked(
                    "Google redirected to its cookie-consent page. The CONSENT_COOKIE value may be outdated."
                )
            if "/sorry/" in final_url or response.status_code == 429:
                raise ScrapeBlocked(
                    "Google is rate-limiting or showing a CAPTCHA for this server's IP. "
                    "Try again later or configure SCRAPE_PROXY."
                )
            if response.status_code != 200:
                raise ScrapeError(f"Google Flights returned HTTP {response.status_code}")
            html = response.text
            if "ds:1" in html:
                return html
            problem = (
                "Google answered with a verification page instead of results"
                if "/sgsync" in final_url
                else "Google returned a page without flight data (layout change or bot check)"
            )
            log.warning("%s (attempt %d, url=%s)", problem, attempt, final_url[:120])
        raise ScrapeBlocked(f"{problem}; gave up after {MAX_ATTEMPTS} attempts. Try again shortly.")

    def _fetch_sync(self, query: Query) -> list[Flights]:
        html = self._fetch_html(query)
        try:
            return [] if _is_empty_result(html) else list(parse(html))
        except FlightsNotFound as exc:
            raise ScrapeError("Google Flights answered with an error instead of results. Try again shortly.") from exc
        except (AttributeError, IndexError, KeyError, TypeError, ValueError) as exc:
            log.exception("Failed to parse Google Flights response")
            raise ScrapeError(
                "Google Flights returned data in an unexpected format (the page layout may have "
                "changed; fast-flights may need an update)."
            ) from exc

    async def search(self, query: Query) -> list[Flights]:
        key = self._cache_key(query)
        cached = self._cache_get(key)
        if cached is not None:
            return cached
        result = await anyio.to_thread.run_sync(self._fetch_sync, query, limiter=self._limiter)
        self._cache_put(key, result)
        return result
