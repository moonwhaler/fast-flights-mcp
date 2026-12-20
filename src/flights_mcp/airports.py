"""Offline airport lookup over a bundled OurAirports subset (public domain)."""

from __future__ import annotations

import csv
import difflib
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any

_SIZE_RANK = {"L": 0, "M": 1, "S": 2}
_SIZE_LABEL = {"L": "large", "M": "medium", "S": "small"}
MIN_SIMILARITY = 0.8


def fold(text: str) -> str:
    """Lowercase, strip accents, normalize ß, collapse whitespace."""
    text = text.replace("ß", "ss").replace("ẞ", "ss")
    decomposed = unicodedata.normalize("NFKD", text)
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return " ".join(stripped.lower().replace("-", " ").split())


@dataclass(frozen=True)
class Airport:
    iata: str
    name: str
    city: str
    country_code: str
    country: str
    size: str
    keywords: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "iata": self.iata,
            "name": self.name,
            "city": self.city,
            "country": self.country,
            "country_code": self.country_code,
            "size": _SIZE_LABEL.get(self.size, self.size),
        }


@dataclass(frozen=True)
class _Indexed:
    airport: Airport
    city: str
    name: str
    keywords: tuple[str, ...]
    country: str


@lru_cache(maxsize=1)
def _load() -> tuple[_Indexed, ...]:
    path = resources.files("flights_mcp") / "data" / "airports.csv"
    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    indexed = []
    for row in rows:
        airport = Airport(
            iata=row["iata"],
            name=row["name"],
            city=row["city"],
            country_code=row["country_code"],
            country=row["country"],
            size=row["size"],
            keywords=row["keywords"],
        )
        indexed.append(
            _Indexed(
                airport=airport,
                city=fold(airport.city),
                name=fold(airport.name),
                keywords=tuple(fold(k) for k in airport.keywords.split(",") if k.strip()),
                country=fold(airport.country),
            )
        )
    return tuple(indexed)


@lru_cache(maxsize=1)
def iata_codes() -> frozenset[str]:
    return frozenset(entry.airport.iata for entry in _load())


def get(iata: str) -> Airport | None:
    code = iata.strip().upper()
    for entry in _load():
        if entry.airport.iata == code:
            return entry.airport
    return None


def _similarity(q: str, field: str) -> float:
    matcher = difflib.SequenceMatcher(None, q, field)
    # The upper bound is cheap and rules out almost every airport.
    return matcher.ratio() if matcher.real_quick_ratio() >= MIN_SIMILARITY else 0.0


def _score(entry: _Indexed, q: str) -> float:
    if len(q) == 3 and entry.airport.iata.lower() == q:
        return 100.0
    fields = (entry.city, entry.name, *entry.keywords)
    if entry.city == q or q in entry.keywords:
        return 90.0
    if any(field.startswith(q) for field in fields):
        return 75.0
    if any(f" {q}" in f" {field}" for field in fields):
        return 65.0
    if len(q) >= 4 and any(q in field for field in fields):
        return 50.0
    # "munich germany" style queries: every token must match somewhere
    tokens = q.split()
    if len(tokens) > 1:
        haystack = " ".join((*fields, entry.country))
        if all(token in haystack for token in tokens):
            return 60.0
    if len(q) >= 4:
        ratio = max(_similarity(q, entry.city), _similarity(q, entry.name))
        if ratio >= MIN_SIMILARITY:
            return 40.0 * ratio
    return 0.0


def search(query: str, limit: int = 10, country: str | None = None) -> list[Airport]:
    q = fold(query)
    if not q:
        return []
    country_filter = fold(country) if country else None
    scored: list[tuple[float, int, str, Airport]] = []
    for entry in _load():
        if country_filter and country_filter not in (entry.country, entry.airport.country_code.lower()):
            continue
        score = _score(entry, q)
        if score > 0:
            scored.append((-score, _SIZE_RANK.get(entry.airport.size, 3), entry.airport.iata, entry.airport))
    scored.sort(key=lambda item: item[:3])
    return [item[3] for item in scored[:limit]]
