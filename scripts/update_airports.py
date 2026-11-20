#!/usr/bin/env python3
"""Regenerate src/flights_mcp/data/airports.csv from OurAirports (public domain).

    python3 scripts/update_airports.py
"""

import csv
import io
import re
import urllib.request
from pathlib import Path

BASE = "https://davidmegginson.github.io/ourairports-data/"
OUT = Path(__file__).resolve().parent.parent / "src" / "flights_mcp" / "data" / "airports.csv"
SIZES = {"large_airport": "L", "medium_airport": "M", "small_airport": "S"}
RANK = {"L": 0, "M": 1, "S": 2}


def fetch(name: str) -> list[dict[str, str]]:
    with urllib.request.urlopen(BASE + name, timeout=60) as resp:
        return list(csv.DictReader(io.StringIO(resp.read().decode("utf-8"))))


def main() -> None:
    countries = {r["code"]: r["name"] for r in fetch("countries.csv")}
    best: dict[str, dict[str, str]] = {}
    for r in fetch("airports.csv"):
        iata = (r["iata_code"] or "").strip().upper()
        if not re.fullmatch(r"[A-Z]{3}", iata) or r["scheduled_service"] != "yes" or r["type"] not in SIZES:
            continue
        row = {
            "iata": iata,
            "name": r["name"],
            "city": r["municipality"],
            "country_code": r["iso_country"],
            "country": countries.get(r["iso_country"], r["iso_country"]),
            "size": SIZES[r["type"]],
            "keywords": (r["keywords"] or "")[:200],
        }
        if iata not in best or RANK[row["size"]] < RANK[best[iata]["size"]]:
            best[iata] = row
    with OUT.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(next(iter(best.values()))))
        writer.writeheader()
        for row in sorted(best.values(), key=lambda r: r["iata"]):
            writer.writerow(row)
    print(f"wrote {len(best)} airports to {OUT}")


if __name__ == "__main__":
    main()
