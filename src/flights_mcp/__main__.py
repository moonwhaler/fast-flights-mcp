"""CLI entry point: serve | hash-password | revoke-all."""

from __future__ import annotations

import argparse
import getpass
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="flights_mcp", description="Google Flights MCP server")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve", help="Run the HTTP server (configured via environment variables)")
    hp = sub.add_parser("hash-password", help="Generate AUTH_PASSWORD_HASH")
    hp.add_argument("--stdin", action="store_true", help="Read the password from stdin instead of prompting")
    sub.add_parser("revoke-all", help="Delete all issued tokens and pending logins")
    pr = sub.add_parser("probe", help="Run one live Google Flights search to check scraping from this host")
    pr.add_argument("--origin", default="FRA")
    pr.add_argument("--destination", default="LIS")
    pr.add_argument("--days-ahead", type=int, default=40)
    args = parser.parse_args(argv)

    if args.command == "probe":
        return _probe(args.origin, args.destination, args.days_ahead)

    if args.command == "hash-password":
        from .auth.passwords import hash_password

        if args.stdin:
            password = sys.stdin.readline().rstrip("\n")
        else:
            password = getpass.getpass("Password (min. 12 chars): ")
            if getpass.getpass("Repeat: ") != password:
                print("Passwords do not match", file=sys.stderr)
                return 1
        try:
            print(hash_password(password))
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 1
        return 0

    from .config import Settings

    settings = Settings.from_env()

    if args.command == "revoke-all":
        from .auth.store import Store

        removed = Store(settings.db_path).revoke_all()
        print(f"Removed {removed} tokens/codes/pending logins. Clients must sign in again.")
        return 0

    from .server import serve

    serve(settings)
    return 0


def _probe(origin: str, destination: str, days_ahead: int) -> int:
    """Scrape check that needs no PUBLIC_URL / password configuration."""
    import os
    from datetime import date, timedelta

    import anyio
    from fast_flights import FlightQuery, create_query

    from .config import DEFAULT_CONSENT_COOKIE
    from .scraper import FlightScraper, ScrapeError, normalize

    day = (date.today() + timedelta(days=days_ahead)).isoformat()
    query = create_query(
        flights=[FlightQuery(date=day, from_airport=origin.upper(), to_airport=destination.upper())],
        language=os.environ.get("DEFAULT_LANGUAGE", "de"),
        currency=os.environ.get("DEFAULT_CURRENCY", "EUR"),
    )
    scraper = FlightScraper(
        consent_cookie=os.environ.get("CONSENT_COOKIE") or DEFAULT_CONSENT_COOKIE,
        proxy=os.environ.get("SCRAPE_PROXY") or None,
        cache_ttl=0,
    )
    print(f"Searching {origin.upper()} -> {destination.upper()} on {day} ...")
    try:
        flights = anyio.run(scraper.search, query)
    except ScrapeError as exc:
        print(f"FAILED: {exc}", file=sys.stderr)
        return 2
    priced = [normalize(f, query.currency) for f in flights if f.price is not None]
    if not priced:
        print("FAILED: no priced results", file=sys.stderr)
        return 3
    for option in sorted(priced, key=lambda o: o["price"])[:5]:
        print(f"  {option['price']:>6} {query.currency}  {option['departure']}  stops={option['stops']}  {', '.join(option['airlines'])}")
    print(f"OK: {len(priced)} priced itineraries")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
