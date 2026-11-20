"""CLI: serve | create-admin | reset-admin | create-user | revoke-all | probe."""

from __future__ import annotations

import argparse
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="flights_mcp", description="Google Flights MCP server")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve", help="Run the MCP server (and the admin console if ADMIN_URL is set)")
    ca = sub.add_parser("create-admin", help="Create an admin and print a one-time setup link")
    ca.add_argument("username")
    ra = sub.add_parser("reset-admin", help="Print a new setup link for an admin (resets password + authenticator)")
    ra.add_argument("username")
    cu = sub.add_parser("create-user", help="Create a user and print an invite link")
    cu.add_argument("username")
    cu.add_argument("--name", default="", help="Display name")
    cu.add_argument("--tools", default="", help="Comma-separated tool names (default: all)")
    cu.add_argument("--quota", type=int, default=None, help="Daily search quota")
    sub.add_parser("revoke-all", help="Sign out every Claude connection")
    pr = sub.add_parser("probe", help="Run one live Google Flights search to check scraping from this host")
    pr.add_argument("--origin", default="FRA")
    pr.add_argument("--destination", default="LIS")
    pr.add_argument("--days-ahead", type=int, default=40)
    args = parser.parse_args(argv)

    if args.command == "probe":
        return _probe(args.origin, args.destination, args.days_ahead)

    from .config import Settings

    settings = Settings.from_env()
    if args.command == "serve":
        from .server import serve

        serve(settings)
        return 0

    from .admin.store import AdminStore
    from .auth.store import Store
    from .db import Database
    from .users import UserError, UserStore

    db = Database(settings.db_path)
    try:
        if args.command in ("create-admin", "reset-admin"):
            if not settings.admin_url:
                print("ADMIN_URL is not set; the admin console is disabled.", file=sys.stderr)
                return 1
            admins = AdminStore(db)
            try:
                token = admins.create_admin(args.username) if args.command == "create-admin" else admins.new_setup_link(args.username)
            except UserError as exc:
                print(exc, file=sys.stderr)
                return 1
            print(f"Open this link within 15 minutes to set the password and authenticator for {args.username.lower()}:")
            print(f"  {settings.admin_url}/setup/{token}")
            return 0
        if args.command == "create-user":
            users = UserStore(db, timezone=settings.timezone, default_quota=settings.default_daily_quota)
            tools = [t.strip() for t in args.tools.split(",") if t.strip()] or None
            try:
                user = users.create(args.username, display_name=args.name, tools=tools, daily_quota=args.quota)
            except UserError as exc:
                print(exc, file=sys.stderr)
                return 1
            token = users.create_invite(user.id)
            users.log(actor="cli", kind="admin_action", status="ok", user=user, summary="created user via CLI")
            print(f"Invite link for {user.username} (valid 72 h, single use):")
            print(f"  {settings.public_url}/invite/{token}")
            return 0
        if args.command == "revoke-all":
            removed = Store(db).revoke_all()
            print(f"Signed out {removed} connections/pending logins.")
            return 0
    finally:
        db.close()
    return 1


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
