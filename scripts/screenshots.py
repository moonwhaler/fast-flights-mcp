#!/usr/bin/env python3
"""Render README screenshots with fictional demo data (dev only).

    uv run python scripts/screenshots.py [--out docs/screenshots]

Starts the real server (public + admin port) on localhost with a throw-away database,
seeds made-up users/activity, and captures the key pages with Playwright/Chromium.
"""

from __future__ import annotations

import argparse
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
PUBLIC_PORT, ADMIN_PORT = 18080, 18081
PUBLIC = f"http://localhost:{PUBLIC_PORT}"
ADMIN = f"http://localhost:{ADMIN_PORT}"
ADMIN_PW = "demo admin passphrase 2026"


def seed(data_dir: Path) -> dict[str, str]:
    os.environ.update({"PUBLIC_URL": PUBLIC, "ADMIN_URL": ADMIN, "DATA_DIR": str(data_dir)})
    from flights_mcp.admin.store import AdminStore
    from flights_mcp.auth.store import Store
    from flights_mcp.db import Database
    from flights_mcp.security.passwords import hash_password
    from flights_mcp.users import UserStore

    db = Database(data_dir / "oauth.sqlite3")
    users, store, admins = UserStore(db, default_quota=100), Store(db), AdminStore(db)
    now = int(time.time())

    def person(username, name, tools=None, quota=100, status="active", expires=None, seen=None):
        user = users.create(username, display_name=name, tools=tools, daily_quota=quota, expires_at=expires)
        if status != "invited":
            users.set_password(user.id, hash_password(secrets.token_urlsafe(16)))
        if status == "disabled":
            users.set_status(user.id, "disabled")
        if seen:
            db.execute("UPDATE users SET last_seen_at = ? WHERE id = ?", (now - seen, user.id))
        return users.get(user.id)

    alice = person("alice", "Alice Martin", quota=100, seen=420)
    ben = person("ben", "Ben Okafor", tools=["search_flights", "find_airport"], quota=40, seen=3 * 3600,
                 expires=now + 21 * 86400)
    person("chloe", "Chloé Durand", status="invited")
    person("farah", "Farah Haddad", tools=["search_flights", "cheapest_dates", "find_airport"], quota=50, status="invited")
    person("dan", "Dan Weber", tools=["find_airport"], quota=10, status="disabled", seen=9 * 86400)

    store.add_client("demo-claude", {"client_id": "demo-claude", "client_name": "Claude"}, 50)
    store.add_client("demo-claude-2", {"client_id": "demo-claude-2", "client_name": "Claude"}, 50)
    for client, age in (("demo-claude", 12 * 86400), ("demo-claude-2", 2 * 86400)):
        fam = store.issue_tokens(user_id=alice.id, client_id=client, scopes=["flights"], resource=f"{PUBLIC}/mcp",
                                 access_token=secrets.token_urlsafe(), access_expires_at=now + 3600,
                                 refresh_token=secrets.token_urlsafe(), refresh_expires_at=now + 86400 * 60)
        db.execute("UPDATE token_families SET created_at = ?, last_used_at = ? WHERE family_id = ?",
                   (now - age, now - (600 if client == "demo-claude" else 5 * 3600), fam))

    db.execute("INSERT INTO quota_usage (user_id, day, count) VALUES (?, ?, 37), (?, ?, 34)",
               (alice.id, users.today(), ben.id, users.today()))
    events = [
        (alice, "tool", "search_flights", "MUC→LIS 2027-03-12 ↩ 2027-03-19 · 31 results", "ok", 1240, 300),
        (alice, "tool", "cheapest_dates", "MUC→BCN 2027-04-02 … 2027-04-06 (5 d trip) · 5/5 dates priced", "ok", 2890, 900),
        (ben, "tool", "search_flights", "HAM→OPO 2027-05-01 · 22 results", "ok", 980, 3 * 3600),
        (ben, "tool", "multi_city", "HAM→OPO 2027-05-01, LIS→HAM 2027-05-08", "denied", None, 3 * 3600 + 60),
        (alice, "tool", "find_airport", "“Lissabon” · 1 match", "ok", 4, 4 * 3600),
        (ben, "login_ok", None, "Claude", "ok", None, 26 * 3600),
        (None, "admin_action", None, "created user, invite link issued", "ok", None, 27 * 3600),
    ]
    for user, kind, tool, summary, status, ms, age in events:
        actor = user.username if user else "admin:captain"
        db.execute(
            "INSERT INTO activity (ts, actor, user_id, username, kind, tool, summary, status, duration_ms, ip)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '192.0.2.1')",
            (now - age, actor, user.id if user else None, user.username if user else None, kind, tool, summary, status, ms),
        )
    setup_token = admins.create_admin("captain")
    _, totp_secret, _ = admins.get_setup(setup_token)
    invite = users.create_invite(users.by_username("chloe").id)
    db.close()
    return {"setup": setup_token, "totp": totp_secret, "invite": invite}


def oauth_login_url(client: httpx.Client) -> str:
    reg = client.post(f"{PUBLIC}/register", json={
        "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"], "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"], "client_name": "Claude"})
    resp = client.get(f"{PUBLIC}/authorize", params={
        "response_type": "code", "client_id": reg.json()["client_id"], "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
        "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method": "S256",
        "state": "x", "scope": "flights", "resource": f"{PUBLIC}/mcp"})
    req = parse_qs(urlparse(resp.headers["location"]).query)["req"][0]
    return f"{PUBLIC}/login?req={req}"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(ROOT / "docs" / "screenshots"))
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp)
        sys.path.insert(0, str(ROOT / "src"))
        demo = seed(data)
        env = {**os.environ, "PUBLIC_URL": PUBLIC, "ADMIN_URL": ADMIN, "DATA_DIR": str(data),
               "PORT": str(PUBLIC_PORT), "ADMIN_PORT": str(ADMIN_PORT), "HOST": "127.0.0.1", "LOG_LEVEL": "WARNING"}
        proc = subprocess.Popen([sys.executable, "-m", "flights_mcp", "serve"], env=env, cwd=ROOT)
        try:
            for _ in range(50):
                try:
                    if httpx.get(f"{PUBLIC}/healthz").status_code == 200 and httpx.get(f"{ADMIN}/login").status_code == 200:
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(0.2)
            capture(out, demo)
        finally:
            proc.terminate()
            proc.wait(timeout=20)
    print(f"Screenshots written to {out}")
    return 0


def capture(out: Path, demo: dict[str, str]) -> None:
    from flights_mcp.security import totp

    http = httpx.Client(follow_redirects=False)
    with sync_playwright() as pw:
        system = os.environ.get("CHROMIUM") or shutil.which("chromium") or shutil.which("google-chrome")
        browser = pw.chromium.launch(executable_path=system) if system else pw.chromium.launch()

        def shot(page, name: str, full: bool = True) -> None:
            page.wait_for_timeout(700)  # let the boarding animation finish
            page.screenshot(path=str(out / f"{name}.png"), full_page=full)

        for scheme in ("light", "dark"):
            ctx = browser.new_context(viewport={"width": 1180, "height": 760}, device_scale_factor=2, locale="en-GB", color_scheme=scheme)
            page = ctx.new_page()
            page.goto(oauth_login_url(http))
            shot(page, f"public-login-{scheme}")
            ctx.close()

        mobile = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, locale="en-GB", color_scheme="light",
                                     is_mobile=True, has_touch=True)
        page = mobile.new_page()
        page.goto(oauth_login_url(http))
        shot(page, "public-login-mobile")
        page.goto(f"{PUBLIC}/invite/{demo['invite']}")
        page.fill("#password", "a quiet harbour at dawn")
        page.fill("#confirm", "a quiet harbour at dawn")
        shot(page, "public-invite-mobile")
        page.click("button[type=submit]")
        page.wait_for_selector("text=You're all set")
        shot(page, "public-invite-done-mobile")
        mobile.close()

        ctx = browser.new_context(viewport={"width": 1280, "height": 860}, device_scale_factor=2, locale="en-GB", color_scheme="light")
        page = ctx.new_page()
        page.goto(f"{ADMIN}/setup/{demo['setup']}")
        page.fill("#password", ADMIN_PW)
        page.fill("#confirm", ADMIN_PW)
        shot(page, "admin-setup")
        page.fill("#code", totp.code_at(demo["totp"]))
        page.click("button[type=submit]")
        page.wait_for_selector("text=Setup complete")

        page.goto(f"{ADMIN}/login")
        page.fill("#username", "captain")
        page.fill("#password", ADMIN_PW)
        shot(page, "admin-login")
        time.sleep(max(0, 30 - time.time() % 30) + 1)  # next TOTP step (setup used the current one)
        page.fill("#code", totp.code_at(demo["totp"]))
        page.click("button[type=submit]")
        page.wait_for_url(f"{ADMIN}/users")
        shot(page, "admin-users")

        page.click("text=Alice Martin")
        page.wait_for_selector("text=Connected devices")
        shot(page, "admin-user-detail")

        page.goto(f"{ADMIN}/users/new")
        page.fill("#username", "erin")
        page.fill("#display_name", "Erin")
        page.uncheck("input[value=multi_city]")
        page.fill("#daily_quota", "30")
        shot(page, "admin-new-user")
        page.click("button:has-text('Create invite link')")
        page.wait_for_selector("text=Invite link for Erin")
        shot(page, "admin-invite-link")

        page.goto(f"{ADMIN}/activity")
        shot(page, "admin-activity")

        cookies = ctx.cookies()
        dark = browser.new_context(viewport={"width": 1280, "height": 860}, device_scale_factor=2, locale="en-GB", color_scheme="dark")
        dark.add_cookies(cookies)
        dpage = dark.new_page()
        dpage.goto(f"{ADMIN}/users")
        shot(dpage, "admin-users-dark")
        dark.close()
        ctx.close()
        browser.close()


if __name__ == "__main__":
    raise SystemExit(main())
