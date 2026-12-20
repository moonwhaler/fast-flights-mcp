# fast-flights-mcp

Search Google Flights from the **Claude app** (Android, iOS, web and desktop), and share it with a few friends.

This is a remote [MCP](https://modelcontextprotocol.io) server. You host it on your own server behind Caddy, and everyone adds it to Claude as a **custom connector**. It scrapes Google Flights with [fast-flights](https://github.com/AWeirdDev/flights).

The Docker image is **public** on the GitHub container registry. No login or token is needed to pull it:

```sh
docker pull ghcr.io/moonwhaler/fast-flights-mcp:latest     # or pin a release, e.g. :0.2.2
```

Access works like this:
- **Personal accounts:** every person gets their own account through an invite link.
- **Admin console:** a separate, 2FA-protected console controls who may use which tool, how much, and until when.

<p align="center">
  <img src="docs/screenshots/public-login-light.png" alt="Sign-in page shown when connecting Claude" width="720">
</p>

| Tool | What it does |
|---|---|
| `search_flights` | One-way or round-trip search. Filters: passengers, cabin, stops, airlines, departure times, max duration, max price, bags, basic economy. |
| `cheapest_dates` | Compares up to 7 departure dates on one route, optionally as round trips of fixed length. |
| `multi_city` | 2–6 legs. Searches each leg as a one-way ticket and links to Google Flights' real multi-city search. |
| `find_airport` | City or airport name → IATA code (offline list of about 4,000 airports). |

Results come in **EUR, in German**, by default. Anyone can override that in a request, e.g. "in USD".

> **Personal use only.** Google Flights has no public API. This server reads the Google Flights website, which Google can change, rate-limit or block at any time.

---

## Contents

1. [What's inside](#whats-inside)
2. [How it works](#how-it-works)
3. [What you need](#what-you-need)
4. [Server setup](#server-setup)
5. [Admin console](#admin-console)
6. [Inviting friends](#inviting-friends)
7. [Connect Claude](#connect-claude)
8. [Updating](#updating) (including the [upgrade from 0.1.x](#upgrading-from-01x))
9. [Troubleshooting](#troubleshooting)
10. [Configuration reference](#configuration-reference)
11. [Security](#security)
12. [Limitations](#limitations)
13. [Development & releasing](#development--releasing)

---

## What's inside

### For your friends: sign-in and invite pages

| Invite link (phone) | Password saved | Sign-in when connecting Claude (dark mode) |
|---|---|---|
| <img src="docs/screenshots/public-invite-mobile.png" width="240" alt="Invite page"> | <img src="docs/screenshots/public-invite-done-mobile.png" width="240" alt="Invite done with connector steps"> | <img src="docs/screenshots/public-login-dark.png" width="360" alt="Sign-in page, dark mode"> |

### For you: the admin console

| Users at a glance | One user: access, devices, activity |
|---|---|
| <img src="docs/screenshots/admin-users.png" width="420" alt="Users list"> | <img src="docs/screenshots/admin-user-detail.png" width="420" alt="User detail"> |
| **Invite someone** | **Activity log** |
| <img src="docs/screenshots/admin-new-user.png" width="420" alt="New user form"> | <img src="docs/screenshots/admin-activity.png" width="420" alt="Activity log"> |
| **Sign-in: password + authenticator code** | **Dark mode** |
| <img src="docs/screenshots/admin-login.png" width="420" alt="Admin login"> | <img src="docs/screenshots/admin-users-dark.png" width="420" alt="Users list in dark mode"> |

What the admin console can do:
- **Per-user tool access:** for example, allow only `search_flights` and `find_airport`. Claude only sees the tools a person may use.
- **Daily quota:** counted in Google searches. A date scan costs one per day and multi-city one per leg. Airport lookups, repeated searches served from the cache and searches that fail at Google are free.
- **Access end date:** optional, e.g. just for a trip.
- **Connected devices:** see each Claude connection per person and sign out any of them.
- **Disable access:** takes effect immediately and signs out all of the person's devices.
- **Invite and password-reset links:** single use and time-limited.
- **Activity log:** records who searched which route and when, sign-ins and admin actions. It keeps 90 days by default.

---

## How it works

```
 Claude app ──▶ Anthropic cloud ──HTTPS──▶ Caddy ──▶ container :8000  (public)
 (any device)   (calls the connector)               ├─ /mcp            MCP endpoint (needs a token)
                                                    ├─ /login          sign-in when connecting Claude
                                                    ├─ /invite/<link>  friends choose their password
                                                    ├─ /authorize /token /register /revoke, /.well-known/…
                                                    └─ /healthz

 Your browser ──HTTPS──▶ Caddy ──▶ container :8001  (admin console, only if ADMIN_URL is set)
```

- **Who connects:** Anthropic's servers call the connector, not the phone. The public site must therefore be reachable from the internet over HTTPS.
- **Connecting Claude:** Claude registers itself as an OAuth client and opens the sign-in page. The person signs in with **their own** username and password.
- **Tokens:** Claude receives a token bound to that person. It lasts 1 hour and is refreshed automatically for up to 90 days.
- **Per-request checks:** every request checks the person's status, expiry, tool permissions and quota.
- **Storage:** everything lives in one SQLite database on a Docker volume. Tokens and links are stored only as hashes, and passwords as argon2id hashes.

---

## What you need

- A **vserver** (amd64) with **Docker + Docker Compose** and **Caddy**.
- **Two DNS names** pointing at it:
  - one for the public site, e.g. `flights.example.com`
  - one for the admin console, e.g. `flights-admin.example.com`
- An **authenticator app** for the admin login, e.g. 1Password, Aegis, or Google Authenticator.
- A Claude plan that supports **custom connectors**, for everyone who wants to use it.

> Throughout this guide, replace **`flights.example.com`** and **`flights-admin.example.com`** with your own domains.

---

## Server setup

### 1. DNS

Create `A`/`AAAA` records for both names and check them:

```sh
dig +short flights.example.com
dig +short flights-admin.example.com
```

### 2. Check that Google answers your vserver

This also pulls the image (public, no registry login needed):

```sh
docker run --rm ghcr.io/moonwhaler/fast-flights-mcp:latest probe
# … OK: 36 priced itineraries
```

If the probe fails, see [Troubleshooting](#search-results).

### 3. Compose file and `.env`

```sh
sudo mkdir -p /opt/flights-mcp && cd /opt/flights-mcp
```

Create **`compose.yaml`** (same as `compose.example.yaml`). Use `:latest` to follow releases, or pin a version such as `:0.2.2` and change it when you update:

```yaml
services:
  flights-mcp:
    image: ghcr.io/moonwhaler/fast-flights-mcp:latest
    container_name: flights-mcp
    restart: unless-stopped
    env_file: .env
    environment:
      FORWARDED_ALLOW_IPS: "*"   # only Caddy on this host can reach the ports
    ports:
      - "127.0.0.1:8000:8000"   # public site
      - "127.0.0.1:8001:8001"   # admin console
    volumes:
      - flights-data:/data
    read_only: true
    tmpfs:
      - /tmp
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true

volumes:
  flights-data:
```

Create **`.env`** (see `.env.example`) and protect it with `chmod 600 .env`:

```dotenv
PUBLIC_URL=https://flights.example.com
ADMIN_URL=https://flights-admin.example.com
DEFAULT_CURRENCY=EUR
DEFAULT_LANGUAGE=de
DEFAULT_DAILY_QUOTA=100
TIMEZONE=Europe/Berlin
```

Both URLs are origins only: no path and no trailing slash. They must use **different** host names.

### 4. Start

```sh
docker compose up -d
docker compose ps        # "healthy" after ~15 s
docker compose logs -f
```

### 5. Caddy

Add both sites to your Caddyfile (see `Caddyfile.example`), then run `sudo systemctl reload caddy`:

```caddyfile
flights.example.com {
	encode zstd gzip
	reverse_proxy 127.0.0.1:8000
}

flights-admin.example.com {
	encode zstd gzip
	# Optional: only allow your own networks
	# @blocked not remote_ip 203.0.113.0/24
	# respond @blocked 403
	reverse_proxy 127.0.0.1:8001
}
```

Caddy handles TLS, streaming responses and `X-Forwarded-For` automatically. Don't put basic auth in front of the public site: Anthropic's servers have to reach it.

### 6. Verify

```sh
curl https://flights.example.com/healthz                                   # {"status":"ok","version":"0.2.2"}
curl -si -X POST https://flights.example.com/mcp | grep -i www-authenticate  # 401 + resource_metadata=…
curl -si https://flights-admin.example.com/login | head -1                  # HTTP/2 200
```

---

## Admin console

### Create your admin account

The admin account is created from the server shell. There is never an open sign-up page.

```sh
docker compose exec flights-mcp python -m flights_mcp create-admin captain
# Open this link within 15 minutes to set the password and authenticator for captain:
#   https://flights-admin.example.com/setup/…
```

Open the link and complete the setup:
1. Choose a password of at least 14 characters.
2. Scan the QR code with your authenticator app.
3. Enter the current 6-digit code.

<img src="docs/screenshots/admin-setup.png" width="420" alt="Admin setup with QR code">

From then on, signing in at `https://flights-admin.example.com` requires **username + password + authenticator code** in one form.

- **Lost your phone or password?** Run `docker compose exec flights-mcp python -m flights_mcp reset-admin captain` to get a fresh setup link.
- **More admins:** run `create-admin` with another name.

### Daily use

| Task | Where |
|---|---|
| See who is active, their tools and quota usage today | **Users** |
| Change tools, quota or end date | **Users → person → Access → Save changes** |
| Sign out one Claude connection | **Users → person → Connected devices → Sign out** |
| Block someone immediately | **Users → person → Disable access**. All their devices are signed out. |
| Someone forgot their password | **Users → person → Create password-reset link** (needs an authenticator code) |
| Delete someone | **Users → person → Delete user** (needs an authenticator code) |
| Who searched what, failed sign-ins, admin actions | **Activity** (filter by person, event, result) |
| Change admin password, sign out all admin sessions | **Account** |

---

## Inviting friends

1. In the admin console, click **Invite someone**.
2. Enter a username (e.g. `alice`) and optionally a display name. Choose the tools, the daily quota and an optional end date.
3. Click **Create invite link** and send the link to your friend over a channel you trust. It is valid for **72 hours** and works **once**.

   <img src="docs/screenshots/admin-invite-link.png" width="520" alt="Invite link ready to copy">

4. Your friend opens the link, chooses their own password (at least 12 characters, not a common one), and gets step-by-step instructions to add the connector in Claude.

You never see their password.

Headless alternative:

```sh
docker compose exec flights-mcp python -m flights_mcp create-user alice --name "Alice" --tools search_flights,find_airport --quota 50
```

---

## Connect Claude

Each person does this once, on the web. It then works in every Claude app they're signed in to, including Android.

1. Go to **claude.ai → Settings → Connectors → Add custom connector**.
2. Fill in:
   - **Name:** `Google Flights`
   - **URL:** `https://flights.example.com/mcp`
   - **Advanced settings:** leave empty.
3. Click **Connect**. The boarding-pass sign-in page opens. Enter your **own** username and password.
4. **Android:** restart the app if it was open, then enable *Google Flights* in the chat's tools menu.

Example requests:
- *„Flüge von Frankfurt nach Lissabon am 30.12., günstigste zuerst"*
- *"Nonstop Munich → Barcelona, 12–15 March, back on the 19th, mornings only"*
- *"Which day between 1 and 7 April is cheapest from Berlin to Rome for a 5-day trip?"*

Every answer includes a **Google Flights link** to check the price and book.

---

## Updating

New versions are published to the same public image. On the vserver:

```sh
cd /opt/flights-mcp
docker compose pull && docker compose up -d && docker image prune -f
```

All state lives on the `flights-data` volume. The volume is named `<folder>_flights-data`; check with `docker volume ls`. To back it up, stop the server so that the database files are complete:

```sh
docker compose stop
docker run --rm -v flights-mcp_flights-data:/data -v "$PWD":/backup alpine tar czf /backup/flights-data.tgz -C /data .
docker compose start
```

### Upgrading from 0.1.x

Version 0.2.0 replaces the single shared password with personal accounts.

1. **Back up the volume** (see above). Downgrading to 0.1.x afterwards is not supported.
2. Add `ADMIN_URL` to `.env`, add `127.0.0.1:8001:8001` to the compose ports, and add the admin site to Caddy.
3. Remove `AUTH_PASSWORD_HASH` from `.env`. If it's left in, it's ignored and a warning is logged.
4. Run `docker compose pull && docker compose up -d`. The database is migrated automatically, and **all existing Claude connections are signed out**.
5. Create your admin with `create-admin`, invite yourself as a user, and reconnect Claude: in claude.ai, disconnect and connect the connector again.

---

## Troubleshooting

Check the logs first: `docker compose logs --tail 100 flights-mcp`.

### Sign-in and access

| Symptom | Cause / fix |
|---|---|
| Claude: *"couldn't connect"* | Check [step 6](#6-verify) from outside. Common causes: DNS, firewall (80/443), Caddy not reloaded, or a URL without `/mcp`. |
| Log: `Rejected client registration with redirect_uris=[…]` | Claude used a new callback URL. Add it to `ALLOWED_REDIRECT_URIS` (comma-separated, keep the defaults). |
| *"Sign-in link expired"* | The sign-in page is valid for 10 minutes. Click **Connect** in Claude again. |
| *"Too many failed attempts from your network"* | 5 failed sign-ins from one IP within 15 minutes. Wait, or run `docker compose restart`. |
| *"Your access is disabled / has expired"* | Enable the person or change the end date in the admin console. |
| A person sees fewer tools than expected | Tools are filtered per person. Check **Users → person → Access**. |
| Tool error *"Daily limit reached"* | Quota used up. It resets at midnight (`TIMEZONE`), or raise the quota. |
| *"This link no longer works"* | Invite and reset links work once and expire after 72 h. Create a new one. |
| Admin console says *"Misdirected request"* (421) | The browser's host doesn't match the `ADMIN_URL` host exactly. |
| Admin console: *"Cross-origin request blocked"* (403) | Forms must be submitted from `ADMIN_URL` itself. Check that Caddy passes the original `Host` header (it does by default). |
| Lost access to the authenticator | `docker compose exec flights-mcp python -m flights_mcp reset-admin <name>` |
| Log out every Claude connection | `docker compose exec flights-mcp python -m flights_mcp revoke-all` |
| `docker pull`: `denied` or `unauthorized` | The image is public, so this comes from an old, revoked registry login on the server. Run `docker logout ghcr.io` and pull again. |

### Search results

| Symptom | Cause / fix |
|---|---|
| *"…cookie-consent page…"* | Google's EU consent cookie changed. Get a fresh `SOCS` value: open google.com in a private window, click *Reject all*, copy the cookie from the developer tools. Set `CONSENT_COOKIE=SOCS=<value>`. |
| *"…rate-limiting or showing a CAPTCHA…"* | Google is blocking the vserver's IP. Wait, or set `SCRAPE_PROXY` (residential proxies work best). |
| *"…verification page…gave up after 3 attempts"* | Google's occasional bot check. Ask again. If it happens often, use `SCRAPE_PROXY`. |
| *"…unexpected format…"* | Google changed its page and fast-flights needs an update (see [Development](#development--releasing)). |

---

## Configuration reference

| Variable | Default | Description |
|---|---|---|
| `PUBLIC_URL` | **required** | Public origin. Used as the OAuth issuer; tokens are bound to `PUBLIC_URL/mcp`. |
| `ADMIN_URL` | – | Admin console origin. If unset, the admin console is disabled. Must use a different host than `PUBLIC_URL`. |
| `ADMIN_PORT` | `8001` | Port of the admin console inside the container. |
| `DEFAULT_CURRENCY` / `DEFAULT_LANGUAGE` | `EUR` / `de` | Search defaults. |
| `DEFAULT_DAILY_QUOTA` | `100` | Quota for new users, in Google searches per day. |
| `TIMEZONE` | `Europe/Berlin` | Day boundary for quotas and the times shown in the console. |
| `ACTIVITY_RETENTION_DAYS` | `90` | How long the activity log is kept. |
| `ACCESS_TOKEN_TTL` / `REFRESH_TOKEN_TTL` | `3600` / `7776000` | Seconds. After the refresh lifetime (90 days), people sign in again. |
| `CACHE_TTL` | `900` | Seconds that identical searches are served from memory. |
| `MAX_CONCURRENT_SCRAPES` | `2` | Parallel requests to Google. |
| `SCRAPE_PROXY` | – | Proxy for Google requests (`http://…` or `socks5://…`). |
| `CONSENT_COOKIE` | built-in | Cookie that skips Google's EU consent page. |
| `ALLOWED_REDIRECT_URIS` | Claude callbacks | Allowlist for OAuth client registration. |
| `ALLOW_LOCALHOST_REDIRECTS` | `0` | `1` allows localhost redirects and origins. For local testing only. |
| `FORWARDED_ALLOW_IPS` | `*` | Which proxies may set `X-Forwarded-For`. Safe only when nothing but Caddy can reach the ports. |
| `EXTRA_ALLOWED_HOSTS` | – | Additional host names accepted on `/mcp`. |
| `MAX_CLIENTS` | `50` | Stored OAuth client registrations. Above this number, clients that have no live connection and were idle for 15 minutes are removed, oldest first. |
| `DATA_DIR` | `/data` | SQLite location. Keep the image default. |
| `HOST` / `PORT` | `0.0.0.0` / `8000` | Listen address of the public site inside the container. |
| `LOG_LEVEL` | `INFO` | |

CLI (inside the container):

```sh
python -m flights_mcp create-admin <name>     # one-time admin setup link
python -m flights_mcp reset-admin <name>      # new setup link (password + authenticator)
python -m flights_mcp create-user <name> [--name "Display"] [--tools a,b] [--quota N]
python -m flights_mcp revoke-all              # sign out every Claude connection
python -m flights_mcp probe [--origin MUC --destination BCN]
```

---

## Security

### Accounts

- **Personal accounts:** every person has their own account. Passwords are hashed with **argon2id**. Hashing runs at limited concurrency, so a burst of attempts can't exhaust memory.
- **Password rules:** at least 12 characters (14 for admins). Passwords must not be among the 10,000 most common or contain the username.
- **Invite and reset links:** these and the sign-in pages use random tokens that are **stored only as SHA-256 hashes**. They are single use and expire (invites 72 h, sign-in 10 min, admin setup 15 min).
- **Sign-in throttling:**
  - 5 failures per IPv4 address or IPv6 /64 network in 15 minutes.
  - Repeated failures on one account are slowed down progressively. There is no hard lock, so nobody can lock a friend out.
  - The same limits apply to the admin console.
  - Unknown usernames take the same time as wrong passwords.

### Tokens and access checks

- **Tokens:** random and stored hashed. They are bound to `PUBLIC_URL/mcp` (RFC 8707). Refresh tokens rotate on every use, and a replayed refresh token is rejected. A replay more than 10 seconds after the first use signs out the whole connection.
- **Devices:** each Claude connection is a "device". Signing it out invalidates all of its tokens at once.
- **Checks on every request:** each request re-checks the user's status and expiry, so disabling someone is instant.
  - Tool permissions are enforced on the server: forbidden tools are hidden from the tool list and rejected when called.
  - Quota is charged atomically before Google is contacted, and refunded for searches that fail.
- **Client registration:** OAuth clients may register only with Claude's callback URLs. Registrations are rate-limited per IPv4 address or IPv6 /64 network.

### Admin console

- **Separate site:** its own host name and port. Requests with a different `Host` are rejected.
- **Sign-in:** password + **TOTP** (RFC 6238, codes can't be replayed).
- **Sessions:** server-side, with a `__Host-` cookie set to `Secure`, `HttpOnly` and `SameSite=Strict`. Idle timeout is 30 minutes, absolute limit 12 hours.
- **Forms:** every one carries a CSRF token, and the request must come from the exact admin origin.
- **Sensitive actions:** deleting a user or creating a password-reset link needs a fresh authenticator code.
- **Audit:** every admin action is written to the activity log.

### Browser and container hardening

- **Web pages:** strict CSP (no inline scripts or styles, no third-party resources), HSTS, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: same-origin`, `no-store`. All dynamic content is HTML-escaped.
- **Container:** runs as non-root uid 10001 with a read-only root filesystem and all capabilities dropped. Ports are published on `127.0.0.1` only.

### Things to know

- **Proxy trust:** the IP throttles trust `X-Forwarded-For` from Caddy. If you put a CDN or another proxy in front of Caddy, configure Caddy's `trusted_proxies`. Otherwise all visitors share the proxy's IP and throttle each other.
- **Links in logs:** invite, setup and sign-in links appear in Caddy's and the container's access logs. They are single use and short-lived, but treat the logs accordingly.
- **Authenticator secrets:** stored in the database, just like the password hashes. The database file is readable only by the container user. Protect the volume and its backups.

---

## Limitations

- **Round trips:** Google returns outbound options with the **round-trip total price**. The return flight is chosen on Google Flights via the link.
- **Multi-city:** each leg is priced as a separate one-way ticket. The link opens the real multi-city search.
- **Snapshots:** prices are a snapshot. Always confirm before booking.
- **Pinned fast-flights version:** fast-flights is pinned to upstream commit `4261437` (after 3.1.0), which includes the fixes for missing result groups. Without them, most results are lost.

---

## Development & releasing

```sh
uv sync
uv run pytest -W error     # unit, OAuth, access control, admin console (no network)
uv run pytest -m live      # real Google Flights searches
```

Local run:

```sh
export PUBLIC_URL=http://localhost:8000 ADMIN_URL=http://localhost:8001 ALLOW_LOCALHOST_REDIRECTS=1 DATA_DIR=./data
uv run python -m flights_mcp create-admin me     # open the printed link
uv run python -m flights_mcp serve
npx @modelcontextprotocol/inspector               # Streamable HTTP → http://localhost:8000/mcp
```

Screenshots in this README use fictional demo data. To regenerate them (uses Playwright with the system Chromium):

```sh
uv run python scripts/screenshots.py
```

### Release

Releases are built with podman for amd64 and pushed to the public GHCR package `ghcr.io/moonwhaler/fast-flights-mcp` (maintainer only):

```sh
podman login ghcr.io -u moonwhaler            # once; token needs write:packages
# bump version in pyproject.toml; the script refuses published versions and local changes
uv lock && git commit -am "release x.y.z" && git push
scripts/release.sh                            # tests → build → push :<version> and :latest
```

- **Updating fast-flights:** change the commit hash in `pyproject.toml`, then run `uv lock && uv sync && uv run pytest -m live`.
- **Airport data:** `python3 scripts/update_airports.py` (OurAirports, public domain).

### Project layout

```
src/flights_mcp/
  server.py          app assembly, both servers, shutdown
  tools.py           the four MCP tools (quota charged after validation)
  access.py          per-user tool filtering, quota, activity logging (MCP middleware)
  scraper.py         Google Flights fetching, retries, cache, normalization
  users.py           users, invites, quotas, activity
  db.py              SQLite + versioned migrations
  auth/              OAuth provider + token store (token families = devices)
  public/pages.py    sign-in and invite pages
  admin/             admin console (app, sessions, setup links)
  security/          argon2id + password policy, TOTP
  templates/ static/ shared design system (boarding pass, light/dark)
```

## License

MIT. fast-flights is MIT, © AWeirdDev. Airport data: OurAirports (public domain). Common-password list: SecLists (MIT).
