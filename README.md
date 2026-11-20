# fast-flights-mcp

Search Google Flights from the **Claude app**: Android, iOS, web and desktop.

This is a remote [MCP](https://modelcontextprotocol.io) server. You host it on your own server behind Caddy and add it to Claude as a **custom connector**. It scrapes Google Flights with [fast-flights](https://github.com/AWeirdDev/flights) and protects access with its own OAuth 2.1 login, using one password that only you know.

| Tool | What it does |
|---|---|
| `search_flights` | One-way or round-trip search. Filters: passengers, cabin, stops, airlines, departure times, max duration, max price, bags, basic economy. |
| `cheapest_dates` | Compares up to 7 departure dates on one route, optionally as round trips of fixed length. |
| `multi_city` | 2–6 legs. Searches each leg as a one-way ticket and links to Google Flights' real multi-city search. |
| `find_airport` | City or airport name → IATA code (offline list of about 4,000 airports). |

Results come in **EUR, in German**, by default. You can override both in any request, e.g. "in USD".

> **Personal use only.** Google Flights has no public API. This server reads the Google Flights website, which Google can change, rate-limit or block at any time.

---

## Contents

1. [How it works](#how-it-works)
2. [What you need](#what-you-need)
3. [Server setup](#server-setup), steps 1–8
4. [Connect Claude](#connect-claude)
5. [Using it](#using-it)
6. [Updating](#updating)
7. [Troubleshooting](#troubleshooting)
8. [Configuration reference](#configuration-reference)
9. [Security notes](#security-notes)
10. [Limitations](#limitations)
11. [Development & releasing](#development--releasing)

---

## How it works

```
 Claude app ──▶ Anthropic cloud ──HTTPS──▶ Caddy on your vserver ──▶ container :8000
 (Android)      (calls the connector)       flights.example.com        ├─ /mcp        MCP endpoint (needs token)
                                                                        ├─ /login      your password page
                                                                        ├─ /authorize /token /register /revoke
                                                                        ├─ /.well-known/...  OAuth discovery
                                                                        └─ /healthz
```

- **Who connects:** Anthropic's servers, not your phone. The server must be reachable from the public internet over HTTPS. A VPN-only or LAN-only setup won't work.
- **First connection:** Claude registers itself as an OAuth client and opens your login page. After you enter the password, Claude receives an access token. The token lasts 1 hour and is refreshed automatically for up to 90 days.
- **Where tokens live:** in a small SQLite database on a Docker volume, stored hashed. They survive restarts and updates.

---

## What you need

- A **vserver** (amd64) with **Docker + Docker Compose** and **Caddy** installed.
- A **domain or subdomain** pointing to the vserver, e.g. `flights.example.com`. Caddy will get its TLS certificate automatically.
- A **GitHub personal access token (classic)** with the `read:packages` scope, so the vserver can pull the private image from `ghcr.io`. Create it at <https://github.com/settings/tokens>.
- A **Claude plan with custom connectors**, set up via claude.ai.

---

## Server setup

> Throughout this guide, replace **`flights.example.com`** with your own domain. That includes the `curl` checks, `.env`, the Caddyfile and the connector URL.

### Step 1: DNS

Create an `A` (and/or `AAAA`) record for `flights.example.com` pointing to your vserver. Check that it resolves:

```sh
dig +short flights.example.com
```

### Step 2: Log in to the GitHub container registry

The image is private, so Docker on the vserver has to log in first.

1. Create a **classic** token at <https://github.com/settings/tokens/new> with only the `read:packages` scope. Fine-grained tokens don't work reliably with GHCR.
2. Log in on the vserver as the same user that runs Docker (usually root). The token isn't saved to your shell history:

   ```sh
   read -rs GHCR_TOKEN && echo "$GHCR_TOKEN" | docker login ghcr.io -u moonwhaler --password-stdin; unset GHCR_TOKEN
   # paste the token, press Enter → "Login Succeeded"
   ```

3. If the login succeeds but `docker pull` still reports `unauthorized`:
   - Make sure the token has `read:packages`.
   - Check that `ghcr.io` appears under `auths` in `~/.docker/config.json`. A `credsStore` entry may be keeping it elsewhere.

Don't reuse your workstation's `gh` token here. The vserver only needs read access.

### Step 3: Check that Google Flights answers from your vserver

Google sometimes blocks datacenter IPs. Check this **before** setting up the rest:

```sh
docker run --rm ghcr.io/moonwhaler/fast-flights-mcp:latest probe
```

Expected output:

```
Searching FRA -> LIS on 2026-12-30 ...
     233 EUR  2026-12-30T06:00  stops=0  Tap Air Portugal
     ...
OK: 36 priced itineraries
```

If it prints `FAILED: ...`, see [Troubleshooting](#troubleshooting). In short:
- **Rate-limiting / CAPTCHA:** use a proxy with `-e SCRAPE_PROXY=http://user:pass@host:port`.
- **Consent page:** update `CONSENT_COOKIE`.

### Step 4: Choose a password and create its hash

The server never stores your password, only an scrypt hash. Choose a password with **at least 12 characters**:

```sh
docker run --rm -it ghcr.io/moonwhaler/fast-flights-mcp:latest hash-password
# Password (min. 12 chars):
# Repeat:
scrypt:32768:8:1:Qm9…:x7Y…          ← copy this whole line
```

### Step 5: Create the deployment folder

```sh
sudo mkdir -p /opt/flights-mcp && cd /opt/flights-mcp
```

Create **`compose.yaml`** (same as `compose.example.yaml` in this repo):

```yaml
services:
  flights-mcp:
    image: ghcr.io/moonwhaler/fast-flights-mcp:latest
    container_name: flights-mcp
    restart: unless-stopped
    env_file: .env
    ports:
      - "127.0.0.1:8000:8000"   # only reachable from the host (Caddy)
    volumes:
      - flights-data:/data      # OAuth clients + tokens (SQLite)
    read_only: true
    tmpfs:
      - /tmp
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true

volumes:
  flights-data:
```

Create **`.env`** (see `.env.example`):

```dotenv
PUBLIC_URL=https://flights.example.com
AUTH_PASSWORD_HASH=scrypt:32768:8:1:Qm9…:x7Y…
DEFAULT_CURRENCY=EUR
DEFAULT_LANGUAGE=de
```

- **`PUBLIC_URL`:** exactly the address Claude will use, **without** a path or trailing slash.
- **File permissions:** protect the file with `chmod 600 .env`.

> Port 8000 already in use? Change only the left side, e.g. `"127.0.0.1:8010:8000"`, and use that port in Caddy.

### Step 6: Start the container

```sh
docker compose up -d
docker compose ps          # STATUS should become "healthy" after ~15 s
docker compose logs -f     # Ctrl+C to leave
```

### Step 7: Configure Caddy

Add a site block to your Caddyfile, usually `/etc/caddy/Caddyfile`:

```caddyfile
flights.example.com {
	encode zstd gzip
	reverse_proxy 127.0.0.1:8000
}
```

Then reload Caddy:

```sh
sudo systemctl reload caddy      # or: caddy reload --config /etc/caddy/Caddyfile
```

- **Caddy in Docker:** if Caddy itself runs in Docker, put both containers on the same Docker network, use `reverse_proxy flights-mcp:8000`, and remove the `ports:` section from `compose.yaml`.
- **No extra settings needed:** Caddy passes through streaming (SSE) responses and the `X-Forwarded-For` header automatically.

### Step 8: Verify from outside

```sh
curl https://flights.example.com/healthz
# {"status":"ok","version":"0.1.0"}

curl -si -X POST https://flights.example.com/mcp | grep -i www-authenticate
# www-authenticate: Bearer error="invalid_token", ..., resource_metadata="https://flights.example.com/.well-known/oauth-protected-resource/mcp"

curl -s https://flights.example.com/.well-known/oauth-authorization-server | head -c 300
```

If all three answer like this, the server is ready.

---

## Connect Claude

Add the connector **once on the web**. It is then available in every Claude app signed in to the same account, including Android.

1. Open **<https://claude.ai>** in a browser and sign in.
2. Go to **Settings → Connectors** and click **Add custom connector**.
3. Fill in:
   - **Name:** `Google Flights`
   - **Remote MCP server URL:** `https://flights.example.com/mcp`. Don't forget the `/mcp`.
   - **Advanced settings** (OAuth Client ID / Secret): **leave empty**. Claude registers itself automatically.
4. Click **Add**, then **Connect**.
5. A page titled **"Flights MCP"** opens. It shows *"Claude wants access to flight search"*. Enter your password and click **Allow access**.
6. You are sent back to Claude. The connector now shows as connected and lists four tools.

### On Android

1. Open the Claude app. If it was already running, restart it so the connector list refreshes.
2. In a chat, tap the **tools / "+" menu** and make sure **Google Flights** is enabled.
3. Ask away (see below). The first time Claude uses a tool it may ask for permission. You can choose *Always allow*.

### Disconnecting

- **Remove the connector in Claude:** Settings → Connectors → Google Flights → Disconnect/Remove.
- **Invalidate every token on the server:** this logs out all devices.

  ```sh
  docker compose exec flights-mcp python -m flights_mcp revoke-all
  ```

- **Change the password:** generate a new hash (step 4), put it in `.env`, run `docker compose up -d`, then run `revoke-all`.

---

## Using it

Just ask in natural language. Claude picks the tools itself. Examples:

- *„Flüge von Frankfurt nach Lissabon am 30.12., günstigste zuerst"*
- *"Nonstop flights Munich → Barcelona, 12–15 March, back on the 19th, only in the morning"*
- *"Which day between 1 and 7 April is cheapest from Berlin to Rome for a 5-day trip?"*
- *"Multi-city: Hamburg → Porto on 2 May, Lisbon → Munich on 9 May, 2 adults"*
- *"Business class Frankfurt to New York in July, Star Alliance only, in USD"*

Every result includes a **Google Flights link**. Use it to check the price and book.

---

## Updating

On your development machine, bump `version` in `pyproject.toml` and run `scripts/release.sh`. Then on the vserver:

```sh
cd /opt/flights-mcp
docker compose pull
docker compose up -d
docker image prune -f
```

Logins and tokens are kept, because they live on the `flights-data` volume.

**Backup:** the only state is the volume. If you lose it, Claude just asks you to log in again.

The volume is named `<folder>_flights-data`, e.g. `flights_flights-data` for `/opt/stacks/flights`. Check the exact name with `docker volume ls`.

```sh
docker run --rm -v flights_flights-data:/data -v "$PWD":/backup alpine tar czf /backup/flights-data.tgz -C /data .
```

---

## Troubleshooting

Check the logs first:

```sh
docker compose logs --tail 100 flights-mcp
```

### Connection and login

| Symptom | Cause / fix |
|---|---|
| Claude: *"couldn't connect"* / *"error connecting to server"* | Check step 8 from outside your network. Common causes: DNS, firewall (ports 80/443), Caddy not reloaded, or a wrong URL (it must end in `/mcp`). |
| Log: `Rejected client registration with redirect_uris=[...]` | Claude used a callback URL not on the allowlist. Add it to `ALLOWED_REDIRECT_URIS` in `.env` (comma-separated, keep the defaults), then run `docker compose up -d`. |
| Login page says *"Sign-in link expired"* | The link is only valid for 10 minutes. Click **Connect** in Claude again. |
| *"Too many failed attempts"* | 5 wrong passwords within 15 minutes from one IP. Wait 15 minutes, or run `docker compose restart`. |
| Login works, but Claude still can't use the tools (401 in the logs) | `PUBLIC_URL` doesn't match the URL in Claude. Both must use the same scheme and host, and the connector URL must be exactly `PUBLIC_URL` + `/mcp`. Fix it, restart, and reconnect. |
| `421 Invalid Host header` in the logs | The domain in the request differs from the `PUBLIC_URL` host. Fix `PUBLIC_URL`, or add the extra name to `EXTRA_ALLOWED_HOSTS`. |
| Container not `healthy` | Run `docker compose logs`. Usually `PUBLIC_URL` or `AUTH_PASSWORD_HASH` is missing or malformed. |

### Search results

| Symptom | Cause / fix |
|---|---|
| Tool error *"…cookie-consent page…"* | Google's EU consent cookie changed. Update `CONSENT_COOKIE` (see below). |
| Tool error *"…rate-limiting or showing a CAPTCHA…"* | Google is blocking the vserver's IP. Wait, or set `SCRAPE_PROXY`. Prefer a residential proxy. |
| Tool error *"…verification page…gave up after 3 attempts"* | Google's occasional bot check. Just ask again. If it happens often, the IP is suspicious to Google, and `SCRAPE_PROXY` helps. |
| Tool error *"…unexpected format…"* | Google changed its page. fast-flights needs an update (see [Development](#development--releasing)). |

### Getting a fresh `CONSENT_COOKIE`

1. Open google.com in a private browser window, from an EU connection, and click *Reject all*.
2. Copy the value of the `SOCS` cookie from the browser's developer tools.
3. Set `CONSENT_COOKIE=SOCS=<value>` in `.env`.

---

## Configuration reference

All settings are environment variables in `.env`.

| Variable | Default | Description |
|---|---|---|
| `PUBLIC_URL` | **required** | Public origin, e.g. `https://flights.example.com`. Used as the OAuth issuer. Tokens are bound to `PUBLIC_URL/mcp`. |
| `AUTH_PASSWORD_HASH` | **required** | Output of `hash-password` (`scrypt:…`, contains no `$`). |
| `DEFAULT_CURRENCY` | `EUR` | Default currency (ISO code). |
| `DEFAULT_LANGUAGE` | `de` | Language of airport and airline names (`de`, `en-GB`, `en-US`, `fr`, …). |
| `ACCESS_TOKEN_TTL` | `3600` | Access token lifetime in seconds. |
| `REFRESH_TOKEN_TTL` | `7776000` | Refresh token lifetime in seconds (90 days). After that you log in again. |
| `CACHE_TTL` | `900` | Seconds that identical searches are answered from memory. |
| `MAX_CONCURRENT_SCRAPES` | `2` | Maximum parallel requests to Google. |
| `SCRAPE_PROXY` | – | Proxy for requests to Google, e.g. `http://user:pass@host:port` or `socks5://…`. |
| `CONSENT_COOKIE` | built-in | Cookie that skips Google's EU consent page. |
| `ALLOWED_REDIRECT_URIS` | Claude callbacks | Allowlist for OAuth client registration (comma-separated). |
| `ALLOW_LOCALHOST_REDIRECTS` | `0` | `1` allows `http://localhost` redirects and origins. For local testing only. |
| `FORWARDED_ALLOW_IPS` | `*` | Which proxies may set `X-Forwarded-For`. Fine because only Caddy can reach the port. |
| `EXTRA_ALLOWED_HOSTS` | – | Additional host names accepted on `/mcp`. |
| `MAX_CLIENTS` | `50` | Maximum stored OAuth client registrations. The oldest unused ones are evicted. |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, … |
| `DATA_DIR` | `/data` | Location of the SQLite database. Keep the image default. |
| `HOST` / `PORT` | `0.0.0.0` / `8000` | Listen address inside the container. If you change `PORT`, change the compose port mapping too. |

Container CLI:

```sh
docker compose exec flights-mcp python -m flights_mcp revoke-all   # log out everything
docker run --rm -it <image> hash-password                         # new password hash
docker run --rm <image> probe --origin MUC --destination BCN       # scrape check
```

---

## Security notes

- **Password:** access requires your password. Only scrypt hashes are stored. Each IP gets 5 failed attempts per 15 minutes.
- **Client registration:** OAuth clients may only register with Claude's callback URLs, so a stolen login link can't send a code anywhere else. PKCE is mandatory.
- **Tokens:** tokens are random, stored as SHA-256 hashes, and bound to `PUBLIC_URL/mcp` (RFC 8707). Refresh tokens are single-use and rotated on each refresh.
- **Request checks:** `/mcp` only accepts the configured `Host` and refuses foreign browser origins. This protects against DNS rebinding.
- **Container:** runs as non-root uid 10001 with a read-only root filesystem and all capabilities dropped. Only `127.0.0.1` is published.
- **Proxy trust:** the IP-based login throttle trusts `X-Forwarded-For` from Caddy. If you put another proxy or CDN in front of Caddy, configure Caddy's `trusted_proxies`. Otherwise attackers can spoof their IP and bypass the throttle.

---

## Limitations

- **Round trips:** Google returns the **outbound** options with the **round-trip total price**. Choose the return flight on Google Flights via the link.
- **Multi-city:** Google doesn't include multi-city prices in the page this server reads. Each leg is priced as a separate one-way ticket. The link opens the real multi-city search, which may be cheaper or more expensive.
- **Accuracy:** prices and availability are a snapshot. Always confirm on Google Flights or with the airline before booking.
- **Pinned fast-flights version:** fast-flights is pinned to upstream commit `4261437` (after 3.1.0). That commit includes the fixes for missing result groups and the full result set. Without them, most results are lost.

---

## Development & releasing

```sh
uv sync
uv run pytest            # unit tests + OAuth end-to-end (no network)
uv run pytest -m live    # real Google Flights searches
uv run python -m flights_mcp probe --origin MUC --destination BCN
```

### Local run with MCP Inspector

```sh
export PUBLIC_URL=http://localhost:8000 ALLOW_LOCALHOST_REDIRECTS=1 DATA_DIR=./data
export AUTH_PASSWORD_HASH="$(echo 'local-test-password' | uv run python -m flights_mcp hash-password --stdin)"
uv run python -m flights_mcp serve
npx @modelcontextprotocol/inspector   # Transport: Streamable HTTP, URL: http://localhost:8000/mcp
```

### Release

The release uses podman, builds for amd64, and pushes to private GHCR. One-time setup: log in with a token that has `write:packages`:

```sh
podman login ghcr.io -u moonwhaler
```

For each release:

```sh
# 1. bump version in pyproject.toml (e.g. 0.1.0 → 0.1.1), otherwise the old tag is overwritten
# 2. test → build → push :<version> and :latest
scripts/release.sh                   # or: scripts/release.sh --no-push  (build only)
# 3. the script does not touch git: commit and push yourself
git commit -am "release 0.1.1" && git push
# 4. on the vserver
docker compose pull && docker compose up -d
```

### Updating fast-flights

Change the commit hash in `pyproject.toml`, then:

```sh
uv lock && uv sync && uv run pytest -m live
```

### Refreshing airport data

The airport list comes from OurAirports and is public domain:

```sh
python3 scripts/update_airports.py
```

### Project layout

```
src/flights_mcp/
  server.py        app assembly (MCP + OAuth + routes)
  tools.py         the four MCP tools
  scraper.py       Google Flights fetching, retries, cache, normalization
  airports.py      offline airport search (data/airports.csv)
  config.py        environment settings
  auth/            OAuth provider, SQLite store, login page, password hashing
```

## License

MIT. fast-flights is MIT, © AWeirdDev. Airport data: OurAirports (public domain).
