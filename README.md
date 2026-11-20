# fast-flights-mcp

A remote MCP server that lets the Claude app search Google Flights. This includes Claude on Android/iOS, the web and desktop. The scraping is done by [fast-flights](https://github.com/AWeirdDev/flights).

- **Transport:** Streamable HTTP at `/mcp`, stateless.
- **Auth:** built-in OAuth 2.1 authorization server with PKCE, dynamic client registration, refresh-token rotation and a single-password login page. This is what Claude custom connectors expect.
- **Tools:**
  - `search_flights`: one-way or round-trip search with filters.
  - `cheapest_dates`: up to 7 departure dates compared.
  - `multi_city`: one search per leg, plus a Google Flights link for the combined ticket.
  - `find_airport`: offline IATA lookup.
- **Defaults:** EUR, German. Both can be overridden per call.

> Personal use only. This scrapes google.com/travel/flights. There is no official API. Google can change the page, rate-limit, or block your IP at any time.

## How it fits together

```
Claude app (Android) ──▶ claude.ai cloud ──HTTPS──▶ Caddy (vserver) ──▶ container :8000
                                                                    ├─ /mcp            (Bearer token required)
                                                                    ├─ /.well-known/*  (OAuth metadata)
                                                                    ├─ /register /authorize /token /revoke
                                                                    ├─ /login          (password page)
                                                                    └─ /healthz
```

Anthropic's servers connect to the connector, not your phone. The URL has to be publicly reachable over HTTPS.

## Deploy on the vserver

### 1. Check that Google answers your server's IP

Datacenter IPs are sometimes blocked:

```sh
docker login ghcr.io -u moonwhaler            # PAT with read:packages
docker run --rm ghcr.io/moonwhaler/fast-flights-mcp:latest probe
# OK: 36 priced itineraries   ← good
```

If it fails, try `-e SCRAPE_PROXY=http://user:pass@host:port`.

### 2. Generate the password hash

```sh
docker run --rm -it ghcr.io/moonwhaler/fast-flights-mcp:latest hash-password
```

### 3. Configure

```sh
mkdir -p /opt/flights-mcp && cd /opt/flights-mcp
# copy compose.example.yaml → compose.yaml and .env.example → .env
# set PUBLIC_URL=https://flights.yourdomain.tld and AUTH_PASSWORD_HASH=scrypt:...
docker compose up -d
docker compose logs -f
```

The compose file uses a named volume. The image creates `/data` owned by uid 10001, so permissions just work. If you'd rather bind-mount a host directory, run `chown 10001:10001 ./data` first.

### 4. Caddy

See `Caddyfile.example`:

```
flights.yourdomain.tld {
	reverse_proxy 127.0.0.1:8000
}
```

Caddy streams SSE responses automatically, so no extra settings are needed.

### 5. Verify

```sh
curl https://flights.yourdomain.tld/healthz
curl -i -X POST https://flights.yourdomain.tld/mcp     # → 401 + WWW-Authenticate: ... resource_metadata=...
```

## Connect Claude

1. On **claude.ai** (web), go to *Settings → Connectors → Add custom connector*.
   - Name: `Google Flights`
   - URL: `https://flights.yourdomain.tld/mcp`
   - Leave the OAuth client ID and secret empty. Claude registers itself.
2. Click **Connect**. Your login page opens. Enter the password, then *Allow access*.
3. The connector syncs to the **Android app** automatically. Enable it in a chat via the tools menu, then ask e.g.
   *"Flüge Frankfurt → Lissabon am 30.12., günstigste zuerst"*.

Tokens last 1 hour and are refreshed automatically for up to 90 days. They are stored hashed in SQLite on the volume.

To log every client out:

```sh
docker compose exec flights-mcp python -m flights_mcp revoke-all
```

## Configuration

| Variable | Default | Notes |
|---|---|---|
| `PUBLIC_URL` | — (required) | Origin only, e.g. `https://flights.example.com`. Becomes the OAuth issuer. The resource is `PUBLIC_URL/mcp`. |
| `AUTH_PASSWORD_HASH` | — (required) | Output of `hash-password` (`scrypt:…`). |
| `DEFAULT_CURRENCY` / `DEFAULT_LANGUAGE` | `EUR` / `de` | Any Google Flights currency or `hl` code. |
| `ACCESS_TOKEN_TTL` / `REFRESH_TOKEN_TTL` | `3600` / `7776000` | Seconds. |
| `CACHE_TTL` | `900` | Seconds that identical searches are served from memory. |
| `MAX_CONCURRENT_SCRAPES` | `2` | Parallel requests to Google. |
| `SCRAPE_PROXY` | – | HTTP(S)/SOCKS proxy for Google requests. |
| `CONSENT_COOKIE` | built-in `SOCS=…` | Cookie that skips Google's EU consent wall. Update it if `probe` reports a consent redirect. |
| `ALLOWED_REDIRECT_URIS` | Claude callbacks | Comma-separated allow-list for dynamic client registration. |
| `ALLOW_LOCALHOST_REDIRECTS` | `0` | `1` allows `http://localhost` redirects and origins (MCP Inspector testing). |
| `FORWARDED_ALLOW_IPS` | `*` | Trust for `X-Forwarded-For`. Fine when only Caddy can reach the port. |
| `EXTRA_ALLOWED_HOSTS` | – | Additional `Host` headers to accept on `/mcp`. |
| `LOG_LEVEL` | `INFO` | |

## Security notes

- **Who can register:** anyone can register an OAuth client, but only with Claude's callback URLs. Getting a token always requires the password. Failed logins are throttled to 5 per IP per 15 minutes, and scrypt makes each guess expensive.
- **Throttling trusts the proxy:** the per-IP throttle relies on `X-Forwarded-For` from Caddy. If you put another proxy or CDN in front, configure Caddy's `trusted_proxies` accordingly. Otherwise the client IP can be spoofed and the throttle bypassed.
- **Token binding:** tokens are bound to `PUBLIC_URL/mcp` (RFC 8707). `/mcp` also enforces the `Host` header, which protects against DNS rebinding.
- **Container hardening:** the container runs as uid 10001 with a read-only root filesystem and all capabilities dropped (see `compose.example.yaml`).

## Limitations

- **Round-trip:** Google returns outbound options priced as the round-trip total. Return flights must be chosen on Google Flights via the link.
- **Multi-city:** Google doesn't put multi-city results in the server-rendered page. Each leg is therefore searched as a separate one-way ticket, and the link opens the real multi-city search.
- **Verification pages:** Google occasionally serves a "Verifying…" page. The server retries up to 3 times with a fresh session.
- **Pinned fast-flights version:** fast-flights is pinned to an upstream commit after 3.1.0. That commit includes the fixes for missing result groups and the full result set. Without them, most results are lost.

## Development

```sh
uv sync
uv run pytest            # unit + OAuth end-to-end (no network)
uv run pytest -m live    # real Google Flights searches
uv run python -m flights_mcp probe --origin MUC --destination BCN
```

Local run with MCP Inspector:

```sh
export PUBLIC_URL=http://localhost:8000 ALLOW_LOCALHOST_REDIRECTS=1 DATA_DIR=./data
export AUTH_PASSWORD_HASH="$(echo 'local-test-password' | uv run python -m flights_mcp hash-password --stdin)"
uv run python -m flights_mcp serve
npx @modelcontextprotocol/inspector   # Streamable HTTP → http://localhost:8000/mcp
```

Release (podman, amd64, private GHCR):

```sh
scripts/release.sh          # runs tests, builds, pushes :<version> and :latest
scripts/release.sh --no-push
```

Refresh airport data with `python3 scripts/update_airports.py`. The data comes from OurAirports and is public domain.

## License

MIT. fast-flights is MIT, © AWeirdDev.
