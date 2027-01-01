<p align="center">
  <img src="docs/media/traprat_logo_y2k.jpg" alt="TRAPRAT" width="680" />
</p>

# Traprat

**English** | [ภาษาไทย](README.th.md)

Endless deterministic **Token-Burn Honeypot Maze** in **Pure Nomancry (`nc`)** — **zero Python, zero FFI, zero Proc** (`493 KB` binary, **O(1) RAM < 1 MB**). Traps AI scanners across 12 HMAC-verified decoy services and infinite `/v1/dump/<cursor>` pagination. Inspired by [colombo-77/Trapman](https://github.com/colombo-77/Trapman) ([`NOTICE`](NOTICE)).

![Traprat Token-Burn Demo](docs/media/traprat_token_burn_preview.gif)

> Full video: [`traprat_token_burn_demo.mp4`](docs/media/traprat_token_burn_demo.mp4) · Split-screen: [`dual_split_token_burn.png`](docs/media/dual_split_token_burn.png) · TUI: [`tui_token_burn_live.png`](docs/media/tui_token_burn_live.png)

## Quick Start

```bash
nc check && nc build -o traprat

TRAPRAT_DOMAIN="trap.yourdomain.com" \
TRAPRAT_HEALTH_ENABLED="1" \
TRAPRAT_ADMIN_TOKEN="$(openssl rand -hex 24)" \
./traprat
```

Default bind: `127.0.0.1:8088`. Templates for Nginx, Caddy, Cloudflare Tunnel, systemd, and Docker live in `deploy/` and `docker-compose.yml`.

## Connect to Your Website

**A. Dedicated Subdomain (Recommended)** — Wildcard DNS (`trap.yourdomain.com`, `*.trap.yourdomain.com`):

```nginx
server {
    listen 443 ssl http2;
    server_name trap.yourdomain.com *.trap.yourdomain.com;
    location / {
        proxy_pass http://127.0.0.1:8088;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_buffering off;
    }
}
```

**B. Decoy Paths on Existing Site**

```nginx
location ~ ^/(\.env|wp-admin|backup|api/internal/debug) {
    proxy_pass http://127.0.0.1:8088;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
}
```

Add `Disallow: /api/internal/debug` in `robots.txt` or a hidden link to lure bots. Do **not** expose `/__traprat/*` publicly.

## Integrations (Pure `nc`, Zero Python)

Built-in monitoring endpoints stay hidden (`404`) unless enabled:

- `GET /__traprat/healthz` — healthcheck (`TRAPRAT_HEALTH_ENABLED=1` or Bearer token)
- `GET /__traprat/metrics` — Prometheus metrics (Bearer `TRAPRAT_ADMIN_TOKEN`)
- `GET /__traprat/summary` — JSON summary (Bearer `TRAPRAT_ADMIN_TOKEN`)

Built-in CLI exporter (`TRAPRAT_MODE=export`) pipes directly to SIEMs or webhooks with zero Python:

```bash
# CEF lines for Splunk / Wazuh / QRadar
TRAPRAT_MODE=export TRAPRAT_EXPORT_FORMAT=cef TRAPRAT_MIN_SUSPICION=70 ./traprat

# Webhook JSON (includes text/content fields for Slack, Discord, n8n)
TRAPRAT_MODE=export TRAPRAT_EXPORT_FORMAT=webhook TRAPRAT_MIN_SUSPICION=70 ./traprat \
  | while read -r payload; do
      curl -sf -H "Content-Type: application/json" -d "$payload" "$WEBHOOK_URL"
    done
```

## CLI Modes & Env Vars

- **Modes (`TRAPRAT_MODE`):** `serve` (default), `tui`, `report`, `trace` (`TRAPRAT_TOKEN=...`), `export` (`cef` | `webhook`)
- **Env:** `TRAPRAT_HOST` (`127.0.0.1`), `TRAPRAT_PORT` (`8088`), `TRAPRAT_DOMAIN`, `TRAPRAT_EVENTS_FILE` (`events.jsonl`), `TRAPRAT_SECRET_FILE` (`traprat.secret`), `TRAPRAT_RATE_BURST` (`30`), `TRAPRAT_RATE_PER_SEC` (`10`), `TRAPRAT_MAX_TARPIT_MS` (`200`), `TRAPRAT_HEALTH_ENABLED` (`0`), `TRAPRAT_ADMIN_TOKEN`, `TRAPRAT_EXPORT_FORMAT` (`cef`), `TRAPRAT_MIN_SUSPICION` (`0`), `TRAPRAT_MIN_BYTES` (`0`)

## Verified Stats

`25/25` unit tests PASS · `8/8` E2E PASS · `493 KB` binary · `544–900 KB` RSS · **130.9 KB / ~32.7k tokens** burned across 19 simulated requests.
