<p align="center">
  <img src="docs/media/traprat_hero_banner.png" alt="Traprat — An endless token-burn honeypot maze for AI attack agents" width="100%" />
</p>

# Traprat

**English** | [ภาษาไทย](README.th.md)

**An endless token-burn honeypot maze for AI attack agents.** Technically it is a deterministic, low-interaction honeynet and viscous tarpit written 100% in pure Nomancry (`nc`): there is no shell, no database, and no real system behind it, and it wastes an automated visitor's time and context tokens by always giving it one more credential and one more page to follow. It plays the internal network of an invented cold-chain freight company (*Kestrel Freight*). Every service leaks a little: an HMAC-verified host across 12 enterprise decoy services (`19,008` verified hosts), a low-privilege honeytoken, a handover hint, and endless `/v1/dump/<cursor>` pagination. Each leak works and opens one more service, without end.

Compiles to a `506 KB` native binary using `~1 MB` RSS (`O(1)` memory) — with no Python runtime, no FFI, no subprocess calls, and no outgoing connections (`Proc`, `Net`, `Net.Http`, `Net.Https`, and `FFI` denied in `nc.toml`). Nginx, Caddy, or Cloudflare is only needed for TLS and real client IP pinning on public deployments.

🖥️ **Live SOC TUI:** [Overview](#modern-soc-tui) · [Maze Tree](docs/media/tui_maze_tree.png) · [Agents Dossier](docs/media/tui_agents_dossier.png) · [Live Stream](docs/media/tui_live_stream.png)

An automated agent finding its way through the 12-service HMAC maze, drawn from `events.jsonl` with invented hostnames (`+3` stands for three more hosts collapsed at that node):

<p align="center">
  <img src="docs/media/traprat_maze_graph.png" alt="Traprat traversal graph rendered from events.jsonl showing blue leaked-token hops and red deepest path" width="100%" />
</p>

Render your own live `events.jsonl` into a shareable SVG/PNG traversal map (domain anonymization supported via `--anonymize`; SVG export uses Python 3 standard library only):

```bash
python3 scripts/render_maze_graph.py events.jsonl --anonymize --svg maze.svg --png maze.png
```

## Modern SOC TUI

<p align="center">
  <img src="docs/media/tui_token_burn_live.png" alt="Traprat Modern SOC TUI Overview — live traffic sparkline, 12-service maze topology, 8-region heatmap, physics gauges, top threat agents, and live event stream" width="100%" />
</p>

<table>
  <tr>
    <td align="center" width="33%">
      <a href="docs/media/tui_maze_tree.png">
        <img src="docs/media/tui_maze_tree.png" alt="Traprat TUI — Live Multi-Hop Maze Tree" width="100%" />
      </a>
      <br /><sub><b>Maze Tree</b> · Multi-hop discovery &amp; deepest trail</sub>
    </td>
    <td align="center" width="33%">
      <a href="docs/media/tui_agents_dossier.png">
        <img src="docs/media/tui_agents_dossier.png" alt="Traprat TUI — Agents and Threat-Intel Dossier" width="100%" />
      </a>
      <br /><sub><b>Agents Dossier</b> · Blocklist verdicts &amp; token drain</sub>
    </td>
    <td align="center" width="33%">
      <a href="docs/media/tui_live_stream.png">
        <img src="docs/media/tui_live_stream.png" alt="Traprat TUI — Searchable Live Event Stream" width="100%" />
      </a>
      <br /><sub><b>Live Stream</b> · Instant search, filters &amp; row inspector</sub>
    </td>
  </tr>
</table>

Launch the built-in zero-dependency Pure Nomancry TUI or the cross-platform interactive Textual TUI (4 tabs: Overview, Maze Tree, Agents Dossier, Searchable Stream + Honeytoken Trace & Graph Export):

```bash
# Pure Nomancry TUI (zero Python, 200ms refresh)
TRAPRAT_MODE=tui ./traprat

# Interactive Textual SOC TUI (live log or instant simulated demo)
python3 scripts/traprat_tui.py --events events.jsonl
python3 scripts/traprat_tui.py --demo
```

## Highlights

- **Pure `nc` sandbox:** `nc.toml` allows `IO`, `Env`, `Clock`, `FS.Read`, `FS.Write`, `Crypto.Rng`, `Net.Listen`, and `Deception.Tarpit`. It denies `Proc`, `Net`, `Net.Http`, `Net.Https`, and `FFI`.
- **Constant-memory fractal maze:** Generates `19,008` HMAC-verified hosts across 12 decoy services (`1,584` hosts/service via coprime modular permutation) and endless cursor pagination deterministically from `traprat.secret` without a database. Both rate-limit and physics tables use `O(1)` ring-buffer eviction (`512` slots).
- **Tamper-resistant pagination and attribution:** Validates `/v1/dump/<cursor>` HMAC tags in constant time (`404` on forged cursors). Embeds a deterministic secret-derived `canary_id` (`<brand>-cnr-<8hex>`) on every dump page for leak attribution. Uses an Irwin-Hall (`n=3`) distribution for page sizes (`12..34` records) and continuous `sequence_num` offsets.
- **Per-deployment rotation:** Switches between 3 landing/decoy personas and 3 JSON dump schemas (`records`, `entries`, `items`) derived from `traprat.secret`.
- **Dual-tier rate limiting and backpressure:** Separates general traffic (`30` burst, `10/s`) from `/v1/dump/*` (`8` burst, `2/s`). Applies a depth-aware viscous delay bounded by Little's Law and sheds delay to `0 ms` when `>= 75%` of workers are busy.
- **Safety defaults:** Returns `X-Robots-Tag: noindex, nofollow, noarchive` from the binary itself, emits HTML `404` on web paths and JSON `404` on API paths, tags scanner noise (`/.git/`, `/wp-login`, traversal) as `service: "bogon"`, caps `events.jsonl` size persistently, and excludes query strings from logs.

## Requirements

- Nomancry compiler (`nc 4.4.0` or compatible) to build from source
- Nginx, Caddy, or Cloudflare in front of Traprat for TLS and real client IP pinning (recommended for public deployments)
- Python 3 (optional — only for `scripts/render_maze_graph.py`, `scripts/e2e_test.py`, and `scripts/strict_security_test.py`)

## Quick start

```bash
git clone https://github.com/nomancryinprod/traprat.git
cd traprat

nc check src/main.nc && nc build src/main.nc -o traprat

TRAPRAT_DOMAIN="trap.yourdomain.com" \
TRAPRAT_HEALTH_ENABLED="1" \
TRAPRAT_ADMIN_TOKEN="$(openssl rand -hex 24)" \
./traprat
```

By default Traprat binds to `127.0.0.1:8088`. To generate a starter `.env`, Nginx snippet, and Caddy snippet with a fresh secret and admin token:

```bash
TRAPRAT_MODE=init TRAPRAT_DOMAIN="trap.yourdomain.com" ./traprat
```

Prebuilt Linux x86_64 binaries and `SHA256SUMS.txt` are published on the [v0.2.0 Release](https://github.com/nomancryinprod/traprat/releases/tag/v0.2.0) page. Systemd install and removal scripts live in `scripts/install.sh` (`--dry-run` supported) and `scripts/uninstall.sh` (`--purge` optional).

## Deploy behind a reverse proxy or WAF

Put Traprat on a dedicated wildcard subdomain (`trap.yourdomain.com`, `*.trap.yourdomain.com`) so it never touches your primary application routes or search indexing. Do not expose `/__traprat/*` publicly.

Ready-to-use configs live in `deploy/`:

- `deploy/nginx-waf.conf`: Tested with `nginx 1.22.1`. Enforces per-IP `limit_req_zone` (`10r/s` general, `2r/s` `/v1/dump/`), `limit_conn_zone` (`16` connections/IP), drops disallowed HTTP methods with `444`, overwrites `X-Forwarded-For` and `X-Real-IP` with `$remote_addr`, clears `X-Client-Id`, and sets anti-slowloris timeouts.
- `deploy/waf-rules.md`: Cloudflare WAF custom rules and header transform notes.
- `deploy/k8s.yaml`: Hardened non-root, read-only rootfs Kubernetes manifest.
- `deploy/nginx.conf`, `deploy/Caddyfile`, `deploy/cloudflared.yml`, `deploy/traprat.service`, and `docker-compose.yml`: Standard deployment templates.

## Monitoring, visualization, and CLI modes

Integration endpoints return `404` until enabled or authorized:

- `GET /__traprat/healthz`: Healthcheck (`TRAPRAT_HEALTH_ENABLED=1` or Bearer `TRAPRAT_ADMIN_TOKEN`)
- `GET /__traprat/metrics`: Prometheus exposition format (Bearer `TRAPRAT_ADMIN_TOKEN`)
- `GET /__traprat/summary`: JSON telemetry summary (Bearer `TRAPRAT_ADMIN_TOKEN`)

Export alerts from `events.jsonl` without Python:

```bash
# CEF lines for SIEM ingestion (Splunk, Wazuh, QRadar)
TRAPRAT_MODE=export TRAPRAT_EXPORT_FORMAT=cef TRAPRAT_MIN_SUSPICION=70 ./traprat

# Webhook JSON lines (compatible with Slack, Discord, n8n)
TRAPRAT_MODE=export TRAPRAT_EXPORT_FORMAT=webhook TRAPRAT_MIN_SUSPICION=70 ./traprat \
  | while read -r payload; do
      curl -sf -H "Content-Type: application/json" -d "$payload" "$WEBHOOK_URL"
    done
```

Visualize any `events.jsonl` traversal tree (or preview a synthetic run with `--demo`):

```bash
# Standalone SVG (zero external dependencies)
python3 scripts/render_maze_graph.py events.jsonl --anonymize --svg maze.svg

# High-DPI PNG + SVG filtered to a single user-agent
python3 scripts/render_maze_graph.py events.jsonl --agent "AutoRecon" --anonymize --svg maze.svg --png maze.png
```

### Modes (`TRAPRAT_MODE`)

| Mode | Purpose |
|---|---|
| `serve` | Run HTTP honeypot server (default) |
| `init` | Generate secret, admin token, `.env`, Nginx, and Caddy config snippets |
| `tui` | Launch terminal dashboard reading `events.jsonl` |
| `report` | Print summary threat report from `events.jsonl` |
| `trace` | Attribute a leaked token (`TRAPRAT_TOKEN=...`) to its service and slot |
| `export` | Emit filtered `cef` or `webhook` records from `events.jsonl` |
| `selftest` | Run offline HMAC and configuration pre-flight check |

### Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `TRAPRAT_HOST` | `127.0.0.1` | Bind address |
| `TRAPRAT_PORT` | `8088` | Bind port |
| `TRAPRAT_DOMAIN` | `kestrelfreight.localhost` | Base domain for HMAC-verified hosts |
| `TRAPRAT_SECRET_FILE` | `traprat.secret` | Secret key path (auto-generated on startup if missing) |
| `TRAPRAT_EVENTS_FILE` | `events.jsonl` | Event log path |
| `TRAPRAT_MAX_EVENTS_BYTES` | `52428800` | Persistent log size cap in bytes (`50 MB`; `0` disables) |
| `TRAPRAT_RATE_BURST` | `30` | General per-visitor burst allowance |
| `TRAPRAT_RATE_PER_SEC` | `10` | General per-visitor refill rate |
| `TRAPRAT_DUMP_RATE_BURST` | `8` | `/v1/dump/*` per-visitor burst allowance |
| `TRAPRAT_DUMP_RATE_PER_SEC` | `2` | `/v1/dump/*` per-visitor refill rate |
| `TRAPRAT_MAX_TARPIT_MS` | `200` | Maximum per-request tarpit delay (bounded by Little's Law) |
| `TRAPRAT_TRUST_XFF` | `1` | Set to `0` if running without a proxy to ignore spoofed `X-Forwarded-For` and `X-Client-Id` |
| `TRAPRAT_HEALTH_ENABLED` | `0` | Set to `1` to expose `/__traprat/healthz` without Bearer auth |
| `TRAPRAT_ADMIN_TOKEN` | empty | Bearer token for `/__traprat/metrics` and `/__traprat/summary` |
| `TRAPRAT_EXPORT_FORMAT` | `cef` | Export format for `TRAPRAT_MODE=export` (`cef` or `webhook`) |
| `TRAPRAT_MIN_SUSPICION` | `0` | Minimum suspicion percentage filter for `export` |
| `TRAPRAT_MIN_BYTES` | `0` | Minimum response byte filter for `export` |
| `TRAPRAT_WORKERS` | `8` | Worker pool size (`1..64`) |
| `TRAPRAT_MAX_CONNECTIONS` | `1024` | Max concurrent connections (`64..8192`) |
| `TRAPRAT_MAX_VISITORS` | `512` | Ring-buffer visitor table size (`64..16384`) |

## Project structure

- `src/main.nc`: HTTP server wiring, dual-tier rate limiting, adaptive backpressure, CLI modes
- `src/token_burn.nc`: HMAC cursor validation, `canary_id` attribution, Irwin-Hall page sizing, continuous `sequence_num`, 3-schema rotation
- `src/services.nc`: 12-service ring, 3-persona landing/decoy rotation, bogon path filter, `X-Robots-Tag`, HTML/JSON `404` split
- `src/physics.nc`: Visitor anomaly scoring, depth-aware viscous delay, `O(1)` ring-buffer table
- `src/limiter.nc`: Per-visitor token bucket with `O(1)` ring-buffer eviction
- `src/integration.nc`: Hidden admin endpoints, constant-time auth check, log cap helper, CEF/webhook exporter, `init` bundle
- `src/maze.nc`, `src/logger.nc`, `src/report.nc`, `src/tui.nc`: Host/token HMAC logic, JSONL logging, reporting, terminal UI
- `deploy/`: Nginx WAF, standard Nginx, Caddy, Cloudflare Tunnel, systemd unit, WAF rules
- `scripts/`: `traprat_tui.py`, `render_maze_graph.py`, `install.sh`, `uninstall.sh`, `e2e_test.py`, `strict_security_test.py`
- `SECURITY.md`, `CHANGELOG.md`, `.github/workflows/ci.yml`: Security policy, release notes, and CI checks

## Testing

```bash
nc check src/main.nc
nc test src/test_integration.nc
nc test src/test_token_burn.nc
nc test src/test_traprat.nc
python3 scripts/e2e_test.py
python3 scripts/strict_security_test.py
```

Latest verified results for `v0.2.0`:

- `nc test`: `34/34` passed (`test_integration`: `5/5`, `test_token_burn`: `10/10`, `test_traprat`: `19/19`)
- `scripts/e2e_test.py`: `8/8` passed
- `scripts/strict_security_test.py`: `8/8` passed (`16/16` parallel requests, `1000 KB` RSS)
- Full defensive QA (local `127.0.0.1`): `10/10` passed (`24/24` parallel requests, `668 KB -> 1528 KB` RSS)
- Nginx WAF E2E (`nginx 1.22.1`): `nginx -t` passed, `DELETE /` dropped with `444`, spoofed rotating `/v1/dump/*` requests returned `429` at the edge
- Binary size: `506 KB`

## Known limitations

- **Defensive scope only:** Traprat is a decoy, tarpit, and logger. It does not perform hack-back, exploit visitors, or protect production application endpoints that bypass it.
- **No direct socket peer IP in `nc 4.4.0`:** The `nc` `http_server` `Request` struct does not expose `remote_addr` yet. Deploy behind Nginx, Caddy, or Cloudflare configured to overwrite `X-Forwarded-For` with the real client IP. Setting `TRAPRAT_TRUST_XFF=0` without a proxy prevents header spoofing but groups clients sharing the same `User-Agent` into one bucket.
- **Fixed token prefix across 12 services:** While dump schemas, record prefixes, edge service labels, and landing personas rotate per `traprat.secret`, internal service token prefixes such as `kfl_edi_` remain unchanged for test compatibility.
- **Adaptive agents can stop early:** An autonomous agent that evaluates content quality can exit after a few pages instead of following pagination indefinitely.
- **Small-node capacity:** Defaults (`8` workers, `512` tracked visitor slots) target single-host or homelab deployments. Put a WAF or CDN in front for high-volume botnet traffic.

## Credits

Conceptually inspired by [colombo-77/Trapman](https://github.com/colombo-77/Trapman). See [`NOTICE`](NOTICE) for attribution details.
