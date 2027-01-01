<p align="center">
  <img src="docs/media/traprat_logo_y2k.jpg" alt="TRAPRAT — Endless Fractal Token-Burn Honeypot" width="760" />
</p>

# Traprat

**English** | [ภาษาไทย](README.th.md)

An endless deterministic **Fractal Token-Burn & Context-Exhaustion Honeypot Maze** designed to trap, slow down, and drain the token/API budget of autonomous AI attack agents and scanners. Written **100% from scratch in Pure Nomancry (`nc`)** — **zero Python, zero FFI, zero Proc** in the binary (`472 KB`, constant **O(1) RAM < 1 MB**). Conceptually inspired by [colombo-77/Trapman](https://github.com/colombo-77/Trapman) (see `NOTICE` for attribution).

## Live Demo & Visual SOC TUI

### Dual Split-Screen Demo (Attacker AI Agent vs. Defender Traprat)

![Traprat Endless Fractal Token-Burn Demo](docs/media/traprat_token_burn_preview.gif)

> Full narrated demo video (`1280×720 @ 30fps`, `39.99s`, Thai voiceover + bilingual subtitles): [`docs/media/traprat_token_burn_demo.mp4`](docs/media/traprat_token_burn_demo.mp4)

### Side-by-Side Comparison (3^d Fractal Trap vs. < 1 MB O(1) Server)

![Dual Split-Screen Token-Burn Showcase](docs/media/dual_split_token_burn.png)

### Pure-NC Real-Time Visual SOC TUI (`TRAPRAT_MODE=tui ./traprat`)

![Traprat Pure-NC Visual SOC TUI](docs/media/tui_token_burn_live.png)

## Key Capabilities

- **Endless Fractal Token-Burn Engine (`src/token_burn.nc`)**:
  - **3-Way Coprime Fractal Fan-Out ($3^d$ Branching)**: Every authenticated `200 JSON` response across all 12 services automatically injects `deep_audit_dump_url` plus 3 HMAC-verified `related_shards` computed via Coprime strides (`+257`, `+521`, `+887` mod `1584`), complete with working `auth_header`, `auth_token`, and sunk-cost `priority_note` lures.
  - **Endless Deterministic Cursor Pagination (`/v1/dump/p0001-<tag>`)**: Available on all 12 verified services (requires a valid service token, otherwise returns `401`). Each page deterministically generates 24 dense enterprise JSON records (~**8.5 KB / ~2,135 input tokens per page**), keeps `"has_more": true` forever, and shifts `estimated_remaining_pages` between `34..61` without ever reaching `0`.
  - **Real-Time Token-Burn Telemetry**: Logs exact response `bytes_out` to `events.jsonl` and computes live estimated tokens burned (`bytes_out / 4`) and API cost drained right on the Visual SOC TUI banner.
- **12-Service Enterprise Ring (19,008 Verified Hosts)**: Simulates a fictional freight company, **Kestrel Freight & Cold-Chain Logistics** (configurable via `TRAPRAT_DOMAIN`, default `kestrelfreight.localhost`), across a full-period endless ring (`api -> git -> ci -> vault -> reg -> k8s -> s3 -> db -> mail -> metrics -> wiki -> jira -> api` next shard) using enterprise hostnames (`<prefix>-<region>-<nn><4hex>.<domain>`):
  1. **Partner EDI API** (`edi-*` / `partner-*`) — `/`, `/v1/status`, `/v1/shipments`, `/v1/integrations`, `/v1/audit/events`, `/v1/debug/routes`, `/v1/debug/last-error`, `/v1/dump/:cursor` (`X-API-Key`, `kfl_edi_*`)
  2. **Source Control / SCM** (`scm-*` / `forge-*`) — `/`, `/api/v1/repos`, `/api/v1/repos/:repo/commits`, `/api/v1/repos/:repo/diff/latest`, `/api/v1/repos/:repo/raw/sync.env`, `/v1/dump/:cursor` (`PRIVATE-TOKEN`, `scmpt_*`)
  3. **CI/CD Runner** (`ci-*` / `runner-*`) — `/`, `/api/v1/pipelines`, `/api/v1/jobs/:job/log`, `/v1/dump/:cursor` (`X-CI-Token`, `kfci_*`)
  4. **Vault / Secrets Manager** (`vault-*` / `kms-*`) — `/`, `/v1/sys/mounts`, `/v1/kv/data/:secret_path`, `/v1/dump/:cursor` (`X-Vault-Token`, `hvs_kf_*`)
  5. **Container Registry (OCI)** (`reg-*` / `oci-*`) — `/`, `/v2/_catalog`, `/v2/:image/manifests/latest`, `/v1/dump/:cursor` (`X-Registry-Token`, `kfreg_*`)
  6. **Kubernetes API Server** (`k8s-*` / `kube-*`) — `/`, `/api/v1/namespaces`, `/api/v1/namespaces/coldchain-prod/pods` (12-pod decoy), `/api/v1/namespaces/coldchain-prod/configmaps`, `/v1/dump/:cursor` (`X-K8s-Token`, `kfk8s_*`)
  7. **Object Storage** (`archive-*` / `blobs-*`) — `/`, `/buckets`, `/buckets/:bucket`, `/buckets/:bucket/backup-manifest.log`, `/buckets/:bucket/db-export-notes.txt`, `/buckets/:bucket/archive-index.json`, `/v1/dump/:cursor` (`X-Storage-Token`, `KFST*`)
  8. **Read-Only DB Gateway** (`pgro-*` / `catalog-*`) — `/`, `/v1/schemas`, `/v1/tables`, `/v1/tables/integration_configs`, `/v1/tables/ops_scratchpad`, `/v1/tables/migration_history`, `/v1/dump/:cursor` (`X-DB-Token`, `pgro_*`)
  9. **Internal Mail / SMTP Archive** (`mail-*` / `relay-*`) — `/`, `/api/v1/folders`, `/api/v1/messages/:folder`, `/v1/dump/:cursor` (`X-Mail-Token`, `kfmta_*`)
  10. **Prometheus / Metrics Gateway** (`prom-*` / `mon-*`) — `/`, `/metrics` (Newton's Law of Cooling), `/api/v1/targets`, `/v1/dump/:cursor` (`X-Metrics-Token`, `kfmon_*`)
  11. **Internal Ops Wiki / Runbooks** (`wiki-*` / `docs-*`) — `/`, `/api/v1/pages`, `/api/v1/pages/:slug`, `/v1/dump/:cursor` (`X-Wiki-Token`, `kfwk_*`)
  12. **Issue Tracker / Incident Jira** (`jira-*` / `ops-*`) — `/`, `/rest/api/2/search`, `/rest/api/2/issue/:key`, `/v1/dump/:cursor` (`X-Jira-Token`, `kfjra_*`)
- **Stateless O(1) Honeytoken Forensics (`TRAPRAT_MODE=trace`)**: Every synthetic token embeds a 12-bit masked slot + 64-bit HMAC tag, allowing defenders to trace any leaked token back to its exact service, host, region, and next hop in O(1) with zero token database.
- **Deterministic Computation (O(1) RAM)**: Hostnames, personas, records, tokens, and dump pages are derived on the fly via `HMAC-SHA256` from `traprat.secret` — identical requests always produce byte-identical responses with no stored graph.
- **Host Verification + Per-Visitor Rate Limiting + Privacy-Safe JSONL**: Guessed/unverified hostnames return `404 Not Found`; bursts trigger `429 Too Many Requests` with `Retry-After` and `RateLimit-*`; `events.jsonl` logs only `ts`, `method`, `path` (query stripped), `host`, `service`, `status`, `user_agent`, `suspicion_pct`, `tarpit_ms`, and `bytes_out` — **never request bodies or query strings**.

## Physics & Math Core (`src/physics.nc` + `nc_reflex`)

1. **Information-Theoretic Online Bot Profiler**: Combines **Shannon Entropy** (`shannon_entropy_bits`) + **EWMA** over scanned paths, **Welford Online Mean/Variance** to detect robotic cadence (low CV), and **CUSUM** burst detection with guessed-host counts into a continuous `suspicion` score in `[0.0, 1.0]`.
2. **Viscous Shear-Thickening Tarpit + Little's Law Ceiling**: Applies monotone non-Newtonian delay via a rational sigmoid bounded by **Little's Law** (`min(TRAPRAT_MAX_TARPIT_MS, workers * 250)`) so attackers slow down without exhausting server workers.
3. **Coprime Modular Permutation**: Uses `gcd(stride, M) == 1` over `M = 1,584` slots per service (**19,008 verified hosts**), guaranteeing full-period traversal with no short cycles.
4. **Fixed-Point Newton's Law of Cooling**: Generates physically consistent reefer container temperatures (`-18.0°C`, `2.0°C`, `4.0°C`, `20.0°C`) using deterministic fixed-point decay (`delta_{k+1} = (delta_k * 820) / 1000`).

## Defensive Security Invariants

- **Compile-time capability sandbox (`nc.toml`)**: Permanently denies `Proc`, `Net`, `Net.Http`, `Net.Https`, and `FFI` — the binary cannot spawn shells or make outbound network connections.
- **Binds to `127.0.0.1` by default**.
- **No open redirects, no script injection, no client-input reflection**: Every response sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'none'`, and `Cache-Control: no-store`.
- **100% synthetic decoys**: No real credentials, no seed phrases, no real banks, and no RFC 1918 private IP addresses.

## Build & Run

```bash
nc check
nc audit
nc build -o traprat
./traprat
```

### Pure-NC Real-Time Visual SOC TUI (Zero Python)

Built natively in Nomancry (`src/tui.nc`) with an ASCII banner, live `TokenBurn` telemetry, 12-Service Ring Map, `SUSPICION` & `TARPIT` gauges, Top Blocklist, and Live Event Stream refreshing every `200ms` with zero flicker:

```bash
# Live real-time TUI (tails events.jsonl every 200ms)
TRAPRAT_MODE=tui ./traprat

# Single-frame snapshot
TRAPRAT_MODE=tui TRAPRAT_TUI_ONCE=1 ./traprat

# Filter by suspicious events, 401/404/429 errors, or 12-service ring
TRAPRAT_MODE=tui TRAPRAT_TUI_FILTER=susp ./traprat
```

### Threat-Intel Report & Stateless O(1) Honeytoken Forensics

```bash
# Generate Threat-Intel JSON report & blocklist_candidates from events.jsonl
TRAPRAT_MODE=report ./traprat

# Trace any leaked honeytoken in O(1)
TRAPRAT_MODE=trace TRAPRAT_TOKEN="<leaked_token>" ./traprat
```

### Configuration (Environment Variables)

| Variable | Default | Description |
| --- | --- | --- |
| `TRAPRAT_MODE` | `serve` | Operating mode (`serve`, `tui` / `watch`, `report`, `trace`) |
| `TRAPRAT_TUI_FILTER` | `all` | TUI event filter (`all`, `susp`, `err`, `ring`) |
| `TRAPRAT_TUI_REFRESH_MS` | `200` | TUI refresh interval in ms (minimum `50`) |
| `TRAPRAT_TUI_ONCE` | `0` | Set to `1` to render one snapshot frame and exit |
| `TRAPRAT_TOKEN` | *(empty)* | Token to trace when `TRAPRAT_MODE=trace` |
| `TRAPRAT_HOST` | `127.0.0.1` | Bind address (keep `127.0.0.1` behind a reverse proxy) |
| `TRAPRAT_PORT` | `8088` | Listen port (`0` for ephemeral port) |
| `TRAPRAT_DOMAIN` | `kestrelfreight.localhost` | Base fictional domain |
| `TRAPRAT_SECRET_FILE` | `traprat.secret` | Secret seed file (auto-generated if absent) |
| `TRAPRAT_EVENTS_FILE` | `events.jsonl` | Privacy-safe JSONL event log path |
| `TRAPRAT_RATE_BURST` | `30` | Per-visitor Token Bucket burst capacity |
| `TRAPRAT_RATE_PER_SEC` | `10` | Per-visitor Token Bucket refill rate (req/s) |
| `TRAPRAT_MAX_TARPIT_MS` | `200` | Viscous Tarpit delay cap in ms (further bounded by Little's Law) |

## Graceful Shutdown

Press `Ctrl+C` or send `SIGTERM` (`kill -TERM <pid>`). Traprat stops accepting new connections, drains active requests, calls `httpd_stop`, and exits cleanly.

## Tests & Benchmarks

```bash
nc test src/test_traprat.nc
nc test src/test_token_burn.nc
nc build -o traprat
python3 scripts/e2e_test.py
python3 scripts/benchmark.py
```

### Live Endless Fractal Token-Burn Results (First 19 Requests)

| Metric | Measured Result |
| --- | --- |
| Unit tests (`nc test`) | **22/22 PASS** (`test_traprat.nc` 19/19 + `test_token_burn.nc` 3/3) |
| End-to-End tests (`e2e_test.py`) | **8/8 PASS** |
| Compiled binary size (`./traprat`) | **472 KB** (Zero-Python / Zero-FFI / Zero-Proc) |
| Payload served (19 requests) | **130,918 bytes (127.8 KB)** (~8.5 KB per `/v1/dump/*` page) |
| Est. attacker input tokens burned | **~32,729 tokens** (~2,135 tok per `/v1/dump/*` page) |
| Est. API cost drained (first 19 reqs) | **~$0.098** (@$3/1M) / **~$0.491** (@$15/1M) *(grows quadratically on multi-turn agents)* |
| Defender server memory (RSS) | **544 KB → 900 KB** (constant O(1) RAM regardless of depth) |

### Raw Throughput Benchmarks (Linux x86_64, 4 workers, loopback `127.0.0.1`)

Measured via `python3 scripts/benchmark.py` (3,400 live HTTP requests, `TRAPRAT_MAX_TARPIT_MS=0`):

| Scenario | Concurrency | Throughput | p50 | p95 | p99 | Post-Run RSS |
| --- | --- | --- | --- | --- | --- | --- |
| Landing HTML (`GET /`) | 1 | **2,123.2 req/s** | 0.40 ms | 0.65 ms | 0.69 ms | 824 KB |
| Landing HTML (`GET /`) | 8 | **2,130.4 req/s** | 3.43 ms | 6.88 ms | 9.12 ms | 1,148 KB |
| EDI API + HMAC + Coprime (`/v1/integrations`) | 8 | **1,769.1 req/s** | 4.23 ms | 7.50 ms | 9.63 ms | 1,348 KB |
| Token-Burn 24-ev Audit (`/v1/audit/events`, ~5.8 KB) | 8 | **660.4 req/s** (3.68 MB/s) | 11.89 ms | 14.46 ms | 16.36 ms | 1,568 KB |
| Guessed Host `404` Reject | 8 | **2,287.0 req/s** | 3.12 ms | 6.17 ms | 8.13 ms | **1,584 KB** |

## Production Deployment (Docker, Cloudflare Tunnel, Reverse Proxy & systemd)

Ready-to-use configs are in the repository root and `deploy/`:

- **Hardened Docker** (`Dockerfile`, `.dockerignore`, `docker-compose.yml`): `non-root` (`uid 10001`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `64 MB` memory limit, `internal: true` network (zero outbound internet), bound to `127.0.0.1:8088`:
  ```bash
  nc check && nc audit && nc build -o traprat
  docker compose up -d --build
  ```
- **Cloudflare Tunnel (Wildcard Subdomain)** (`docker-compose.yml` profile `cloudflare` + `deploy/cloudflared.yml`):
  ```bash
  TRAPRAT_DOMAIN=kestrelfreight.example CLOUDFLARE_TUNNEL_TOKEN=<token> \
    docker compose --profile cloudflare up -d
  ```
- **Reverse Proxy** (`deploy/Caddyfile`, `deploy/nginx.conf`): Preserves the original `Host` header (required for HMAC subdomain verification) and overwrites `X-Forwarded-For` with the true client IP.
- **Linux Bare-Metal (`systemd`)** (`deploy/traprat.service`): Hardened with `DynamicUser=yes`, `ProtectSystem=strict`, `CapabilityBoundingSet=`, `MemoryDenyWriteExecute=yes`, and `MemoryMax=64M`.
