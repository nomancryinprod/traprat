# Changelog

All notable changes to Traprat are recorded here.

## Unreleased

### Added
- `TRAPRAT_MODE=selftest` pre-flight check emitting deterministic JSON status without binding a port.
- `.github/workflows/ci.yml` CI workflow for static checks, Kubernetes YAML validation, and `nc` verification.
- `SECURITY.md` documenting sandbox permissions, hardening defaults, and private vulnerability reporting.
- `deploy/k8s.yaml` hardened non-root, read-only rootfs Kubernetes deployment manifest.

## 2027-01-01 (`16ab4b0`)

### Added
- `deploy/nginx-waf.conf` production Nginx WAF template verified against `nginx 1.22.1` (dual `limit_req_zone`, `limit_conn_zone`, `444` drop on disallowed methods, real-IP pinning, anti-slowloris timeouts).
- `deploy/waf-rules.md` Cloudflare WAF rules and `nc 4.4.0` socket peer IP note.
- Secret-derived 3-persona landing and decoy rotation (`src/services.nc`) and 3-schema `/v1/dump/*` rotation (`src/token_burn.nc`).
- Constant-time HMAC cursor validation on `/v1/dump/<cursor>` (`src/token_burn.nc`).
- Irwin-Hall (`n=3`) page sizing and continuous `sequence_num` offsets (`src/token_burn.nc`).
- Dual-tier `/v1/dump/*` rate limiter, `TRAPRAT_TRUST_XFF`, adaptive Little's Law in-flight backpressure, and configurable `TRAPRAT_WORKERS`, `TRAPRAT_MAX_CONNECTIONS`, and `TRAPRAT_MAX_VISITORS` (`src/main.nc`).
- `X-Robots-Tag: noindex, nofollow, noarchive` and HTML/JSON `404` split (`src/services.nc`).
- Rewritten `README.md` and `README.th.md` matching verified specs and limits.

### Performance
- Capped exact cumulative HMAC offset at 8 pages in `src/token_burn.nc`, reducing worst-case HMAC calls by 75% (`1,959.2 rps -> 2,119.3 rps`, `p50: 6.90 ms -> 5.94 ms`).
