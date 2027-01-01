# Edge WAF & Real Client IP Hardening Notes

## 1. Cloudflare WAF Custom Rules (Optional Edge Layer)
If you place Traprat behind Cloudflare (wildcard proxied subdomain only — never on your main production hostname):

- **Rule A — Dump Pagination Rate Limit**:
  - Expression: `(http.request.uri.path contains "/v1/dump/")`
  - Characteristics: `IP`
  - Threshold: `10 requests / 10 seconds` → Action: `Block (429)` for `60 seconds`
- **Rule B — General Flood Cap**:
  - Expression: `(not cf.client.bot)`
  - Threshold: `60 requests / 10 seconds` → Action: `Block (429)` for `60 seconds`
- **Rule C — Drop Unexpected Methods**:
  - Expression: `(not http.request.method in {"GET" "HEAD" "POST"})`
  - Action: `Block`
- **Header Transform (Pin Real IP)**:
  - Overwrite `X-Forwarded-For` with `CF-Connecting-IP` and strip `X-Client-Id` at the edge before forwarding to Traprat.

## 2. True Socket Peer IP (Why Edge Pinning Matters Today)
As of `nc 4.4.0`, the built-in `http_server` `Request` struct does not expose `remote_addr` / `peer_addr` directly to handlers.
Until `nomancry-inprod/nomancry` adds `Request.remote_addr` upstream:

- **Behind Nginx / Caddy / Cloudflare (recommended)**: Keep `TRAPRAT_TRUST_XFF=1` and overwrite `X-Forwarded-For` with `$remote_addr` (see `deploy/nginx-waf.conf`). Strip `X-Client-Id` at the edge.
- **Direct bind without a proxy (not recommended for public internet)**: Set `TRAPRAT_TRUST_XFF=0` so spoofed `X-Forwarded-For` and `X-Client-Id` headers are ignored (note: clients sharing the same `User-Agent` will share a rate-limit bucket until upstream socket IP support lands).
