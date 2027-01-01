# Security policy

## Supported versions

Traprat is maintained on the `main` branch of `nomancryinprod/traprat`. Security fixes are applied directly to `main`.

## Security model and boundaries

Traprat is a defensive honeypot, tarpit, and event logger. It does not perform hack-back, serve exploits, or establish outbound network connections.

Capability sandbox (`nc.toml`):

- **Allowed:** `IO`, `Env`, `Clock`, `FS.Read`, `FS.Write`, `Crypto.Rng`, `Net.Listen`, `Deception.Tarpit`
- **Denied:** `Proc`, `Net`, `Net.Http`, `Net.Https`, `FFI`

Default hardening controls:

- Binds to `127.0.0.1:8088` by default.
- Keeps `/__traprat/metrics` and `/__traprat/summary` hidden (`404`) unless a Bearer token (`TRAPRAT_ADMIN_TOKEN`) is configured and matched in constant time.
- Sends `X-Robots-Tag: noindex, nofollow, noarchive`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'none'`, and `Cache-Control: no-store`.
- Excludes HTTP query strings and request bodies from `events.jsonl`.
- Enforces persistent log size cap via `TRAPRAT_MAX_EVENTS_BYTES` (`50 MB` default).

## Reporting a vulnerability

Report suspected vulnerabilities privately by opening a GitHub Security Advisory on `nomancryinprod/traprat`. Do not post real credentials, private deployment URLs, or unpatched bypass details in public issues.

Include:

- Commit SHA or binary build details
- Minimal reproduction steps against `127.0.0.1`
- Expected vs actual behavior
