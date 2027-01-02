mod main

import http_server
import http_router
import rate_limit
import json_codec
import nc_reflex
import physics
import maze
import limiter
import logger
import report
import services
import token_burn
import integration
import tui

fn parse_pos_i64(s: str, fallback: i64) -> i64
    uses []
{
    let trimmed = str_trim(s)
    if str_len(trimmed) == 0 || !is_digits_str(trimmed) {
        return fallback
    }
    let mut acc: i64 = 0
    let mut i = 0
    while i < str_len(trimmed) {
        let ch = str_slice(trimmed, i, i + 1)
        let d = hex_nibble(ch)
        if d > 9 {
            return fallback
        }
        acc = (acc * 10) + d
        i = i + 1
    }
    return acc
}

fn env_str_or(key: str, fallback: str) -> str
    uses [Env]
{
    match env_get(key) {
        Some(v) => {
            let t = str_trim(v)
            if str_len(t) > 0 {
                return t
            }
            return fallback
        }
        None => return fallback,
    }
}

fn env_i64_or(key: str, fallback: i64) -> i64
    uses [Env]
{
    match env_get(key) {
        Some(v) => return parse_pos_i64(v, fallback),
        None => return fallback,
    }
}

fn load_or_create_secret(path: str) -> res[str, str]
    uses [FS.Read, FS.Write, Crypto.Rng]
{
    match fs_read(path) {
        Ok(raw) => {
            let trimmed = str_trim(raw)
            if str_len(trimmed) >= 16 {
                return Ok(trimmed)
            }
        }
        Err(_) => {
        }
    }
    let rnd: bytes[32] = csprng_bytes()
    let hex = crypto_bytes_to_hex(rnd)
    let line = str_concat(hex, "\n")
    match fs_write(path, line) {
        Ok(_) => return Ok(hex),
        Err(e) => return Err(e),
    }
}

fn load_existing_secret(path: str) -> res[str, str]
    uses [FS.Read]
{
    match fs_read(path) {
        Ok(raw) => {
            let trimmed = str_trim(raw)
            if str_len(trimmed) >= 16 {
                return Ok(trimmed)
            }
            return Err("secret file is empty or shorter than 16 characters")
        }
        Err(e) => return Err(e),
    }
}

fn derive_visitor_key(secret_key: str, req: Request, trust_xff: bool) -> str
    uses []
{
    let xff = if trust_xff {
        match request_header(req, "x-forwarded-for") {
            Some(v) => str_trim(trust(v)),
            None => "",
        }
    } else {
        ""
    }
    let cid = if trust_xff {
        match request_header(req, "x-client-id") {
            Some(v) => str_trim(trust(v)),
            None => "",
        }
    } else {
        ""
    }
    let peer = match request_header(req, "x-peer-addr") {
        Some(v) => str_trim(trust(v)),
        None => "",
    }
    let ua = match request_header(req, "user-agent") {
        Some(v) => str_trim(trust(v)),
        None => "unknown",
    }
    let dom = derive_stable_visitor_key_with_peer(peer, xff, cid, ua)
    let hex = derive_hex(secret_key, dom)
    return str_slice(hex, 0, 16)
}

fn rate_limited_response(limit: i64, remaining: i64, retry_after_ms: i64) -> Response
    uses []
{
    let retry_sec = ceil_ms_to_sec(retry_after_ms)
    let mut fields: vec[str] = vec[str]()
    fields.push(json_field_str("error", "rate_limited"))
    fields.push(json_field_str("message", "too many requests"))
    let body = json_object_fields(fields)
    let r0 = json_response(429, body)
    let rs_s = i64_to_str(retry_sec)
    let lim_s = i64_to_str(limit)
    let rem_s = i64_to_str(remaining)
    let r1 = with_header(r0, "Retry-After", rs_s)
    let r2 = with_header(r1, "RateLimit-Limit", lim_s)
    let r3 = with_header(r2, "RateLimit-Remaining", rem_s)
    let r4 = with_header(r3, "RateLimit-Reset", rs_s)
    return apply_security_headers(r4)
}

fn dump_page_hint_from_path(raw_path: str) -> i64
    uses []
{
    let marker = "/v1/dump/p"
    let mlen = str_len(marker)
    let plen = str_len(raw_path)
    let mut i: i64 = 0
    while i + mlen <= plen {
        if str_eq(str_slice(raw_path, i, i + mlen), marker) {
            let mut j = i + mlen
            let mut acc: i64 = 0
            let mut digits: i64 = 0
            while j < plen && digits < 6 {
                let ch = str_slice(raw_path, j, j + 1)
                if !is_digits_str(ch) {
                    j = plen
                } else {
                    acc = (acc * 10) + hex_nibble(ch)
                    digits = digits + 1
                    j = j + 1
                }
            }
            if digits > 0 && acc >= 1 {
                return acc
            }
            return 1
        }
        i = i + 1
    }
    return 1
}

fn handle_http(
    req: Request,
    secret_key: str,
    domain: str,
    events_path: str,
    max_tarpit_ms: i64,
    workers: i64,
    lim0: chan[VisitorLimiter],
    lim1: chan[VisitorLimiter],
    lim2: chan[VisitorLimiter],
    lim3: chan[VisitorLimiter],
    dlim0: chan[VisitorLimiter],
    dlim1: chan[VisitorLimiter],
    dlim2: chan[VisitorLimiter],
    dlim3: chan[VisitorLimiter],
    physics_lock: chan[PhysicsTable],
    log_lock: chan[i64],
    admin_token: str,
    health_enabled: bool,
    metrics_lock: chan[IntegrationMetrics],
    max_events_bytes: i64,
    trust_xff: bool,
    inflight_lock: chan[i64],
    global_limiter_lock: chan[VisitorLimiter],
    global_dump_limiter_lock: chan[VisitorLimiter],
    pow_bits: i64
) -> Response
    uses [Clock, FS.Write]
{
    let now_ms = clock_now_ms()
    let ts_utc = time_format_iso8601(now_ms / 1000)
    let method = trust(req.method)
    let raw_path = trust(req.path)
    let raw_host = match request_header(req, "host") {
        Some(v) => strip_host_port(trust(v)),
        None => "",
    }
    let ua = match request_header(req, "user-agent") {
        Some(v) => trust(v),
        None => "",
    }

    // 0. Optional integration endpoints (healthz, Prometheus metrics, JSON summary)
    // Silently returns None when disabled or unauthenticated to avoid fingerprinting.
    let mut snap_metrics = metrics_new()
    match chan_recv(metrics_lock) {
        Some(m) => {
            snap_metrics = m
            chan_send(metrics_lock, m)
        }
        None => {
        }
    }
    match try_handle_integration(method, raw_path, req, admin_token, health_enabled, snap_metrics, domain, ts_utc) {
        Some(iresp) => return iresp,
        None => {
        }
    }

    // 1. Global botnet shedding + per-visitor Token Bucket rate limit
    let vkey = derive_visitor_key(secret_key, req, trust_xff)
    let is_dump = str_contains(raw_path, "/v1/dump/")
    let mut allowed = true
    let mut botnet_pressure = false
    let mut shed_reason = ""
    let mut rl_limit: i64 = 30
    let mut rl_remaining: i64 = 0
    let mut rl_retry_ms: i64 = 1000
    match chan_recv(global_limiter_lock) {
        Some(gst) => {
            let gdec = limiter_check(gst, "__global__", now_ms)
            chan_send(global_limiter_lock, gdec.state)
            if (gdec.remaining * 4) < gdec.limit {
                botnet_pressure = true
            }
            if !gdec.allowed {
                allowed = false
                shed_reason = "global_rate_limited"
                rl_limit = gdec.limit
                rl_remaining = gdec.remaining
                rl_retry_ms = gdec.retry_after_ms
            }
        }
        None => {
            allowed = false
            shed_reason = "global_rate_limited"
        }
    }
    if allowed && is_dump {
        match chan_recv(global_dump_limiter_lock) {
            Some(gdst) => {
                let gddec = limiter_check(gdst, "__global_dump__", now_ms)
                chan_send(global_dump_limiter_lock, gddec.state)
                if !gddec.allowed {
                    allowed = false
                    shed_reason = "global_dump_limited"
                    rl_limit = gddec.limit
                    rl_remaining = gddec.remaining
                    rl_retry_ms = gddec.retry_after_ms
                }
            }
            None => {
                allowed = false
                shed_reason = "global_dump_limited"
            }
        }
    }
    let shard = visitor_shard_index(vkey, 4)
    let active_lim = if shard == 1 { lim1 } else if shard == 2 { lim2 } else if shard == 3 { lim3 } else { lim0 }
    let active_dlim = if shard == 1 { dlim1 } else if shard == 2 { dlim2 } else if shard == 3 { dlim3 } else { dlim0 }
    if allowed {
        match chan_recv(active_lim) {
            Some(st) => {
                let dec = limiter_check(st, vkey, now_ms)
                chan_send(active_lim, dec.state)
                allowed = dec.allowed
                rl_limit = dec.limit
                rl_remaining = dec.remaining
                rl_retry_ms = dec.retry_after_ms
            }
            None => {
                allowed = false
            }
        }
    }
    if allowed && is_dump {
        match chan_recv(active_dlim) {
            Some(dst) => {
                let ddec = limiter_check(dst, vkey, now_ms)
                chan_send(active_dlim, ddec.state)
                allowed = ddec.allowed
                rl_limit = ddec.limit
                rl_remaining = ddec.remaining
                rl_retry_ms = ddec.retry_after_ms
            }
            None => {
                allowed = false
            }
        }
    }

    let mut resp: Response = rate_limited_response(rl_limit, rl_remaining, rl_retry_ms)
        let mut svc_name = if str_len(shed_reason) > 0 { shed_reason } else { "rate_limited" }
    let mut log_host = raw_host

    if allowed && is_dump && pow_bits > 0 {
        let ch = pow_challenge_for(secret_key, vkey, raw_path)
        let nonce = match request_header(req, "x-traprat-pow") {
            Some(v) => str_trim(trust(v)),
            None => "",
        }
        if !verify_pow_nonce(ch, nonce, pow_bits) {
            resp = pow_required_response(ch, pow_bits)
            svc_name = "pow_required"
            allowed = false
        }
    }
    if allowed {
        let out = dispatch_with_token_burn(secret_key, domain, req)
        let lim_s = i64_to_str(rl_limit)
        let rem_s = i64_to_str(rl_remaining)
        let r1 = with_header(out.response, "RateLimit-Limit", lim_s)
        resp = with_header(r1, "RateLimit-Remaining", rem_s)
        svc_name = out.service
        log_host = out.host
    }

    // 2. Information-theoretic & physics-based visitor profiling + viscous tarpit
    let guessed = str_eq(svc_name, "unknown_host")
    let mut susp_pct: i64 = 0
    let mut delay_ms: i64 = 0
    match chan_recv(physics_lock) {
        Some(pt) => {
            let pdec = physics_table_observe(pt, vkey, now_ms, raw_path, log_host, guessed, max_tarpit_ms, workers)
            chan_send(physics_lock, pdec.table)
            susp_pct = suspicion_to_pct(pdec.suspicion)
            if is_dump {
                let dump_page = dump_page_hint_from_path(raw_path)
                delay_ms = dump_viscous_delay_ms(pdec.suspicion, dump_page, max_tarpit_ms, workers)
            } else {
                delay_ms = pdec.tarpit_ms
            }
        }
        None => {
        }
    }

    // Shed tarpit delay immediately under global botnet pressure
    if botnet_pressure {
        delay_ms = 0
    }
    // Adaptive Little's-Law backpressure: shed tarpit delay when >= 75% workers are busy
    let mut cur_inflight: i64 = 0
    match chan_recv(inflight_lock) {
        Some(n) => {
            cur_inflight = n + 1
            chan_send(inflight_lock, cur_inflight)
        }
        None => {
        }
    }
    let busy_limit = (workers * 3) / 4
    let eff_delay_ms = if cur_inflight >= busy_limit && busy_limit > 0 { 0 } else { delay_ms }
    if eff_delay_ms > 0 {
        sleep_ms(eff_delay_ms)
    }
    match chan_recv(inflight_lock) {
        Some(n) => {
            let next_n = if n > 0 { n - 1 } else { 0 }
            chan_send(inflight_lock, next_n)
        }
        None => {
        }
    }

    // 3. Record O(1) RAM telemetry metrics and append privacy-safe event to events.jsonl
    let resp_bytes = str_len(resp.body)
    match chan_recv(metrics_lock) {
        Some(m) => {
            let updated = metrics_record_ex(m, resp.status, resp_bytes, susp_pct, eff_delay_ms, is_dump, svc_name)
            chan_send(metrics_lock, updated)
        }
        None => {
        }
    }
    let line = format_event_jsonl_with_bytes(
        ts_utc,
        method,
        raw_path,
        log_host,
        svc_name,
        resp.status,
        ua,
        susp_pct,
        eff_delay_ms,
        resp_bytes
    )
    let line_bytes = str_len(line) + 1
    match chan_recv(log_lock) {
        Some(logged_bytes) => {
            if should_append_log(logged_bytes, max_events_bytes) {
                let _ = append_event_jsonl(events_path, line)
                chan_send(log_lock, logged_bytes + line_bytes)
            } else {
                // Anti-disk-fill cap reached: keep honeypot serving in O(1) RAM.
                chan_send(log_lock, logged_bytes)
            }
        }
        None => {
        }
    }
    return resp
}

fn run_server(
    host: str,
    port: i64,
    domain: str,
    secret_file: str,
    events_file: str,
    rate_burst: i64,
    rate_per_sec: i64,
    dump_rate_burst: i64,
    dump_rate_per_sec: i64,
    max_tarpit_ms: i64,
    secret_key: str,
    admin_token: str,
    health_enabled: bool,
    max_events_bytes: i64,
    trust_xff: bool,
    workers_in: i64,
    max_conns_in: i64,
    max_visitors_in: i64,
    global_rate_burst_in: i64,
    global_rate_per_sec_in: i64,
    global_dump_burst_in: i64,
    global_dump_per_sec_in: i64,
    pow_bits_in: i64
)
    uses [IO, Clock, FS.Read, FS.Write, Net.Listen]
{
    match httpd_listen(host, port) {
        Ok(server) => {
            let bound_port = httpd_port(server)
            let workers: i64 = if workers_in < 1 { 1 } else { if workers_in > 64 { 64 } else { workers_in } }
            let max_conns: i64 = if max_conns_in < 64 { 64 } else { if max_conns_in > 8192 { 8192 } else { max_conns_in } }
            let max_visitors: i64 = if max_visitors_in < 64 { 64 } else { if max_visitors_in > 16384 { 16384 } else { max_visitors_in } }
            print(f"traprat listening on http://{host}:{bound_port} (domain={domain})")
            print(f"secret_file={secret_file} events_file={events_file} burst={rate_burst} rate_per_sec={rate_per_sec} max_tarpit_ms={max_tarpit_ms}")
            let mut cfg = server_config()
            cfg.workers = workers
            cfg.max_connections = max_conns
            cfg.max_header_bytes = 8192
            cfg.max_body_bytes = 65536
            cfg.header_timeout_ms = 5000
            cfg.request_timeout_ms = 10000
            cfg.idle_timeout_ms = 15000
            cfg.drain_timeout_ms = 3000

            let per_shard_cap: i64 = (max_visitors + 3) / 4
            let shard_max: i64 = if per_shard_cap < 16 { 16 } else { per_shard_cap }
            let lim0: chan[VisitorLimiter] = chan_new(1)
            chan_send(lim0, limiter_new(rate_burst, rate_per_sec, shard_max))
            let lim1: chan[VisitorLimiter] = chan_new(1)
            chan_send(lim1, limiter_new(rate_burst, rate_per_sec, shard_max))
            let lim2: chan[VisitorLimiter] = chan_new(1)
            chan_send(lim2, limiter_new(rate_burst, rate_per_sec, shard_max))
            let lim3: chan[VisitorLimiter] = chan_new(1)
            chan_send(lim3, limiter_new(rate_burst, rate_per_sec, shard_max))
            let dlim0: chan[VisitorLimiter] = chan_new(1)
            chan_send(dlim0, limiter_new(dump_rate_burst, dump_rate_per_sec, shard_max))
            let dlim1: chan[VisitorLimiter] = chan_new(1)
            chan_send(dlim1, limiter_new(dump_rate_burst, dump_rate_per_sec, shard_max))
            let dlim2: chan[VisitorLimiter] = chan_new(1)
            chan_send(dlim2, limiter_new(dump_rate_burst, dump_rate_per_sec, shard_max))
            let dlim3: chan[VisitorLimiter] = chan_new(1)
            chan_send(dlim3, limiter_new(dump_rate_burst, dump_rate_per_sec, shard_max))
            let physics_lock: chan[PhysicsTable] = chan_new(1)
            chan_send(physics_lock, physics_table_new(max_visitors))
            let initial_log_bytes: i64 = match fs_read(events_file) {
                Ok(existing) => str_len(existing),
                Err(_) => 0,
            }
            let log_lock: chan[i64] = chan_new(1)
            chan_send(log_lock, initial_log_bytes)
            let metrics_lock: chan[IntegrationMetrics] = chan_new(1)
            chan_send(metrics_lock, metrics_new())
            let g_burst: i64 = if global_rate_burst_in < 10 { 10 } else { if global_rate_burst_in > 50000 { 50000 } else { global_rate_burst_in } }
            let g_rate: i64 = if global_rate_per_sec_in < 1 { 1 } else { if global_rate_per_sec_in > 20000 { 20000 } else { global_rate_per_sec_in } }
            let gd_burst: i64 = if global_dump_burst_in < 1 { 1 } else { if global_dump_burst_in > 10000 { 10000 } else { global_dump_burst_in } }
            let gd_rate: i64 = if global_dump_per_sec_in < 1 { 1 } else { if global_dump_per_sec_in > 5000 { 5000 } else { global_dump_per_sec_in } }
            let pow_bits: i64 = if pow_bits_in < 0 { 0 } else { if pow_bits_in > 24 { 24 } else { pow_bits_in } }
            let inflight_lock: chan[i64] = chan_new(1)
            chan_send(inflight_lock, 0)
            let global_limiter_lock: chan[VisitorLimiter] = chan_new(1)
            chan_send(global_limiter_lock, limiter_new(g_burst, g_rate, 16))
            let global_dump_limiter_lock: chan[VisitorLimiter] = chan_new(1)
            chan_send(global_dump_limiter_lock, limiter_new(gd_burst, gd_rate, 16))

            let served = httpd_serve(server, cfg, fn(req: Request) -> Response uses [Clock, FS.Write] {
                return handle_http(req, secret_key, domain, events_file, max_tarpit_ms, workers, lim0, lim1, lim2, lim3, dlim0, dlim1, dlim2, dlim3, physics_lock, log_lock, admin_token, health_enabled, metrics_lock, max_events_bytes, trust_xff, inflight_lock, global_limiter_lock, global_dump_limiter_lock, pow_bits)
            })
            let _ = httpd_stop(server)
            match served {
                Ok(n) => print(f"traprat stopped cleanly after serving {n} requests"),
                Err(e) => print(str_concat("traprat stopped with error: ", e)),
            }
        }
        Err(e) => print(str_concat("traprat error: failed to bind listener: ", e)),
    }
}

fn main()
    uses [IO, Env, Clock, FS.Read, FS.Write, Crypto.Rng, Net.Listen]
{
    let mode = env_str_or("TRAPRAT_MODE", "serve")
    let events_file = env_str_or("TRAPRAT_EVENTS_FILE", "events.jsonl")
    let domain = env_str_or("TRAPRAT_DOMAIN", default_domain())
    let secret_file = env_str_or("TRAPRAT_SECRET_FILE", "traprat.secret")

    if str_eq(mode, "init") {
        let host = env_str_or("TRAPRAT_HOST", "127.0.0.1")
        let port = env_i64_or("TRAPRAT_PORT", 8088)
        let _ = load_or_create_secret(secret_file)
        let rnd_tok: bytes[32] = csprng_bytes()
        let admin_tok = crypto_bytes_to_hex(rnd_tok)
        print(format_init_bundle(domain, host, port, admin_tok, secret_file, events_file))
        return
    }

    if str_eq(mode, "selftest") {
        let mut fields: vec[str] = vec[str]()
        match load_or_create_secret(secret_file) {
            Ok(secret_key) => {
                let hop = next_hop_from(secret_key, domain, "landing", "root", "primary")
                let cur = make_dump_cursor(secret_key, hop.node, 1)
                let cur_ok = verify_dump_cursor(secret_key, hop.node, cur)
                let tok_ok = verify_token(secret_key, hop.svc, hop.node, hop.token)
                let ok_all = cur_ok && tok_ok && (str_len(domain) > 0)
                fields.push(json_field_str("status", if ok_all { "ok" } else { "error" }))
                fields.push(json_field_str("mode", "selftest"))
                fields.push(json_field_str("domain", domain))
                fields.push(json_field_raw("cursor_hmac_ok", if cur_ok { "true" } else { "false" }))
                fields.push(json_field_raw("token_hmac_ok", if tok_ok { "true" } else { "false" }))
                print(json_object_fields(fields))
            }
            Err(e) => {
                fields.push(json_field_str("status", "error"))
                fields.push(json_field_str("mode", "selftest"))
                fields.push(json_field_str("error", e))
                print(json_object_fields(fields))
            }
        }
        return
    }

    if str_eq(mode, "report") {
        match generate_report_from_file(events_file) {
            Ok(out) => print(out),
            Err(e) => print(str_concat("traprat report error: ", e)),
        }
        return
    }

    if str_eq(mode, "trace") {
        let candidate = env_str_or("TRAPRAT_TOKEN", "")
        if str_len(candidate) == 0 {
            print("{\"valid\":false,\"error\":\"missing_TRAPRAT_TOKEN_env\"}")
            return
        }
        match load_existing_secret(secret_file) {
            Ok(secret_key) => {
                let res_json = trace_token_json(secret_key, domain, candidate)
                print(res_json)
            }
            Err(e) => print(str_concat("traprat trace error: ", e)),
        }
        return
    }

    if str_eq(mode, "export") || str_eq(mode, "bridge") {
        let fmt = env_str_or("TRAPRAT_EXPORT_FORMAT", "cef")
        let min_susp = env_i64_or("TRAPRAT_MIN_SUSPICION", 0)
        let min_bytes = env_i64_or("TRAPRAT_MIN_BYTES", 0)
        match export_events_from_file(events_file, fmt, min_susp, min_bytes) {
            Ok(out) => {
                if str_len(out) > 0 {
                    print(out)
                }
            }
            Err(e) => print(str_concat("traprat export error: ", e)),
        }
        return
    }

    if str_eq(mode, "tui") || str_eq(mode, "watch") {
        let filter_mode = env_str_or("TRAPRAT_TUI_FILTER", "all")
        let once_flag = env_i64_or("TRAPRAT_TUI_ONCE", 0)
        let refresh_ms = env_i64_or("TRAPRAT_TUI_REFRESH_MS", 200)
        let safe_refresh = if refresh_ms < 50 { 50 } else { refresh_ms }
        run_tui_mode(events_file, filter_mode, once_flag != 0, safe_refresh)
        return
    }

    let host = env_str_or("TRAPRAT_HOST", "127.0.0.1")
    let port = env_i64_or("TRAPRAT_PORT", 8088)
    let rate_burst = env_i64_or("TRAPRAT_RATE_BURST", 30)
    let rate_per_sec = env_i64_or("TRAPRAT_RATE_PER_SEC", 10)
    let dump_rate_burst = env_i64_or("TRAPRAT_DUMP_RATE_BURST", 8)
    let dump_rate_per_sec = env_i64_or("TRAPRAT_DUMP_RATE_PER_SEC", 2)
    let max_tarpit_ms = env_i64_or("TRAPRAT_MAX_TARPIT_MS", 200)
    let admin_token = env_str_or("TRAPRAT_ADMIN_TOKEN", "")
    let health_enabled = env_i64_or("TRAPRAT_HEALTH_ENABLED", 0) != 0
    let max_events_bytes = env_i64_or("TRAPRAT_MAX_EVENTS_BYTES", 52428800)
    let trust_xff = env_i64_or("TRAPRAT_TRUST_XFF", 1) != 0
    let workers_cfg = env_i64_or("TRAPRAT_WORKERS", 8)
    let max_conns_cfg = env_i64_or("TRAPRAT_MAX_CONNECTIONS", 1024)
    let max_visitors_cfg = env_i64_or("TRAPRAT_MAX_VISITORS", 512)
    let global_rate_burst = env_i64_or("TRAPRAT_GLOBAL_RATE_BURST", 400)
    let global_rate_per_sec = env_i64_or("TRAPRAT_GLOBAL_RATE_PER_SEC", 150)
    let global_dump_burst = env_i64_or("TRAPRAT_GLOBAL_DUMP_BURST", 80)
    let global_dump_per_sec = env_i64_or("TRAPRAT_GLOBAL_DUMP_PER_SEC", 25)
    let pow_bits_cfg = env_i64_or("TRAPRAT_POW_BITS", 0)

    match load_or_create_secret(secret_file) {
        Ok(secret_key) => run_server(host, port, domain, secret_file, events_file, rate_burst, rate_per_sec, dump_rate_burst, dump_rate_per_sec, max_tarpit_ms, secret_key, admin_token, health_enabled, max_events_bytes, trust_xff, workers_cfg, max_conns_cfg, max_visitors_cfg, global_rate_burst, global_rate_per_sec, global_dump_burst, global_dump_per_sec, pow_bits_cfg),
        Err(e) => print(str_concat("traprat error: failed to load secret: ", e)),
    }
}
