mod integration

import http_server
import http_router
import json_codec
import maze

// Built-in Pure-NC integration & hardening layer (zero Python, zero egress, zero Proc/FFI).
// 1. Optional HTTP endpoints (hidden unless explicitly enabled via env vars):
//    - GET /__traprat/healthz  (TRAPRAT_HEALTH_ENABLED=1 OR valid Bearer token)
//    - GET /__traprat/metrics  (Prometheus format; requires TRAPRAT_ADMIN_TOKEN)
//    - GET /__traprat/summary  (JSON summary; requires TRAPRAT_ADMIN_TOKEN)
// 2. Built-in CLI exporter (TRAPRAT_MODE=export): cef | webhook
// 3. Built-in init bundle (TRAPRAT_MODE=init): .env + Nginx + Caddy snippets
// 4. Hardening: constant-time Bearer token compare + anti-disk-fill cap for events.jsonl.

pub struct IntegrationMetrics {
    requests_total: i64,
    token_burn_bytes_total: i64,
    rate_limited_total: i64,
    high_suspicion_total: i64,
    tarpit_delay_ms_total: i64,
    dump_requests_total: i64,
    global_shed_total: i64,
    bogon_total: i64,
}

pub fn metrics_new() -> IntegrationMetrics
    uses []
{
    return IntegrationMetrics {
        requests_total: 0,
        token_burn_bytes_total: 0,
        rate_limited_total: 0,
        high_suspicion_total: 0,
        tarpit_delay_ms_total: 0,
        dump_requests_total: 0,
        global_shed_total: 0,
        bogon_total: 0,
    }
}

pub fn metrics_record_ex(
    m: IntegrationMetrics,
    status: i64,
    bytes_out: i64,
    suspicion_pct: i64,
    tarpit_ms: i64,
    is_dump: bool,
    svc_name: str
) -> IntegrationMetrics
    uses []
{
    let safe_bytes = if bytes_out < 0 { 0 } else { bytes_out }
    let safe_delay = if tarpit_ms < 0 { 0 } else { tarpit_ms }
    let rl_inc = if status == 429 { 1 } else { 0 }
    let susp_inc = if suspicion_pct >= 70 { 1 } else { 0 }
    let dump_inc = if is_dump { 1 } else { 0 }
    let shed_inc = if str_eq(svc_name, "global_rate_limited") || str_eq(svc_name, "global_dump_limited") { 1 } else { 0 }
    let bogon_inc = if str_eq(svc_name, "bogon") { 1 } else { 0 }
    return IntegrationMetrics {
        requests_total: m.requests_total + 1,
        token_burn_bytes_total: m.token_burn_bytes_total + safe_bytes,
        rate_limited_total: m.rate_limited_total + rl_inc,
        high_suspicion_total: m.high_suspicion_total + susp_inc,
        tarpit_delay_ms_total: m.tarpit_delay_ms_total + safe_delay,
        dump_requests_total: m.dump_requests_total + dump_inc,
        global_shed_total: m.global_shed_total + shed_inc,
        bogon_total: m.bogon_total + bogon_inc,
    }
}

pub fn metrics_record(
    m: IntegrationMetrics,
    status: i64,
    bytes_out: i64,
    suspicion_pct: i64,
    tarpit_ms: i64,
    is_dump: bool
) -> IntegrationMetrics
    uses []
{
    return metrics_record_ex(m, status, bytes_out, suspicion_pct, tarpit_ms, is_dump, "")
}

pub fn estimated_tokens(bytes_out: i64) -> i64
    uses []
{
    if bytes_out <= 0 {
        return 0
    }
    return bytes_out / 4
}

// Constant-time string equality to avoid timing side-channels on admin token checks.
pub fn ct_str_eq(a: str, b: str) -> bool
    uses []
{
    let la = str_len(a)
    let lb = str_len(b)
    let mut diff: i64 = if la == lb { 0 } else { 1 }
    let max_len = if la > lb { la } else { lb }
    let mut i: i64 = 0
    while i < max_len {
        let ca = if i < la { str_slice(a, i, i + 1) } else { "" }
        let cb = if i < lb { str_slice(b, i, i + 1) } else { "" }
        if !str_eq(ca, cb) {
            diff = diff + 1
        }
        i = i + 1
    }
    return diff == 0
}

pub fn check_bearer_auth(auth_header: str, admin_token: str) -> bool
    uses []
{
    let tok = str_trim(admin_token)
    if str_len(tok) == 0 {
        return false
    }
    let h = str_trim(auth_header)
    let prefix = "Bearer "
    if !str_starts_with(h, prefix) {
        return false
    }
    let supplied = str_trim(str_slice(h, str_len(prefix), str_len(h)))
    return ct_str_eq(supplied, tok)
}


// Anti-spoofing visitor key derivation:
// When behind a reverse proxy (X-Forwarded-For present), key strictly on the
// proxy-supplied client IP so attackers cannot bypass rate limits / physics
// profiling or evict the 512-slot table by rotating X-Client-Id or User-Agent.
pub fn extract_first_xff_ip(xff: str) -> str
    uses []
{
    let t = str_trim(xff)
    if str_len(t) == 0 {
        return ""
    }
    let parts = str_split(t, ",")
    if parts.len() == 0 {
        return t
    }
    return str_trim(parts[0])
}

pub fn derive_stable_visitor_key_with_peer(peer: str, xff: str, cid: str, ua: str) -> str
    uses []
{
    let ip = extract_first_xff_ip(xff)
    if str_len(ip) > 0 {
        return str_concat("visitor_ip:", ip)
    }
    let p = str_trim(peer)
    if str_len(p) > 0 {
        return str_concat("visitor_peer:", p)
    }
    let r1 = str_concat(str_trim(cid), "|")
    let r2 = str_concat(r1, str_trim(ua))
    return str_concat("visitor_local:", r2)
}

pub fn derive_stable_visitor_key_raw(xff: str, cid: str, ua: str) -> str
    uses []
{
    return derive_stable_visitor_key_with_peer("", xff, cid, ua)
}

// Anti-disk-fill guard for events.jsonl (0 disables cap).
pub fn should_append_log(logged_bytes: i64, max_bytes: i64) -> bool
    uses []
{
    if max_bytes <= 0 {
        return true
    }
    return logged_bytes < max_bytes
}

// Ready-to-paste production config bundle emitted by TRAPRAT_MODE=init.
pub fn format_init_bundle(
    domain: str,
    host: str,
    port: i64,
    admin_token: str,
    secret_file: str,
    events_file: str
) -> str
    uses []
{
    let p_str = i64_to_str(port)
    let mut out = "# === Traprat .env (save with chmod 600) ===\n"
    out = str_concat(out, f"TRAPRAT_HOST={host}\n")
    out = str_concat(out, f"TRAPRAT_PORT={p_str}\n")
    out = str_concat(out, f"TRAPRAT_DOMAIN={domain}\n")
    out = str_concat(out, f"TRAPRAT_SECRET_FILE={secret_file}\n")
    out = str_concat(out, f"TRAPRAT_EVENTS_FILE={events_file}\n")
    out = str_concat(out, "TRAPRAT_MAX_EVENTS_BYTES=52428800\n")
    out = str_concat(out, "TRAPRAT_HEALTH_ENABLED=1\n")
    out = str_concat(out, f"TRAPRAT_ADMIN_TOKEN={admin_token}\n\n")

    out = str_concat(out, "# === Nginx (recommended: dedicated wildcard subdomain) ===\n")
    out = str_concat(out, "server {\n")
    out = str_concat(out, "    listen 443 ssl http2;\n")
    out = str_concat(out, f"    server_name {domain} *.{domain};\n")
    out = str_concat(out, "    server_tokens off;\n")
    out = str_concat(out, "    client_max_body_size 64k;\n")
    out = str_concat(out, "    client_header_timeout 5s;\n")
    out = str_concat(out, "    client_body_timeout 5s;\n")
    out = str_concat(out, "    send_timeout 10s;\n")
    out = str_concat(out, "    reset_timedout_connection on;\n")
    out = str_concat(out, "    location / {\n")
    out = str_concat(out, f"        proxy_pass http://{host}:{p_str};\n")
    out = str_concat(out, "        proxy_http_version 1.1;\n")
    out = str_concat(out, "        proxy_set_header Connection \"\";\n")
    out = str_concat(out, "        proxy_set_header Host $host;\n")
    out = str_concat(out, "        proxy_set_header X-Forwarded-For $remote_addr;\n")
    out = str_concat(out, "        proxy_read_timeout 10s;\n")
    out = str_concat(out, "        proxy_send_timeout 10s;\n")
    out = str_concat(out, "        proxy_buffering off;\n")
    out = str_concat(out, "        add_header X-Robots-Tag \"noindex, nofollow, noarchive\" always;\n")
    out = str_concat(out, "    }\n")
    out = str_concat(out, "}\n\n")

    out = str_concat(out, "# === Caddy ===\n")
    out = str_concat(out, str_concat(domain, str_concat(", *.", str_concat(domain, " {\n"))))
    out = str_concat(out, str_concat("    reverse_proxy ", str_concat(host, str_concat(":", str_concat(p_str, " {\n")))))
    out = str_concat(out, "        header_up Host {http.request.host}\n")
    out = str_concat(out, "        header_up X-Forwarded-For {http.request.remote.host}\n")
    out = str_concat(out, "        header_down -Server\n")
    out = str_concat(out, "        header_down X-Robots-Tag \"noindex, nofollow, noarchive\"\n")
    out = str_concat(out, "    }\n")
    out = str_concat(out, "}\n")
    return out
}

pub fn request_has_admin_auth(req: Request, admin_token: str) -> bool
    uses []
{
    if str_len(str_trim(admin_token)) == 0 {
        return false
    }
    match request_header(req, "authorization") {
        Some(v) => return check_bearer_auth(trust(v), admin_token),
        None => return false,
    }
}

pub fn format_prometheus_metrics(m: IntegrationMetrics, domain: str) -> str
    uses []
{
    let est_tok = estimated_tokens(m.token_burn_bytes_total)
    let mut out = ""
    out = str_concat(out, "# HELP traprat_requests_total Total HTTP requests observed by Traprat.\n")
    out = str_concat(out, "# TYPE traprat_requests_total counter\n")
    out = str_concat(out, f"traprat_requests_total{{domain=\"{domain}\"}} {m.requests_total}\n")

    out = str_concat(out, "# HELP traprat_token_burn_bytes_total Total response bytes served into the honeypot maze.\n")
    out = str_concat(out, "# TYPE traprat_token_burn_bytes_total counter\n")
    out = str_concat(out, f"traprat_token_burn_bytes_total{{domain=\"{domain}\"}} {m.token_burn_bytes_total}\n")

    out = str_concat(out, "# HELP traprat_estimated_tokens_burned_total Estimated AI input tokens burned (~bytes/4).\n")
    out = str_concat(out, "# TYPE traprat_estimated_tokens_burned_total counter\n")
    out = str_concat(out, f"traprat_estimated_tokens_burned_total{{domain=\"{domain}\"}} {est_tok}\n")

    out = str_concat(out, "# HELP traprat_dump_requests_total Requests hitting endless /v1/dump/* pages.\n")
    out = str_concat(out, "# TYPE traprat_dump_requests_total counter\n")
    out = str_concat(out, f"traprat_dump_requests_total{{domain=\"{domain}\"}} {m.dump_requests_total}\n")

    out = str_concat(out, "# HELP traprat_rate_limited_total Requests throttled with HTTP 429.\n")
    out = str_concat(out, "# TYPE traprat_rate_limited_total counter\n")
    out = str_concat(out, f"traprat_rate_limited_total{{domain=\"{domain}\"}} {m.rate_limited_total}\n")

    out = str_concat(out, "# HELP traprat_high_suspicion_events_total Events with suspicion_pct >= 70.\n")
    out = str_concat(out, "# TYPE traprat_high_suspicion_events_total counter\n")
    out = str_concat(out, f"traprat_high_suspicion_events_total{{domain=\"{domain}\"}} {m.high_suspicion_total}\n")

    out = str_concat(out, "# HELP traprat_tarpit_delay_ms_total Cumulative viscous tarpit delay applied (ms).\n")
    out = str_concat(out, "# TYPE traprat_tarpit_delay_ms_total counter\n")
    out = str_concat(out, f"traprat_tarpit_delay_ms_total{{domain=\"{domain}\"}} {m.tarpit_delay_ms_total}\n")

    out = str_concat(out, "# HELP traprat_global_shed_total Requests shed by global botnet rate limiters.\n")
    out = str_concat(out, "# TYPE traprat_global_shed_total counter\n")
    out = str_concat(out, f"traprat_global_shed_total{{domain=\"{domain}\"}} {m.global_shed_total}\n")

    out = str_concat(out, "# HELP traprat_bogon_total Scanner noise requests filtered by bogon path rules.\n")
    out = str_concat(out, "# TYPE traprat_bogon_total counter\n")
    out = str_concat(out, f"traprat_bogon_total{{domain=\"{domain}\"}} {m.bogon_total}\n")
    return out
}

pub fn format_summary_json(m: IntegrationMetrics, domain: str, ts_utc: str) -> str
    uses []
{
    let est_tok = estimated_tokens(m.token_burn_bytes_total)
    let mut fields: vec[str] = vec[str]()
    fields.push(json_field_str("status", "ok"))
    fields.push(json_field_str("service", "traprat"))
    fields.push(json_field_str("domain", domain))
    fields.push(json_field_str("ts", ts_utc))
    fields.push(json_field_i64("requests_total", m.requests_total))
    fields.push(json_field_i64("token_burn_bytes_total", m.token_burn_bytes_total))
    fields.push(json_field_i64("estimated_tokens_burned_total", est_tok))
    fields.push(json_field_i64("dump_requests_total", m.dump_requests_total))
    fields.push(json_field_i64("rate_limited_total", m.rate_limited_total))
    fields.push(json_field_i64("high_suspicion_events_total", m.high_suspicion_total))
    fields.push(json_field_i64("tarpit_delay_ms_total", m.tarpit_delay_ms_total))
    fields.push(json_field_i64("global_shed_total", m.global_shed_total))
    fields.push(json_field_i64("bogon_total", m.bogon_total))
    return json_object_fields(fields)
}

pub fn try_handle_integration(
    method: str,
    raw_path: str,
    req: Request,
    admin_token: str,
    health_enabled: bool,
    metrics: IntegrationMetrics,
    domain: str,
    ts_utc: str
) -> opt[Response]
    uses []
{
    if !str_eq(method, "GET") {
        return None
    }
    let path = normalize_route_path(raw_path)
    let is_health = str_eq(path, "/__traprat/healthz")
    let is_metrics = str_eq(path, "/__traprat/metrics")
    let is_summary = str_eq(path, "/__traprat/summary")

    if !is_health && !is_metrics && !is_summary {
        return None
    }

    let authed = request_has_admin_auth(req, admin_token)

    if is_health {
        if !health_enabled && !authed {
            return None
        }
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("status", "ok"))
        fields.push(json_field_str("service", "traprat"))
        fields.push(json_field_str("ts", ts_utc))
        let r = json_response(200, json_object_fields(fields))
        return Some(with_header(r, "Cache-Control", "no-store"))
    }

    if !authed {
        // Silent fallthrough into honeypot prevents endpoint fingerprinting
        return None
    }

    if is_metrics {
        let body = format_prometheus_metrics(metrics, domain)
        let r0 = Response { status: 200, body: body, headers: vec[Header]() }
        let r1 = with_header(r0, "Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        return Some(with_header(r1, "Cache-Control", "no-store"))
    }

    let body = format_summary_json(metrics, domain, ts_utc)
    let r = json_response(200, body)
    return Some(with_header(r, "Cache-Control", "no-store"))
}

pub fn cef_escape(raw: str) -> str
    uses []
{
    let s1 = str_replace(raw, "\\", "\\\\")
    let s2 = str_replace(s1, "=", "\\=")
    let s3 = str_replace(s2, "\n", " ")
    return str_replace(s3, "\r", " ")
}

fn clamp_cef_severity(susp: i64) -> i64
    uses []
{
    let sev = susp / 10
    if sev < 1 {
        return 1
    }
    if sev > 10 {
        return 10
    }
    return sev
}

pub fn format_event_cef(line: str) -> str
    uses []
{
    let ts = cef_escape(match json_get_str_field(line, "ts") { Some(v) => v, None => "" })
    let method = cef_escape(match json_get_str_field(line, "method") { Some(v) => v, None => "GET" })
    let path = cef_escape(match json_get_str_field(line, "path") { Some(v) => v, None => "/" })
    let host = cef_escape(match json_get_str_field(line, "host") { Some(v) => v, None => "" })
    let svc = cef_escape(match json_get_str_field(line, "service") { Some(v) => v, None => "unknown" })
    let ua_raw = cef_escape(match json_get_str_field(line, "user_agent") { Some(v) => v, None => "" })
    let ua = if str_len(ua_raw) > 160 { str_slice(ua_raw, 0, 160) } else { ua_raw }
    let status = match json_get_i64_field(line, "status") { Some(v) => v, None => 0 }
    let susp = match json_get_i64_field(line, "suspicion_pct") { Some(v) => v, None => 0 }
    let bytes_out = match json_get_i64_field(line, "bytes_out") { Some(v) => v, None => 0 }
    let tarpit_ms = match json_get_i64_field(line, "tarpit_ms") { Some(v) => v, None => 0 }
    let est_tok = estimated_tokens(bytes_out)
    let sev = clamp_cef_severity(susp)
    return f"CEF:0|Nomancry|Traprat|0.1.0|token_burn|Honeypot Hit ({svc})|{sev}|rt={ts} requestMethod={method} request={path} dhost={host} outcome={status} out={bytes_out} cn1={susp} cn1Label=SuspicionPct cn2={est_tok} cn2Label=EstTokensBurned cn3={tarpit_ms} cn3Label=TarpitMs requestClientApplication={ua}"
}

pub fn format_event_webhook_json(line: str) -> str
    uses []
{
    let ts = match json_get_str_field(line, "ts") { Some(v) => v, None => "" }
    let method = match json_get_str_field(line, "method") { Some(v) => v, None => "GET" }
    let path = match json_get_str_field(line, "path") { Some(v) => v, None => "/" }
    let host = match json_get_str_field(line, "host") { Some(v) => v, None => "" }
    let svc = match json_get_str_field(line, "service") { Some(v) => v, None => "unknown" }
    let ua = match json_get_str_field(line, "user_agent") { Some(v) => v, None => "" }
    let status = match json_get_i64_field(line, "status") { Some(v) => v, None => 0 }
    let susp = match json_get_i64_field(line, "suspicion_pct") { Some(v) => v, None => 0 }
    let bytes_out = match json_get_i64_field(line, "bytes_out") { Some(v) => v, None => 0 }
    let tarpit_ms = match json_get_i64_field(line, "tarpit_ms") { Some(v) => v, None => 0 }
    let est_tok = estimated_tokens(bytes_out)
    let summary = f"[TRAPRAT] {susp}% suspicion | {method} {path} -> {status} ({svc}) | out={bytes_out}B (~{est_tok} tok) | tarpit={tarpit_ms}ms"

    let mut fields: vec[str] = vec[str]()
    fields.push(json_field_str("ts", ts))
    fields.push(json_field_str("method", method))
    fields.push(json_field_str("path", path))
    fields.push(json_field_str("host", host))
    fields.push(json_field_str("service", svc))
    fields.push(json_field_i64("status", status))
    fields.push(json_field_str("user_agent", ua))
    fields.push(json_field_i64("suspicion_pct", susp))
    fields.push(json_field_i64("tarpit_ms", tarpit_ms))
    fields.push(json_field_i64("bytes_out", bytes_out))
    fields.push(json_field_i64("estimated_tokens_burned", est_tok))
    fields.push(json_field_str("text", summary))
    fields.push(json_field_str("content", summary))
    return json_object_fields(fields)
}

pub fn export_events_jsonl(raw_jsonl: str, fmt: str, min_suspicion: i64, min_bytes: i64) -> str
    uses []
{
    let lines = str_split(raw_jsonl, "\n")
    let mut out = ""
    let mut i = 0
    while i < lines.len() {
        let ln = str_trim(lines[i])
        if str_len(ln) > 2 && json_validate(ln) {
            let susp = match json_get_i64_field(ln, "suspicion_pct") { Some(v) => v, None => 0 }
            let bytes_out = match json_get_i64_field(ln, "bytes_out") { Some(v) => v, None => 0 }
            if susp >= min_suspicion && bytes_out >= min_bytes {
                let row = if str_eq(fmt, "cef") {
                    format_event_cef(ln)
                } else {
                    format_event_webhook_json(ln)
                }
                if str_len(out) > 0 {
                    out = str_concat(out, "\n")
                }
                out = str_concat(out, row)
            }
        }
        i = i + 1
    }
    return out
}

pub fn export_events_from_file(events_file: str, fmt: str, min_suspicion: i64, min_bytes: i64) -> res[str, str]
    uses [FS.Read]
{
    match fs_read(events_file) {
        Ok(raw) => return Ok(export_events_jsonl(raw, fmt, min_suspicion, min_bytes)),
        Err(e) => return Err(e),
    }
}

// ---- Stateless Proof-of-Work (Hashcash) Gate for /v1/dump/* ----

pub fn pow_challenge_for(secret_key: str, vkey: str, path: str) -> str
    uses []
{
    let tag = str_concat("pow:", str_concat(vkey, str_concat(":", path)))
    return str_slice(derive_hex(secret_key, tag), 0, 16)
}

fn hex_nibble_zero_bits(ch: str) -> i64
    uses []
{
    if str_eq(ch, "0") { return 4 }
    if str_eq(ch, "1") { return 3 }
    if str_eq(ch, "2") || str_eq(ch, "3") { return 2 }
    if str_eq(ch, "4") || str_eq(ch, "5") || str_eq(ch, "6") || str_eq(ch, "7") { return 1 }
    return 0
}

pub fn count_leading_zero_bits_hex(hex_s: str) -> i64
    uses []
{
    let n = str_len(hex_s)
    let mut i: i64 = 0
    let mut total: i64 = 0
    while i < n {
        let ch = str_slice(hex_s, i, i + 1)
        let z = hex_nibble_zero_bits(ch)
        total = total + z
        if z < 4 {
            return total
        }
        i = i + 1
    }
    return total
}

pub fn verify_pow_nonce(challenge: str, nonce: str, difficulty_bits: i64) -> bool
    uses []
{
    if difficulty_bits <= 0 {
        return true
    }
    let nn = str_trim(nonce)
    if str_len(nn) == 0 || str_len(nn) > 64 {
        return false
    }
    let digest = derive_hex(challenge, nn)
    return count_leading_zero_bits_hex(digest) >= difficulty_bits
}

pub fn pow_required_response(challenge: str, difficulty_bits: i64) -> Response
    uses []
{
    let mut fields: vec[str] = vec[str]()
    fields.push(json_field_str("error", "pow_required"))
    fields.push(json_field_str("algorithm", "hmac-sha256"))
    fields.push(json_field_str("challenge", challenge))
    fields.push(json_field_i64("difficulty_bits", difficulty_bits))
    fields.push(json_field_str("header", "X-Traprat-PoW"))
    let body = json_object_fields(fields)
    let r = json_response(428, body)
    let r1 = with_header(r, "Cache-Control", "no-store")
    let r2 = with_header(r1, "X-Robots-Tag", "noindex, nofollow, noarchive")
    return with_header(r2, "X-Traprat-PoW-Challenge", challenge)
}
