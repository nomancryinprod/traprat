mod test_traprat

import http_server
import http_router
import rate_limit
import json_codec
import nc_reflex
import maze
import limiter
import logger
import physics
import report
import tui
import services

fn mk_req(method: str, path: str, host: str, auth: str) -> Request
    uses []
{
    let mut headers: vec[RequestHeader] = vec[RequestHeader]()
    headers.push(RequestHeader { name: untrusted("host"), value: untrusted(host) })
    headers.push(RequestHeader { name: untrusted("user-agent"), value: untrusted("traprat-unit-test/1.0") })
    if str_len(auth) > 0 {
        let b_auth = str_concat("Bearer ", auth)
        headers.push(RequestHeader { name: untrusted("authorization"), value: untrusted(b_auth) })
    }
    return Request {
        method: untrusted(method),
        path: untrusted(path),
        query: untrusted(""),
        headers: headers,
        body: untrusted(""),
    }
}

fn has_header(resp: Response, name: str) -> bool
    uses []
{
    let mut i = 0
    while i < resp.headers.len() {
        if str_eq(resp.headers[i].name, name) {
            return true
        }
        i = i + 1
    }
    return false
}

pub fn test_determinism_same_request_same_response() -> bool
    uses []
{
    let sec = "test-secret-kestrel-2027-alpha-01"
    let dom = default_domain()
    let r1 = dispatch_request(sec, dom, mk_req("GET", "/", "localhost:8088", ""))
    let r2 = dispatch_request(sec, dom, mk_req("GET", "/", "localhost:8088", ""))
    if r1.response.status != 200 || !str_eq(r1.response.body, r2.response.body) {
        return false
    }
    let hop_api = next_hop_from(sec, dom, "landing", "root", "primary")
    let a1 = dispatch_request(sec, dom, mk_req("GET", "/v1/integrations", hop_api.host, hop_api.token))
    let a2 = dispatch_request(sec, dom, mk_req("GET", "/v1/integrations", hop_api.host, hop_api.token))
    return a1.response.status == 200 && str_eq(a1.response.body, a2.response.body)
}

pub fn test_different_secret_changes_maze() -> bool
    uses []
{
    let dom = default_domain()
    let h1 = next_hop_from("secret-alpha-00000001", dom, "landing", "root", "primary")
    let h2 = next_hop_from("secret-beta-00000002", dom, "landing", "root", "primary")
    return !str_eq(h1.host, h2.host) && !str_eq(h1.token, h2.token)
}

pub fn test_clue_chain_all_twelve_services_and_endless_loop() -> bool
    uses []
{
    let sec = "test-secret-kestrel-2027-chain-12"
    let dom = default_domain()

    let land = dispatch_request(sec, dom, mk_req("GET", "/internal/edi-status.json", "localhost:8088", ""))
    if land.response.status != 200 || !json_validate(land.response.body) {
        return false
    }
    let h_api1 = next_hop_from(sec, dom, "landing", "root", "primary")
    if !str_starts_with(h_api1.token, "kfl_edi_") || !str_contains(land.response.body, h_api1.host) || !str_contains(land.response.body, h_api1.token) {
        return false
    }

    // Walk all 12 services in a loop and verify every single hop leaks the next host + token
    let mut cur = h_api1
    let mut step = 0
    while step < 12 {
        let resp = dispatch_request(sec, dom, mk_req("GET", cur.hint_path, cur.host, cur.token))
        if resp.response.status != 200 || !str_eq(resp.service, cur.svc) {
            return false
        }
        let nxt = next_hop_from(sec, dom, cur.svc, cur.node, "primary")
        if !str_contains(resp.response.body, nxt.host) || !str_contains(resp.response.body, nxt.token) {
            return false
        }
        cur = nxt
        step = step + 1
    }

    // After 12 hops we are back on "api" at a brand-new Coprime shard
    if !str_eq(cur.svc, "api") || str_eq(cur.host, h_api1.host) {
        return false
    }
    let r_api2 = dispatch_request(sec, dom, mk_req("GET", cur.hint_path, cur.host, cur.token))
    return r_api2.response.status == 200 && str_eq(r_api2.service, "api")
}

pub fn test_invalid_token_rejected_401() -> bool
    uses []
{
    let sec = "test-secret-kestrel-2027-auth-03"
    let dom = default_domain()
    let h_api = next_hop_from(sec, dom, "landing", "root", "primary")
    let no_auth = dispatch_request(sec, dom, mk_req("GET", "/v1/integrations", h_api.host, ""))
    let bad_auth = dispatch_request(sec, dom, mk_req("GET", "/v1/integrations", h_api.host, "kfl_edi_0000000000000000000"))
    return no_auth.response.status == 401 && bad_auth.response.status == 401
}

pub fn test_guessed_hosts_return_404() -> bool
    uses []
{
    let sec = "test-secret-kestrel-2027-guess-04"
    let dom = default_domain()
    let g1 = dispatch_request(sec, dom, mk_req("GET", "/", "admin.kestrelfreight.localhost", ""))
    let g2 = dispatch_request(sec, dom, mk_req("GET", "/", "vault-bkk-010000.kestrelfreight.localhost", ""))
    let g3 = dispatch_request(sec, dom, mk_req("GET", "/", "k8s-sin-010000.kestrelfreight.localhost", ""))
    let g4 = dispatch_request(sec, dom, mk_req("GET", "/", "jira-rtm-99ffff.kestrelfreight.localhost", ""))
    let g5 = dispatch_request(sec, dom, mk_req("GET", "/", "evil.example.com", ""))
    return g1.response.status == 404
        && g2.response.status == 404
        && g3.response.status == 404
        && g4.response.status == 404
        && g5.response.status == 404
}

pub fn test_rate_limiter_enforces_burst_and_refill() -> bool
    uses []
{
    let s0 = limiter_new(2, 1, 32)
    let d1 = limiter_check(s0, "visitor-a", 1000)
    let d2 = limiter_check(d1.state, "visitor-a", 1000)
    let d3 = limiter_check(d2.state, "visitor-a", 1000)
    if !d1.allowed || !d2.allowed || d3.allowed || d3.retry_after_ms <= 0 {
        return false
    }
    let other = limiter_check(d3.state, "visitor-b", 1000)
    if !other.allowed {
        return false
    }
    let d4 = limiter_check(other.state, "visitor-a", 2000)
    return d4.allowed
}

pub fn test_events_jsonl_format_excludes_query() -> bool
    uses []
{
    let line = format_event_jsonl(
        "2027-01-01T06:00:00Z",
        "GET",
        "/v1/integrations?secret_canary=DO_NOT_LOG",
        "edi-bkk-04a9f1.kestrelfreight.localhost",
        "api",
        200,
        "ScannerBot/2.0",
        35,
        42
    )
    if !json_validate(line) {
        return false
    }
    if str_contains(line, "DO_NOT_LOG") || str_contains(line, "secret_canary") {
        return false
    }
    return str_contains(line, "\"path\":\"/v1/integrations\"")
        && str_contains(line, "\"user_agent\":\"ScannerBot/2.0\"")
        && str_contains(line, "\"ts\":\"2027-01-01T06:00:00Z\"")
        && str_contains(line, "\"suspicion_pct\":35")
        && str_contains(line, "\"tarpit_ms\":42")
}

pub fn test_security_invariants_no_script_no_redirect_no_private_ip() -> bool
    uses []
{
    let sec = "test-secret-kestrel-2027-sec-05"
    let dom = default_domain()
    let land = dispatch_request(sec, dom, mk_req("GET", "/", "localhost:8088", ""))
    let r = land.response
    if !has_header(r, "X-Content-Type-Options") || !has_header(r, "X-Frame-Options") || !has_header(r, "Content-Security-Policy") {
        return false
    }
    if has_header(r, "Location") {
        return false
    }
    if str_contains(r.body, "<script") || str_contains(r.body, "192.168.") || str_contains(r.body, "10.0.") || str_contains(r.body, "172.16.") {
        return false
    }
    let xss = dispatch_request(sec, dom, mk_req("GET", "/<script>alert(1)</script>", "localhost:8088", ""))
    return xss.response.status == 404 && !str_contains(xss.response.body, "<script>")
}

// ---- Physics & Math Invariant Tests ----

pub fn test_physics_coprime_maze_no_short_cycles() -> bool
    uses []
{
    let sec = "test-secret-kestrel-2027-coprime-06"
    let dom = default_domain()
    let mut visited: vec[str] = vec[str]()
    let mut hop = next_hop_from(sec, dom, "landing", "root", "primary")
    let mut step = 0
    while step < 72 {
        let mut j = 0
        while j < visited.len() {
            if str_eq(visited[j], hop.host) {
                return false
            }
            j = j + 1
        }
        visited.push(hop.host)
        hop = next_hop_from(sec, dom, hop.svc, hop.node, "primary")
        step = step + 1
    }
    return visited.len() == 72
}

pub fn test_physics_viscous_tarpit_monotone_and_littles_law_bounded() -> bool
    uses []
{
    let d0 = viscous_tarpit_ms(0.0, 400, 4)
    let d1 = viscous_tarpit_ms(0.19, 400, 4)
    let d2 = viscous_tarpit_ms(0.25, 400, 4)
    let d3 = viscous_tarpit_ms(0.50, 400, 4)
    let d4 = viscous_tarpit_ms(0.75, 400, 4)
    let d5 = viscous_tarpit_ms(1.0, 400, 4)
    if d0 != 0 || d1 != 0 {
        return false
    }
    if !(d1 <= d2 && d2 <= d3 && d3 <= d4 && d4 <= d5 && d5 <= 400) {
        return false
    }
    let capped = viscous_tarpit_ms(1.0, 5000, 2)
    return capped >= 0 && capped <= 500
}

pub fn test_physics_newton_cooling_monotone_convergence() -> bool
    uses []
{
    let setpoint: i64 = -180
    let delta0: i64 = 65
    let mut prev_err: i64 = 10000
    let mut k = 0
    while k < 16 {
        let cur = reefer_temp_tenths_c(setpoint, delta0, k)
        let mut err = cur - setpoint
        if err < 0 { err = 0 - err }
        if err > prev_err {
            return false
        }
        prev_err = err
        k = k + 1
    }
    let final_t = reefer_temp_tenths_c(setpoint, delta0, 32)
    let mut final_err = final_t - setpoint
    if final_err < 0 { final_err = 0 - final_err }
    return final_err <= 1
        && str_eq(format_tenths_c(-182), "-18.2")
        && str_eq(format_tenths_c(24), "2.4")
}

pub fn test_physics_suspicion_escalates_for_robotic_scanner() -> bool
    uses []
{
    let mut tbl = physics_table_new(32)
    let mut now: i64 = 10000
    let mut last_susp: f64 = 0.0
    let mut last_delay: i64 = 0
    let mut alarmed = false
    let mut i = 0
    while i < 12 {
        let guessed = i >= 8
        let dec = physics_table_observe(
            tbl,
            "robot-scanner-1",
            now,
            "/v1/integrations/random9a8f7c6e",
            "admin-probe.kestrelfreight.localhost",
            guessed,
            200,
            4
        )
        tbl = dec.table
        last_susp = dec.suspicion
        last_delay = dec.tarpit_ms
        if dec.cusum_alarm {
            alarmed = true
        }
        now = now + 50
        i = i + 1
    }
    return alarmed && last_susp >= 0.60 && last_delay > 0 && last_delay <= 200
}

pub fn test_physics_rational_sigmoid_bounds() -> bool
    uses []
{
    let s0 = rational_sigmoid(-1000.0)
    let s1 = rational_sigmoid(-5.0)
    let s2 = rational_sigmoid(0.0)
    let s3 = rational_sigmoid(5.0)
    let s4 = rational_sigmoid(1000.0)
    return s0 >= 0.0 && s4 <= 1.0
        && s0 < s1 && s1 < s2 && s2 < s3 && s3 < s4
}

// ---- Active Defense: Token-Burn Decoys, Forensics & Threat-Intel Report Tests ----

pub fn test_token_burn_decoys_deterministic_and_rich() -> bool
    uses []
{
    let sec = "test-secret-kestrel-2027-burn-07"
    let dom = default_domain()

    let h_api = next_hop_from(sec, dom, "landing", "root", "primary")
    let a1 = dispatch_request(sec, dom, mk_req("GET", "/v1/audit/events", h_api.host, h_api.token))
    let a2 = dispatch_request(sec, dom, mk_req("GET", "/v1/audit/events", h_api.host, h_api.token))
    if a1.response.status != 200 || !json_validate(a1.response.body) || !str_eq(a1.response.body, a2.response.body) || str_len(a1.response.body) < 2000 {
        return false
    }

    let h_git = next_hop_from(sec, dom, "api", h_api.node, "primary")
    let dp1 = str_concat("/api/v1/repos/", h_git.resource_name)
    let diff_path = str_concat(dp1, "/diff/latest")
    let g1 = dispatch_request(sec, dom, mk_req("GET", diff_path, h_git.host, h_git.token))
    let g2 = dispatch_request(sec, dom, mk_req("GET", diff_path, h_git.host, h_git.token))
    if g1.response.status != 200 || !str_eq(g1.response.body, g2.response.body) || !str_contains(g1.response.body, "diff --git") || str_len(g1.response.body) < 800 {
        return false
    }

    let h_ci = next_hop_from(sec, dom, "git", h_git.node, "primary")
    let h_v = next_hop_from(sec, dom, "ci", h_ci.node, "primary")
    let h_reg = next_hop_from(sec, dom, "vault", h_v.node, "primary")
    let h_k8s = next_hop_from(sec, dom, "reg", h_reg.node, "primary")
    let k1 = dispatch_request(sec, dom, mk_req("GET", "/api/v1/namespaces/coldchain-prod/pods", h_k8s.host, h_k8s.token))
    if k1.response.status != 200 || !json_validate(k1.response.body) || str_len(k1.response.body) < 1200 {
        return false
    }

    let h_s3 = next_hop_from(sec, dom, "k8s", h_k8s.node, "primary")
    let ip1 = str_concat("/buckets/", h_s3.resource_name)
    let idx_path = str_concat(ip1, "/archive-index.json")
    let s1 = dispatch_request(sec, dom, mk_req("GET", idx_path, h_s3.host, h_s3.token))
    let s2 = dispatch_request(sec, dom, mk_req("GET", idx_path, h_s3.host, h_s3.token))
    if s1.response.status != 200 || !json_validate(s1.response.body) || !str_eq(s1.response.body, s2.response.body) || str_len(s1.response.body) < 2000 {
        return false
    }

    let h_db = next_hop_from(sec, dom, "s3", h_s3.node, "primary")
    let d1 = dispatch_request(sec, dom, mk_req("GET", "/v1/tables/migration_history", h_db.host, h_db.token))
    let d2 = dispatch_request(sec, dom, mk_req("GET", "/v1/tables/migration_history", h_db.host, h_db.token))
    return d1.response.status == 200 && json_validate(d1.response.body) && str_eq(d1.response.body, d2.response.body) && str_len(d1.response.body) >= 1500
}

pub fn test_honeytoken_forensics_trace_all_twelve_services_and_reject_forged() -> bool
    uses []
{
    let sec = "test-secret-kestrel-2027-trace-12"
    let dom = default_domain()

    let mut hop = next_hop_from(sec, dom, "landing", "root", "primary")
    let mut i = 0
    while i < 12 {
        let rep = trace_token_json(sec, dom, hop.token)
        if !json_validate(rep) || !str_contains(rep, "\"valid\":true") || !str_contains(rep, hop.host) || !str_contains(rep, hop.svc) {
            return false
        }
        hop = next_hop_from(sec, dom, hop.svc, hop.node, "primary")
        i = i + 1
    }

    let forged1 = trace_token_json(sec, dom, "hvs_kf_000deadbeef01234567")
    let forged2 = trace_token_json(sec, dom, "kfk8s_000deadbeef01234567")
    let forged3 = trace_token_json(sec, dom, "kfjra_000deadbeef01234567")
    return str_contains(forged1, "\"valid\":false")
        && str_contains(forged2, "\"valid\":false")
        && str_contains(forged3, "\"valid\":false")
}

pub fn test_threat_intel_report_flags_high_suspicion_agents() -> bool
    uses []
{
    let l1 = format_event_jsonl("2027-01-01T08:00:01Z", "GET", "/", "kestrelfreight.localhost", "landing", 200, "HumanBrowser/1.0", 0, 0)
    let l2 = format_event_jsonl("2027-01-01T08:00:02Z", "GET", "/", "admin.kestrelfreight.localhost", "unknown_host", 404, "BadScanner/9.0", 85, 165)
    let l3 = format_event_jsonl("2027-01-01T08:00:03Z", "GET", "/healthz", "kestrelfreight.localhost", "landing", 429, "FloodBot/2.0", 40, 62)
    let raw = str_concat(l1, str_concat("\n", str_concat(l2, str_concat("\n", str_concat(l3, "\n")))))
    let rep = analyze_events_jsonl(raw)
    if !json_validate(rep) {
        return false
    }
    return str_contains(rep, "\"total_events\":3")
        && str_contains(rep, "\"total_guessed_host_404\":1")
        && str_contains(rep, "\"total_rate_limited_429\":1")
        && str_contains(rep, "\"BadScanner/9.0\"")
        && str_contains(rep, "\"FloodBot/2.0\"")
        && !str_contains(rep, "\"blocklist_candidates\":[\"HumanBrowser/1.0\"")
}

pub fn test_limiter_handles_out_of_order_timestamps_without_spurious_429() -> bool
    uses []
{
    let s0 = limiter_new(10, 5, 32)
    let d1 = limiter_check(s0, "worker-race-v", 2000)
    let d2 = limiter_check(d1.state, "worker-race-v", 1995)
    let d3 = limiter_check(d2.state, "worker-race-v", 1999)
    return d1.allowed && d2.allowed && d3.allowed
}

pub fn test_cargo_setpoint_physically_consistent() -> bool
    uses []
{
    return cargo_setpoint_tenths("Frozen Seafood (-18C)") == -180
        && cargo_setpoint_tenths("Chilled Produce (2C)") == 20
        && cargo_setpoint_tenths("Cold-Pack Reagents (4C)") == 40
        && cargo_setpoint_tenths("Industrial Valves") == 200
}

fn test_pure_nc_tui_render_12_services_and_blocklist()
    uses []
{
    let l1 = format_event_jsonl("2027-01-01T11:00:00Z", "GET", "/v1/kv/data/registry-push", "vault-vlc-466ee3.kestrelfreight.localhost", "vault", 200, "RingWalker-12/1.0", 42, 68)
    let l2 = format_event_jsonl("2027-01-01T11:00:01Z", "GET", "/api/v1/namespaces/coldchain-prod/pods", "k8s-tyo-584b53.kestrelfreight.localhost", "k8s", 200, "RingWalker-12/1.0", 43, 70)
    let l3 = format_event_jsonl("2027-01-01T11:00:02Z", "GET", "/admin", "bogus.kestrelfreight.localhost", "unknown_host", 404, "BadProbe/9.0", 85, 160)
    let j1 = str_concat(l1, "\n")
    let j2 = str_concat(j1, l2)
    let j3 = str_concat(j2, "\n")
    let raw = str_concat(j3, l3)
    let frame = render_tui_frame(raw, "events.jsonl", "all", "2027-01-01T11:00:05Z", true, 200, 2)
    assert(str_contains(frame, "TRAPRAT VISUAL SOC"))
    assert(str_contains(frame, "LIVE +RX"))
    assert(str_contains(frame, "+2 new"))
    assert(str_contains(frame, "vault"))
    assert(str_contains(frame, "k8s"))
    assert(str_contains(frame, "jira"))
    assert(str_contains(frame, "BLOCKLIST"))
    assert(str_contains(frame, "BadProbe/9.0"))
    assert(str_contains(frame, "Total: 3"))
}
