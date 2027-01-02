mod test_integration

import http_server
import integration
import limiter

fn make_req(auth: str) -> Request
    uses []
{
    let mut headers: vec[RequestHeader] = vec[RequestHeader]()
    if str_len(auth) > 0 {
        headers.push(RequestHeader { name: untrusted("authorization"), value: untrusted(auth) })
    }
    return Request {
        method: untrusted("GET"),
        path: untrusted("/__traprat/metrics"),
        query: untrusted(""),
        headers: headers,
        body: untrusted(""),
    }
}

@test
fn test_integration_endpoints_stay_hidden_without_auth()
    uses []
{
    let m = metrics_record(metrics_new(), 200, 4000, 85, 120, true)
    let req_no_auth = make_req("")
    let req_bad_auth = make_req("Bearer wrong-token")

    assert(match try_handle_integration("GET", "/__traprat/metrics", req_no_auth, "secret-123", false, m, "trap.local", "2027-01-01T00:00:00Z") {
        Some(_) => false,
        None => true,
    })
    assert(match try_handle_integration("GET", "/__traprat/summary", req_bad_auth, "secret-123", false, m, "trap.local", "2027-01-01T00:00:00Z") {
        Some(_) => false,
        None => true,
    })
    assert(match try_handle_integration("GET", "/__traprat/healthz", req_no_auth, "secret-123", false, m, "trap.local", "2027-01-01T00:00:00Z") {
        Some(_) => false,
        None => true,
    })
}

@test
fn test_integration_healthz_metrics_and_summary_when_authorized()
    uses []
{
    let m0 = metrics_new()
    let m1 = metrics_record(m0, 200, 8000, 90, 150, true)
    let m2 = metrics_record(m1, 429, 60, 40, 20, false)
    let req_ok = make_req("Bearer top-secret")
    let req_no_auth = make_req("")

    let h = try_handle_integration("GET", "/__traprat/healthz", req_no_auth, "top-secret", true, m2, "trap.local", "2027-01-01T00:00:00Z")
    assert(match h {
        Some(r) => r.status == 200 && str_contains(r.body, "\"status\":\"ok\""),
        None => false,
    })

    let pm = try_handle_integration("GET", "/__traprat/metrics", req_ok, "top-secret", false, m2, "trap.local", "2027-01-01T00:00:00Z")
    assert(match pm {
        Some(r) => r.status == 200
            && str_contains(r.body, "traprat_requests_total{domain=\"trap.local\"} 2")
            && str_contains(r.body, "traprat_estimated_tokens_burned_total{domain=\"trap.local\"} 2015")
            && str_contains(r.body, "traprat_rate_limited_total{domain=\"trap.local\"} 1")
            && str_contains(r.body, "traprat_dump_requests_total{domain=\"trap.local\"} 1"),
        None => false,
    })

    let sj = try_handle_integration("GET", "/__traprat/summary", req_ok, "top-secret", false, m2, "trap.local", "2027-01-01T00:00:00Z")
    assert(match sj {
        Some(r) => r.status == 200
            && str_contains(r.body, "\"estimated_tokens_burned_total\":2015")
            && str_contains(r.body, "\"high_suspicion_events_total\":1"),
        None => false,
    })
}

@test
fn test_export_cef_and_webhook_json_pure_nc()
    uses []
{
    let raw = "{\"ts\":\"2027-01-01T14:00:00Z\",\"method\":\"GET\",\"path\":\"/v1/dump/abc\",\"host\":\"vault-a.trap.local\",\"service\":\"vault\",\"status\":200,\"user_agent\":\"Scanner=1\",\"suspicion_pct\":90,\"tarpit_ms\":80,\"bytes_out\":8000}\n{\"ts\":\"2027-01-01T14:00:01Z\",\"method\":\"GET\",\"path\":\"/\",\"host\":\"trap.local\",\"service\":\"landing\",\"status\":200,\"user_agent\":\"Browser\",\"suspicion_pct\":10,\"tarpit_ms\":0,\"bytes_out\":500}"

    let cef_out = export_events_jsonl(raw, "cef", 70, 0)
    assert(str_contains(cef_out, "CEF:0|Nomancry|Traprat|0.1.0|token_burn|Honeypot Hit (vault)|9|"))
    assert(str_contains(cef_out, "cn2=2000 cn2Label=EstTokensBurned"))
    assert(str_contains(cef_out, "Scanner\\=1"))
    assert(!str_contains(cef_out, "landing"))

    let wh_out = export_events_jsonl(raw, "webhook", 70, 0)
    assert(str_contains(wh_out, "\"estimated_tokens_burned\":2000"))
    assert(str_contains(wh_out, "\"text\":\"[TRAPRAT] 90% suspicion"))
    assert(str_contains(wh_out, "\"content\":\"[TRAPRAT] 90% suspicion"))
    assert(!str_contains(wh_out, "landing"))
}

@test
fn test_hardening_ct_eq_log_cap_and_init_bundle()
    uses []
{
    assert(ct_str_eq("alpha-secret", "alpha-secret"))
    assert(!ct_str_eq("alpha-secret", "alpha-secreX"))
    assert(!ct_str_eq("alpha", "alpha-longer"))
    assert(!ct_str_eq("", "x"))

    assert(should_append_log(0, 1024))
    assert(should_append_log(1023, 1024))
    assert(!should_append_log(1024, 1024))
    assert(should_append_log(999999, 0))

    let bundle = format_init_bundle("trap.example.com", "127.0.0.1", 8088, "tok-xyz", "/var/lib/traprat/traprat.secret", "/var/lib/traprat/events.jsonl")
    assert(str_contains(bundle, "TRAPRAT_DOMAIN=trap.example.com"))
    assert(str_contains(bundle, "TRAPRAT_ADMIN_TOKEN=tok-xyz"))
    assert(str_contains(bundle, "TRAPRAT_MAX_EVENTS_BYTES=52428800"))
    assert(str_contains(bundle, "proxy_set_header Host $host;"))
    assert(str_contains(bundle, "proxy_set_header X-Forwarded-For $remote_addr;"))
    assert(str_contains(bundle, "header_up X-Forwarded-For {http.request.remote.host}"))
}

@test
fn test_visitor_key_ignores_spoofed_headers_when_xff_present()
    uses []
{
    let k1 = derive_stable_visitor_key_raw("203.0.113.10", "spoof-1", "Bot/1.0")
    let k2 = derive_stable_visitor_key_raw("203.0.113.10, 10.0.0.1", "spoof-999", "FakeBrowser/9.0")
    let k3 = derive_stable_visitor_key_raw("203.0.113.20", "spoof-1", "Bot/1.0")
    assert(str_eq(k1, k2))
    assert(!str_eq(k1, k3))
    assert(str_eq(k1, "visitor_ip:203.0.113.10"))

    // Direct local requests without X-Forwarded-For still isolate by cid+ua
    let l1 = derive_stable_visitor_key_raw("", "c1", "ua1")
    let l2 = derive_stable_visitor_key_raw("", "c2", "ua1")
    assert(!str_eq(l1, l2))
}

@test
fn test_visitor_key_prefers_kernel_peer_addr_when_xff_absent()
    uses []
{
    let p1 = derive_stable_visitor_key_with_peer("198.51.100.7", "", "spoof-1", "SharedUA/1.0")
    let p2 = derive_stable_visitor_key_with_peer("198.51.100.7", "", "spoof-2", "OtherUA/2.0")
    let p3 = derive_stable_visitor_key_with_peer("198.51.100.8", "", "spoof-1", "SharedUA/1.0")
    assert(str_eq(p1, p2))
    assert(!str_eq(p1, p3))
    assert(str_starts_with(p1, "visitor_peer:"))

    // Proxy-verified XFF still takes precedence when trusted & present
    let x1 = derive_stable_visitor_key_with_peer("127.0.0.1", "203.0.113.42", "", "Bot/1.0")
    assert(str_eq(x1, "visitor_ip:203.0.113.42"))
}

@test
fn test_visitor_shard_index_distribution_and_bounds()
    uses []
{
    assert(visitor_shard_index("0abc", 4) == 0)
    assert(visitor_shard_index("1abc", 4) == 1)
    assert(visitor_shard_index("2abc", 4) == 2)
    assert(visitor_shard_index("3abc", 4) == 3)
    assert(visitor_shard_index("f999", 4) == 3)
    assert(visitor_shard_index("a000", 4) == 2)
    assert(visitor_shard_index("", 4) == 0)
    assert(visitor_shard_index("f999", 1) == 0)
}

@test
fn test_metrics_track_global_shed_and_bogon_counters()
    uses []
{
    let m0 = metrics_new()
    let m1 = metrics_record_ex(m0, 429, 48, 0, 0, false, "global_rate_limited")
    let m2 = metrics_record_ex(m1, 429, 48, 0, 0, true, "global_dump_limited")
    let m3 = metrics_record_ex(m2, 404, 180, 10, 0, false, "bogon")
    assert(m3.requests_total == 3)
    assert(m3.global_shed_total == 2)
    assert(m3.bogon_total == 1)

    let prom = format_prometheus_metrics(m3, "trap.local")
    assert(str_contains(prom, "traprat_global_shed_total{domain=\"trap.local\"} 2"))
    assert(str_contains(prom, "traprat_bogon_total{domain=\"trap.local\"} 1"))

    let sum = format_summary_json(m3, "trap.local", "2027-01-02T00:00:00Z")
    assert(str_contains(sum, "\"global_shed_total\":2"))
    assert(str_contains(sum, "\"bogon_total\":1"))
}

@test
fn test_pow_leading_zero_bits_and_verification()
    uses []
{
    assert(count_leading_zero_bits_hex("00ff") == 8)
    assert(count_leading_zero_bits_hex("01ff") == 7)
    assert(count_leading_zero_bits_hex("03ff") == 6)
    assert(count_leading_zero_bits_hex("07ff") == 5)
    assert(count_leading_zero_bits_hex("0fff") == 4)
    assert(count_leading_zero_bits_hex("8fff") == 0)

    assert(verify_pow_nonce("abc", "", 0))
    assert(!verify_pow_nonce("abc", "", 4))
    let ch = pow_challenge_for("sec-1", "v-1", "/v1/dump/p0001-aa")
    let mut found = false
    let mut i: i64 = 0
    while i < 200 {
        if verify_pow_nonce(ch, i64_to_str(i), 4) {
            found = true
            i = 200
        } else {
            i = i + 1
        }
    }
    assert(found)
}

@test
fn test_pow_challenge_deterministic_and_scoped()
    uses []
{
    let c1 = pow_challenge_for("sec-1", "v-1", "/v1/dump/p0001-aa")
    let c1_rep = pow_challenge_for("sec-1", "v-1", "/v1/dump/p0001-aa")
    let c_other_v = pow_challenge_for("sec-1", "v-2", "/v1/dump/p0001-aa")
    let c_other_p = pow_challenge_for("sec-1", "v-1", "/v1/dump/p0002-bb")
    assert(str_eq(c1, c1_rep))
    assert(str_len(c1) == 16)
    assert(!str_eq(c1, c_other_v))
    assert(!str_eq(c1, c_other_p))

    let resp = pow_required_response(c1, 16)
    assert(resp.status == 428)
    assert(str_contains(resp.body, "\"error\":\"pow_required\""))
    assert(str_contains(resp.body, c1))
}
