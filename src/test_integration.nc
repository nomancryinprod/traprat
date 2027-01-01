mod test_integration

import http_server
import integration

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
