mod test_token_burn

import http_server
import json_codec
import maze
import logger
import token_burn
import tui

fn mk_tb_req(method: str, path: str, host: str, auth: str) -> Request
    uses []
{
    let mut headers: vec[RequestHeader] = vec[RequestHeader]()
    headers.push(RequestHeader { name: untrusted("host"), value: untrusted(host) })
    headers.push(RequestHeader { name: untrusted("user-agent"), value: untrusted("traprat-token-burn-test/1.0") })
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

fn test_endless_dump_requires_auth_and_is_deterministic()
    uses []
{
    let sec = "test-secret-kestrel-2027-token-burn"
    let dom = default_domain()
    let hop = next_hop_from(sec, dom, "landing", "root", "primary")
    let cur1 = make_dump_cursor(sec, hop.node, 1)
    let cur2 = make_dump_cursor(sec, hop.node, 2)
    let p1_path = str_concat("/v1/dump/", cur1)
    let p2_path = str_concat("/v1/dump/", cur2)

    let unauth = dispatch_with_token_burn(sec, dom, mk_tb_req("GET", p1_path, hop.host, ""))
    assert(unauth.response.status == 401)

    let r1a = dispatch_with_token_burn(sec, dom, mk_tb_req("GET", p1_path, hop.host, hop.token))
    let r1b = dispatch_with_token_burn(sec, dom, mk_tb_req("GET", p1_path, hop.host, hop.token))
    assert(r1a.response.status == 200)
    assert(json_validate(r1a.response.body))
    assert(str_eq(r1a.response.body, r1b.response.body))
    assert(str_len(r1a.response.body) >= 5000)
    assert(str_contains(r1a.response.body, "\"has_more\":true"))
    assert(str_contains(r1a.response.body, "\"next_page_url\""))
    assert(str_contains(r1a.response.body, "\"related_shards\""))
    assert(str_contains(r1a.response.body, "p0002-"))

    let r2 = dispatch_with_token_burn(sec, dom, mk_tb_req("GET", p2_path, hop.host, hop.token))
    assert(r2.response.status == 200)
    assert(json_validate(r2.response.body))
    assert(!str_eq(r1a.response.body, r2.response.body))
    assert(str_contains(r2.response.body, "\"page\":2"))
    assert(str_contains(r2.response.body, "p0003-"))
}

fn test_authenticated_service_injects_fractal_lures_only_when_authed()
    uses []
{
    let sec = "test-secret-kestrel-2027-fractal-lures"
    let dom = default_domain()
    let hop = next_hop_from(sec, dom, "landing", "root", "primary")

    // Unauthenticated index must not leak related_shards
    let idx = dispatch_with_token_burn(sec, dom, mk_tb_req("GET", "/", hop.host, ""))
    assert(idx.response.status == 200)
    assert(!str_contains(idx.response.body, "\"related_shards\""))

    // Authenticated /v1/integrations preserves integrations and injects fractal lures
    let authed = dispatch_with_token_burn(sec, dom, mk_tb_req("GET", "/v1/integrations", hop.host, hop.token))
    assert(authed.response.status == 200)
    assert(json_validate(authed.response.body))
    assert(str_contains(authed.response.body, "\"integrations\""))
    assert(str_contains(authed.response.body, "\"deep_audit_dump_url\""))
    assert(str_contains(authed.response.body, "\"related_shards\""))
}

fn test_tui_displays_live_token_burn_telemetry()
    uses []
{
    let l1 = format_event_jsonl_with_bytes(
        "2027-01-01T12:00:00Z",
        "GET",
        "/v1/dump/p0001-abcdef",
        "edi-bkk-01abcd.kestrelfreight.localhost",
        "api",
        200,
        "AutoAgent/3.0",
        55,
        90,
        8192
    )
    let l2 = format_event_jsonl_with_bytes(
        "2027-01-01T12:00:01Z",
        "GET",
        "/v1/dump/p0002-123456",
        "vault-vlc-466ee3.kestrelfreight.localhost",
        "vault",
        200,
        "AutoAgent/3.0",
        65,
        120,
        8192
    )
    let raw = str_concat(str_concat(l1, "\n"), l2)
    let frame = render_tui_frame(raw, "events.jsonl", "all", "2027-01-01T12:00:05Z", true, 200, 2)
    assert(str_contains(frame, "TokenBurn :"))
    assert(str_contains(frame, "~4.0k tok"))
    assert(str_contains(frame, "16 KB served"))
    assert(str_contains(frame, "Est. Drain: $0.01"))
}

@test
fn test_dump_pages_vary_size_and_secret_prefix()
    uses []
{
    let p1 = build_endless_dump_page("secret-alpha", "trap.local", "api", "api-a.trap.local", "n1", 3, "p0001-aaaaaa")
    let p2 = build_endless_dump_page("secret-alpha", "trap.local", "api", "api-a.trap.local", "n1", 3, "p0002-bbbbbb")
    let p1_other = build_endless_dump_page("secret-beta", "trap.local", "api", "api-a.trap.local", "n1", 3, "p0001-aaaaaa")

    // Consecutive pages have organic varying lengths
    assert(str_len(p1) != str_len(p2))
    // Same cursor is still 100% deterministic
    let p1_repeat = build_endless_dump_page("secret-alpha", "trap.local", "api", "api-a.trap.local", "n1", 3, "p0001-aaaaaa")
    assert(str_eq(p1, p1_repeat))
    // Different secrets no longer share hardcoded kfl-evt- / kfl_enc_v2_ signatures
    assert(!str_contains(p1, "kfl-evt-"))
    assert(!str_contains(p1_other, "kfl-evt-"))
    assert(!str_eq(p1, p1_other))
}
