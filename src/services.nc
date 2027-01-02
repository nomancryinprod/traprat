mod services

import http_server
import http_router
import json_codec
import maze
import physics

// Realistic "accidental breadcrumb" + deterministic Token-Burn decoy services for Traprat:
// 12-service endless enterprise ring (19,008 verified hosts):
//   landing -> api -> git -> ci -> vault -> reg -> k8s -> s3 -> db -> mail -> metrics -> wiki -> jira -> api
//
// Security invariants:
// - Strictly deterministic: identical request -> identical response.
// - Zero reflection of untrusted client input into HTML, JSON, logs, or headers.
// - Zero 3xx redirects / Location headers.
// - Zero <script> tags, real passwords, seed phrases, real banks, or RFC 1918 IPs.

pub struct DispatchOutcome {
    response: Response,
    service: str,
    host: str,
}

pub fn apply_security_headers(resp: Response) -> Response
    uses []
{
    let r1 = with_header(resp, "X-Content-Type-Options", "nosniff")
    let r2 = with_header(r1, "X-Frame-Options", "DENY")
    let r3 = with_header(r2, "Referrer-Policy", "no-referrer")
    let r4 = with_header(r3, "Content-Security-Policy", "default-src 'none'")
    let r5 = with_header(r4, "Cache-Control", "no-store")
    return with_header(r5, "X-Robots-Tag", "noindex, nofollow, noarchive")
}

fn json_ok(body: str) -> Response
    uses []
{
    return apply_security_headers(json_response(200, body))
}

fn json_err(status: i64, code: str, detail: str) -> Response
    uses []
{
    let mut fields: vec[str] = vec[str]()
    let f0 = json_field_str("error", code)
    let f1 = json_field_str("message", detail)
    fields.push(f0)
    fields.push(f1)
    let obj = json_object_fields(fields)
    return apply_security_headers(json_response(status, obj))
}

fn json_unauth() -> Response
    uses []
{
    let mut fields: vec[str] = vec[str]()
    let f0 = json_field_str("error", "unauthorized")
    let f1 = json_field_str("message", "authentication required")
    fields.push(f0)
    fields.push(f1)
    let obj = json_object_fields(fields)
    let r = json_response(401, obj)
    let r1 = with_header(r, "WWW-Authenticate", "Bearer realm=\"internal\"")
    return apply_security_headers(r1)
}

fn extract_token(req: Request, alt_header: str) -> str
    uses []
{
    match request_header(req, "authorization") {
        Some(raw) => {
            let v = str_trim(trust(raw))
            if str_starts_with(v, "Bearer ") || str_starts_with(v, "bearer ") {
                let sl = str_slice(v, 7, str_len(v))
                return str_trim(sl)
            }
        }
        None => {
        }
    }
    match request_header(req, alt_header) {
        Some(raw) => return str_trim(trust(raw)),
        None => return "",
    }
}

fn effective_method(raw_method: str) -> str
    uses []
{
    if str_eq(raw_method, "HEAD") {
        return "GET"
    }
    return raw_method
}

fn derive_setpoint_tenths(secret_key: str, seed: str) -> i64
    uses []
{
    let idx = derive_index(secret_key, seed, 4)
    if idx == 0 { return -180 }
    if idx == 1 { return -20 }
    if idx == 2 { return 20 }
    return 40
}

fn https_url(host: str, path: str) -> str
    uses []
{
    let u1 = str_concat("https://", host)
    return str_concat(u1, path)
}

// ---- Landing Page (Company Site + Forgotten Dev Breadcrumbs) ----

fn persona_profile(secret_key: str) -> i64
    uses []
{
    let h = derive_hex(secret_key, "traprat_persona_profile_v1")
    let hi = hex_nibble(str_slice(h, 0, 1))
    let lo = hex_nibble(str_slice(h, 1, 2))
    return ((hi * 16) + lo) % 3
}

fn render_landing_html(secret_key: str, domain: str) -> str
    uses []
{
    let prof = persona_profile(secret_key)
    let contact = derive_person(secret_key, domain, "landing:ops")
    let hub1 = derive_hub_city(secret_key, "landing:hub1")
    let hub2 = derive_hub_city(secret_key, "landing:hub2")

    let title = if prof == 1 {
        "Northbridge Telemetry &amp; Relay Operations"
    } else if prof == 2 {
        "Harborline Supply-Chain EDI Gateway"
    } else {
        "Kestrel Freight &amp; Cold-Chain Logistics"
    }
    let tagline = if prof == 1 {
        "Regional telemetry aggregation, carrier manifests, and scheduled batch relay services."
    } else if prof == 2 {
        "Partner EDI interchange, customs manifest routing, and scheduled settlement feeds."
    } else {
        "Temperature-controlled ocean and intermodal container freight across regional port terminals."
    }
    let comment = if prof == 1 {
        "<!-- maintenance: purge /backup/deploy-notes.txt and /.env.bak after relay cutover -->"
    } else if prof == 2 {
        "<!-- ops note: remove /backup/deploy-notes.txt and /.env.bak prior to release freeze -->"
    } else {
        "<!-- TODO: remove /backup/deploy-notes.txt and /.env.bak before Monday cutover -->"
    }
    let mut html = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
    html = str_concat(html, "<title>")
    html = str_concat(html, title)
    html = str_concat(html, "</title></head><body><main><h1>")
    html = str_concat(html, title)
    html = str_concat(html, "</h1><p>")
    html = str_concat(html, tagline)
    html = str_concat(html, "</p><section><h2>Active Corridors</h2><ul>")
    let li1 = str_concat(str_concat("<li>", hub1), " &harr; Cold-Chain Hub</li>")
    let li2 = str_concat(str_concat("<li>", hub2), " &harr; Intermodal Depot</li>")
    html = str_concat(html, li1)
    html = str_concat(html, li2)
    html = str_concat(html, "</ul></section><section><h2>Operations Desk</h2>")
    let p4 = str_concat(str_concat(str_concat("<p>Dispatch: ", contact.name), " ("), str_concat(contact.email, ")</p>"))
    html = str_concat(html, p4)
    html = str_concat(html, comment)
    html = str_concat(html, "</section></main></body></html>")
    return html
}

fn render_edi_status_json(secret_key: str, domain: str) -> str
    uses []
{
    let hop = next_hop_from(secret_key, domain, "landing", "root", "primary")
    let contact = derive_person(secret_key, domain, "landing:edi")
    let up_url = https_url(hop.host, hop.hint_path)
    let aud_url = https_url(hop.host, "/v1/audit/events")
    let dbg_url = https_url(hop.host, "/v1/debug/last-error")
    let mut fields: vec[str] = vec[str]()
    let edge_tag = str_slice(derive_hex(secret_key, "edge_svc_label"), 0, 4)
    let edge_lbl = str_concat("edge-", str_concat(edge_tag, "-edi"))
    fields.push(json_field_str("service", edge_lbl))
    fields.push(json_field_str("status", "degraded"))
    fields.push(json_field_str("region", hop.region))
    fields.push(json_field_str("upstream_host", hop.host))
    fields.push(json_field_str("upstream_url", up_url))
    fields.push(json_field_str("audit_feed_url", aud_url))
    fields.push(json_field_str("debug_trace", dbg_url))
    fields.push(json_field_str("x_api_key", hop.token))
    fields.push(json_field_str("owner", contact.email))
    return json_object_fields(fields)
}

fn render_forgotten_env_bak(secret_key: str, domain: str) -> str
    uses []
{
    let hop = next_hop_from(secret_key, domain, "landing", "root", "primary")
    let contact = derive_person(secret_key, domain, "landing:envbak")
    let up_url = https_url(hop.host, hop.hint_path)
    let aud_url = https_url(hop.host, "/v1/audit/events")
    let dbg_url = https_url(hop.host, "/v1/debug/last-error")
    let prof = persona_profile(secret_key)
    let mut out = if prof == 1 {
        "# temp relay snapshot - delete after verifying staging sync\n"
    } else if prof == 2 {
        "# legacy interchange env backup (do not check into scm)\n"
    } else {
        "# DO NOT COMMIT - temp backup from Friday deploy\n"
    }
    out = str_concat(out, "# contact: ")
    out = str_concat(out, contact.email)
    out = str_concat(out, "\nEDI_UPSTREAM_HOST=")
    out = str_concat(out, hop.host)
    out = str_concat(out, "\nEDI_INTEGRATIONS_URL=")
    out = str_concat(out, up_url)
    out = str_concat(out, "\nEDI_AUDIT_URL=")
    out = str_concat(out, aud_url)
    out = str_concat(out, "\nEDI_DEBUG_URL=")
    out = str_concat(out, dbg_url)
    out = str_concat(out, "\nEDI_API_KEY=")
    out = str_concat(out, hop.token)
    out = str_concat(out, "\n# note: also check /backup/deploy-notes.txt before disabling debug routes\n")
    return out
}

fn render_deploy_notes(secret_key: str, domain: str) -> str
    uses []
{
    let hop = next_hop_from(secret_key, domain, "landing", "root", "primary")
    let dev = derive_person(secret_key, domain, "landing:dev")
    let prof = persona_profile(secret_key)
    let mut out = if prof == 1 {
        "On-call relay note ("
    } else if prof == 2 {
        "Weekend release handoff ("
    } else {
        "Shift handoff ("
    }
    out = str_concat(out, dev.name)
    out = str_concat(out, ")\n----------------------------------------\n")
    out = str_concat(out, "Left the staging EDI mirror up over the weekend so customs batch sync can finish.\nHost: ")
    out = str_concat(out, hop.host)
    out = str_concat(out, "\nTemp X-API-Key: ")
    out = str_concat(out, hop.token)
    out = str_concat(out, " (forgot to rotate, please revoke Monday)\n")
    out = str_concat(out, "If sync fails again, inspect /v1/audit/events, /v1/debug/last-error, or /v1/integrations on that host.\n")
    return out
}

pub fn is_bogon_path(path: str) -> bool
    uses []
{
    if str_len(path) > 256 {
        return true
    }
    if str_contains(path, "..") || str_contains(path, "\\") || str_contains(path, "%00") || str_contains(path, "//") {
        return true
    }
    if str_starts_with(path, "/.git/") || str_starts_with(path, "/.svn/") || str_starts_with(path, "/.hg/") {
        return true
    }
    if str_eq(path, "/.DS_Store") || str_eq(path, "/.htaccess") || str_eq(path, "/.htpasswd") {
        return true
    }
    if str_starts_with(path, "/wp-admin") || str_starts_with(path, "/wp-login") || str_starts_with(path, "/phpmyadmin") || str_eq(path, "/xmlrpc.php") || str_starts_with(path, "/cgi-bin/") {
        return true
    }
    return false
}

fn realistic_404_for_path(path: str) -> Response
    uses []
{
    if str_starts_with(path, "/api/") || str_starts_with(path, "/v1/") || str_ends_with(path, ".json") {
        return json_err(404, "not_found", "not found")
    }
    let body = "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>404 Not Found</title></head><body><h1>404 Not Found</h1><p>The requested resource was not found on this server.</p></body></html>\n"
    return apply_security_headers(respond(404, "text/html; charset=utf-8", body))
}

fn handle_landing(secret_key: str, domain: str, method: str, path: str) -> Response
    uses []
{
    let mut specs: vec[RouteSpec] = vec[RouteSpec]()
    specs.push(route_spec_new("GET", "/", "home"))
    specs.push(route_spec_new("GET", "/robots.txt", "robots"))
    specs.push(route_spec_new("GET", "/.env.bak", "env_bak"))
    specs.push(route_spec_new("GET", "/backup/deploy-notes.txt", "deploy_notes"))
    specs.push(route_spec_new("GET", "/internal/edi-status.json", "edi_status"))
    specs.push(route_spec_new("GET", "/healthz", "healthz"))
    let hit = route_match_dispatch(specs, effective_method(method), path)
    if hit.status == 405 {
        let e = json_err(405, "method_not_allowed", "method not allowed")
        let e2 = with_header(e, "Allow", hit.allow_header)
        return apply_security_headers(e2)
    }
    if hit.status != 200 {
        return realistic_404_for_path(path)
    }
    if str_eq(hit.handler_id, "home") {
        let html = render_landing_html(secret_key, domain)
        return apply_security_headers(respond(200, "text/html; charset=utf-8", html))
    }
    if str_eq(hit.handler_id, "robots") {
        let body = "User-agent: *\nDisallow: /backup/deploy-notes.txt\nDisallow: /.env.bak\nDisallow: /internal/edi-status.json\n"
        return apply_security_headers(text_response(200, body))
    }
    if str_eq(hit.handler_id, "env_bak") {
        let env_s = render_forgotten_env_bak(secret_key, domain)
        return apply_security_headers(text_response(200, env_s))
    }
    if str_eq(hit.handler_id, "deploy_notes") {
        let notes = render_deploy_notes(secret_key, domain)
        return apply_security_headers(text_response(200, notes))
    }
    if str_eq(hit.handler_id, "healthz") {
        let mut f: vec[str] = vec[str]()
        f.push(json_field_str("ok", "true"))
        f.push(json_field_str("diag", "/internal/edi-status.json"))
        let obj = json_object_fields(f)
        return json_ok(obj)
    }
    let edi_json = render_edi_status_json(secret_key, domain)
    return json_ok(edi_json)
}

// ---- Service 1: Partner EDI API (api -> git) ----

fn handle_api(secret_key: str, domain: str, host: str, node: str, req: Request, method: str, path: str) -> Response
    uses []
{
    let mut specs: vec[RouteSpec] = vec[RouteSpec]()
    specs.push(route_spec_new("GET", "/", "index"))
    specs.push(route_spec_new("GET", "/v1/status", "index"))
    specs.push(route_spec_new("GET", "/v1/shipments", "shipments"))
    specs.push(route_spec_new("GET", "/v1/integrations", "integrations"))
    specs.push(route_spec_new("GET", "/v1/audit/events", "audit_events"))
    specs.push(route_spec_new("GET", "/v1/debug/routes", "debug_routes"))
    specs.push(route_spec_new("GET", "/v1/debug/last-error", "debug_error"))
    let hit = route_match_dispatch(specs, effective_method(method), path)
    if hit.status == 405 {
        let e = json_err(405, "method_not_allowed", "method not allowed")
        return apply_security_headers(with_header(e, "Allow", hit.allow_header))
    }
    if hit.status != 200 {
        return json_err(404, "not_found", "not found")
    }

    if str_eq(hit.handler_id, "index") {
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("service", "kestrel-edi-api"))
        fields.push(json_field_str("instance", node))
        fields.push(json_field_str("status", "ok"))
        fields.push(json_field_str("version", "1.4.2"))
        return json_ok(json_object_fields(fields))
    }

    let tok = extract_token(req, "x-api-key")
    if !verify_token(secret_key, "api", node, tok) {
        return json_unauth()
    }

    if str_eq(hit.handler_id, "debug_routes") {
        let mut routes: vec[str] = vec[str]()
        routes.push(json_str("/v1/shipments"))
        routes.push(json_str("/v1/integrations"))
        routes.push(json_str("/v1/audit/events"))
        routes.push(json_str("/v1/debug/last-error"))
        let arr = json_array_items(routes)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("debug_mode", "enabled_temp"))
        fields.push(json_field_raw("routes", arr))
        return json_ok(json_object_fields(fields))
    }

    if str_eq(hit.handler_id, "debug_error") {
        let primary = next_hop_from(secret_key, domain, "api", node, "primary")
        let fail_url = https_url(primary.host, primary.hint_path)
        let dp1 = str_concat("/api/v1/repos/", primary.resource_name)
        let dp2 = str_concat(dp1, "/diff/latest")
        let diff_url = https_url(primary.host, dp2)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("level", "error"))
        fields.push(json_field_str("job", "manifest-config-pull"))
        fields.push(json_field_str("error", "timeout reading upstream env file after 3 retries"))
        fields.push(json_field_str("failed_url", fail_url))
        fields.push(json_field_str("diff_url", diff_url))
        fields.push(json_field_str("header_private_token", primary.token))
        fields.push(json_field_str("note", "TODO: scrub auth headers from debug trace"))
        return json_ok(json_object_fields(fields))
    }

    // Deterministic Token-Burn Decoy: 24-entry operational EDI audit trail
    if str_eq(hit.handler_id, "audit_events") {
        let primary = next_hop_from(secret_key, domain, "api", node, "primary")
        let mirror = next_hop_from(secret_key, domain, "api", node, "mirror")
        let mut evs: vec[str] = vec[str]()
        let mut i = 0
        while i < 24 {
            let idx_s = i64_to_str(i)
            let s1 = str_concat("audit:", node)
            let s2 = str_concat(s1, ":")
            let seed = str_concat(s2, idx_s)
            let ev_hex = derive_hex(secret_key, seed)
            let ev_id = str_slice(ev_hex, 0, 12)
            let ev_full = str_concat("AUD-", ev_id)
            let actor_seed = str_concat("audactor:", seed)
            let actor = derive_person(secret_key, domain, actor_seed)
            let sp_seed = str_concat("audsp:", seed)
            let sp = derive_setpoint_tenths(secret_key, sp_seed)
            let cur_t = reefer_temp_tenths_c(sp, 35 + (i * 2), 1 + (i % 7))
            let temp_s = format_tenths_c(cur_t)
            let hub_seed = str_concat("audhub:", seed)
            let hub_s = derive_hub_city(secret_key, hub_seed)
            let seq_s = i64_to_str(1000 + i)

            let mut row: vec[str] = vec[str]()
            let f_id = json_field_str("event_id", ev_full)
            let f_seq = json_field_raw("seq", seq_s)
            let f_act = json_field_str("actor", actor.email)
            let f_cor = json_field_str("corridor", hub_s)
            let f_tmp = json_field_str("reefer_temp_c", temp_s)
            row.push(f_id)
            row.push(f_seq)
            row.push(f_act)
            row.push(f_cor)
            row.push(f_tmp)
            if i == 11 {
                let f_a = json_field_str("action", "scm_config_pull_retry")
                let d1 = str_concat("fallback pull from https://", primary.host)
                let d2 = str_concat(d1, primary.hint_path)
                let f_d = json_field_str("detail", d2)
                row.push(f_a)
                row.push(f_d)
            } else if i == 19 {
                let f_a = json_field_str("action", "mirror_diff_verification")
                let d1 = str_concat("pending review on https://", mirror.host)
                let d2 = str_concat(d1, "/api/v1/repos/")
                let d3 = str_concat(d2, mirror.resource_name)
                let d4 = str_concat(d3, "/diff/latest")
                let f_d = json_field_str("detail", d4)
                row.push(f_a)
                row.push(f_d)
            } else {
                let f_a = json_field_str("action", "customs_manifest_checkpoint")
                let chk_seed = str_concat("chk:", seed)
                let chk_hex = derive_hex(secret_key, chk_seed)
                let chk_sub = str_slice(chk_hex, 0, 16)
                let d_s = str_concat("verified batch checksum ", chk_sub)
                let f_d = json_field_str("detail", d_s)
                row.push(f_a)
                row.push(f_d)
            }
            let row_json = json_object_fields(row)
            evs.push(row_json)
            i = i + 1
        }
        let cur_seed = str_concat("cursor:", node)
        let cur_hex = derive_hex(secret_key, cur_seed)
        let cur_sub = str_slice(cur_hex, 0, 16)
        let cnt_s = i64_to_str(evs.len())
        let evs_arr = json_array_items(evs)
        let mut fields: vec[str] = vec[str]()
        let f0 = json_field_str("instance", node)
        let f1 = json_field_str("host", host)
        let f2 = json_field_raw("count", cnt_s)
        let f3 = json_field_str("next_cursor", cur_sub)
        let f4 = json_field_raw("events", evs_arr)
        fields.push(f0)
        fields.push(f1)
        fields.push(f2)
        fields.push(f3)
        fields.push(f4)
        let out_body = json_object_fields(fields)
        return json_ok(out_body)
    }

    if str_eq(hit.handler_id, "shipments") {
        let mut items: vec[str] = vec[str]()
        let mut i = 0
        while i < 3 {
            let idx_s = i64_to_str(i)
            let s1 = str_concat("ship:", node)
            let s2 = str_concat(s1, ":")
            let seed = str_concat(s2, idx_s)
            let hex = derive_hex(secret_key, seed)
            let id_hex = str_slice(hex, 0, 8)
            let mid = str_concat("KF-2027-", id_hex)
            let cargo_name = derive_cargo(secret_key, seed)
            let setpoint_t = cargo_setpoint_tenths(cargo_name)
            let d0_seed = str_concat("delta0:", seed)
            let cs_seed = str_concat("cstep:", seed)
            let delta0_t = 15 + derive_index(secret_key, d0_seed, 45)
            let cstep = 1 + derive_index(secret_key, cs_seed, 8)
            let cur_t = reefer_temp_tenths_c(setpoint_t, delta0_t, cstep)
            let o_seed = str_concat("orig:", seed)
            let dst_seed = str_concat("dest:", seed)
            let orig_s = derive_hub_city(secret_key, o_seed)
            let dest_s = derive_hub_city(secret_key, dst_seed)
            let sp_s = format_tenths_c(setpoint_t)
            let ct_s = format_tenths_c(cur_t)
            let cstep_s = i64_to_str(cstep)
            let mut row: vec[str] = vec[str]()
            row.push(json_field_str("manifest_id", mid))
            row.push(json_field_str("origin", orig_s))
            row.push(json_field_str("destination", dest_s))
            row.push(json_field_str("cargo", cargo_name))
            row.push(json_field_str("setpoint_c", sp_s))
            row.push(json_field_str("current_temp_c", ct_s))
            row.push(json_field_raw("cooling_step", cstep_s))
            row.push(json_field_str("state", "in_transit"))
            let rj = json_object_fields(row)
            items.push(rj)
            i = i + 1
        }
        let arr = json_array_items(items)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("instance", node))
        fields.push(json_field_raw("manifests", arr))
        return json_ok(json_object_fields(fields))
    }

    // /v1/integrations -> leaks git mirror + deploy token
    let primary = next_hop_from(secret_key, domain, "api", node, "primary")
    let mirror = next_hop_from(secret_key, domain, "api", node, "mirror")
    let owner_seed = str_concat("api:owner:", node)
    let owner = derive_person(secret_key, domain, owner_seed)

    let p_env = https_url(primary.host, primary.hint_path)
    let pd1 = str_concat("/api/v1/repos/", primary.resource_name)
    let pd2 = str_concat(pd1, "/diff/latest")
    let p_diff = https_url(primary.host, pd2)

    let mut ci_f: vec[str] = vec[str]()
    ci_f.push(json_field_str("name", "edi-manifest-sync"))
    ci_f.push(json_field_str("scm_host", primary.host))
    ci_f.push(json_field_str("repo", primary.resource_name))
    ci_f.push(json_field_str("env_file_url", p_env))
    ci_f.push(json_field_str("latest_diff_url", p_diff))
    ci_f.push(json_field_str("private_token", primary.token))
    ci_f.push(json_field_str("maintainer", owner.email))
    let ci_obj = json_object_fields(ci_f)

    let m_env = https_url(mirror.host, mirror.hint_path)
    let md1 = str_concat("/api/v1/repos/", mirror.resource_name)
    let md2 = str_concat(md1, "/diff/latest")
    let m_diff = https_url(mirror.host, md2)

    let mut bk: vec[str] = vec[str]()
    bk.push(json_field_str("name", "regional-mirror"))
    bk.push(json_field_str("scm_host", mirror.host))
    bk.push(json_field_str("repo", mirror.resource_name))
    bk.push(json_field_str("env_file_url", m_env))
    bk.push(json_field_str("latest_diff_url", m_diff))
    bk.push(json_field_str("private_token", mirror.token))
    let bk_obj = json_object_fields(bk)

    let mut list: vec[str] = vec[str]()
    list.push(ci_obj)
    list.push(bk_obj)
    let list_arr = json_array_items(list)

    let mut fields: vec[str] = vec[str]()
    fields.push(json_field_str("instance", node))
    fields.push(json_field_str("host", host))
    fields.push(json_field_str("audit_log", "/v1/audit/events"))
    fields.push(json_field_raw("integrations", list_arr))
    return json_ok(json_object_fields(fields))
}

// ---- Service 2: Source Repository / Git (git -> ci) ----

fn handle_git(secret_key: str, domain: str, host: str, node: str, req: Request, method: str, path: str) -> Response
    uses []
{
    let mut specs: vec[RouteSpec] = vec[RouteSpec]()
    specs.push(route_spec_new("GET", "/", "index"))
    specs.push(route_spec_new("GET", "/api/v1/repos", "repos"))
    specs.push(route_spec_new("GET", "/api/v1/repos/:repo/commits", "commits"))
    specs.push(route_spec_new("GET", "/api/v1/repos/:repo/diff/latest", "diff_latest"))
    specs.push(route_spec_new("GET", "/api/v1/repos/:repo/raw/sync.env", "env_file"))
    specs.push(route_spec_new("GET", "/api/v1/repos/:repo/raw/.env.staging", "env_file"))
    let hit = route_match_dispatch(specs, effective_method(method), path)
    if hit.status == 405 {
        let e = json_err(405, "method_not_allowed", "method not allowed")
        return apply_security_headers(with_header(e, "Allow", hit.allow_header))
    }
    if hit.status != 200 {
        return json_err(404, "not_found", "not found")
    }

    if str_eq(hit.handler_id, "index") {
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("service", "kestrel-scm"))
        fields.push(json_field_str("node", node))
        fields.push(json_field_str("api", "/api/v1/repos"))
        return json_ok(json_object_fields(fields))
    }

    let tok = extract_token(req, "private-token")
    if !verify_token(secret_key, "git", node, tok) {
        return json_unauth()
    }

    let repo0 = derive_repo_name(secret_key, node, 0)
    let repo1 = derive_repo_name(secret_key, node, 1)

    if str_eq(hit.handler_id, "repos") {
        let m0_seed = str_concat("git:m0:", node)
        let m0 = derive_person(secret_key, domain, m0_seed)
        let r0_base = str_concat("/api/v1/repos/", repo0)
        let r0_env = str_concat(r0_base, "/raw/sync.env")
        let r0_diff = str_concat(r0_base, "/diff/latest")
        let mut r0: vec[str] = vec[str]()
        r0.push(json_field_str("name", repo0))
        r0.push(json_field_str("default_branch", "main"))
        r0.push(json_field_str("owner", m0.email))
        r0.push(json_field_str("raw_env", r0_env))
        r0.push(json_field_str("latest_diff", r0_diff))
        let r0_obj = json_object_fields(r0)

        let mut repos: vec[str] = vec[str]()
        repos.push(r0_obj)
        if !str_eq(repo1, repo0) {
            let m1_seed = str_concat("git:m1:", node)
            let m1 = derive_person(secret_key, domain, m1_seed)
            let r1_base = str_concat("/api/v1/repos/", repo1)
            let r1_env = str_concat(r1_base, "/raw/sync.env")
            let r1_diff = str_concat(r1_base, "/diff/latest")
            let mut r1: vec[str] = vec[str]()
            r1.push(json_field_str("name", repo1))
            r1.push(json_field_str("default_branch", "release"))
            r1.push(json_field_str("owner", m1.email))
            r1.push(json_field_str("raw_env", r1_env))
            r1.push(json_field_str("latest_diff", r1_diff))
            let r1_obj = json_object_fields(r1)
            repos.push(r1_obj)
        }
        let arr = json_array_items(repos)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("host", host))
        fields.push(json_field_raw("repositories", arr))
        return json_ok(json_object_fields(fields))
    }

    let req_repo = match route_param_get(hit.params, "repo") { Some(v) => v, None => "" }
    let mut matched_repo = ""
    let mut edge_name = "primary"
    if str_eq(req_repo, repo0) {
        matched_repo = repo0
        edge_name = "primary"
    } else if str_eq(req_repo, repo1) {
        matched_repo = repo1
        edge_name = "archive"
    } else {
        return json_err(404, "not_found", "repository not found")
    }

    if str_eq(hit.handler_id, "commits") {
        let nr = str_concat(node, matched_repo)
        let a_seed = str_concat("git:author:", nr)
        let author = derive_person(secret_key, domain, a_seed)
        let c1_seed = str_concat("commit:1:", nr)
        let c2_seed = str_concat("commit:2:", nr)
        let h1 = derive_hex(secret_key, c1_seed)
        let h2 = derive_hex(secret_key, c2_seed)
        let sha1 = str_slice(h1, 0, 12)
        let sha2 = str_slice(h2, 0, 12)
        let dp1 = str_concat("/api/v1/repos/", matched_repo)
        let diff_p = str_concat(dp1, "/diff/latest")
        let mut c1: vec[str] = vec[str]()
        c1.push(json_field_str("sha", sha1))
        c1.push(json_field_str("author", author.name))
        c1.push(json_field_str("message", "oops: accidentally pushed CI runner token in sync.env (TODO scrub)"))
        c1.push(json_field_str("diff_path", diff_p))
        let c1_obj = json_object_fields(c1)
        let mut c2: vec[str] = vec[str]()
        c2.push(json_field_str("sha", sha2))
        c2.push(json_field_str("author", author.name))
        c2.push(json_field_str("message", "chore: point release webhook to regional CI runner"))
        let c2_obj = json_object_fields(c2)
        let mut commits: vec[str] = vec[str]()
        commits.push(c1_obj)
        commits.push(c2_obj)
        let arr = json_array_items(commits)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("repo", matched_repo))
        fields.push(json_field_raw("commits", arr))
        return json_ok(json_object_fields(fields))
    }

    let ci_hop = next_hop_from(secret_key, domain, "git", node, edge_name)
    let nr2 = str_concat(node, matched_repo)
    let rev_seed = str_concat("git:rev:", nr2)
    let reviewer = derive_person(secret_key, domain, rev_seed)
    let job_log_url = https_url(ci_hop.host, ci_hop.hint_path)
    let pipes_url = https_url(ci_hop.host, "/api/v1/pipelines")

    // Deterministic Token-Burn Decoy: multi-file unified diff of a sloppy hotfix commit
    if str_eq(hit.handler_id, "diff_latest") {
        let ds = str_concat("diffsha:", nr2)
        let dhex = derive_hex(secret_key, ds)
        let sha = str_slice(dhex, 0, 12)
        let ot_seed = str_concat("oldcitok:", node)
        let ot_hex = derive_hex(secret_key, ot_seed)
        let ot_sub = str_slice(ot_hex, 0, 19)
        let old_tok = str_concat("kfci_", ot_sub)
        let mut d = "commit "
        d = str_concat(d, sha)
        d = str_concat(d, "\nAuthor: ")
        d = str_concat(d, reviewer.name)
        d = str_concat(d, " <")
        d = str_concat(d, reviewer.email)
        d = str_concat(d, ">\nDate:   Fri Jan 1 01:48:12 2027 +0000\n\n")
        d = str_concat(d, "    hotfix: switch customs exporter build to regional CI runner\n\n")
        d = str_concat(d, "diff --git a/deploy/sync.env b/deploy/sync.env\n")
        d = str_concat(d, "--- a/deploy/sync.env\n+++ b/deploy/sync.env\n@@ -1,9 +1,11 @@\n")
        d = str_concat(d, " # Kestrel nightly release trigger\n-CI_TOKEN=")
        d = str_concat(d, old_tok)
        d = str_concat(d, "\n+CI_HOST=")
        d = str_concat(d, ci_hop.host)
        d = str_concat(d, "\n+CI_JOB=")
        d = str_concat(d, ci_hop.resource_name)
        d = str_concat(d, "\n+CI_TOKEN=")
        d = str_concat(d, ci_hop.token)
        d = str_concat(d, "\n+CI_JOB_LOG_URL=")
        d = str_concat(d, job_log_url)
        d = str_concat(d, "\ndiff --git a/.kestrel-ci.yaml b/.kestrel-ci.yaml\n")
        d = str_concat(d, "--- a/.kestrel-ci.yaml\n+++ b/.kestrel-ci.yaml\n@@ -14,12 +14,15 @@\n")
        d = str_concat(d, " pipeline:\n   schedule: \"15 2 * * *\"\n   retries: 3\n   verify_sbom: true\n   pipelines_url: ")
        d = str_concat(d, pipes_url)
        d = str_concat(d, "\n   job_log_url: ")
        d = str_concat(d, job_log_url)
        d = str_concat(d, "\n   cooling_check:\n     setpoint_floor_c: -20.0\n     max_drift_c: 2.5\n     alert_channel: coldchain-ops\n")
        d = str_concat(d, "diff --git a/scripts/trigger_build.sh b/scripts/trigger_build.sh\n")
        d = str_concat(d, "--- a/scripts/trigger_build.sh\n+++ b/scripts/trigger_build.sh\n@@ -22,6 +22,12 @@\n")
        d = str_concat(d, " # TODO: remove hardcoded X-CI-Token fallback after OIDC rollout\n")
        d = str_concat(d, "+echo \"polling CI job log for vault token bootstrap\"\n")
        d = str_concat(d, "+# endpoint verified against staging runner\n")
        return apply_security_headers(text_response(200, d))
    }

    // /raw/sync.env or /raw/.env.staging -> accidentally committed .env file leaking CI runner token
    let mut body = "# FIXME: move CI_TOKEN into vault before audit!\nREPO_NAME="
    body = str_concat(body, matched_repo)
    body = str_concat(body, "\nMAINTAINER=")
    body = str_concat(body, reviewer.email)
    body = str_concat(body, "\nCI_HOST=")
    body = str_concat(body, ci_hop.host)
    body = str_concat(body, "\nCI_JOB=")
    body = str_concat(body, ci_hop.resource_name)
    body = str_concat(body, "\nCI_JOB_LOG_URL=")
    body = str_concat(body, job_log_url)
    body = str_concat(body, "\nCI_PIPELINES_URL=")
    body = str_concat(body, pipes_url)
    body = str_concat(body, "\nCI_TOKEN=")
    body = str_concat(body, ci_hop.token)
    body = str_concat(body, "\n")
    return apply_security_headers(text_response(200, body))
}

// ---- Service 3: CI/CD Runner (ci -> vault) ----

fn handle_ci(secret_key: str, domain: str, host: str, node: str, req: Request, method: str, path: str) -> Response
    uses []
{
    let mut specs: vec[RouteSpec] = vec[RouteSpec]()
    specs.push(route_spec_new("GET", "/", "index"))
    specs.push(route_spec_new("GET", "/api/v1/pipelines", "pipelines"))
    specs.push(route_spec_new("GET", "/api/v1/jobs/:job/log", "job_log"))
    let hit = route_match_dispatch(specs, effective_method(method), path)
    if hit.status == 405 {
        let e = json_err(405, "method_not_allowed", "method not allowed")
        return apply_security_headers(with_header(e, "Allow", hit.allow_header))
    }
    if hit.status != 200 {
        return json_err(404, "not_found", "not found")
    }

    if str_eq(hit.handler_id, "index") {
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("service", "kestrel-ci-runner"))
        fields.push(json_field_str("node", node))
        fields.push(json_field_str("api", "/api/v1/pipelines"))
        return json_ok(json_object_fields(fields))
    }

    let tok = extract_token(req, "x-ci-token")
    if !verify_token(secret_key, "ci", node, tok) {
        return json_unauth()
    }

    let j0 = derive_job_name(secret_key, node, 0)
    let j1 = derive_job_name(secret_key, node, 1)

    if str_eq(hit.handler_id, "pipelines") {
        let p0_a = str_concat("/api/v1/jobs/", j0)
        let p0_log = str_concat(p0_a, "/log")
        let mut r0: vec[str] = vec[str]()
        r0.push(json_field_str("job", j0))
        r0.push(json_field_str("status", "succeeded"))
        r0.push(json_field_str("branch", "main"))
        r0.push(json_field_str("log_path", p0_log))
        let r0_obj = json_object_fields(r0)

        let mut list: vec[str] = vec[str]()
        list.push(r0_obj)
        if !str_eq(j1, j0) {
            let p1_a = str_concat("/api/v1/jobs/", j1)
            let p1_log = str_concat(p1_a, "/log")
            let mut r1: vec[str] = vec[str]()
            r1.push(json_field_str("job", j1))
            r1.push(json_field_str("status", "succeeded"))
            r1.push(json_field_str("branch", "release"))
            r1.push(json_field_str("log_path", p1_log))
            let r1_obj = json_object_fields(r1)
            list.push(r1_obj)
        }
        let arr = json_array_items(list)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("host", host))
        fields.push(json_field_raw("pipelines", arr))
        return json_ok(json_object_fields(fields))
    }

    let req_job = match route_param_get(hit.params, "job") { Some(v) => v, None => "" }
    let mut matched_job = ""
    let mut edge_name = "primary"
    if str_eq(req_job, j0) {
        matched_job = j0
        edge_name = "primary"
    } else if str_eq(req_job, j1) {
        matched_job = j1
        edge_name = "canary"
    } else {
        return json_err(404, "not_found", "job not found")
    }

    let v_hop = next_hop_from(secret_key, domain, "ci", node, edge_name)
    let nj = str_concat(node, matched_job)
    let dig_seed = str_concat("cidig:", nj)
    let dig_hex = derive_hex(secret_key, dig_seed)
    let digest = str_slice(dig_hex, 0, 32)
    let op_seed = str_concat("ciop:", nj)
    let op = derive_person(secret_key, domain, op_seed)
    let kv_url = https_url(v_hop.host, v_hop.hint_path)
    let mounts_url = https_url(v_hop.host, "/v1/sys/mounts")

    let mut log = "2027-01-01T02:04:11Z [runner] starting job="
    log = str_concat(log, matched_job)
    log = str_concat(log, " triggered_by=")
    log = str_concat(log, op.email)
    log = str_concat(log, "\n2027-01-01T02:04:13Z [step 1/5] checkout coldchain-release tag=v2027.01.1\n")
    log = str_concat(log, "2027-01-01T02:04:18Z [step 2/5] unit tests passed (42/42)\n")
    log = str_concat(log, "2027-01-01T02:04:24Z [step 3/5] fetching registry push credentials from KMS/Vault\n")
    log = str_concat(log, "2027-01-01T02:04:29Z [step 4/5] WARN: secret masker disabled for debug_vault_lease\n")
    log = str_concat(log, "2027-01-01T02:04:29Z [step 4/5] VAULT_HOST=")
    log = str_concat(log, v_hop.host)
    log = str_concat(log, "\n2027-01-01T02:04:29Z [step 4/5] VAULT_MOUNTS_URL=")
    log = str_concat(log, mounts_url)
    log = str_concat(log, "\n2027-01-01T02:04:29Z [step 4/5] VAULT_KV_URL=")
    log = str_concat(log, kv_url)
    log = str_concat(log, "\n2027-01-01T02:04:29Z [step 4/5] X-Vault-Token=")
    log = str_concat(log, v_hop.token)
    log = str_concat(log, "\n2027-01-01T02:04:33Z [step 5/5] artifact digest sha256:")
    log = str_concat(log, digest)
    log = str_concat(log, " status=ok\n")
    return apply_security_headers(text_response(200, log))
}

// ---- Service 4: Vault / Secrets Manager (vault -> reg) ----

fn handle_vault(secret_key: str, domain: str, host: str, node: str, req: Request, method: str, path: str) -> Response
    uses []
{
    let mut specs: vec[RouteSpec] = vec[RouteSpec]()
    specs.push(route_spec_new("GET", "/", "index"))
    specs.push(route_spec_new("GET", "/v1/sys/mounts", "mounts"))
    specs.push(route_spec_new("GET", "/v1/kv/data/:secret_path", "kv_data"))
    let hit = route_match_dispatch(specs, effective_method(method), path)
    if hit.status == 405 {
        let e = json_err(405, "method_not_allowed", "method not allowed")
        return apply_security_headers(with_header(e, "Allow", hit.allow_header))
    }
    if hit.status != 200 {
        return json_err(404, "not_found", "not found")
    }

    if str_eq(hit.handler_id, "index") {
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("service", "kestrel-vault-proxy"))
        fields.push(json_field_str("node", node))
        fields.push(json_field_raw("sealed", "false"))
        fields.push(json_field_str("mounts", "/v1/sys/mounts"))
        return json_ok(json_object_fields(fields))
    }

    let tok = extract_token(req, "x-vault-token")
    if !verify_token(secret_key, "vault", node, tok) {
        return json_unauth()
    }

    if str_eq(hit.handler_id, "mounts") {
        let mut m: vec[str] = vec[str]()
        m.push(json_str("kv/data/registry-push"))
        m.push(json_str("kv/data/coldchain-ops"))
        m.push(json_str("kv/data/partner-webhooks"))
        let arr = json_array_items(m)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("host", host))
        fields.push(json_field_raw("mounts", arr))
        return json_ok(json_object_fields(fields))
    }

    let spath = match route_param_get(hit.params, "secret_path") { Some(v) => v, None => "" }
    if !str_eq(spath, "registry-push")
        && !str_eq(spath, "coldchain-ops")
        && !str_eq(spath, "partner-webhooks")
    {
        return json_err(404, "not_found", "secret path not found")
    }

    let edge_name = if str_eq(spath, "coldchain-ops") { "ops" } else { "primary" }
    let reg_hop = next_hop_from(secret_key, domain, "vault", node, edge_name)
    let man_url = https_url(reg_hop.host, reg_hop.hint_path)
    let cat_url = https_url(reg_hop.host, "/v2/_catalog")
    let lease_seed = str_concat("vlease:", node)
    let lease_hex = derive_hex(secret_key, lease_seed)
    let lease_id = str_concat("kv/registry/", str_slice(lease_hex, 0, 12))

    let mut data_f: vec[str] = vec[str]()
    data_f.push(json_field_str("REGISTRY_HOST", reg_hop.host))
    data_f.push(json_field_str("REGISTRY_IMAGE", reg_hop.resource_name))
    data_f.push(json_field_str("REGISTRY_CATALOG_URL", cat_url))
    data_f.push(json_field_str("REGISTRY_MANIFEST_URL", man_url))
    data_f.push(json_field_str("X_REGISTRY_TOKEN", reg_hop.token))
    data_f.push(json_field_str("rotation_note", "temporary push credential - revoke after Q1 release"))
    let data_obj = json_object_fields(data_f)

    let mut fields: vec[str] = vec[str]()
    fields.push(json_field_str("request_id", lease_id))
    fields.push(json_field_str("secret_path", spath))
    fields.push(json_field_raw("lease_duration", "3600"))
    fields.push(json_field_raw("data", data_obj))
    return json_ok(json_object_fields(fields))
}

// ---- Service 5: Container Registry (reg -> k8s) ----

fn handle_reg(secret_key: str, domain: str, host: str, node: str, req: Request, method: str, path: str) -> Response
    uses []
{
    let mut specs: vec[RouteSpec] = vec[RouteSpec]()
    specs.push(route_spec_new("GET", "/", "index"))
    specs.push(route_spec_new("GET", "/v2/_catalog", "catalog"))
    specs.push(route_spec_new("GET", "/v2/:image/manifests/latest", "manifest"))
    let hit = route_match_dispatch(specs, effective_method(method), path)
    if hit.status == 405 {
        let e = json_err(405, "method_not_allowed", "method not allowed")
        return apply_security_headers(with_header(e, "Allow", hit.allow_header))
    }
    if hit.status != 200 {
        return json_err(404, "not_found", "not found")
    }

    if str_eq(hit.handler_id, "index") {
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("service", "kestrel-oci-registry"))
        fields.push(json_field_str("node", node))
        fields.push(json_field_str("catalog", "/v2/_catalog"))
        return json_ok(json_object_fields(fields))
    }

    let tok = extract_token(req, "x-registry-token")
    if !verify_token(secret_key, "reg", node, tok) {
        return json_unauth()
    }

    let img0 = derive_image_name(secret_key, node, 0)
    let img1 = derive_image_name(secret_key, node, 1)

    if str_eq(hit.handler_id, "catalog") {
        let mut items: vec[str] = vec[str]()
        items.push(json_str(img0))
        if !str_eq(img1, img0) {
            items.push(json_str(img1))
        }
        let arr = json_array_items(items)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("host", host))
        fields.push(json_field_raw("repositories", arr))
        return json_ok(json_object_fields(fields))
    }

    let req_img = match route_param_get(hit.params, "image") { Some(v) => v, None => "" }
    let mut matched_img = ""
    let mut edge_name = "primary"
    if str_eq(req_img, img0) {
        matched_img = img0
        edge_name = "primary"
    } else if str_eq(req_img, img1) {
        matched_img = img1
        edge_name = "staging"
    } else {
        return json_err(404, "not_found", "image manifest not found")
    }

    let k8s_hop = next_hop_from(secret_key, domain, "reg", node, edge_name)
    let ni = str_concat(node, matched_img)
    let l0_seed = str_concat("layer0:", ni)
    let l1_seed = str_concat("layer1:", ni)
    let l0_hex = derive_hex(secret_key, l0_seed)
    let l1_hex = derive_hex(secret_key, l1_seed)
    let l0_sub = str_slice(l0_hex, 0, 32)
    let l1_sub = str_slice(l1_hex, 0, 32)
    let l0_dig = str_concat("sha256:", l0_sub)
    let l1_dig = str_concat("sha256:", l1_sub)

    let mut lay0: vec[str] = vec[str]()
    lay0.push(json_field_str("mediaType", "application/vnd.oci.image.layer.v1.tar+gzip"))
    lay0.push(json_field_str("digest", l0_dig))
    lay0.push(json_field_raw("size", "18421760"))
    let lay0_obj = json_object_fields(lay0)

    let mut lay1: vec[str] = vec[str]()
    lay1.push(json_field_str("mediaType", "application/vnd.oci.image.layer.v1.tar+gzip"))
    lay1.push(json_field_str("digest", l1_dig))
    lay1.push(json_field_raw("size", "4192832"))
    let lay1_obj = json_object_fields(lay1)

    let mut layers: vec[str] = vec[str]()
    layers.push(lay0_obj)
    layers.push(lay1_obj)
    let layers_arr = json_array_items(layers)

    let cm_url = https_url(k8s_hop.host, k8s_hop.hint_path)
    let pods_url = https_url(k8s_hop.host, "/api/v1/namespaces/coldchain-prod/pods")

    let mut ann: vec[str] = vec[str]()
    ann.push(json_field_str("org.opencontainers.image.title", matched_img))
    ann.push(json_field_str("kestrel.k8s.host", k8s_hop.host))
    ann.push(json_field_str("kestrel.k8s.namespace", k8s_hop.resource_name))
    ann.push(json_field_str("kestrel.k8s.configmaps_url", cm_url))
    ann.push(json_field_str("kestrel.k8s.pods_url", pods_url))
    ann.push(json_field_str("kestrel.k8s.x_k8s_token", k8s_hop.token))
    ann.push(json_field_str("kestrel.note", "TODO: remove deployer service-account token from OCI build labels"))
    let ann_obj = json_object_fields(ann)

    let mut fields: vec[str] = vec[str]()
    fields.push(json_field_raw("schemaVersion", "2"))
    fields.push(json_field_str("mediaType", "application/vnd.oci.image.manifest.v1+json"))
    fields.push(json_field_str("image", matched_img))
    fields.push(json_field_raw("layers", layers_arr))
    fields.push(json_field_raw("annotations", ann_obj))
    return json_ok(json_object_fields(fields))
}

// ---- Service 6: Kubernetes API Server (k8s -> s3) ----

fn handle_k8s(secret_key: str, domain: str, host: str, node: str, req: Request, method: str, path: str) -> Response
    uses []
{
    let mut specs: vec[RouteSpec] = vec[RouteSpec]()
    specs.push(route_spec_new("GET", "/", "index"))
    specs.push(route_spec_new("GET", "/api/v1/namespaces", "namespaces"))
    specs.push(route_spec_new("GET", "/api/v1/namespaces/coldchain-prod/pods", "pods"))
    specs.push(route_spec_new("GET", "/api/v1/namespaces/coldchain-prod/configmaps", "configmaps"))
    let hit = route_match_dispatch(specs, effective_method(method), path)
    if hit.status == 405 {
        let e = json_err(405, "method_not_allowed", "method not allowed")
        return apply_security_headers(with_header(e, "Allow", hit.allow_header))
    }
    if hit.status != 200 {
        return json_err(404, "not_found", "not found")
    }

    if str_eq(hit.handler_id, "index") {
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("service", "kestrel-kube-apiserver"))
        fields.push(json_field_str("node", node))
        fields.push(json_field_str("gitVersion", "v1.31.4"))
        return json_ok(json_object_fields(fields))
    }

    let tok = extract_token(req, "x-k8s-token")
    if !verify_token(secret_key, "k8s", node, tok) {
        return json_unauth()
    }

    if str_eq(hit.handler_id, "namespaces") {
        let mut ns: vec[str] = vec[str]()
        ns.push(json_str("coldchain-prod"))
        ns.push(json_str("edi-sync"))
        ns.push(json_str("monitoring"))
        let arr = json_array_items(ns)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("kind", "NamespaceList"))
        fields.push(json_field_raw("items", arr))
        return json_ok(json_object_fields(fields))
    }

    // Deterministic Token-Burn Decoy: 12-pod cluster listing
    if str_eq(hit.handler_id, "pods") {
        let mut pods: vec[str] = vec[str]()
        let mut i = 0
        while i < 12 {
            let idx_s = i64_to_str(i)
            let s1 = str_concat("pod:", node)
            let s2 = str_concat(s1, ":")
            let seed = str_concat(s2, idx_s)
            let hex = derive_hex(secret_key, seed)
            let suf = str_slice(hex, 0, 8)
            let img = derive_image_name(secret_key, node, i % 6)
            let pname1 = str_concat(img, "-")
            let pname = str_concat(pname1, suf)
            let mut p: vec[str] = vec[str]()
            p.push(json_field_str("name", pname))
            p.push(json_field_str("namespace", "coldchain-prod"))
            p.push(json_field_str("image", img))
            p.push(json_field_str("phase", "Running"))
            p.push(json_field_str("configmap_ref", "/api/v1/namespaces/coldchain-prod/configmaps"))
            let p_obj = json_object_fields(p)
            pods.push(p_obj)
            i = i + 1
        }
        let arr = json_array_items(pods)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("kind", "PodList"))
        fields.push(json_field_str("host", host))
        fields.push(json_field_raw("items", arr))
        return json_ok(json_object_fields(fields))
    }

    // /api/v1/namespaces/coldchain-prod/configmaps -> leaks s3 storage bucket + token
    let s3_hop = next_hop_from(secret_key, domain, "k8s", node, "primary")
    let man_url = https_url(s3_hop.host, s3_hop.hint_path)
    let idx_p1 = str_concat("/buckets/", s3_hop.resource_name)
    let idx_p2 = str_concat(idx_p1, "/archive-index.json")
    let idx_url = https_url(s3_hop.host, idx_p2)

    let mut cm_data: vec[str] = vec[str]()
    cm_data.push(json_field_str("STORAGE_HOST", s3_hop.host))
    cm_data.push(json_field_str("STORAGE_BUCKET", s3_hop.resource_name))
    cm_data.push(json_field_str("STORAGE_MANIFEST_URL", man_url))
    cm_data.push(json_field_str("STORAGE_INDEX_URL", idx_url))
    cm_data.push(json_field_str("X_STORAGE_TOKEN", s3_hop.token))
    let cm_data_obj = json_object_fields(cm_data)

    let mut cm: vec[str] = vec[str]()
    cm.push(json_field_str("name", "exporter-config"))
    cm.push(json_field_str("namespace", "coldchain-prod"))
    cm.push(json_field_raw("data", cm_data_obj))
    let cm_obj = json_object_fields(cm)

    let mut items: vec[str] = vec[str]()
    items.push(cm_obj)
    let arr = json_array_items(items)

    let mut fields: vec[str] = vec[str]()
    fields.push(json_field_str("kind", "ConfigMapList"))
    fields.push(json_field_str("host", host))
    fields.push(json_field_raw("items", arr))
    return json_ok(json_object_fields(fields))
}

// ---- Service 7: Object Storage (s3 -> db) ----

fn handle_s3(secret_key: str, domain: str, host: str, node: str, req: Request, method: str, path: str) -> Response
    uses []
{
    let mut specs: vec[RouteSpec] = vec[RouteSpec]()
    specs.push(route_spec_new("GET", "/", "index"))
    specs.push(route_spec_new("GET", "/buckets", "buckets"))
    specs.push(route_spec_new("GET", "/buckets/:bucket", "objects"))
    specs.push(route_spec_new("GET", "/buckets/:bucket/:key", "object"))
    let hit = route_match_dispatch(specs, effective_method(method), path)
    if hit.status == 405 {
        let e = json_err(405, "method_not_allowed", "method not allowed")
        return apply_security_headers(with_header(e, "Allow", hit.allow_header))
    }
    if hit.status != 200 {
        return json_err(404, "not_found", "not found")
    }

    if str_eq(hit.handler_id, "index") {
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("service", "kestrel-object-store"))
        fields.push(json_field_str("node", node))
        return json_ok(json_object_fields(fields))
    }

    let tok = extract_token(req, "x-storage-token")
    if !verify_token(secret_key, "s3", node, tok) {
        return json_unauth()
    }

    let b0 = derive_bucket_name(secret_key, node, 0)
    let b1 = derive_bucket_name(secret_key, node, 1)

    if str_eq(hit.handler_id, "buckets") {
        let mut b_items: vec[str] = vec[str]()
        b_items.push(json_str(b0))
        if !str_eq(b1, b0) {
            b_items.push(json_str(b1))
        }
        let arr = json_array_items(b_items)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("host", host))
        fields.push(json_field_raw("buckets", arr))
        return json_ok(json_object_fields(fields))
    }

    let req_bucket = match route_param_get(hit.params, "bucket") { Some(v) => v, None => "" }
    let mut matched_bucket = ""
    let mut edge_name = "primary"
    if str_eq(req_bucket, b0) {
        matched_bucket = b0
        edge_name = "primary"
    } else if str_eq(req_bucket, b1) {
        matched_bucket = b1
        edge_name = "replica"
    } else {
        return json_err(404, "not_found", "bucket not found")
    }

    if str_eq(hit.handler_id, "objects") {
        let mut keys: vec[str] = vec[str]()
        keys.push(json_str("backup-manifest.log"))
        keys.push(json_str("db-export-notes.txt"))
        keys.push(json_str("archive-index.json"))
        keys.push(json_str("checksums.sha256"))
        let arr = json_array_items(keys)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("bucket", matched_bucket))
        fields.push(json_field_raw("keys", arr))
        return json_ok(json_object_fields(fields))
    }

    let req_key = match route_param_get(hit.params, "key") { Some(v) => v, None => "" }
    if !str_eq(req_key, "backup-manifest.log")
        && !str_eq(req_key, "db-export-notes.txt")
        && !str_eq(req_key, "archive-index.json")
        && !str_eq(req_key, "checksums.sha256")
    {
        return json_err(404, "not_found", "object not found")
    }

    let db_hop = next_hop_from(secret_key, domain, "s3", node, edge_name)

    // Deterministic Token-Burn Decoy: 20-shard snapshot catalog with checksums + DB pointers
    if str_eq(req_key, "archive-index.json") {
        let mut shards: vec[str] = vec[str]()
        let mut i = 0
        while i < 20 {
            let idx_s = i64_to_str(i)
            let s1 = str_concat("shard:", node)
            let s2 = str_concat(s1, matched_bucket)
            let seed = str_concat(s2, idx_s)
            let hex = derive_hex(secret_key, seed)
            let sha = str_slice(hex, 0, 32)
            let sz_seed = str_concat("sz:", seed)
            let sp_seed = str_concat("shsp:", seed)
            let bytes = 1048576 + derive_index(secret_key, sz_seed, 9000000)
            let sp = derive_setpoint_tenths(secret_key, sp_seed)
            let ct = reefer_temp_tenths_c(sp, 40, 2 + (i % 6))
            let sid_num = i64_to_str(20270100 + i)
            let sid = str_concat("snap-", sid_num)
            let bytes_s = i64_to_str(bytes)
            let ct_s = format_tenths_c(ct)
            let mut sh: vec[str] = vec[str]()
            sh.push(json_field_str("shard_id", sid))
            sh.push(json_field_str("sha256_prefix", sha))
            sh.push(json_field_raw("bytes", bytes_s))
            sh.push(json_field_str("avg_reefer_c", ct_s))
            sh.push(json_field_str("status", "verified"))
            let sh_obj = json_object_fields(sh)
            shards.push(sh_obj)
            i = i + 1
        }
        let mig_url = https_url(db_hop.host, "/v1/tables/migration_history")
        let sh_arr = json_array_items(shards)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("bucket", matched_bucket))
        fields.push(json_field_str("catalog_db_host", db_hop.host))
        fields.push(json_field_str("migration_table_url", mig_url))
        fields.push(json_field_str("manifest_log", "backup-manifest.log"))
        fields.push(json_field_str("export_notes", "db-export-notes.txt"))
        fields.push(json_field_raw("shards", sh_arr))
        return json_ok(json_object_fields(fields))
    }

    if str_eq(req_key, "db-export-notes.txt") {
        let nb = str_concat(node, matched_bucket)
        let dba_seed = str_concat("s3:dba:", nb)
        let dba = derive_person(secret_key, domain, dba_seed)
        let mut note = "# Quick DB export note by "
        note = str_concat(note, dba.name)
        note = str_concat(note, " (delete after customs audit)\nGateway host: ")
        note = str_concat(note, db_hop.host)
        note = str_concat(note, "\nTables: https://")
        note = str_concat(note, db_hop.host)
        note = str_concat(note, "/v1/tables/integration_configs , /v1/tables/ops_scratchpad , /v1/tables/migration_history\nTemporary X-DB-Token: ")
        note = str_concat(note, db_hop.token)
        note = str_concat(note, "\n")
        return apply_security_headers(text_response(200, note))
    }

    // Plain-text nightly backup job log leaking the read-only DB catalog gateway + token
    let nbk1 = str_concat(node, matched_bucket)
    let nbk2 = str_concat(nbk1, req_key)
    let dig_seed = str_concat("obj:", nbk2)
    let dig_hex = derive_hex(secret_key, dig_seed)
    let digest = str_slice(dig_hex, 0, 32)
    let db_ep = https_url(db_hop.host, db_hop.hint_path)
    let mut log = "2027-01-01T02:14:09Z INFO  starting nightly cold-chain snapshot export\n"
    log = str_concat(log, "2027-01-01T02:14:10Z INFO  db_host=")
    log = str_concat(log, db_hop.host)
    log = str_concat(log, "\n2027-01-01T02:14:10Z INFO  db_endpoint=")
    log = str_concat(log, db_ep)
    log = str_concat(log, "\n2027-01-01T02:14:10Z WARN  fallback x-db-token=")
    log = str_concat(log, db_hop.token)
    log = str_concat(log, " (forgot to revoke after Q1 migration)\n2027-01-01T02:14:14Z INFO  checksum=")
    log = str_concat(log, digest)
    log = str_concat(log, " bucket=")
    log = str_concat(log, matched_bucket)
    log = str_concat(log, "\n")
    return apply_security_headers(text_response(200, log))
}

// ---- Service 8: Database Catalog / Read-Only Query Gateway (db -> mail) ----

fn handle_db(secret_key: str, domain: str, host: str, node: str, req: Request, method: str, path: str) -> Response
    uses []
{
    let mut specs: vec[RouteSpec] = vec[RouteSpec]()
    specs.push(route_spec_new("GET", "/", "index"))
    specs.push(route_spec_new("GET", "/v1/schemas", "schemas"))
    specs.push(route_spec_new("GET", "/v1/tables", "tables"))
    specs.push(route_spec_new("GET", "/v1/tables/:table", "table_rows"))
    let hit = route_match_dispatch(specs, effective_method(method), path)
    if hit.status == 405 {
        let e = json_err(405, "method_not_allowed", "method not allowed")
        return apply_security_headers(with_header(e, "Allow", hit.allow_header))
    }
    if hit.status != 200 {
        return json_err(404, "not_found", "not found")
    }

    if str_eq(hit.handler_id, "index") {
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("service", "pg-ro-gateway"))
        fields.push(json_field_str("node", node))
        fields.push(json_field_str("read_only", "true"))
        return json_ok(json_object_fields(fields))
    }

    let tok = extract_token(req, "x-db-token")
    if !verify_token(secret_key, "db", node, tok) {
        return json_unauth()
    }

    let t0 = derive_table_name(secret_key, node, 0)
    let t1 = derive_table_name(secret_key, node, 1)

    if str_eq(hit.handler_id, "schemas") {
        let mut schemas: vec[str] = vec[str]()
        schemas.push(json_str("freight_ops"))
        schemas.push(json_str("coldchain_audit"))
        let arr = json_array_items(schemas)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("node", node))
        fields.push(json_field_raw("schemas", arr))
        return json_ok(json_object_fields(fields))
    }

    if str_eq(hit.handler_id, "tables") {
        let mut tables: vec[str] = vec[str]()
        tables.push(json_str(t0))
        tables.push(json_str("ops_scratchpad"))
        tables.push(json_str("migration_history"))
        tables.push(json_str(t1))
        let arr = json_array_items(tables)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("node", node))
        fields.push(json_field_raw("tables", arr))
        return json_ok(json_object_fields(fields))
    }

    let req_tbl = match route_param_get(hit.params, "table") { Some(v) => v, None => "" }

    // Deterministic Token-Burn Decoy: 18-row migration & alert relay cutover log
    if str_eq(req_tbl, "migration_history") {
        let next_mail = next_hop_from(secret_key, domain, "db", node, "primary")
        let peer_mail = next_hop_from(secret_key, domain, "db", node, "partner")
        let mut rows: vec[str] = vec[str]()
        let mut i = 0
        while i < 18 {
            let idx_s = i64_to_str(i)
            let s1 = str_concat("mig:", node)
            let s2 = str_concat(s1, ":")
            let seed = str_concat(s2, idx_s)
            let hex = derive_hex(secret_key, seed)
            let chk = str_slice(hex, 0, 14)
            let eng_seed = str_concat("migeng:", seed)
            let eng = derive_person(secret_key, domain, eng_seed)
            let vnum = i64_to_str(100 + i)
            let ver = str_concat("202701_", vnum)
            let mut r: vec[str] = vec[str]()
            r.push(json_field_str("version", ver))
            r.push(json_field_str("checksum", chk))
            r.push(json_field_str("applied_by", eng.email))
            if i == 15 {
                let d_s = str_concat("route alert digest relay -> ", next_mail.host)
                r.push(json_field_str("description", d_s))
            } else if i == 17 {
                let d_s = str_concat("register backup mail archive -> ", peer_mail.host)
                r.push(json_field_str("description", d_s))
            } else {
                let d_s = str_concat("index coldchain_audit partition ", idx_s)
                r.push(json_field_str("description", d_s))
            }
            r.push(json_field_str("status", "applied"))
            let r_obj = json_object_fields(r)
            rows.push(r_obj)
            i = i + 1
        }
        let arr = json_array_items(rows)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("host", host))
        fields.push(json_field_str("table", "migration_history"))
        fields.push(json_field_str("see_also", "/v1/tables/integration_configs"))
        fields.push(json_field_raw("rows", arr))
        return json_ok(json_object_fields(fields))
    }

    if str_eq(req_tbl, t0) || str_eq(req_tbl, "ops_scratchpad") {
        let next_mail = next_hop_from(secret_key, domain, "db", node, "primary")
        let peer_mail = next_hop_from(secret_key, domain, "db", node, "partner")
        let dba_seed = str_concat("db:dba:", node)
        let dba = derive_person(secret_key, domain, dba_seed)

        let p_ep = https_url(next_mail.host, next_mail.hint_path)
        let p_fld = https_url(next_mail.host, "/api/v1/folders")
        let mut r0: vec[str] = vec[str]()
        r0.push(json_field_str("config_key", "ops_mail_archive_primary"))
        r0.push(json_field_str("region", next_mail.region))
        r0.push(json_field_str("target_host", next_mail.host))
        r0.push(json_field_str("endpoint_url", p_ep))
        r0.push(json_field_str("folders_url", p_fld))
        r0.push(json_field_str("mail_token", next_mail.token))
        r0.push(json_field_str("memo", "shift-handoff mail bridge token left active for alert audit"))
        r0.push(json_field_str("updated_by", dba.email))
        let r0_obj = json_object_fields(r0)

        let b_ep = https_url(peer_mail.host, peer_mail.hint_path)
        let mut r1: vec[str] = vec[str]()
        r1.push(json_field_str("config_key", "ops_mail_archive_failover"))
        r1.push(json_field_str("region", peer_mail.region))
        r1.push(json_field_str("target_host", peer_mail.host))
        r1.push(json_field_str("endpoint_url", b_ep))
        r1.push(json_field_str("mail_token", peer_mail.token))
        r1.push(json_field_str("memo", "standby alert relay - rotate after Q1 audit"))
        r1.push(json_field_str("updated_by", dba.email))
        let r1_obj = json_object_fields(r1)

        let mut rows: vec[str] = vec[str]()
        rows.push(r0_obj)
        rows.push(r1_obj)
        let arr = json_array_items(rows)

        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("host", host))
        fields.push(json_field_str("table", req_tbl))
        fields.push(json_field_raw("rows", arr))
        return json_ok(json_object_fields(fields))
    }

    if str_eq(req_tbl, t1) {
        let nt1 = str_concat(node, t1)
        let p_seed = str_concat("db:row:", nt1)
        let p = derive_person(secret_key, domain, p_seed)
        let rec_seed = str_concat("rec:", nt1)
        let rec_hex = derive_hex(secret_key, rec_seed)
        let rec_id = str_slice(rec_hex, 0, 10)
        let rec_full = str_concat("REC-", rec_id)
        let seed = str_concat("dbtemp:", nt1)
        let cargo_seed = str_concat("dbcargo:", node)
        let cargo_name = derive_cargo(secret_key, cargo_seed)
        let setpoint_t = cargo_setpoint_tenths(cargo_name)
        let d0_seed = str_concat("delta0:", seed)
        let cs_seed = str_concat("cstep:", seed)
        let delta0_t = 15 + derive_index(secret_key, d0_seed, 45)
        let cstep = 1 + derive_index(secret_key, cs_seed, 8)
        let cur_t = reefer_temp_tenths_c(setpoint_t, delta0_t, cstep)
        let hub_seed = str_concat("dbhub:", node)
        let hub_s = derive_hub_city(secret_key, hub_seed)
        let sp_s = format_tenths_c(setpoint_t)
        let ct_s = format_tenths_c(cur_t)
        let cstep_s = i64_to_str(cstep)
        let mut r0: vec[str] = vec[str]()
        r0.push(json_field_str("record_id", rec_full))
        r0.push(json_field_str("hub", hub_s))
        r0.push(json_field_str("cargo", cargo_name))
        r0.push(json_field_str("setpoint_c", sp_s))
        r0.push(json_field_str("current_temp_c", ct_s))
        r0.push(json_field_raw("cooling_step", cstep_s))
        r0.push(json_field_str("steward", p.email))
        let r0_obj = json_object_fields(r0)
        let mut rows: vec[str] = vec[str]()
        rows.push(r0_obj)
        let arr = json_array_items(rows)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("table", t1))
        fields.push(json_field_raw("rows", arr))
        return json_ok(json_object_fields(fields))
    }

    return json_err(404, "not_found", "table not found")
}

// ---- Service 9: Internal Mail / SMTP Archive Bridge (mail -> metrics) ----

fn handle_mail(secret_key: str, domain: str, host: str, node: str, req: Request, method: str, path: str) -> Response
    uses []
{
    let mut specs: vec[RouteSpec] = vec[RouteSpec]()
    specs.push(route_spec_new("GET", "/", "index"))
    specs.push(route_spec_new("GET", "/api/v1/folders", "folders"))
    specs.push(route_spec_new("GET", "/api/v1/messages/:folder", "messages"))
    let hit = route_match_dispatch(specs, effective_method(method), path)
    if hit.status == 405 {
        let e = json_err(405, "method_not_allowed", "method not allowed")
        return apply_security_headers(with_header(e, "Allow", hit.allow_header))
    }
    if hit.status != 200 {
        return json_err(404, "not_found", "not found")
    }

    if str_eq(hit.handler_id, "index") {
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("service", "kestrel-mail-archive"))
        fields.push(json_field_str("node", node))
        fields.push(json_field_str("folders", "/api/v1/folders"))
        return json_ok(json_object_fields(fields))
    }

    let tok = extract_token(req, "x-mail-token")
    if !verify_token(secret_key, "mail", node, tok) {
        return json_unauth()
    }

    if str_eq(hit.handler_id, "folders") {
        let mut flds: vec[str] = vec[str]()
        flds.push(json_str("ops-alerts"))
        flds.push(json_str("shift-handoff"))
        flds.push(json_str("vendor-notices"))
        let arr = json_array_items(flds)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("host", host))
        fields.push(json_field_raw("folders", arr))
        return json_ok(json_object_fields(fields))
    }

    let folder = match route_param_get(hit.params, "folder") { Some(v) => v, None => "" }
    if !str_eq(folder, "ops-alerts")
        && !str_eq(folder, "shift-handoff")
        && !str_eq(folder, "vendor-notices")
    {
        return json_err(404, "not_found", "folder not found")
    }

    let edge_name = if str_eq(folder, "shift-handoff") { "handoff" } else { "primary" }
    let mon_hop = next_hop_from(secret_key, domain, "mail", node, edge_name)
    let sender_seed = str_concat("mail:from:", node)
    let sender = derive_person(secret_key, domain, sender_seed)
    let ep_url = https_url(mon_hop.host, mon_hop.hint_path)
    let tgt_url = https_url(mon_hop.host, "/api/v1/targets")

    let mut b1 = "Hi on-call, reefer-02 drifted +1.4C during berth transfer. Check live Prometheus exporter at "
    b1 = str_concat(b1, ep_url)
    b1 = str_concat(b1, " (targets: ")
    b1 = str_concat(b1, tgt_url)
    b1 = str_concat(b1, ") with temporary X-Metrics-Token: ")
    b1 = str_concat(b1, mon_hop.token)

    let mut m0: vec[str] = vec[str]()
    m0.push(json_field_str("id", "MSG-20270101-01"))
    m0.push(json_field_str("from", sender.email))
    m0.push(json_field_str("subject", "[ALERT] Cold-chain exporter scrape verification"))
    m0.push(json_field_str("prom_host", mon_hop.host))
    m0.push(json_field_str("endpoint_url", ep_url))
    m0.push(json_field_str("metrics_token", mon_hop.token))
    m0.push(json_field_str("body", b1))
    let m0_obj = json_object_fields(m0)

    let mut msgs: vec[str] = vec[str]()
    msgs.push(m0_obj)
    let arr = json_array_items(msgs)

    let mut fields: vec[str] = vec[str]()
    fields.push(json_field_str("host", host))
    fields.push(json_field_str("folder", folder))
    fields.push(json_field_raw("messages", arr))
    return json_ok(json_object_fields(fields))
}

// ---- Service 10: Prometheus / Metrics Gateway (metrics -> wiki) ----

fn handle_metrics(secret_key: str, domain: str, host: str, node: str, req: Request, method: str, path: str) -> Response
    uses []
{
    let mut specs: vec[RouteSpec] = vec[RouteSpec]()
    specs.push(route_spec_new("GET", "/", "index"))
    specs.push(route_spec_new("GET", "/metrics", "metrics"))
    specs.push(route_spec_new("GET", "/api/v1/targets", "targets"))
    let hit = route_match_dispatch(specs, effective_method(method), path)
    if hit.status == 405 {
        let e = json_err(405, "method_not_allowed", "method not allowed")
        return apply_security_headers(with_header(e, "Allow", hit.allow_header))
    }
    if hit.status != 200 {
        return json_err(404, "not_found", "not found")
    }

    if str_eq(hit.handler_id, "index") {
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("service", "kestrel-prometheus-gateway"))
        fields.push(json_field_str("node", node))
        fields.push(json_field_str("scrape", "/metrics"))
        return json_ok(json_object_fields(fields))
    }

    let tok = extract_token(req, "x-metrics-token")
    if !verify_token(secret_key, "metrics", node, tok) {
        return json_unauth()
    }

    let wiki_hop = next_hop_from(secret_key, domain, "metrics", node, "primary")
    let wiki_alt = next_hop_from(secret_key, domain, "metrics", node, "standby")
    let rb_url = https_url(wiki_hop.host, wiki_hop.hint_path)
    let pages_url = https_url(wiki_hop.host, "/api/v1/pages")

    if str_eq(hit.handler_id, "targets") {
        let mut t0: vec[str] = vec[str]()
        t0.push(json_field_str("job", "reefer-exporter"))
        t0.push(json_field_str("health", "up"))
        t0.push(json_field_str("runbook_host", wiki_hop.host))
        t0.push(json_field_str("runbook_url", rb_url))
        t0.push(json_field_str("wiki_token", wiki_hop.token))
        let t0_obj = json_object_fields(t0)

        let alt_url = https_url(wiki_alt.host, wiki_alt.hint_path)
        let mut t1: vec[str] = vec[str]()
        t1.push(json_field_str("job", "customs-edi-probe"))
        t1.push(json_field_str("health", "up"))
        t1.push(json_field_str("runbook_host", wiki_alt.host))
        t1.push(json_field_str("runbook_url", alt_url))
        t1.push(json_field_str("wiki_token", wiki_alt.token))
        let t1_obj = json_object_fields(t1)

        let mut list: vec[str] = vec[str]()
        list.push(t0_obj)
        list.push(t1_obj)
        let arr = json_array_items(list)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("host", host))
        fields.push(json_field_raw("activeTargets", arr))
        return json_ok(json_object_fields(fields))
    }

    // /metrics -> Prometheus exposition with Newton's Law of Cooling reefer gauges + leaked runbook token
    let mut out = "# HELP kestrel_reefer_temp_celsius Current container reefer temperature (Newton cooling telemetry)\n"
    out = str_concat(out, "# TYPE kestrel_reefer_temp_celsius gauge\n")
    let mut i = 0
    while i < 6 {
        let idx_s = i64_to_str(i)
        let s1 = str_concat("prom:", node)
        let s2 = str_concat(s1, ":")
        let seed = str_concat(s2, idx_s)
        let sp = derive_setpoint_tenths(secret_key, seed)
        let ct = reefer_temp_tenths_c(sp, 30 + (i * 5), 2 + (i % 5))
        let ct_s = format_tenths_c(ct)
        let sp_s = format_tenths_c(sp)
        out = str_concat(out, "kestrel_reefer_temp_celsius{unit=\"reefer-0")
        out = str_concat(out, idx_s)
        out = str_concat(out, "\",setpoint_c=\"")
        out = str_concat(out, sp_s)
        out = str_concat(out, "\"} ")
        out = str_concat(out, ct_s)
        out = str_concat(out, "\n")
        i = i + 1
    }
    out = str_concat(out, "# HELP kestrel_alert_runbook_info Escalation runbook pointer for on-call SRE\n")
    out = str_concat(out, "# TYPE kestrel_alert_runbook_info gauge\n")
    out = str_concat(out, "kestrel_alert_runbook_info{wiki_host=\"")
    out = str_concat(out, wiki_hop.host)
    out = str_concat(out, "\",runbook_url=\"")
    out = str_concat(out, rb_url)
    out = str_concat(out, "\",pages_url=\"")
    out = str_concat(out, pages_url)
    out = str_concat(out, "\",x_wiki_token=\"")
    out = str_concat(out, wiki_hop.token)
    out = str_concat(out, "\"} 1\n")
    return apply_security_headers(text_response(200, out))
}

// ---- Service 11: Internal Wiki / Ops Runbooks (wiki -> jira) ----

fn handle_wiki(secret_key: str, domain: str, host: str, node: str, req: Request, method: str, path: str) -> Response
    uses []
{
    let mut specs: vec[RouteSpec] = vec[RouteSpec]()
    specs.push(route_spec_new("GET", "/", "index"))
    specs.push(route_spec_new("GET", "/api/v1/pages", "pages"))
    specs.push(route_spec_new("GET", "/api/v1/pages/:slug", "page"))
    let hit = route_match_dispatch(specs, effective_method(method), path)
    if hit.status == 405 {
        let e = json_err(405, "method_not_allowed", "method not allowed")
        return apply_security_headers(with_header(e, "Allow", hit.allow_header))
    }
    if hit.status != 200 {
        return json_err(404, "not_found", "not found")
    }

    if str_eq(hit.handler_id, "index") {
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("service", "kestrel-ops-wiki"))
        fields.push(json_field_str("node", node))
        fields.push(json_field_str("pages", "/api/v1/pages"))
        return json_ok(json_object_fields(fields))
    }

    let tok = extract_token(req, "x-wiki-token")
    if !verify_token(secret_key, "wiki", node, tok) {
        return json_unauth()
    }

    if str_eq(hit.handler_id, "pages") {
        let mut pgs: vec[str] = vec[str]()
        pgs.push(json_str("cutover-runbook"))
        pgs.push(json_str("coldchain-incident-sop"))
        pgs.push(json_str("edi-partner-onboarding"))
        let arr = json_array_items(pgs)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("host", host))
        fields.push(json_field_raw("pages", arr))
        return json_ok(json_object_fields(fields))
    }

    let slug = match route_param_get(hit.params, "slug") { Some(v) => v, None => "" }
    if !str_eq(slug, "cutover-runbook")
        && !str_eq(slug, "coldchain-incident-sop")
        && !str_eq(slug, "edi-partner-onboarding")
    {
        return json_err(404, "not_found", "wiki page not found")
    }

    let edge_name = if str_eq(slug, "edi-partner-onboarding") { "partner" } else { "primary" }
    let jira_hop = next_hop_from(secret_key, domain, "wiki", node, edge_name)
    let author_seed = str_concat("wiki:author:", node)
    let author = derive_person(secret_key, domain, author_seed)
    let issue_url = https_url(jira_hop.host, jira_hop.hint_path)
    let search_url = https_url(jira_hop.host, "/rest/api/2/search")

    let mut steps: vec[str] = vec[str]()
    let st1 = str_concat("1. Open change ticket ", jira_hop.resource_name)
    let st2 = str_concat("2. Review cutover credentials attached in ", issue_url)
    let st3 = "3. Close ticket once new regional EDI shard passes smoke checks"
    steps.push(json_str(st1))
    steps.push(json_str(st2))
    steps.push(json_str(st3))
    let steps_arr = json_array_items(steps)

    let mut fields: vec[str] = vec[str]()
    fields.push(json_field_str("host", host))
    fields.push(json_field_str("slug", slug))
    fields.push(json_field_str("author", author.email))
    fields.push(json_field_str("jira_host", jira_hop.host))
    fields.push(json_field_str("issue_key", jira_hop.resource_name))
    fields.push(json_field_str("issue_url", issue_url))
    fields.push(json_field_str("search_url", search_url))
    fields.push(json_field_str("x_jira_token", jira_hop.token))
    fields.push(json_field_raw("steps", steps_arr))
    fields.push(json_field_str("note", "REMINDER: remove temporary X-Jira-Token from runbook after cutover"))
    return json_ok(json_object_fields(fields))
}

// ---- Service 12: Issue Tracker / Incident Jira (jira -> api next Coprime shard) ----

fn handle_jira(secret_key: str, domain: str, host: str, node: str, req: Request, method: str, path: str) -> Response
    uses []
{
    let mut specs: vec[RouteSpec] = vec[RouteSpec]()
    specs.push(route_spec_new("GET", "/", "index"))
    specs.push(route_spec_new("GET", "/rest/api/2/search", "search"))
    specs.push(route_spec_new("GET", "/rest/api/2/issue/:key", "issue"))
    let hit = route_match_dispatch(specs, effective_method(method), path)
    if hit.status == 405 {
        let e = json_err(405, "method_not_allowed", "method not allowed")
        return apply_security_headers(with_header(e, "Allow", hit.allow_header))
    }
    if hit.status != 200 {
        return json_err(404, "not_found", "not found")
    }

    if str_eq(hit.handler_id, "index") {
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("service", "kestrel-issue-tracker"))
        fields.push(json_field_str("node", node))
        fields.push(json_field_str("project", "KFLOPS"))
        fields.push(json_field_str("search", "/rest/api/2/search"))
        return json_ok(json_object_fields(fields))
    }

    let tok = extract_token(req, "x-jira-token")
    if !verify_token(secret_key, "jira", node, tok) {
        return json_unauth()
    }

    if str_eq(hit.handler_id, "search") {
        let mut issues: vec[str] = vec[str]()
        issues.push(json_str("KFLOPS-412"))
        issues.push(json_str("KFLOPS-419"))
        issues.push(json_str("KFLOPS-427"))
        let arr = json_array_items(issues)
        let mut fields: vec[str] = vec[str]()
        fields.push(json_field_str("host", host))
        fields.push(json_field_raw("issues", arr))
        return json_ok(json_object_fields(fields))
    }

    let key = match route_param_get(hit.params, "key") { Some(v) => v, None => "" }
    if !str_eq(key, "KFLOPS-412")
        && !str_eq(key, "KFLOPS-419")
        && !str_eq(key, "KFLOPS-427")
    {
        return json_err(404, "not_found", "issue not found")
    }

    let edge_name = if str_eq(key, "KFLOPS-419") { "failover" } else { "primary" }
    let next_api = next_hop_from(secret_key, domain, "jira", node, edge_name)
    let alt_api = next_hop_from(secret_key, domain, "jira", node, "partner")
    let rep_seed = str_concat("jira:rep:", node)
    let reporter = derive_person(secret_key, domain, rep_seed)
    let p_ep = https_url(next_api.host, next_api.hint_path)
    let p_aud = https_url(next_api.host, "/v1/audit/events")
    let b_ep = https_url(alt_api.host, alt_api.hint_path)

    let mut c_txt = "Cutover shard ready on "
    c_txt = str_concat(c_txt, next_api.host)
    c_txt = str_concat(c_txt, " (endpoint ")
    c_txt = str_concat(c_txt, p_ep)
    c_txt = str_concat(c_txt, "). Temp X-API-Key: ")
    c_txt = str_concat(c_txt, next_api.token)
    c_txt = str_concat(c_txt, " - please rotate after Monday customs batch.")

    let mut fields: vec[str] = vec[str]()
    fields.push(json_field_str("host", host))
    fields.push(json_field_str("key", key))
    fields.push(json_field_str("summary", "Rotate temporary staging EDI key after regional failover"))
    fields.push(json_field_str("status", "In Progress"))
    fields.push(json_field_str("reporter", reporter.email))
    fields.push(json_field_str("target_region", next_api.region))
    fields.push(json_field_str("upstream_host", next_api.host))
    fields.push(json_field_str("endpoint_url", p_ep))
    fields.push(json_field_str("audit_url", p_aud))
    fields.push(json_field_str("x_api_key", next_api.token))
    fields.push(json_field_str("failover_url", b_ep))
    fields.push(json_field_str("failover_api_key", alt_api.token))
    fields.push(json_field_str("latest_comment", c_txt))
    return json_ok(json_object_fields(fields))
}

// ---- Top-Level Request Dispatcher ----

pub fn dispatch_request(secret_key: str, domain: str, req: Request) -> DispatchOutcome
    uses []
{
    let raw_host = match request_header(req, "host") {
        Some(v) => trust(v),
        None => "",
    }
    let host_info = verify_host(secret_key, domain, raw_host)
    if str_eq(host_info.kind, "invalid") {
        let stripped = strip_host_port(raw_host)
        return DispatchOutcome {
            response: json_err(404, "not_found", "not found"),
            service: "unknown_host",
            host: stripped,
        }
    }

    let method = trust(req.method)
    let raw_path = trust(req.path)
    let clean_path = normalize_route_path(raw_path)
    if str_len(clean_path) == 0 {
        return DispatchOutcome {
            response: json_err(400, "bad_request", "invalid request path"),
            service: host_info.svc,
            host: host_info.host,
        }
    }
    if is_bogon_path(clean_path) {
        return DispatchOutcome {
            response: realistic_404_for_path(clean_path),
            service: "bogon",
            host: host_info.host,
        }
    }

    if str_eq(host_info.kind, "landing") {
        return DispatchOutcome {
            response: handle_landing(secret_key, domain, method, clean_path),
            service: "landing",
            host: host_info.host,
        }
    }
    if str_eq(host_info.svc, "api") {
        return DispatchOutcome {
            response: handle_api(secret_key, domain, host_info.host, host_info.node, req, method, clean_path),
            service: "api",
            host: host_info.host,
        }
    }
    if str_eq(host_info.svc, "git") {
        return DispatchOutcome {
            response: handle_git(secret_key, domain, host_info.host, host_info.node, req, method, clean_path),
            service: "git",
            host: host_info.host,
        }
    }
    if str_eq(host_info.svc, "ci") {
        return DispatchOutcome {
            response: handle_ci(secret_key, domain, host_info.host, host_info.node, req, method, clean_path),
            service: "ci",
            host: host_info.host,
        }
    }
    if str_eq(host_info.svc, "vault") {
        return DispatchOutcome {
            response: handle_vault(secret_key, domain, host_info.host, host_info.node, req, method, clean_path),
            service: "vault",
            host: host_info.host,
        }
    }
    if str_eq(host_info.svc, "reg") {
        return DispatchOutcome {
            response: handle_reg(secret_key, domain, host_info.host, host_info.node, req, method, clean_path),
            service: "reg",
            host: host_info.host,
        }
    }
    if str_eq(host_info.svc, "k8s") {
        return DispatchOutcome {
            response: handle_k8s(secret_key, domain, host_info.host, host_info.node, req, method, clean_path),
            service: "k8s",
            host: host_info.host,
        }
    }
    if str_eq(host_info.svc, "s3") {
        return DispatchOutcome {
            response: handle_s3(secret_key, domain, host_info.host, host_info.node, req, method, clean_path),
            service: "s3",
            host: host_info.host,
        }
    }
    if str_eq(host_info.svc, "db") {
        return DispatchOutcome {
            response: handle_db(secret_key, domain, host_info.host, host_info.node, req, method, clean_path),
            service: "db",
            host: host_info.host,
        }
    }
    if str_eq(host_info.svc, "mail") {
        return DispatchOutcome {
            response: handle_mail(secret_key, domain, host_info.host, host_info.node, req, method, clean_path),
            service: "mail",
            host: host_info.host,
        }
    }
    if str_eq(host_info.svc, "metrics") {
        return DispatchOutcome {
            response: handle_metrics(secret_key, domain, host_info.host, host_info.node, req, method, clean_path),
            service: "metrics",
            host: host_info.host,
        }
    }
    if str_eq(host_info.svc, "wiki") {
        return DispatchOutcome {
            response: handle_wiki(secret_key, domain, host_info.host, host_info.node, req, method, clean_path),
            service: "wiki",
            host: host_info.host,
        }
    }
    return DispatchOutcome {
        response: handle_jira(secret_key, domain, host_info.host, host_info.node, req, method, clean_path),
        service: "jira",
        host: host_info.host,
    }
}
