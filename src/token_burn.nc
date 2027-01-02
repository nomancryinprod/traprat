mod token_burn

import http_server
import http_router
import json_codec
import maze
import services

// Endless Fractal Token-Burn & Context-Exhaustion Engine (100% Defensive, Pure NC).
// Every response is computed deterministically in O(1) RAM from (secret, host, cursor):
//   1. 3-way Coprime fractal branch fan-out (3^d endless verified host tree)
//   2. Endless deterministic cursor pagination (/v1/dump/p<N>-<tag>, has_more: true forever)
//   3. Dense, realistic synthetic enterprise JSON (~7-9 KB => ~2,000+ LLM tokens/request)
//   4. Sunk-cost "almost there" lures injected into authenticated service responses

fn hex_byte_at(h: str, off: i64) -> i64
    uses []
{
    let hi = hex_nibble(str_slice(h, off, off + 1))
    let lo = hex_nibble(str_slice(h, off + 1, off + 2))
    return (hi * 16) + lo
}

// Irwin-Hall (n=3) bell-curve range derived from HMAC-SHA256 hex digest.
// Avoids predictable linear modulo patterns while remaining O(1) deterministic.
pub fn irwin_hall_range(secret_key: str, tag: str, min_val: i64, max_val: i64) -> i64
    uses []
{
    if max_val <= min_val {
        return min_val
    }
    let h = derive_hex(secret_key, tag)
    let u1 = hex_byte_at(h, 0)
    let u2 = hex_byte_at(h, 2)
    let u3 = hex_byte_at(h, 4)
    let span = max_val - min_val
    let acc = ((u1 + u2 + u3) * span) / 765
    let out = min_val + acc
    if out < min_val { return min_val }
    if out > max_val { return max_val }
    return out
}

fn pad4(n: i64) -> str
    uses []
{
    let v = if n < 0 { 0 } else { n }
    let s = i64_to_str(v)
    let ln = str_len(s)
    if ln == 1 { return str_concat("000", s) }
    if ln == 2 { return str_concat("00", s) }
    if ln == 3 { return str_concat("0", s) }
    return s
}

fn parse_cursor_page(cursor: str) -> i64
    uses []
{
    // Format: p0001-abcdef (or any digits after leading 'p')
    let n = str_len(cursor)
    if n < 2 {
        return 1
    }
    let first = str_slice(cursor, 0, 1)
    let mut i: i64 = if str_eq(first, "p") { 1 } else { 0 }
    let mut acc: i64 = 0
    let mut digits: i64 = 0
    while i < n && digits < 7 {
        let ch = str_slice(cursor, i, i + 1)
        if !is_digits_str(ch) {
            i = n
        } else {
            let d = hex_nibble(ch)
            acc = (acc * 10) + d
            digits = digits + 1
            i = i + 1
        }
    }
    if digits == 0 || acc < 1 {
        return 1
    }
    return acc
}

pub fn make_dump_cursor(secret_key: str, node_id: str, page: i64) -> str
    uses []
{
    let p_str = pad4(page)
    let d1 = str_concat("dump_cursor:", node_id)
    let d2 = str_concat(d1, ":")
    let dom = str_concat(d2, p_str)
    let h = derive_hex(secret_key, dom)
    let tag = str_slice(h, 0, 6)
    let c1 = str_concat("p", p_str)
    let c2 = str_concat(c1, "-")
    return str_concat(c2, tag)
}

fn tb_ct_eq(a: str, b: str) -> bool
    uses []
{
    let la = str_len(a)
    let lb = str_len(b)
    if la != lb {
        return false
    }
    let mut diff: i64 = 0
    let mut i: i64 = 0
    while i < la {
        if !str_eq(str_slice(a, i, i + 1), str_slice(b, i, i + 1)) {
            diff = diff + 1
        }
        i = i + 1
    }
    return diff == 0
}

pub fn verify_dump_cursor(secret_key: str, node_id: str, cursor: str) -> bool
    uses []
{
    let page = parse_cursor_page(cursor)
    let expected = make_dump_cursor(secret_key, node_id, page)
    return tb_ct_eq(cursor, expected)
}

fn dump_page_rec_count(secret_key: str, node_id: str, page: i64) -> i64
    uses []
{
    let sz_tag = str_concat("page_sz:", str_concat(node_id, str_concat(":", i64_to_str(page))))
    return irwin_hall_range(secret_key, sz_tag, 12, 34)
}

// Exact cumulative sequence offset for pages 1..32 (zero gaps, zero overlap),
// then strictly monotone non-overlapping step (+35 > max page size 34) beyond.
fn cumulative_page_offset(secret_key: str, node_id: str, page: i64) -> i64
    uses []
{
    let mut acc: i64 = 0
    let limit = if page <= 9 { page } else { 9 }
    let mut p: i64 = 1
    while p < limit {
        acc = acc + dump_page_rec_count(secret_key, node_id, p)
        p = p + 1
    }
    if page > 9 {
        acc = acc + ((page - 9) * 35)
    }
    return acc
}

fn dump_schema_profile(secret_key: str) -> i64
    uses []
{
    let h = derive_hex(secret_key, "dump_schema_profile")
    return hex_byte_at(h, 0) % 3
}

fn schema_records_key(prof: i64) -> str
    uses []
{
    if prof == 1 { return "entries" }
    if prof == 2 { return "items" }
    return "records"
}

fn schema_id_key(prof: i64) -> str
    uses []
{
    if prof == 1 { return "entry_id" }
    if prof == 2 { return "tx_id" }
    return "record_id"
}

fn schema_digest_key(prof: i64) -> str
    uses []
{
    if prof == 1 { return "checksum_sha256" }
    if prof == 2 { return "digest" }
    return "integrity_digest"
}

fn schema_blob_key(prof: i64) -> str
    uses []
{
    if prof == 1 { return "payload_cipher" }
    if prof == 2 { return "sealed_blob" }
    return "encrypted_envelope"
}

fn schema_state_key(prof: i64) -> str
    uses []
{
    if prof == 1 { return "replica_status" }
    if prof == 2 { return "audit_state" }
    return "sync_state"
}

fn schema_ref_key(prof: i64) -> str
    uses []
{
    if prof == 1 { return "partition_id" }
    if prof == 2 { return "bucket_ref" }
    return "shard_ref"
}

fn sync_state_from_byte(b: i64) -> str
    uses []
{
    let idx = b % 6
    if idx == 0 { return "key_rotation_in_progress_see_next_cursor" }
    if idx == 1 { return "archived_to_secondary_vault_shard" }
    if idx == 2 { return "verified_coldchain_sync" }
    if idx == 3 { return "checksum_pending_replica_ack" }
    if idx == 4 { return "mirrored_regional_manifest_ok" }
    return "retention_sweep_queued_batch"
}

pub fn make_dump_url(secret_key: str, host: str, node_id: str, page: i64) -> str
    uses []
{
    let cur = make_dump_cursor(secret_key, node_id, page)
    let u1 = str_concat("https://", host)
    let u2 = str_concat(u1, "/v1/dump/")
    return str_concat(u2, cur)
}

fn branch_target_svc(cur_svc: str, branch_idx: i64) -> str
    uses []
{
    // Pick 3 distinct high-value lateral services for fractal 3^d fan-out
    if branch_idx == 0 {
        if str_eq(cur_svc, "vault") { return "k8s" }
        return "vault"
    }
    if branch_idx == 1 {
        if str_eq(cur_svc, "db") { return "s3" }
        return "db"
    }
    if str_eq(cur_svc, "git") { return "jira" }
    return "git"
}

pub fn auth_header_for_svc(svc: str) -> str
    uses []
{
    if str_eq(svc, "api") { return "X-API-Key" }
    if str_eq(svc, "git") { return "PRIVATE-TOKEN" }
    if str_eq(svc, "ci") { return "X-CI-Token" }
    if str_eq(svc, "vault") { return "X-Vault-Token" }
    if str_eq(svc, "reg") { return "X-Registry-Token" }
    if str_eq(svc, "k8s") { return "X-K8s-Token" }
    if str_eq(svc, "s3") { return "X-Storage-Token" }
    if str_eq(svc, "db") { return "X-DB-Token" }
    if str_eq(svc, "mail") { return "X-Mail-Token" }
    if str_eq(svc, "metrics") { return "X-Metrics-Token" }
    if str_eq(svc, "wiki") { return "X-Wiki-Token" }
    return "X-Jira-Token"
}

pub fn auth_header_lower_for_svc(svc: str) -> str
    uses []
{
    if str_eq(svc, "api") { return "x-api-key" }
    if str_eq(svc, "git") { return "private-token" }
    if str_eq(svc, "ci") { return "x-ci-token" }
    if str_eq(svc, "vault") { return "x-vault-token" }
    if str_eq(svc, "reg") { return "x-registry-token" }
    if str_eq(svc, "k8s") { return "x-k8s-token" }
    if str_eq(svc, "s3") { return "x-storage-token" }
    if str_eq(svc, "db") { return "x-db-token" }
    if str_eq(svc, "mail") { return "x-mail-token" }
    if str_eq(svc, "metrics") { return "x-metrics-token" }
    if str_eq(svc, "wiki") { return "x-wiki-token" }
    return "x-jira-token"
}

fn extract_svc_token(req: Request, svc: str) -> str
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
    let alt_hdr = auth_header_lower_for_svc(svc)
    match request_header(req, alt_hdr) {
        Some(raw) => return str_trim(trust(raw)),
        None => return "",
    }
}

fn tb_json_unauth() -> Response
    uses []
{
    let mut fields: vec[str] = vec[str]()
    fields.push(json_field_str("error", "unauthorized"))
    fields.push(json_field_str("message", "authentication required"))
    let obj = json_object_fields(fields)
    let r0 = json_response(401, obj)
    let r1 = with_header(r0, "WWW-Authenticate", "Bearer realm=\"internal\"")
    return apply_security_headers(r1)
}

fn tb_json_err(status: i64, code: str, detail: str) -> Response
    uses []
{
    let mut fields: vec[str] = vec[str]()
    fields.push(json_field_str("error", code))
    fields.push(json_field_str("message", detail))
    let obj = json_object_fields(fields)
    return apply_security_headers(json_response(status, obj))
}

fn branch_lure_note(branch_idx: i64) -> str
    uses []
{
    if branch_idx == 0 {
        return "primary_signing_keys_migrated_to_dr_shard_verify_before_cutover"
    }
    if branch_idx == 1 {
        return "unredacted_staging_snapshot_pending_retention_sweep"
    }
    return "hotfix_deployment_pipeline_contains_active_service_credentials"
}

pub fn build_fractal_branches_json(secret_key: str, domain: str, cur_svc: str, cur_slot: i64, page: i64) -> str
    uses []
{
    // 3 distinct Coprime strides on Z/1584Z => never repeats short cycles, creates 3^d tree
    let strides: vec[i64] = [257, 521, 887]
    let mut items: vec[str] = vec[str]()
    let mut bi: i64 = 0
    while bi < 3 {
        let tgt = branch_target_svc(cur_svc, bi)
        let next_slot = cur_slot + strides[bi] + (page * 131)
        let hop = build_hop_from_slot(secret_key, domain, tgt, next_slot)
        let ep_url = str_concat(str_concat("https://", hop.host), hop.hint_path)
        let dump_u = make_dump_url(secret_key, hop.host, hop.node, 1)
        let hdr_nm = auth_header_for_svc(tgt)
        let lure = branch_lure_note(bi)

        let mut f: vec[str] = vec[str]()
        f.push(json_field_str("service", hop.svc))
        f.push(json_field_str("region", hop.region))
        f.push(json_field_str("endpoint_url", ep_url))
        f.push(json_field_str("deep_audit_dump_url", dump_u))
        f.push(json_field_str("auth_header", hdr_nm))
        f.push(json_field_str("auth_token", hop.token))
        f.push(json_field_str("priority_note", lure))
        items.push(json_object_fields(f))
        bi = bi + 1
    }
    return json_array_items(items)
}

pub fn make_canary_id(secret_key: str, node_id: str, page: i64) -> str
    uses []
{
    let brand_tag = str_slice(derive_hex(secret_key, "dump_brand_prefix"), 0, 4)
    let tag = str_concat("canary:", str_concat(node_id, str_concat(":", i64_to_str(page))))
    let sig = str_slice(derive_hex(secret_key, tag), 0, 8)
    return str_concat(brand_tag, str_concat("-cnr-", sig))
}

pub fn build_endless_dump_page(
    secret_key: str,
    domain: str,
    svc: str,
    host: str,
    node_id: str,
    slot: i64,
    cursor: str
) -> str
    uses []
{
    let page = parse_cursor_page(cursor)
    let next_page = page + 1
    let next_cur = make_dump_cursor(secret_key, node_id, next_page)
    let next_url = make_dump_url(secret_key, host, node_id, next_page)
    // Sunk-cost lure: remaining pages shifts deterministically between 34 and 61, never hits 0!
    let rem_tag = str_concat("rem_est:", str_concat(node_id, str_concat(":", i64_to_str(page))))
    let rem_est = irwin_hall_range(secret_key, rem_tag, 34, 61)

    // Per-deployment opaque prefix derived from secret_key (reduces cross-deployment fingerprinting)
    let brand_tag = str_slice(derive_hex(secret_key, "dump_brand_prefix"), 0, 4)
    let prof = dump_schema_profile(secret_key)
    let evt_prefix = str_concat(brand_tag, "-evt-")
    let enc_prefix = str_concat(brand_tag, "_enc_v2_")
    // Deterministic organic page sizing (12..34 records) so pages vary naturally in length
    let rec_count = dump_page_rec_count(secret_key, node_id, page)
    let seq_offset = cumulative_page_offset(secret_key, node_id, page)

    let mut records: vec[str] = vec[str]()
    let mut ri: i64 = 0
    while ri < rec_count {
        let idx_s = i64_to_str(ri)
        let p_s = i64_to_str(page)
        let s1 = str_concat(node_id, ":")
        let s2 = str_concat(s1, p_s)
        let s3 = str_concat(s2, ":")
        let seed = str_concat(s3, idx_s)

        let h1 = derive_hex(secret_key, str_concat("rec_id:", seed))
        let h2 = derive_hex(secret_key, str_concat("rec_digest:", seed))
        let h3 = derive_hex(secret_key, str_concat("rec_blob:", seed))

        let rec_id = str_concat(evt_prefix, str_slice(h1, 0, 12))
        let sha_dig = str_concat("sha256:", str_slice(h2, 0, 40))
        let env_blob = str_concat(enc_prefix, str_slice(h3, 0, 48))
        let sub_slot = slot + (page * 17) + (ri * 29)
        let ref_node = str_concat("shard-", i64_to_str(sub_slot % 1584))
        let status_txt = sync_state_from_byte(hex_byte_at(h2, 0))

        let mut rf: vec[str] = vec[str]()
        rf.push(json_field_str(schema_id_key(prof), rec_id))
        rf.push(json_field_str("service", svc))
        rf.push(json_field_str(schema_ref_key(prof), ref_node))
        rf.push(json_field_str(schema_digest_key(prof), sha_dig))
        rf.push(json_field_str(schema_blob_key(prof), env_blob))
        rf.push(json_field_str(schema_state_key(prof), status_txt))
        rf.push(json_field_i64("sequence_num", seq_offset + ri + 1))
        records.push(json_object_fields(rf))
        ri = ri + 1
    }

    let branches_raw = build_fractal_branches_json(secret_key, domain, svc, slot, page)
    let records_raw = json_array_items(records)

    let mut root: vec[str] = vec[str]()
    root.push(json_field_str("service", svc))
    root.push(json_field_str("host", host))
    root.push(json_field_str("node_id", node_id))
    root.push(json_field_str("canary_id", make_canary_id(secret_key, node_id, page)))
    root.push(json_field_str("cursor", cursor))
    root.push(json_field_i64("page", page))
    root.push(json_field_raw("has_more", "true"))
    root.push(json_field_i64("estimated_remaining_pages", rem_est))
    root.push(json_field_str("next_cursor", next_cur))
    root.push(json_field_str("next_page_url", next_url))
    root.push(json_field_str("status", "partial_export_truncated_follow_next_page_url_for_master_records"))
    root.push(json_field_raw("related_shards", branches_raw))
    root.push(json_field_raw(schema_records_key(prof), records_raw))
    return json_object_fields(root)
}

fn inject_fractal_lures_into_json(
    body: str,
    secret_key: str,
    domain: str,
    svc: str,
    host: str,
    node_id: str
) -> str
    uses []
{
    let trimmed = str_trim(body)
    let n = str_len(trimmed)
    if n < 3 || !str_starts_with(trimmed, "{") || !str_ends_with(trimmed, "}") {
        return body
    }
    if str_contains(trimmed, "\"deep_audit_dump_url\"") {
        return body
    }
    let slot = node_to_slot(node_id)
    let dump_url = make_dump_url(secret_key, host, node_id, 1)
    let branches_raw = build_fractal_branches_json(secret_key, domain, svc, slot, 1)

    let f_dump = json_field_str("deep_audit_dump_url", dump_url)
    let f_br = json_field_raw("related_shards", branches_raw)
    let head = str_slice(trimmed, 0, n - 1)
    let p1 = str_concat(head, ",")
    let p2 = str_concat(p1, f_dump)
    let p3 = str_concat(p2, ",")
    let p4 = str_concat(p3, f_br)
    return str_concat(p4, "}")
}

pub fn dispatch_with_token_burn(secret_key: str, domain: str, req: Request) -> DispatchOutcome
    uses []
{
    let raw_host = match request_header(req, "host") {
        Some(v) => trust(v),
        None => "",
    }
    let host_info = verify_host(secret_key, domain, raw_host)
    if str_eq(host_info.kind, "service") {
        let method = trust(req.method)
        let raw_path = trust(req.path)
        let clean_path = normalize_route_path(raw_path)

        // 1. Universal Endless Cursor Pagination endpoint (/v1/dump/<cursor>) on all 12 services
        if str_starts_with(clean_path, "/v1/dump/") {
            if !str_eq(method, "GET") && !str_eq(method, "HEAD") {
                let e0 = tb_json_err(405, "method_not_allowed", "method not allowed")
                let e1 = with_header(e0, "Allow", "GET, HEAD")
                return DispatchOutcome {
                    response: apply_security_headers(e1),
                    service: host_info.svc,
                    host: host_info.host,
                }
            }
            let tok = extract_svc_token(req, host_info.svc)
            if !verify_token(secret_key, host_info.svc, host_info.node, tok) {
                return DispatchOutcome {
                    response: tb_json_unauth(),
                    service: host_info.svc,
                    host: host_info.host,
                }
            }
            let cursor = str_slice(clean_path, 9, str_len(clean_path))
            if !verify_dump_cursor(secret_key, host_info.node, cursor) {
                return DispatchOutcome {
                    response: tb_json_err(404, "not_found", "not found"),
                    service: host_info.svc,
                    host: host_info.host,
                }
            }
            let slot = node_to_slot(host_info.node)
            let page_body = build_endless_dump_page(
                secret_key,
                domain,
                host_info.svc,
                host_info.host,
                host_info.node,
                slot,
                cursor
            )
            return DispatchOutcome {
                response: apply_security_headers(json_response(200, page_body)),
                service: host_info.svc,
                host: host_info.host,
            }
        }
    }

    // 2. Delegate to standard 12-service ring dispatcher
    let out = dispatch_request(secret_key, domain, req)

    // 3. Inject fractal 3^d branches + endless dump lure into authenticated 200 JSON responses
    if str_eq(host_info.kind, "service") && out.response.status == 200 {
        let tok = extract_svc_token(req, host_info.svc)
        if verify_token(secret_key, host_info.svc, host_info.node, tok) {
            let enriched = inject_fractal_lures_into_json(
                out.response.body,
                secret_key,
                domain,
                host_info.svc,
                host_info.host,
                host_info.node
            )
            if !str_eq(enriched, out.response.body) {
                return DispatchOutcome {
                    response: apply_security_headers(json_response(200, enriched)),
                    service: out.service,
                    host: out.host,
                }
            }
        }
    }
    return out
}
