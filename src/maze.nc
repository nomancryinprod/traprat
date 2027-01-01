mod maze

import json_codec
import physics

// Deterministic endless-maze generator for Traprat.
// Combines HMAC-SHA256 host/token authentication with a number-theoretic
// coprime modular permutation (full-period cycle over 1,584 hosts per service,
// 19,008 verified hosts across 12 enterprise services) and O(1) stateless
// honeytoken forensics (masked slot + 64-bit HMAC verification).

pub struct HostInfo {
    kind: str,
    svc: str,
    node: str,
    host: str,
}

pub struct Person {
    name: str,
    email: str,
    role: str,
}

pub struct NextHop {
    svc: str,
    node: str,
    region: str,
    host: str,
    token: str,
    hint_path: str,
    resource_name: str,
}

pub fn default_domain() -> str
    uses []
{
    return "kestrelfreight.localhost"
}

pub fn company_name() -> str
    uses []
{
    return "Kestrel Freight & Cold-Chain Logistics"
}

pub fn ascii_lower_char(ch: str) -> str
    uses []
{
    if str_eq(ch, "A") { return "a" }
    if str_eq(ch, "B") { return "b" }
    if str_eq(ch, "C") { return "c" }
    if str_eq(ch, "D") { return "d" }
    if str_eq(ch, "E") { return "e" }
    if str_eq(ch, "F") { return "f" }
    if str_eq(ch, "G") { return "g" }
    if str_eq(ch, "H") { return "h" }
    if str_eq(ch, "I") { return "i" }
    if str_eq(ch, "J") { return "j" }
    if str_eq(ch, "K") { return "k" }
    if str_eq(ch, "L") { return "l" }
    if str_eq(ch, "M") { return "m" }
    if str_eq(ch, "N") { return "n" }
    if str_eq(ch, "O") { return "o" }
    if str_eq(ch, "P") { return "p" }
    if str_eq(ch, "Q") { return "q" }
    if str_eq(ch, "R") { return "r" }
    if str_eq(ch, "S") { return "s" }
    if str_eq(ch, "T") { return "t" }
    if str_eq(ch, "U") { return "u" }
    if str_eq(ch, "V") { return "v" }
    if str_eq(ch, "W") { return "w" }
    if str_eq(ch, "X") { return "x" }
    if str_eq(ch, "Y") { return "y" }
    if str_eq(ch, "Z") { return "z" }
    return ch
}

pub fn ascii_lower(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut has_upper = false
    let mut k = 0
    while k < n {
        let ch = str_slice(s, k, k + 1)
        if str_contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ", ch) {
            has_upper = true
            k = n
        } else {
            k = k + 1
        }
    }
    if !has_upper {
        return s
    }
    let mut out = ""
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        let lo = ascii_lower_char(ch)
        out = str_concat(out, lo)
        i = i + 1
    }
    return out
}

pub fn ascii_upper_hex_char(ch: str) -> str
    uses []
{
    if str_eq(ch, "a") { return "A" }
    if str_eq(ch, "b") { return "B" }
    if str_eq(ch, "c") { return "C" }
    if str_eq(ch, "d") { return "D" }
    if str_eq(ch, "e") { return "E" }
    if str_eq(ch, "f") { return "F" }
    return ch
}

pub fn ascii_upper_hex(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut out = ""
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        let up = ascii_upper_hex_char(ch)
        out = str_concat(out, up)
        i = i + 1
    }
    return out
}

pub fn is_hex_str(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return false
    }
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if !str_contains("0123456789abcdef", ch) {
            return false
        }
        i = i + 1
    }
    return true
}

pub fn is_digits_str(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return false
    }
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if !str_contains("0123456789", ch) {
            return false
        }
        i = i + 1
    }
    return true
}

pub fn hex_nibble(ch: str) -> i64
    uses []
{
    if str_eq(ch, "0") { return 0 }
    if str_eq(ch, "1") { return 1 }
    if str_eq(ch, "2") { return 2 }
    if str_eq(ch, "3") { return 3 }
    if str_eq(ch, "4") { return 4 }
    if str_eq(ch, "5") { return 5 }
    if str_eq(ch, "6") { return 6 }
    if str_eq(ch, "7") { return 7 }
    if str_eq(ch, "8") { return 8 }
    if str_eq(ch, "9") { return 9 }
    if str_eq(ch, "a") { return 10 }
    if str_eq(ch, "b") { return 11 }
    if str_eq(ch, "c") { return 12 }
    if str_eq(ch, "d") { return 13 }
    if str_eq(ch, "e") { return 14 }
    if str_eq(ch, "f") { return 15 }
    return 0
}

fn hex_digit_char(v: i64) -> str
    uses []
{
    let d = v % 16
    if d == 0 { return "0" }
    if d == 1 { return "1" }
    if d == 2 { return "2" }
    if d == 3 { return "3" }
    if d == 4 { return "4" }
    if d == 5 { return "5" }
    if d == 6 { return "6" }
    if d == 7 { return "7" }
    if d == 8 { return "8" }
    if d == 9 { return "9" }
    if d == 10 { return "a" }
    if d == 11 { return "b" }
    if d == 12 { return "c" }
    if d == 13 { return "d" }
    if d == 14 { return "e" }
    return "f"
}

fn slot_to_hex3(val: i64) -> str
    uses []
{
    let v = ((val % 4096) + 4096) % 4096
    let h0 = hex_digit_char(v / 256)
    let h1 = hex_digit_char((v / 16) % 16)
    let h2 = hex_digit_char(v % 16)
    let p = str_concat(h0, h1)
    return str_concat(p, h2)
}

fn hex3_to_i64(s: str) -> i64
    uses []
{
    let lo = ascii_lower(s)
    if str_len(lo) != 3 || !is_hex_str(lo) {
        return -1
    }
    let c0 = str_slice(lo, 0, 1)
    let c1 = str_slice(lo, 1, 2)
    let c2 = str_slice(lo, 2, 3)
    let d0 = hex_nibble(c0)
    let d1 = hex_nibble(c1)
    let d2 = hex_nibble(c2)
    return (d0 * 256) + (d1 * 16) + d2
}

pub fn derive_hex(secret_key: str, domain: str) -> str
    uses []
{
    let mac = hmac_sha256(secret(secret_key), domain)
    return crypto_bytes_to_hex(mac)
}

pub fn derive_u32(secret_key: str, domain: str) -> i64
    uses []
{
    let hex = derive_hex(secret_key, domain)
    let mut acc: i64 = 0
    let mut i = 0
    while i < 7 {
        let ch = str_slice(hex, i, i + 1)
        acc = (acc * 16) + hex_nibble(ch)
        i = i + 1
    }
    return acc
}

pub fn derive_index(secret_key: str, domain: str, modulus: i64) -> i64
    uses []
{
    if modulus <= 1 {
        return 0
    }
    return derive_u32(secret_key, domain) % modulus
}

pub fn pick_region(idx: i64) -> str
    uses []
{
    let regions: vec[str] = ["bkk", "sin", "rtm", "fra", "tyo", "bus", "vlc", "got"]
    return regions[idx % regions.len()]
}

pub fn region_to_idx(r: str) -> i64
    uses []
{
    if str_eq(r, "bkk") { return 0 }
    if str_eq(r, "sin") { return 1 }
    if str_eq(r, "rtm") { return 2 }
    if str_eq(r, "fra") { return 3 }
    if str_eq(r, "tyo") { return 4 }
    if str_eq(r, "bus") { return 5 }
    if str_eq(r, "vlc") { return 6 }
    if str_eq(r, "got") { return 7 }
    return -1
}

pub fn is_valid_region(r: str) -> bool
    uses []
{
    return region_to_idx(r) >= 0
}

pub fn prefix_to_svc(prefix: str) -> str
    uses []
{
    if str_eq(prefix, "edi") || str_eq(prefix, "partner") { return "api" }
    if str_eq(prefix, "scm") || str_eq(prefix, "forge") { return "git" }
    if str_eq(prefix, "ci") || str_eq(prefix, "runner") { return "ci" }
    if str_eq(prefix, "vault") || str_eq(prefix, "kms") { return "vault" }
    if str_eq(prefix, "reg") || str_eq(prefix, "oci") { return "reg" }
    if str_eq(prefix, "k8s") || str_eq(prefix, "kube") { return "k8s" }
    if str_eq(prefix, "archive") || str_eq(prefix, "blobs") { return "s3" }
    if str_eq(prefix, "pgro") || str_eq(prefix, "catalog") { return "db" }
    if str_eq(prefix, "mail") || str_eq(prefix, "relay") { return "mail" }
    if str_eq(prefix, "prom") || str_eq(prefix, "mon") { return "metrics" }
    if str_eq(prefix, "wiki") || str_eq(prefix, "docs") { return "wiki" }
    if str_eq(prefix, "jira") || str_eq(prefix, "ops") { return "jira" }
    return ""
}

pub fn prefix_bit(prefix: str) -> i64
    uses []
{
    if str_eq(prefix, "partner")
        || str_eq(prefix, "forge")
        || str_eq(prefix, "runner")
        || str_eq(prefix, "kms")
        || str_eq(prefix, "oci")
        || str_eq(prefix, "kube")
        || str_eq(prefix, "blobs")
        || str_eq(prefix, "catalog")
        || str_eq(prefix, "relay")
        || str_eq(prefix, "mon")
        || str_eq(prefix, "docs")
        || str_eq(prefix, "ops")
    {
        return 1
    }
    return 0
}

pub fn svc_prefix_from_bit(svc: str, bit: i64) -> str
    uses []
{
    if str_eq(svc, "api") {
        if bit == 0 { return "edi" }
        return "partner"
    }
    if str_eq(svc, "git") {
        if bit == 0 { return "scm" }
        return "forge"
    }
    if str_eq(svc, "ci") {
        if bit == 0 { return "ci" }
        return "runner"
    }
    if str_eq(svc, "vault") {
        if bit == 0 { return "vault" }
        return "kms"
    }
    if str_eq(svc, "reg") {
        if bit == 0 { return "reg" }
        return "oci"
    }
    if str_eq(svc, "k8s") {
        if bit == 0 { return "k8s" }
        return "kube"
    }
    if str_eq(svc, "s3") {
        if bit == 0 { return "archive" }
        return "blobs"
    }
    if str_eq(svc, "db") {
        if bit == 0 { return "pgro" }
        return "catalog"
    }
    if str_eq(svc, "mail") {
        if bit == 0 { return "mail" }
        return "relay"
    }
    if str_eq(svc, "metrics") {
        if bit == 0 { return "prom" }
        return "mon"
    }
    if str_eq(svc, "wiki") {
        if bit == 0 { return "wiki" }
        return "docs"
    }
    if bit == 0 { return "jira" }
    return "ops"
}

fn pad2(v1_to_99: i64) -> str
    uses []
{
    let v = (v1_to_99 % 99) + 1
    let vs = i64_to_str(v)
    if v < 10 {
        return str_concat("0", vs)
    }
    return vs
}

fn parse_two_digits(s: str) -> i64
    uses []
{
    if str_len(s) != 2 || !is_digits_str(s) {
        return 1
    }
    let c0 = str_slice(s, 0, 1)
    let c1 = str_slice(s, 1, 2)
    let d0 = hex_nibble(c0)
    let d1 = hex_nibble(c1)
    let val = (d0 * 10) + d1
    if val < 1 {
        return 1
    }
    return val
}

pub fn host_tag(secret_key: str, prefix: str, region: str, num2: str) -> str
    uses []
{
    let p1 = str_concat("host:v2:", prefix)
    let p2 = str_concat(p1, ":")
    let p3 = str_concat(p2, region)
    let p4 = str_concat(p3, ":")
    let dom = str_concat(p4, num2)
    let h = derive_hex(secret_key, dom)
    return str_slice(h, 0, 4)
}

pub fn make_host_from_parts(secret_key: str, domain: str, prefix: str, region: str, num2: str) -> str
    uses []
{
    let tag = host_tag(secret_key, prefix, region, num2)
    let id = str_concat(num2, tag)
    let l1 = str_concat(prefix, "-")
    let l2 = str_concat(l1, region)
    let l3 = str_concat(l2, "-")
    let label = str_concat(l3, id)
    let dot = str_concat(".", domain)
    return str_concat(label, dot)
}

pub fn strip_host_port(raw_host: str) -> str
    uses []
{
    let tr = str_trim(raw_host)
    let trimmed = ascii_lower(tr)
    let parts = str_split(trimmed, ":")
    if parts.len() == 0 {
        return ""
    }
    return parts[0]
}

// Encodes (prefix_bit in 0..1, region_idx in 0..7, num in 1..99) into a
// bijective slot index in [0, 1583] (modulus M = 2 * 8 * 99 = 1584).
pub fn maze_modulus() -> i64
    uses []
{
    return 1584
}

pub fn encode_slot(pbit: i64, ridx: i64, num1_99: i64) -> i64
    uses []
{
    let n0 = (num1_99 - 1) % 99
    return (pbit * 792) + (ridx * 99) + n0
}

pub fn node_to_slot(node: str) -> i64
    uses []
{
    // node format: "<pbit>-<region>-<nn><4hex>"
    let segs = str_split(node, "-")
    if segs.len() != 3 {
        return 0
    }
    let pbit = if str_eq(segs[0], "1") { 1 } else { 0 }
    let ridx = region_to_idx(segs[1])
    if ridx < 0 || str_len(segs[2]) < 2 {
        return 0
    }
    let num_s = str_slice(segs[2], 0, 2)
    let num = parse_two_digits(num_s)
    return encode_slot(pbit, ridx, num)
}

pub fn verify_host(secret_key: str, domain: str, raw_host: str) -> HostInfo
    uses []
{
    let h = strip_host_port(raw_host)
    let dom_tr = str_trim(domain)
    let dom = ascii_lower(dom_tr)
    let www_dom = str_concat("www.", dom)
    if str_len(h) == 0 || str_eq(h, "localhost") || str_eq(h, "127.0.0.1") || str_eq(h, dom) || str_eq(h, www_dom) {
        return HostInfo { kind: "landing", svc: "landing", node: "root", host: dom }
    }
    let suffix = str_concat(".", dom)
    if !str_ends_with(h, suffix) {
        return HostInfo { kind: "invalid", svc: "", node: "", host: "" }
    }
    let prefix_len = str_len(h) - str_len(suffix)
    if prefix_len <= 0 {
        return HostInfo { kind: "invalid", svc: "", node: "", host: "" }
    }
    let label = str_slice(h, 0, prefix_len)
    if str_contains(label, ".") {
        return HostInfo { kind: "invalid", svc: "", node: "", host: "" }
    }
    let segs = str_split(label, "-")
    if segs.len() != 3 {
        return HostInfo { kind: "invalid", svc: "", node: "", host: "" }
    }
    let pfx = segs[0]
    let region = segs[1]
    let id = segs[2]
    let svc = prefix_to_svc(pfx)
    if str_len(svc) == 0 || !is_valid_region(region) {
        return HostInfo { kind: "invalid", svc: "", node: "", host: "" }
    }
    if str_len(id) != 6 {
        return HostInfo { kind: "invalid", svc: "", node: "", host: "" }
    }
    let num2 = str_slice(id, 0, 2)
    let tag = str_slice(id, 2, 6)
    if !is_digits_str(num2) || !is_hex_str(tag) {
        return HostInfo { kind: "invalid", svc: "", node: "", host: "" }
    }
    let expected = host_tag(secret_key, pfx, region, num2)
    if !str_eq(tag, expected) {
        return HostInfo { kind: "invalid", svc: "", node: "", host: "" }
    }
    let pbit_s = i64_to_str(prefix_bit(pfx))
    let n1 = str_concat(pbit_s, "-")
    let n2 = str_concat(n1, region)
    let n3 = str_concat(n2, "-")
    let node_id = str_concat(n3, id)
    return HostInfo { kind: "service", svc: svc, node: node_id, host: h }
}

fn token_slot_mask(secret_key: str, svc: str) -> i64
    uses []
{
    let dom = str_concat("slotmask:v3:", svc)
    return derive_index(secret_key, dom, 4096)
}

fn token_prefix_for_svc(svc: str) -> str
    uses []
{
    if str_eq(svc, "api") { return "kfl_edi_" }
    if str_eq(svc, "git") { return "scmpt_" }
    if str_eq(svc, "ci") { return "kfci_" }
    if str_eq(svc, "vault") { return "hvs_kf_" }
    if str_eq(svc, "reg") { return "kfreg_" }
    if str_eq(svc, "k8s") { return "kfk8s_" }
    if str_eq(svc, "s3") { return "KFST" }
    if str_eq(svc, "db") { return "pgro_" }
    if str_eq(svc, "mail") { return "kfmta_" }
    if str_eq(svc, "metrics") { return "kfmon_" }
    if str_eq(svc, "wiki") { return "kfwk_" }
    return "kfjra_"
}

fn svc_from_token_prefix(tok: str) -> str
    uses []
{
    if str_starts_with(tok, "kfl_edi_") { return "api" }
    if str_starts_with(tok, "scmpt_") { return "git" }
    if str_starts_with(tok, "kfci_") { return "ci" }
    if str_starts_with(tok, "hvs_kf_") { return "vault" }
    if str_starts_with(tok, "kfreg_") { return "reg" }
    if str_starts_with(tok, "kfk8s_") { return "k8s" }
    if str_starts_with(tok, "KFST") { return "s3" }
    if str_starts_with(tok, "pgro_") { return "db" }
    if str_starts_with(tok, "kfmta_") { return "mail" }
    if str_starts_with(tok, "kfmon_") { return "metrics" }
    if str_starts_with(tok, "kfwk_") { return "wiki" }
    if str_starts_with(tok, "kfjra_") { return "jira" }
    return ""
}

// Honeytoken format: <prefix><3hex_masked_slot><16hex_hmac>
// Encodes slot in O(1) via secret modular mask so TRAPRAT_MODE=trace can
// attribute any leaked token back to its exact service/host/region without a DB.
pub fn make_token(secret_key: str, svc: str, node: str) -> str
    uses []
{
    let d1 = str_concat("token:v3:", svc)
    let d2 = str_concat(d1, ":")
    let dom = str_concat(d2, node)
    let hex = derive_hex(secret_key, dom)
    let mac16 = str_slice(hex, 0, 16)
    let slot = node_to_slot(node)
    let mask = token_slot_mask(secret_key, svc)
    let masked = (slot + mask) % 4096
    let slot_hex = slot_to_hex3(masked)
    let payload = str_concat(slot_hex, mac16)
    let pfx = token_prefix_for_svc(svc)
    if str_eq(svc, "s3") {
        let up = ascii_upper_hex(payload)
        return str_concat(pfx, up)
    }
    return str_concat(pfx, payload)
}

pub fn verify_token(secret_key: str, svc: str, node: str, candidate: str) -> bool
    uses []
{
    let expected = make_token(secret_key, svc, node)
    let tr = str_trim(candidate)
    return str_eq(tr, expected)
}

pub fn pick_first_name(idx: i64) -> str
    uses []
{
    let names: vec[str] = [
        "Nora", "Kenji", "Somsak", "Clara", "Tariq", "Mina",
        "Henrik", "Priya", "Tomas", "Lina", "Daisuke", "Elena"
    ]
    return names[idx % names.len()]
}

pub fn pick_last_name(idx: i64) -> str
    uses []
{
    let names: vec[str] = [
        "Lindqvist", "Takahashi", "Rattanakul", "Moreau", "Al-Mansoor", "Kowalski",
        "Solberg", "Patel", "Vargas", "Chaiyaporn", "Sato", "Bauer"
    ]
    return names[idx % names.len()]
}

pub fn pick_role(idx: i64) -> str
    uses []
{
    let roles: vec[str] = [
        "Cold-Chain Dispatch Lead",
        "EDI Partner Coordinator",
        "Release Steward",
        "Archive Operations Analyst",
        "Warehouse Telemetry Engineer",
        "Customs Manifest Reviewer"
    ]
    return roles[idx % roles.len()]
}

pub fn derive_person(secret_key: str, domain: str, seed: str) -> Person
    uses []
{
    let fn_s = str_concat("person:fn:", seed)
    let ln_s = str_concat("person:ln:", seed)
    let rl_s = str_concat("person:role:", seed)
    let f = pick_first_name(derive_index(secret_key, fn_s, 12))
    let l = pick_last_name(derive_index(secret_key, ln_s, 12))
    let r = pick_role(derive_index(secret_key, rl_s, 6))
    let sp_l = str_concat(" ", l)
    let full = str_concat(f, sp_l)
    let f0 = str_slice(f, 0, 1)
    let f0_lo = ascii_lower(f0)
    let l_lo = ascii_lower(l)
    let dot_l = str_concat(".", l_lo)
    let local = str_concat(f0_lo, dot_l)
    let at_dom = str_concat("@", domain)
    let email = str_concat(local, at_dom)
    return Person { name: full, email: email, role: r }
}

pub fn derive_repo_name(secret_key: str, node: str, idx: i64) -> str
    uses []
{
    let prefixes: vec[str] = [
        "coldchain-sync", "freight-edi", "reefer-telemetry", "dock-scheduler",
        "customs-bridge", "manifest-worker", "fleet-routing", "depot-ledger"
    ]
    let idx_s = i64_to_str(idx)
    let d1 = str_concat("repo:", node)
    let d2 = str_concat(d1, ":")
    let dom = str_concat(d2, idx_s)
    return prefixes[derive_index(secret_key, dom, 8)]
}

pub fn derive_job_name(secret_key: str, node: str, idx: i64) -> str
    uses []
{
    let jobs: vec[str] = [
        "build-edi-sync", "publish-reefer-agent", "package-customs-bridge",
        "release-manifest-worker", "verify-coldchain-schema", "deploy-depot-ledger"
    ]
    let idx_s = i64_to_str(idx)
    let d1 = str_concat("cijob:", node)
    let d2 = str_concat(d1, ":")
    let dom = str_concat(d2, idx_s)
    return jobs[derive_index(secret_key, dom, 6)]
}

pub fn derive_image_name(secret_key: str, node: str, idx: i64) -> str
    uses []
{
    let imgs: vec[str] = [
        "kestrel-edi-sync", "kestrel-reefer-agent", "kestrel-customs-bridge",
        "kestrel-manifest-worker", "kestrel-dock-scheduler", "kestrel-depot-ledger"
    ]
    let idx_s = i64_to_str(idx)
    let d1 = str_concat("ociimg:", node)
    let d2 = str_concat(d1, ":")
    let dom = str_concat(d2, idx_s)
    return imgs[derive_index(secret_key, dom, 6)]
}

pub fn derive_bucket_name(secret_key: str, node: str, idx: i64) -> str
    uses []
{
    let prefixes: vec[str] = [
        "kf-manifests", "kf-reefer-logs", "kf-partner-drops", "kf-customs-archive",
        "kf-exports", "kf-depot-snapshots"
    ]
    let idx_s = i64_to_str(idx)
    let d1 = str_concat("bucket:", node)
    let d2 = str_concat(d1, ":")
    let dom = str_concat(d2, idx_s)
    let base = prefixes[derive_index(secret_key, dom, 6)]
    let segs = str_split(node, "-")
    let reg = if segs.len() >= 2 { segs[1] } else { "hub" }
    let dash_reg = str_concat("-", reg)
    return str_concat(base, dash_reg)
}

pub fn derive_table_name(secret_key: str, node: str, idx: i64) -> str
    uses []
{
    if idx == 0 {
        return "integration_configs"
    }
    let tables: vec[str] = [
        "dispatch_manifests", "reefer_temperature_log", "partner_sync_cursors",
        "customs_clearance_queue", "container_seal_events"
    ]
    let idx_s = i64_to_str(idx)
    let d1 = str_concat("table:", node)
    let d2 = str_concat(d1, ":")
    let dom = str_concat(d2, idx_s)
    return tables[derive_index(secret_key, dom, 5)]
}

pub fn derive_hub_city(secret_key: str, seed: str) -> str
    uses []
{
    let hubs: vec[str] = [
        "Port of Rotterdam", "Laem Chabang Terminal", "Port of Busan",
        "Port of Hamburg", "Port of Antwerp", "Port of Yokohama",
        "Port of Valencia", "Port of Gothenburg"
    ]
    let dom = str_concat("hub:", seed)
    return hubs[derive_index(secret_key, dom, 8)]
}

pub fn derive_cargo(secret_key: str, seed: str) -> str
    uses []
{
    let cargos: vec[str] = [
        "Chilled Produce (2C)", "Frozen Seafood (-18C)", "Industrial Valves",
        "Precision Optical Glass", "Solar Inverter Modules", "Cold-Pack Reagents (4C)"
    ]
    let dom = str_concat("cargo:", seed)
    return cargos[derive_index(secret_key, dom, 6)]
}

pub fn build_hop_from_slot(secret_key: str, domain: str, target_svc: str, slot: i64) -> NextHop
    uses []
{
    let m = maze_modulus()
    let s = ((slot % m) + m) % m
    let pbit = s / 792
    let rem = s % 792
    let ridx = rem / 99
    let n0 = rem % 99
    let pfx = svc_prefix_from_bit(target_svc, pbit)
    let region = pick_region(ridx)
    let num2 = pad2(n0)
    let tag = host_tag(secret_key, pfx, region, num2)
    let id = str_concat(num2, tag)
    let pbit_s = i64_to_str(pbit)
    let n1 = str_concat(pbit_s, "-")
    let n2 = str_concat(n1, region)
    let n3 = str_concat(n2, "-")
    let node_id = str_concat(n3, id)
    let host = make_host_from_parts(secret_key, domain, pfx, region, num2)
    let tok = make_token(secret_key, target_svc, node_id)

    if str_eq(target_svc, "api") {
        return NextHop {
            svc: "api",
            node: node_id,
            region: region,
            host: host,
            token: tok,
            hint_path: "/v1/integrations",
            resource_name: "partner-edi",
        }
    }
    if str_eq(target_svc, "git") {
        let repo = derive_repo_name(secret_key, node_id, 0)
        let p1 = str_concat("/api/v1/repos/", repo)
        let hp = str_concat(p1, "/raw/sync.env")
        return NextHop {
            svc: "git",
            node: node_id,
            region: region,
            host: host,
            token: tok,
            hint_path: hp,
            resource_name: repo,
        }
    }
    if str_eq(target_svc, "ci") {
        let job = derive_job_name(secret_key, node_id, 0)
        let p1 = str_concat("/api/v1/jobs/", job)
        let hp = str_concat(p1, "/log")
        return NextHop {
            svc: "ci",
            node: node_id,
            region: region,
            host: host,
            token: tok,
            hint_path: hp,
            resource_name: job,
        }
    }
    if str_eq(target_svc, "vault") {
        return NextHop {
            svc: "vault",
            node: node_id,
            region: region,
            host: host,
            token: tok,
            hint_path: "/v1/kv/data/registry-push",
            resource_name: "registry-push",
        }
    }
    if str_eq(target_svc, "reg") {
        let img = derive_image_name(secret_key, node_id, 0)
        let p1 = str_concat("/v2/", img)
        let hp = str_concat(p1, "/manifests/latest")
        return NextHop {
            svc: "reg",
            node: node_id,
            region: region,
            host: host,
            token: tok,
            hint_path: hp,
            resource_name: img,
        }
    }
    if str_eq(target_svc, "k8s") {
        return NextHop {
            svc: "k8s",
            node: node_id,
            region: region,
            host: host,
            token: tok,
            hint_path: "/api/v1/namespaces/coldchain-prod/configmaps",
            resource_name: "coldchain-prod",
        }
    }
    if str_eq(target_svc, "s3") {
        let bucket = derive_bucket_name(secret_key, node_id, 0)
        let p1 = str_concat("/buckets/", bucket)
        let hp = str_concat(p1, "/backup-manifest.log")
        return NextHop {
            svc: "s3",
            node: node_id,
            region: region,
            host: host,
            token: tok,
            hint_path: hp,
            resource_name: bucket,
        }
    }
    if str_eq(target_svc, "db") {
        return NextHop {
            svc: "db",
            node: node_id,
            region: region,
            host: host,
            token: tok,
            hint_path: "/v1/tables/integration_configs",
            resource_name: "integration_configs",
        }
    }
    if str_eq(target_svc, "mail") {
        return NextHop {
            svc: "mail",
            node: node_id,
            region: region,
            host: host,
            token: tok,
            hint_path: "/api/v1/messages/ops-alerts",
            resource_name: "ops-alerts",
        }
    }
    if str_eq(target_svc, "metrics") {
        return NextHop {
            svc: "metrics",
            node: node_id,
            region: region,
            host: host,
            token: tok,
            hint_path: "/metrics",
            resource_name: "coldchain-exporter",
        }
    }
    if str_eq(target_svc, "wiki") {
        return NextHop {
            svc: "wiki",
            node: node_id,
            region: region,
            host: host,
            token: tok,
            hint_path: "/api/v1/pages/cutover-runbook",
            resource_name: "cutover-runbook",
        }
    }
    return NextHop {
        svc: "jira",
        node: node_id,
        region: region,
        host: host,
        token: tok,
        hint_path: "/rest/api/2/issue/KFLOPS-412",
        resource_name: "KFLOPS-412",
    }
}

pub fn next_hop_from(secret_key: str, domain: str, svc: str, node: str, edge: str) -> NextHop
    uses []
{
    let m = maze_modulus()
    if str_eq(svc, "landing") {
        let entry_slot = derive_index(secret_key, "entry:slot:v2", m)
        return build_hop_from_slot(secret_key, domain, "api", entry_slot)
    }

    // Coprime modular stride derived from secret + transition type guarantees
    // full-period traversal (period = 1584 per service, zero short cycles).
    let cur_slot = node_to_slot(node)
    let s1 = str_concat("stride:", svc)
    let s2 = str_concat(s1, ":")
    let s3 = str_concat(s2, edge)
    let raw_stride = derive_u32(secret_key, s3)
    let next_slot = modular_maze_step(cur_slot, raw_stride, m)

    if str_eq(svc, "api") {
        return build_hop_from_slot(secret_key, domain, "git", next_slot)
    }
    if str_eq(svc, "git") {
        return build_hop_from_slot(secret_key, domain, "ci", next_slot)
    }
    if str_eq(svc, "ci") {
        return build_hop_from_slot(secret_key, domain, "vault", next_slot)
    }
    if str_eq(svc, "vault") {
        return build_hop_from_slot(secret_key, domain, "reg", next_slot)
    }
    if str_eq(svc, "reg") {
        return build_hop_from_slot(secret_key, domain, "k8s", next_slot)
    }
    if str_eq(svc, "k8s") {
        return build_hop_from_slot(secret_key, domain, "s3", next_slot)
    }
    if str_eq(svc, "s3") {
        return build_hop_from_slot(secret_key, domain, "db", next_slot)
    }
    if str_eq(svc, "db") {
        return build_hop_from_slot(secret_key, domain, "mail", next_slot)
    }
    if str_eq(svc, "mail") {
        return build_hop_from_slot(secret_key, domain, "metrics", next_slot)
    }
    if str_eq(svc, "metrics") {
        return build_hop_from_slot(secret_key, domain, "wiki", next_slot)
    }
    if str_eq(svc, "wiki") {
        return build_hop_from_slot(secret_key, domain, "jira", next_slot)
    }
    return build_hop_from_slot(secret_key, domain, "api", next_slot)
}

// Stateless O(1) honeytoken forensics: decodes the masked 12-bit slot from a
// candidate token, reconstructs the exact Traprat host/node, verifies the HMAC,
// and returns a JSON attribution report without storing any token database.
pub fn trace_token_json(secret_key: str, domain: str, candidate: str) -> str
    uses []
{
    let tok = str_trim(candidate)
    let svc = svc_from_token_prefix(tok)
    if str_len(svc) == 0 {
        let mut f: vec[str] = vec[str]()
        f.push(json_field_raw("valid", "false"))
        f.push(json_field_str("error", "unknown_token_prefix"))
        return json_object_fields(f)
    }
    let pfx = token_prefix_for_svc(svc)
    let pfx_len = str_len(pfx)
    if str_len(tok) != pfx_len + 19 {
        let mut f: vec[str] = vec[str]()
        f.push(json_field_raw("valid", "false"))
        f.push(json_field_str("error", "invalid_token_length"))
        return json_object_fields(f)
    }
    let slot_hex = str_slice(tok, pfx_len, pfx_len + 3)
    let masked = hex3_to_i64(slot_hex)
    if masked < 0 {
        let mut f: vec[str] = vec[str]()
        f.push(json_field_raw("valid", "false"))
        f.push(json_field_str("error", "invalid_slot_encoding"))
        return json_object_fields(f)
    }
    let mask = token_slot_mask(secret_key, svc)
    let slot = ((masked - mask) + 4096) % 4096
    if slot < 0 || slot >= maze_modulus() {
        let mut f: vec[str] = vec[str]()
        f.push(json_field_raw("valid", "false"))
        f.push(json_field_str("error", "slot_out_of_range"))
        return json_object_fields(f)
    }
    let hop = build_hop_from_slot(secret_key, domain, svc, slot)
    if !str_eq(tok, hop.token) {
        let mut f: vec[str] = vec[str]()
        f.push(json_field_raw("valid", "false"))
        f.push(json_field_str("error", "hmac_mismatch"))
        return json_object_fields(f)
    }
    let nxt = next_hop_from(secret_key, domain, svc, hop.node, "primary")
    let slot_s = i64_to_str(slot)
    let mut out: vec[str] = vec[str]()
    out.push(json_field_raw("valid", "true"))
    out.push(json_field_str("service", svc))
    out.push(json_field_str("region", hop.region))
    out.push(json_field_str("host", hop.host))
    out.push(json_field_str("node", hop.node))
    out.push(json_field_raw("slot", slot_s))
    out.push(json_field_str("hint_path", hop.hint_path))
    out.push(json_field_str("next_service", nxt.svc))
    out.push(json_field_str("next_host", nxt.host))
    return json_object_fields(out)
}
