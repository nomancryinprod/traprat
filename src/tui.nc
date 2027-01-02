mod tui

import json_codec

// 100% Pure Nomancry Modern SOC / btop-style Visual ANSI TUI for Traprat.
// Features a sleek command header, live traffic sparkline, token-burn telemetry,
// 12-Service Maze Ring & heatmap, physics gauges, ranked threat-intel agents,
// and a high-density live event stream with 200ms zero-flicker updates.
// Zero Python, zero FFI, zero Proc — preserves nc.toml strict capability sandbox.

struct TuiEvent {
    ts: str,
    status: i64,
    service: str,
    susp: i64,
    tarpit: i64,
    bytes_out: i64,
    is_dump: bool,
    host: str,
    path: str,
    ua: str,
}

struct TuiAgent {
    ua: str,
    total: i64,
    dumps: i64,
    g404: i64,
    a401: i64,
    r429: i64,
    max_susp: i64,
    max_tarpit: i64,
}

struct TuiSvcRow {
    name: str,
    count: i64,
    is_alert: bool,
}

fn ansi_esc() -> str
    uses []
{
    return ""
}

fn c_seq(code: str) -> str
    uses []
{
    let e = ansi_esc()
    let s1 = str_concat(e, "[")
    return str_concat(s1, code)
}

fn c_reset() -> str
    uses []
{
    return c_seq("0m")
}

fn c_wrap(code: str, text: str) -> str
    uses []
{
    let p = c_seq(code)
    let r = c_reset()
    let t1 = str_concat(p, text)
    return str_concat(t1, r)
}

fn repeat_str(unit: str, count: i64) -> str
    uses []
{
    if count <= 0 {
        return ""
    }
    let mut parts: vec[str] = vec[str]()
    let mut i: i64 = 0
    while i < count {
        parts.push(unit)
        i = i + 1
    }
    return str_join(parts, "")
}

fn ascii_trunc(s: str, max_w: i64) -> str
    uses []
{
    if max_w <= 0 {
        return ""
    }
    let n = str_len(s)
    if n <= max_w {
        return s
    }
    if max_w <= 3 {
        return str_slice(s, 0, max_w)
    }
    let head = str_slice(s, 0, max_w - 3)
    return str_concat(head, "...")
}

fn pad_right(s: str, width: i64) -> str
    uses []
{
    let t = ascii_trunc(s, width)
    let rem = width - str_len(t)
    if rem <= 0 {
        return t
    }
    let sp = repeat_str(" ", rem)
    return str_concat(t, sp)
}

fn pad_left(s: str, width: i64) -> str
    uses []
{
    let t = ascii_trunc(s, width)
    let rem = width - str_len(t)
    if rem <= 0 {
        return t
    }
    let sp = repeat_str(" ", rem)
    return str_concat(sp, t)
}

fn pad_center(s: str, width: i64) -> str
    uses []
{
    let t = ascii_trunc(s, width)
    let rem = width - str_len(t)
    if rem <= 0 {
        return t
    }
    let lpad = rem / 2
    let rpad = rem - lpad
    let a = str_concat(repeat_str(" ", lpad), t)
    return str_concat(a, repeat_str(" ", rpad))
}

fn fmt_i64_right(v: i64, width: i64) -> str
    uses []
{
    let s = i64_to_str(v)
    return pad_left(s, width)
}

fn fmt_pct_right(v: i64, width: i64) -> str
    uses []
{
    let s0 = i64_to_str(v)
    let s1 = str_concat(s0, "%")
    return pad_left(s1, width)
}

fn fmt_ms_right(v: i64, width: i64) -> str
    uses []
{
    let s0 = i64_to_str(v)
    let s1 = str_concat(s0, "ms")
    return pad_left(s1, width)
}

fn fmt_bytes_short_right(b: i64, width: i64) -> str
    uses []
{
    if b >= 1048576 {
        let whole = b / 1048576
        let tenths = (b % 1048576) / 104858
        let s1 = str_concat(i64_to_str(whole), ".")
        let s2 = str_concat(s1, i64_to_str(tenths))
        return pad_left(str_concat(s2, "M"), width)
    }
    if b >= 1024 {
        let whole = b / 1024
        let tenths = (b % 1024) / 103
        let s1 = str_concat(i64_to_str(whole), ".")
        let s2 = str_concat(s1, i64_to_str(tenths))
        return pad_left(str_concat(s2, "K"), width)
    }
    let sb = str_concat(i64_to_str(b), "B")
    return pad_left(sb, width)
}

fn fmt_tokens_compact(tok: i64) -> str
    uses []
{
    if tok >= 1000000 {
        let whole = tok / 1000000
        let tenths = (tok % 1000000) / 100000
        let p1 = str_concat(i64_to_str(whole), ".")
        let p2 = str_concat(p1, i64_to_str(tenths))
        return str_concat(p2, "M")
    }
    if tok >= 1000 {
        let whole = tok / 1000
        let tenths = (tok % 1000) / 100
        let p1 = str_concat(i64_to_str(whole), ".")
        let p2 = str_concat(p1, i64_to_str(tenths))
        return str_concat(p2, "k")
    }
    return i64_to_str(tok)
}

fn fmt_cost_usd_3per1m(tok: i64) -> str
    uses []
{
    // Estimated input token drain at $3.00 / 1M tokens (in tenths of a cent = $0.001)
    let mills = (tok * 3) / 1000
    let dollars = mills / 1000
    let rem_m = mills % 1000
    let cents = rem_m / 10
    let c_str = if cents < 10 { str_concat("0", i64_to_str(cents)) } else { i64_to_str(cents) }
    let p1 = str_concat("$", i64_to_str(dollars))
    let p2 = str_concat(p1, ".")
    return str_concat(p2, c_str)
}

fn is_ring_svc(svc: str) -> bool
    uses []
{
    return str_eq(svc, "api") || str_eq(svc, "git") || str_eq(svc, "ci") || str_eq(svc, "vault")
        || str_eq(svc, "reg") || str_eq(svc, "k8s") || str_eq(svc, "s3") || str_eq(svc, "db")
        || str_eq(svc, "mail") || str_eq(svc, "metrics") || str_eq(svc, "wiki") || str_eq(svc, "jira")
}

fn agent_is_blocklist(st: TuiAgent) -> bool
    uses []
{
    return st.max_susp >= 50 || st.g404 >= 1 || st.r429 >= 1
}

fn agent_score(st: TuiAgent) -> i64
    uses []
{
    let blk: i64 = if agent_is_blocklist(st) { 1000000000 } else { 0 }
    return blk + (st.max_susp * 1000000) + ((st.g404 + st.r429) * 10000) + (st.dumps * 500) + (st.a401 * 100) + st.total
}

fn sort_agents_desc(agents_in: vec[TuiAgent]) -> vec[TuiAgent]
    uses []
{
    let mut arr = agents_in
    let n = arr.len()
    let mut i: i64 = 0
    while i < n {
        let mut best = i
        let mut best_sc = agent_score(arr[i])
        let mut j = i + 1
        while j < n {
            let sc = agent_score(arr[j])
            if sc > best_sc {
                best = j
                best_sc = sc
            }
            j = j + 1
        }
        if best != i {
            let tmp = arr[i]
            arr[i] = arr[best]
            arr[best] = tmp
        }
        i = i + 1
    }
    return arr
}

fn init_svc_rows() -> vec[TuiSvcRow]
    uses []
{
    let mut rows: vec[TuiSvcRow] = vec[TuiSvcRow]()
    rows.push(TuiSvcRow { name: "landing", count: 0, is_alert: false })
    rows.push(TuiSvcRow { name: "api", count: 0, is_alert: false })
    rows.push(TuiSvcRow { name: "git", count: 0, is_alert: false })
    rows.push(TuiSvcRow { name: "ci", count: 0, is_alert: false })
    rows.push(TuiSvcRow { name: "vault", count: 0, is_alert: false })
    rows.push(TuiSvcRow { name: "reg", count: 0, is_alert: false })
    rows.push(TuiSvcRow { name: "k8s", count: 0, is_alert: false })
    rows.push(TuiSvcRow { name: "s3", count: 0, is_alert: false })
    rows.push(TuiSvcRow { name: "db", count: 0, is_alert: false })
    rows.push(TuiSvcRow { name: "mail", count: 0, is_alert: false })
    rows.push(TuiSvcRow { name: "metrics", count: 0, is_alert: false })
    rows.push(TuiSvcRow { name: "wiki", count: 0, is_alert: false })
    rows.push(TuiSvcRow { name: "jira", count: 0, is_alert: false })
    rows.push(TuiSvcRow { name: "unknown_host", count: 0, is_alert: true })
    rows.push(TuiSvcRow { name: "rate_limited", count: 0, is_alert: true })
    rows.push(TuiSvcRow { name: "bogon", count: 0, is_alert: true })
    rows.push(TuiSvcRow { name: "pow_required", count: 0, is_alert: true })
    rows.push(TuiSvcRow { name: "global_rate_limited", count: 0, is_alert: true })
    rows.push(TuiSvcRow { name: "global_dump_limited", count: 0, is_alert: true })
    return rows
}

fn svc_count_of(rows: vec[TuiSvcRow], name: str) -> i64
    uses []
{
    let mut i: i64 = 0
    while i < rows.len() {
        if str_eq(rows[i].name, name) {
            return rows[i].count
        }
        i = i + 1
    }
    return 0
}

fn spark_glyph(val: i64, max_val: i64) -> str
    uses []
{
    if val <= 0 || max_val <= 0 {
        return "▁"
    }
    let lvl = (val * 7) / max_val
    if lvl <= 0 { return "▁" }
    if lvl == 1 { return "▂" }
    if lvl == 2 { return "▃" }
    if lvl == 3 { return "▄" }
    if lvl == 4 { return "▅" }
    if lvl == 5 { return "▆" }
    if lvl == 6 { return "▇" }
    return "█"
}

fn build_sparkline(buckets: vec[i64], color_hi: str, color_lo: str) -> str
    uses []
{
    let mut max_v: i64 = 1
    let mut i: i64 = 0
    while i < buckets.len() {
        if buckets[i] > max_v {
            max_v = buckets[i]
        }
        i = i + 1
    }
    let mut parts: vec[str] = vec[str]()
    let mut j: i64 = 0
    while j < buckets.len() {
        let v = buckets[j]
        let g = spark_glyph(v, max_v)
        if v <= 0 {
            parts.push(c_wrap("38;5;238m", g))
        } else {
            let col = if (v * 2) >= max_v { color_hi } else { color_lo }
            parts.push(c_wrap(col, g))
        }
        j = j + 1
    }
    return str_join(parts, "")
}

fn make_btop_bar(val: i64, max_val: i64, width: i64, color_code: str) -> str
    uses []
{
    if val <= 0 || max_val <= 0 {
        let empty = repeat_str("─", width)
        return c_wrap("38;5;238m", empty)
    }
    let mut filled = (val * width + (max_val / 2)) / max_val
    if filled < 1 {
        filled = 1
    }
    if filled > width {
        filled = width
    }
    let full_s = repeat_str("━", filled)
    let rem_s = repeat_str("─", width - filled)
    let f_col = c_wrap(color_code, full_s)
    let r_col = c_wrap("38;5;238m", rem_s)
    return str_concat(f_col, r_col)
}

fn make_block_bar(val: i64, max_val: i64, width: i64, color_code: str) -> str
    uses []
{
    if val <= 0 || max_val <= 0 {
        let empty = repeat_str("░", width)
        return c_wrap("38;5;238m", empty)
    }
    let mut filled = (val * width + (max_val / 2)) / max_val
    if filled < 1 {
        filled = 1
    }
    if filled > width {
        filled = width
    }
    let full_s = repeat_str("█", filled)
    let rem_s = repeat_str("░", width - filled)
    let f_col = c_wrap(color_code, full_s)
    let r_col = c_wrap("38;5;238m", rem_s)
    return str_concat(f_col, r_col)
}

// Render an exact 11-column visual service node chip with heat coloring
fn ring_node_chip(name: str, count: i64, max_ring: i64, latest_svc: str) -> str
    uses []
{
    let is_latest = str_eq(name, latest_svc)
    let label_core = str_concat(str_concat(name, ":"), i64_to_str(count))
    let inner = ascii_trunc(label_core, 9)
    let raw = str_concat(str_concat("[", inner), "]")
    let padded = pad_center(raw, 11)
    if is_latest {
        return c_wrap("1;38;5;16;48;5;39m", padded)
    }
    if count > 0 {
        if max_ring > 0 && (count * 2) >= max_ring {
            return c_wrap("1;38;5;214m", padded)
        }
        return c_wrap("1;38;5;111m", padded)
    }
    return c_wrap("38;5;240m", padded)
}

fn filter_matches(ev: TuiEvent, filter_mode: str) -> bool
    uses []
{
    if str_eq(filter_mode, "susp") {
        return ev.susp >= 50 || ev.tarpit > 0
    }
    if str_eq(filter_mode, "err") {
        return ev.status == 401 || ev.status == 404 || ev.status == 428 || ev.status == 429
    }
    if str_eq(filter_mode, "ring") {
        return is_ring_svc(ev.service)
    }
    if str_eq(filter_mode, "dump") {
        return ev.is_dump
    }
    if str_eq(filter_mode, "bogon") {
        return str_eq(ev.service, "bogon") || str_eq(ev.service, "unknown_host")
    }
    return true
}

fn filter_label(filter_mode: str) -> str
    uses []
{
    if str_eq(filter_mode, "susp") {
        return "SUSPICIOUS"
    }
    if str_eq(filter_mode, "err") {
        return "401/404/428/429"
    }
    if str_eq(filter_mode, "ring") {
        return "12-SVC RING"
    }
    if str_eq(filter_mode, "dump") {
        return "TOKEN BURN"
    }
    if str_eq(filter_mode, "bogon") {
        return "BOGON/404"
    }
    return "ALL EVENTS"
}

fn short_time(ts: str) -> str
    uses []
{
    if str_len(ts) >= 19 {
        return str_slice(ts, 11, 19)
    }
    return pad_right(ts, 8)
}

fn box_top(title: str, inner_w: i64, border_col: str, title_col: str) -> str
    uses []
{
    let tlen = str_len(title)
    let dash_rem = inner_w - tlen - 3
    let left_c = c_wrap(border_col, "╭─ ")
    let mid_t = c_wrap(title_col, title)
    let right_dash = repeat_str("─", dash_rem)
    let r1 = str_concat(" ", right_dash)
    let r2 = str_concat(r1, "╮")
    let right_c = c_wrap(border_col, r2)
    let a1 = str_concat(left_c, mid_t)
    return str_concat(a1, right_c)
}

fn box_top_dual(left_title: str, right_tag: str, inner_w: i64, border_col: str, left_col: str, right_col: str) -> str
    uses []
{
    let mid_dashes = inner_w - str_len(left_title) - str_len(right_tag) - 6
    let d_cnt = if mid_dashes < 1 { 1 } else { mid_dashes }
    let p1 = c_wrap(border_col, "╭─ ")
    let p2 = c_wrap(left_col, left_title)
    let p3 = c_wrap(border_col, str_concat(str_concat(" ", repeat_str("─", d_cnt)), " "))
    let p4 = c_wrap(right_col, right_tag)
    let p5 = c_wrap(border_col, " ─╮")
    let a1 = str_concat(p1, p2)
    let a2 = str_concat(a1, p3)
    let a3 = str_concat(a2, p4)
    return str_concat(a3, p5)
}

fn box_bottom(inner_w: i64, border_col: str) -> str
    uses []
{
    let dashes = repeat_str("─", inner_w)
    let b1 = str_concat("╰", dashes)
    let b2 = str_concat(b1, "╯")
    return c_wrap(border_col, b2)
}

fn add_unique_host(hosts_in: vec[str], h: str) -> vec[str]
    uses []
{
    let mut arr = hosts_in
    if str_len(h) == 0 || arr.len() >= 512 {
        return arr
    }
    let mut i: i64 = 0
    while i < arr.len() {
        if str_eq(arr[i], h) {
            return arr
        }
        i = i + 1
    }
    arr.push(h)
    return arr
}

pub fn render_tui_frame(
    raw_jsonl: str,
    events_path: str,
    filter_mode: str,
    clock_utc: str,
    is_live: bool,
    refresh_ms: i64,
    new_count: i64
) -> str
    uses []
{
    let lines_in = str_split(raw_jsonl, "\n")
    let mut svc_rows = init_svc_rows()
    let mut agents: vec[TuiAgent] = vec[TuiAgent]()
    let mut all_events: vec[TuiEvent] = vec[TuiEvent]()
    let mut unique_hosts: vec[str] = vec[str]()

    // 16-bucket sparkline of event density across parsed log timeline
    let mut spark_buckets: vec[i64] = vec[i64]()
    let mut sb_i: i64 = 0
    while sb_i < 16 {
        spark_buckets.push(0)
        sb_i = sb_i + 1
    }

    let mut total_events: i64 = 0
    let mut total_404: i64 = 0
    let mut total_401: i64 = 0
    let mut total_429: i64 = 0
    let mut total_428: i64 = 0
    let mut total_bogon: i64 = 0
    let mut total_dumps: i64 = 0
    let mut max_susp: i64 = 0
    let mut max_tarpit: i64 = 0
    let mut total_bytes_out: i64 = 0
    let mut latest_svc = "landing"
    let mut latest_host = "-"

    let total_raw_lines = if lines_in.len() > 0 { lines_in.len() } else { 1 }

    let mut i: i64 = 0
    while i < lines_in.len() {
        let ln = str_trim(lines_in[i])
        if str_len(ln) > 2 && json_validate(ln) {
            total_events = total_events + 1
            let b_idx = (i * 16) / total_raw_lines
            let safe_b = if b_idx >= 16 { 15 } else { b_idx }
            spark_buckets[safe_b] = spark_buckets[safe_b] + 1

            let ts = match json_get_str_field(ln, "ts") { Some(v) => v, None => "" }
            let svc = match json_get_str_field(ln, "service") { Some(v) => v, None => "unknown" }
            let host = match json_get_str_field(ln, "host") { Some(v) => v, None => "" }
            let path = match json_get_str_field(ln, "path") { Some(v) => v, None => "/" }
            let raw_ua = match json_get_str_field(ln, "user_agent") { Some(v) => v, None => "" }
            let ua = if str_len(raw_ua) > 0 { raw_ua } else { "(empty)" }
            let status = match json_get_i64_field(ln, "status") { Some(v) => v, None => 0 }
            let susp = match json_get_i64_field(ln, "suspicion_pct") { Some(v) => v, None => 0 }
            let tarpit = match json_get_i64_field(ln, "tarpit_ms") { Some(v) => v, None => 0 }
            let b_out = match json_get_i64_field(ln, "bytes_out") { Some(v) => v, None => 0 }
            if b_out > 0 {
                total_bytes_out = total_bytes_out + b_out
            }
            let is_dump = str_contains(path, "/v1/dump/")
            if is_dump && status == 200 {
                total_dumps = total_dumps + 1
            }
            latest_svc = svc
            if str_len(host) > 0 {
                latest_host = host
                if is_ring_svc(svc) || str_eq(svc, "landing") {
                    unique_hosts = add_unique_host(unique_hosts, host)
                }
            }

            let add_404: i64 = if status == 404 && str_eq(svc, "unknown_host") { 1 } else { 0 }
            let add_401: i64 = if status == 401 { 1 } else { 0 }
            let add_429: i64 = if status == 429 { 1 } else { 0 }
            let add_428: i64 = if status == 428 || str_eq(svc, "pow_required") { 1 } else { 0 }
            let add_bogon: i64 = if str_eq(svc, "bogon") { 1 } else { 0 }
            let add_dump: i64 = if is_dump && status == 200 { 1 } else { 0 }
            total_404 = total_404 + add_404
            total_401 = total_401 + add_401
            total_429 = total_429 + add_429
            total_428 = total_428 + add_428
            total_bogon = total_bogon + add_bogon
            if susp > max_susp {
                max_susp = susp
            }
            if tarpit > max_tarpit {
                max_tarpit = tarpit
            }

            let mut si: i64 = 0
            while si < svc_rows.len() {
                if str_eq(svc_rows[si].name, svc) {
                    let cur = svc_rows[si]
                    svc_rows[si] = TuiSvcRow {
                        name: cur.name,
                        count: cur.count + 1,
                        is_alert: cur.is_alert,
                    }
                    si = svc_rows.len()
                } else {
                    si = si + 1
                }
            }

            let mut found: i64 = -1
            let mut ai: i64 = 0
            while ai < agents.len() {
                if str_eq(agents[ai].ua, ua) {
                    found = ai
                    ai = agents.len()
                } else {
                    ai = ai + 1
                }
            }
            if found >= 0 {
                let c = agents[found]
                let ms = if susp > c.max_susp { susp } else { c.max_susp }
                let mt = if tarpit > c.max_tarpit { tarpit } else { c.max_tarpit }
                agents[found] = TuiAgent {
                    ua: c.ua,
                    total: c.total + 1,
                    dumps: c.dumps + add_dump,
                    g404: c.g404 + add_404,
                    a401: c.a401 + add_401,
                    r429: c.r429 + add_429,
                    max_susp: ms,
                    max_tarpit: mt,
                }
            } else {
                agents.push(TuiAgent {
                    ua: ua,
                    total: 1,
                    dumps: add_dump,
                    g404: add_404,
                    a401: add_401,
                    r429: add_429,
                    max_susp: susp,
                    max_tarpit: tarpit,
                })
            }

            let ev = TuiEvent {
                ts: ts,
                status: status,
                service: svc,
                susp: susp,
                tarpit: tarpit,
                bytes_out: b_out,
                is_dump: is_dump,
                host: host,
                path: path,
                ua: ua,
            }
            if filter_matches(ev, filter_mode) {
                all_events.push(ev)
            }
        }
        i = i + 1
    }

    let sorted_agents = sort_agents_desc(agents)
    let mut blk_count: i64 = 0
    let mut bi: i64 = 0
    while bi < sorted_agents.len() {
        if agent_is_blocklist(sorted_agents[bi]) {
            blk_count = blk_count + 1
        }
        bi = bi + 1
    }

    let mut max_ring_cnt: i64 = 1
    let mut ri: i64 = 0
    while ri < svc_rows.len() {
        if is_ring_svc(svc_rows[ri].name) && svc_rows[ri].count > max_ring_cnt {
            max_ring_cnt = svc_rows[ri].count
        }
        ri = ri + 1
    }

    // Modern btop-style dark slate + cobalt/emerald/amber/crimson palette
    let col_bdr = "38;5;239m"
    let col_bdr_hi = "38;5;68m"
    let col_accent = "1;38;5;75m"
    let col_ok = "38;5;78m"
    let col_ok_b = "1;38;5;78m"
    let col_warn = "38;5;214m"
    let col_err = "1;38;5;203m"
    let col_dump = "38;5;141m"
    let col_dim = "38;5;244m"
    let col_muted = "38;5;248m"
    let col_white = "1;38;5;255m"
    let col_arrow = "38;5;68m"
    let vbar = c_wrap(col_bdr, "│")
    let bv = c_wrap(col_bdr_hi, "│")

    let mut out: vec[str] = vec[str]()

    // =========================================================================
    // 1. SLEEK BTOP COMMAND HEADER (136 cols, inner = 134, compact 4 lines)
    // =========================================================================
    let badge_txt = if is_live {
        if new_count > 0 { "● LIVE +RX" } else { "● LIVE    " }
    } else {
        "● SNAPSHOT"
    }
    let badge_col = if is_live {
        if new_count > 0 { "1;38;5;226m" } else { col_ok_b }
    } else {
        col_warn
    }
    let flbl = filter_label(filter_mode)
    let ctime = short_time(clock_utc)
    let delta_tag = if new_count > 0 {
        str_concat(str_concat(" (+", i64_to_str(new_count)), " new)")
    } else {
        ""
    }

    let est_tokens = total_bytes_out / 4
    let kb_out = total_bytes_out / 1024
    let tok_s = fmt_tokens_compact(est_tokens)
    let cost_s = fmt_cost_usd_3per1m(est_tokens)

    let hdr_right_tag = str_concat(str_concat("UTC ", ctime), str_concat(" | ", str_concat(i64_to_str(refresh_ms), "ms")))
    out.push(box_top_dual("TRAPRAT VISUAL SOC", hdr_right_tag, 134, col_bdr_hi, col_accent, col_muted))

    // Row 1 (inner = 134): " " (1) + badge (10) + "  " (2) + left info (57) + right TokenBurn telemetry (64) = 134
    let h1_badge = str_concat(str_concat(" ", c_wrap(badge_col, badge_txt)), "  ")
    let h1_mid_raw = str_concat(str_concat("Pure NC | 19,008 HMAC Hosts | ", flbl), delta_tag)
    let h1_mid = c_wrap(col_white, pad_right(h1_mid_raw, 57))
    let h1_tb_a = str_concat("TokenBurn : ~", tok_s)
    let h1_tb_b = str_concat(str_concat(h1_tb_a, " tok | "), str_concat(i64_to_str(kb_out), " KB served | Est. Drain: "))
    let h1_tb_c = str_concat(h1_tb_b, cost_s)
    let h1_tb_col = if est_tokens > 0 { "1;38;5;214m" } else { col_dim }
    let h1_right = c_wrap(h1_tb_col, pad_left(str_concat(h1_tb_c, " "), 64))
    out.push(str_concat(str_concat(bv, h1_badge), str_concat(str_concat(h1_mid, h1_right), bv)))

    // Row 2 (inner = 134): Sparkline + live focus host (10 + 16 + 3 + 31 + 11 + 63 = 134)
    let spark_s = build_sparkline(spark_buckets, "38;5;75m", "38;5;61m")
    let h2_a = c_wrap(col_muted, " Activity ")
    let h2_b = c_wrap(col_dim, " │ ")
    let h2_hosts = str_concat(str_concat("Hosts: ", i64_to_str(unique_hosts.len())), str_concat("  DumpPages: ", i64_to_str(total_dumps)))
    let h2_c = c_wrap("1;38;5;141m", pad_right(h2_hosts, 31))
    let h2_d = c_wrap(col_dim, " │ Latest: ")
    let h2_e = c_wrap("38;5;117m", pad_right(latest_host, 63))
    let h2_line = str_concat(str_concat(str_concat(h2_a, spark_s), h2_b), str_concat(str_concat(h2_c, h2_d), h2_e))
    out.push(str_concat(str_concat(bv, h2_line), bv))
    out.push(box_bottom(134, col_bdr_hi))

    // =========================================================================
    // 2. KPI CARDS ROW (33 + 1 + 33 + 1 + 34 + 1 + 33 = 136 cols)
    // =========================================================================
    let kt1 = str_concat(box_top("TRAFFIC & HOSTS", 31, col_bdr, col_accent), " ")
    let kt2 = str_concat(kt1, box_top("DEFENSE & SHED", 31, col_bdr, col_accent))
    let kt3 = str_concat(kt2, " ")
    let kt4 = str_concat(kt3, box_top("PHYSICS & TARPIT", 32, col_bdr, col_accent))
    let kt5 = str_concat(kt4, " ")
    out.push(str_concat(kt5, box_top("THREAT INTEL", 31, col_bdr, col_accent)))

    let c1_s = str_concat(str_concat(" Total: ", i64_to_str(total_events)), str_concat("  404-Guess: ", i64_to_str(total_404)))
    let c1_row = str_concat(str_concat(vbar, c_wrap(col_white, pad_right(c1_s, 31))), vbar)

    let c2_s = str_concat(str_concat(" 401:", i64_to_str(total_401)), str_concat(" 429:", str_concat(i64_to_str(total_429), str_concat(" PoW:", str_concat(i64_to_str(total_428), str_concat(" Bgn:", i64_to_str(total_bogon)))))))
    let c2_col = if total_429 > 0 || total_428 > 0 { col_err } else { col_warn }
    let c2_row = str_concat(str_concat(vbar, c_wrap(c2_col, pad_right(c2_s, 31))), vbar)

    let c3_s = str_concat(str_concat(" MaxSusp: ", i64_to_str(max_susp)), str_concat("%  Tarpit: ", str_concat(i64_to_str(max_tarpit), "ms")))
    let c3_col = if max_susp >= 70 { col_err } else { if max_susp >= 40 { col_warn } else { col_dump } }
    let c3_row = str_concat(str_concat(vbar, c_wrap(c3_col, pad_right(c3_s, 32))), vbar)

    let c4_s = str_concat(str_concat(" Blocklist: ", i64_to_str(blk_count)), str_concat("  Tracked: ", i64_to_str(sorted_agents.len())))
    let c4_col = if blk_count > 0 { col_err } else { col_ok_b }
    let c4_row = str_concat(str_concat(vbar, c_wrap(c4_col, pad_right(c4_s, 31))), vbar)

    let km1 = str_concat(str_concat(c1_row, " "), c2_row)
    let km2 = str_concat(str_concat(km1, " "), c3_row)
    out.push(str_concat(str_concat(km2, " "), c4_row))

    let kb1 = str_concat(str_concat(box_bottom(31, col_bdr), " "), box_bottom(31, col_bdr))
    let kb2 = str_concat(str_concat(kb1, " "), box_bottom(32, col_bdr))
    out.push(str_concat(str_concat(kb2, " "), box_bottom(31, col_bdr)))

    // =========================================================================
    // 3. DUAL-PANE BTOP WORKSPACE:
    //    Left  = 64 total (62 inner) -> 12-SERVICE MAZE RING & HEATMAP (11 rows)
    //    Gap   = 1
    //    Right = 71 total (69 inner) -> PHYSICS GAUGES & TOP AGENTS (11 rows)
    // =========================================================================
    let m_left_top = box_top_dual("12-SERVICE MAZE TOPOLOGY", str_concat("active: ", latest_svc), 62, col_bdr, col_accent, col_muted)
    let m_right_top = box_top_dual("PHYSICS GAUGES & TOP AGENTS", str_concat(i64_to_str(blk_count), " blocklist"), 69, col_bdr, col_accent, if blk_count > 0 { col_err } else { col_ok })
    out.push(str_concat(str_concat(m_left_top, " "), m_right_top))

    let mut left_lines: vec[str] = vec[str]()
    let ar_r = c_wrap(col_arrow, " ──▶ ")
    let ar_l = c_wrap(col_arrow, " ◀── ")
    let ar_up = c_wrap(col_arrow, "▲")
    let ar_dn = c_wrap(col_arrow, "▼")
    let ar_vl = c_wrap(col_arrow, "│")

    // L0: api -> git -> ci -> vault (2 + 11 + 5 + 11 + 5 + 11 + 5 + 11 + 1 = 62)
    let n_api = ring_node_chip("api", svc_count_of(svc_rows, "api"), max_ring_cnt, latest_svc)
    let n_git = ring_node_chip("git", svc_count_of(svc_rows, "git"), max_ring_cnt, latest_svc)
    let n_ci = ring_node_chip("ci", svc_count_of(svc_rows, "ci"), max_ring_cnt, latest_svc)
    let n_vault = ring_node_chip("vault", svc_count_of(svc_rows, "vault"), max_ring_cnt, latest_svc)
    let l0_a = str_concat(str_concat("  ", n_api), ar_r)
    let l0_b = str_concat(str_concat(l0_a, n_git), ar_r)
    let l0_c = str_concat(str_concat(l0_b, n_ci), ar_r)
    left_lines.push(str_concat(str_concat(l0_c, n_vault), " "))

    // L1: vertical connectors (7 + 1 + 46 + 1 + 7 = 62)
    let sp7 = repeat_str(" ", 7)
    let sp46 = repeat_str(" ", 46)
    left_lines.push(str_concat(str_concat(str_concat(sp7, ar_up), sp46), str_concat(ar_vl, sp7)))

    // L2: center hub top (7 + 1 + 10 + 26 + 10 + 1 + 7 = 62)
    let land_col = if str_eq(latest_svc, "landing") { "1;38;5;226m" } else { col_bdr_hi }
    let sp10 = repeat_str(" ", 10)
    let cbox_top = c_wrap(land_col, "╭────────────────────────╮")
    left_lines.push(str_concat(str_concat(str_concat(sp7, ar_vl), sp10), str_concat(str_concat(cbox_top, sp10), str_concat(ar_dn, sp7))))

    // L3: jira | landing + dump counter | reg (2 + 11 + 5 + 1 + 24 + 1 + 6 + 11 + 1 = 62)
    let n_jira = ring_node_chip("jira", svc_count_of(svc_rows, "jira"), max_ring_cnt, latest_svc)
    let n_reg = ring_node_chip("reg", svc_count_of(svc_rows, "reg"), max_ring_cnt, latest_svc)
    let land_txt = str_concat(str_concat("landing:", i64_to_str(svc_count_of(svc_rows, "landing"))), str_concat("  dump:", i64_to_str(total_dumps)))
    let land_mid = c_wrap(if str_eq(latest_svc, "landing") { "1;38;5;16;48;5;226m" } else { "1;38;5;117m" }, pad_center(land_txt, 24))
    let land_v = c_wrap(land_col, "│")
    let l3_a = str_concat(str_concat("  ", n_jira), repeat_str(" ", 5))
    let l3_b = str_concat(str_concat(l3_a, land_v), str_concat(land_mid, land_v))
    let l3_c = str_concat(str_concat(l3_b, repeat_str(" ", 6)), n_reg)
    left_lines.push(str_concat(l3_c, " "))

    // L4: center hub bottom (7 + 1 + 10 + 26 + 10 + 1 + 7 = 62)
    let cbox_bot = c_wrap(land_col, "╰────────────────────────╯")
    left_lines.push(str_concat(str_concat(str_concat(sp7, ar_up), sp10), str_concat(str_concat(cbox_bot, sp10), str_concat(ar_vl, sp7))))

    // L5: vertical connectors
    left_lines.push(str_concat(str_concat(str_concat(sp7, ar_vl), sp46), str_concat(ar_dn, sp7)))

    // L6: wiki | [404:N] [429:N] [bgn:N] | k8s (2 + 11 + 2 + 10 + 1 + 10 + 1 + 10 + 3 + 11 + 1 = 62)
    let n_wiki = ring_node_chip("wiki", svc_count_of(svc_rows, "wiki"), max_ring_cnt, latest_svc)
    let n_k8s = ring_node_chip("k8s", svc_count_of(svc_rows, "k8s"), max_ring_cnt, latest_svc)
    let unk_cnt = svc_count_of(svc_rows, "unknown_host")
    let rl_cnt = svc_count_of(svc_rows, "rate_limited") + svc_count_of(svc_rows, "global_rate_limited") + svc_count_of(svc_rows, "global_dump_limited")
    let bgn_cnt = svc_count_of(svc_rows, "bogon")
    let a404_c = c_wrap(if str_eq(latest_svc, "unknown_host") { "1;38;5;255;48;5;196m" } else { if unk_cnt > 0 { col_err } else { col_dim } }, pad_center(str_concat(str_concat("[404:", i64_to_str(unk_cnt)), "]"), 10))
    let a429_c = c_wrap(if str_eq(latest_svc, "rate_limited") { "1;38;5;255;48;5;196m" } else { if rl_cnt > 0 { col_err } else { col_dim } }, pad_center(str_concat(str_concat("[429:", i64_to_str(rl_cnt)), "]"), 10))
    let abgn_c = c_wrap(if str_eq(latest_svc, "bogon") { "1;38;5;16;48;5;214m" } else { if bgn_cnt > 0 { col_warn } else { col_dim } }, pad_center(str_concat(str_concat("[bgn:", i64_to_str(bgn_cnt)), "]"), 10))
    let l6_a = str_concat(str_concat("  ", n_wiki), "  ")
    let l6_b = str_concat(str_concat(l6_a, a404_c), " ")
    let l6_c = str_concat(str_concat(l6_b, a429_c), " ")
    let l6_d = str_concat(str_concat(l6_c, abgn_c), "   ")
    left_lines.push(str_concat(str_concat(l6_d, n_k8s), " "))

    // L7-L8: vertical connectors
    left_lines.push(str_concat(str_concat(str_concat(sp7, ar_up), sp46), str_concat(ar_vl, sp7)))
    left_lines.push(str_concat(str_concat(str_concat(sp7, ar_vl), sp46), str_concat(ar_dn, sp7)))

    // L9: metrics <- mail <- db <- s3 (2 + 11 + 5 + 11 + 5 + 11 + 5 + 11 + 1 = 62)
    let n_met = ring_node_chip("metrics", svc_count_of(svc_rows, "metrics"), max_ring_cnt, latest_svc)
    let n_mail = ring_node_chip("mail", svc_count_of(svc_rows, "mail"), max_ring_cnt, latest_svc)
    let n_db = ring_node_chip("db", svc_count_of(svc_rows, "db"), max_ring_cnt, latest_svc)
    let n_s3 = ring_node_chip("s3", svc_count_of(svc_rows, "s3"), max_ring_cnt, latest_svc)
    let l9_a = str_concat(str_concat("  ", n_met), ar_l)
    let l9_b = str_concat(str_concat(l9_a, n_mail), ar_l)
    let l9_c = str_concat(str_concat(l9_b, n_db), ar_l)
    left_lines.push(str_concat(str_concat(l9_c, n_s3), " "))

    // L10: sleek legend (2 + 8 + 1 + 6 + 1 + 7 + 1 + 36 = 62)
    let lg1 = c_wrap("1;38;5;16;48;5;39m", " LATEST ")
    let lg2 = c_wrap("1;38;5;214m", " [hot]")
    let lg3 = c_wrap("1;38;5;111m", " [warm]")
    let lg4 = c_wrap(col_dim, pad_right("  O(1) RAM | Coprime 1,584/svc", 36))
    left_lines.push(str_concat(str_concat(str_concat("  ", lg1), str_concat(" ", lg2)), str_concat(str_concat(" ", lg3), str_concat(" ", lg4))))

    // Build Right 11 rows (EXACTLY 69 visible columns!)
    let mut right_lines: vec[str] = vec[str]()

    // R0: Suspicion btop gauge (12 + 30 + 27 = 69)
    let s_col = if max_susp >= 70 { col_err } else { if max_susp >= 40 { col_warn } else { col_ok } }
    let s_lvl = if max_susp >= 70 { "CRITICAL" } else { if max_susp >= 40 { "ELEVATED" } else { "NOMINAL " } }
    let s_bar = make_btop_bar(max_susp, 100, 30, s_col)
    let r0_a = c_wrap(col_muted, " SUSPICION  ")
    let r0_b = str_concat(str_concat(" ", fmt_pct_right(max_susp, 4)), str_concat("  ", s_lvl))
    let r0_c = c_wrap(s_col, pad_right(r0_b, 27))
    right_lines.push(str_concat(str_concat(r0_a, s_bar), r0_c))

    // R1: Tarpit btop gauge (12 + 30 + 27 = 69)
    let t_bar = make_btop_bar(max_tarpit, 200, 30, "38;5;75m")
    let r1_a = c_wrap(col_muted, " TARPIT     ")
    let r1_b = str_concat(str_concat(" ", fmt_ms_right(max_tarpit, 5)), " / 200ms Little")
    let r1_c = c_wrap("38;5;117m", pad_right(r1_b, 27))
    right_lines.push(str_concat(str_concat(r1_a, t_bar), r1_c))

    // R2: Dump-burn share gauge (12 + 30 + 27 = 69)
    let dump_pct: i64 = if total_events > 0 { (total_dumps * 100) / total_events } else { 0 }
    let d_bar = make_btop_bar(dump_pct, 100, 30, "38;5;141m")
    let r2_a = c_wrap(col_muted, " DUMP BURN  ")
    let r2_b = str_concat(str_concat(" ", fmt_pct_right(dump_pct, 4)), str_concat("  ", str_concat(i64_to_str(total_dumps), " pages")))
    let r2_c = c_wrap(col_dump, pad_right(r2_b, 27))
    right_lines.push(str_concat(str_concat(r2_a, d_bar), r2_c))

    // R3: subtle divider (69 cols)
    right_lines.push(c_wrap(col_bdr, repeat_str("─", 69)))

    // R4: Top visitors header (69 cols)
    right_lines.push(c_wrap("1;38;5;248m", pad_right(" STATUS    REQ  DMP 404 429 SUSP  METER    USER-AGENT", 69)))

    // R5..R10: Top 6 visitors with smooth block meter (8 cols)
    let mut vi: i64 = 0
    while vi < 6 {
        if vi < sorted_agents.len() {
            let ag = sorted_agents[vi]
            let is_blk = agent_is_blocklist(ag)
            let tag_s = if is_blk { "BLOCKLIST" } else { "normal   " }
            let row_col = if is_blk { col_err } else { col_ok }
            let m_col = if ag.max_susp >= 50 { col_err } else { if ag.max_susp >= 30 { col_warn } else { col_ok } }
            let mini_bar = make_block_bar(ag.max_susp, 100, 8, m_col)
            let p1 = str_concat(" ", tag_s)
            let p2 = str_concat(str_concat(p1, " "), fmt_i64_right(ag.total, 4))
            let p3 = str_concat(str_concat(p2, " "), fmt_i64_right(ag.dumps, 4))
            let p4 = str_concat(str_concat(p3, " "), fmt_i64_right(ag.g404, 3))
            let p5 = str_concat(str_concat(p4, " "), fmt_i64_right(ag.r429, 3))
            let p6 = str_concat(str_concat(p5, " "), fmt_pct_right(ag.max_susp, 4))
            let p7 = str_concat(p6, "  ")
            let suf = str_concat("  ", pad_right(ag.ua, 24))
            let row_s = str_concat(str_concat(c_wrap(row_col, p7), mini_bar), c_wrap(row_col, suf))
            right_lines.push(row_s)
        } else {
            right_lines.push(pad_right("", 69))
        }
        vi = vi + 1
    }

    let mut row_i: i64 = 0
    while row_i < 11 {
        let lc = str_concat(str_concat(vbar, left_lines[row_i]), vbar)
        let rc = str_concat(str_concat(vbar, right_lines[row_i]), vbar)
        out.push(str_concat(str_concat(lc, " "), rc))
        row_i = row_i + 1
    }

    out.push(str_concat(str_concat(box_bottom(62, col_bdr), " "), box_bottom(69, col_bdr)))

    // =========================================================================
    // 4. HIGH-DENSITY LIVE EVENT STREAM (Full width = 136, inner = 134, 13 rows)
    // =========================================================================
    let ev_cnt_s = i64_to_str(all_events.len())
    let ev_right = str_concat(ev_cnt_s, str_concat(" matching | filter=", flbl))
    out.push(box_top_dual("LIVE EVENT STREAM (newest first)", ev_right, 134, col_bdr, col_accent, col_muted))

    let ev_hdr = pad_right(" TIME     ST  SVC          SUSP    TP   SIZE  HOST                                  PATH                            USER-AGENT       ", 134)
    out.push(str_concat(str_concat(vbar, c_wrap("1;38;5;248m", ev_hdr)), vbar))

    let max_ev_rows: i64 = 13
    let mut shown: i64 = 0
    let mut eidx: i64 = all_events.len() - 1
    while eidx >= 0 && shown < max_ev_rows {
        let ev = all_events[eidx]
        let is_new = shown < new_count
        let ev_col = if is_new {
            if ev.status == 404 || ev.status == 429 || ev.status == 428 || ev.susp >= 50 { "1;38;5;203m" } else { if ev.is_dump { "1;38;5;141m" } else { "1;38;5;118m" } }
        } else {
            if ev.status == 404 || ev.status == 429 || ev.status == 428 || ev.susp >= 50 {
                col_err
            } else {
                if ev.status == 401 { col_warn } else { if ev.is_dump { col_dump } else { col_ok } }
            }
        }
        let lead_mark = if is_new { ">" } else { " " }
        let s1 = str_concat(lead_mark, short_time(ev.ts))
        let s2 = str_concat(str_concat(s1, " "), fmt_i64_right(ev.status, 3))
        let s3 = str_concat(str_concat(s2, " "), pad_right(ev.service, 12))
        let s4 = str_concat(str_concat(s3, " "), fmt_pct_right(ev.susp, 4))
        let s5 = str_concat(str_concat(s4, " "), fmt_ms_right(ev.tarpit, 5))
        let s6 = str_concat(str_concat(s5, " "), fmt_bytes_short_right(ev.bytes_out, 6))
        let s7 = str_concat(str_concat(s6, "  "), pad_right(ev.host, 37))
        let s8 = str_concat(str_concat(s7, " "), pad_right(ev.path, 31))
        let s9 = str_concat(str_concat(s8, " "), pad_right(ev.ua, 17))
        let s10 = str_concat(s9, " ")
        let line_c = c_wrap(ev_col, pad_right(s10, 134))
        out.push(str_concat(str_concat(vbar, line_c), vbar))
        shown = shown + 1
        eidx = eidx - 1
    }

    if shown == 0 {
        let empty_msg = pad_right(" (no matching events yet - waiting for traffic in events.jsonl)", 134)
        out.push(str_concat(str_concat(vbar, c_wrap(col_dim, empty_msg)), vbar))
    }
    out.push(box_bottom(134, col_bdr))

    // =========================================================================
    // 5. FOOTER STATUS LINE
    // =========================================================================
    let f1 = str_concat("  Log: ", events_path)
    let f2 = str_concat(str_concat(f1, "  |  Refresh: "), i64_to_str(refresh_ms))
    let f3 = str_concat(f2, "ms  |  TRAPRAT_TUI_FILTER=all|susp|err|ring|dump|bogon  |  TRAPRAT_MODE=trace  |  Ctrl+C quit")
    out.push(c_wrap(col_dim, pad_right(f3, 136)))

    return str_join(out, "\n")
}

fn count_jsonl_lines(raw: str) -> i64
    uses []
{
    if str_len(raw) == 0 {
        return 0
    }
    let parts = str_split(raw, "\n")
    let mut cnt: i64 = 0
    let mut i: i64 = 0
    while i < parts.len() {
        if str_len(str_trim(parts[i])) > 2 {
            cnt = cnt + 1
        }
        i = i + 1
    }
    return cnt
}

pub fn run_tui_mode(events_path: str, filter_mode: str, once: bool, refresh_ms: i64)
    uses [IO, Clock, FS.Read]
{
    let clear_once = str_concat(c_seq("2J"), c_seq("H"))
    let home = c_seq("H")
    let hide_cur = c_seq("?25l")
    let show_cur = c_seq("?25h")

    if once {
        let now_s = clock_now_ms() / 1000
        let utc = time_format_iso8601(now_s)
        let raw = match fs_read(events_path) {
            Ok(s) => s,
            Err(_) => "",
        }
        let frame = render_tui_frame(raw, events_path, filter_mode, utc, false, refresh_ms, 0)
        print(frame)
        return
    }

    print(str_concat(hide_cur, clear_once))
    let mut prev_len: i64 = -1
    let mut prev_lines: i64 = -1
    let mut prev_sec: i64 = -1

    while true {
        let now_s = clock_now_ms() / 1000
        let raw = match fs_read(events_path) {
            Ok(s) => s,
            Err(_) => "",
        }
        let cur_len = str_len(raw)
        if cur_len != prev_len || now_s != prev_sec {
            let cur_lines = count_jsonl_lines(raw)
            let delta: i64 = if prev_lines >= 0 && cur_lines > prev_lines { cur_lines - prev_lines } else { 0 }
            let utc = time_format_iso8601(now_s)
            let frame = render_tui_frame(raw, events_path, filter_mode, utc, true, refresh_ms, delta)
            let full = str_concat(home, frame)
            print(full)
            prev_len = cur_len
            prev_lines = cur_lines
            prev_sec = now_s
        }
        sleep_ms(refresh_ms)
    }
    print(show_cur)
}
