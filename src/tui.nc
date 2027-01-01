mod tui

import json_codec

// 100% Pure Nomancry Visual ANSI SOC TUI for Traprat.
// Features a live 12-Service Ring Map, visual threat gauges, Token-Burn telemetry,
// and 200ms zero-flicker updates.
// Zero Python, zero FFI, zero Proc — preserves nc.toml strict capability sandbox.

struct TuiEvent {
    ts: str,
    status: i64,
    service: str,
    susp: i64,
    tarpit: i64,
    host: str,
    path: str,
    ua: str,
}

struct TuiAgent {
    ua: str,
    total: i64,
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
    return blk + (st.max_susp * 1000000) + ((st.g404 + st.r429) * 10000) + (st.a401 * 1000) + st.total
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

fn make_unicode_bar(val: i64, max_val: i64, width: i64, color_code: str) -> str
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

// Render an exact 11-column visual service node chip: [api:17]
fn ring_node_chip(name: str, count: i64, latest_svc: str) -> str
    uses []
{
    let is_latest = str_eq(name, latest_svc)
    let label_core = str_concat(str_concat(name, ":"), i64_to_str(count))
    let inner = ascii_trunc(label_core, 9)
    let raw = str_concat(str_concat("[", inner), "]")
    let padded = pad_center(raw, 11)
    if is_latest {
        return c_wrap("1;38;5;16;48;5;45m", padded)
    }
    if count > 0 {
        return c_wrap("1;38;5;183m", padded)
    }
    return c_wrap("38;5;242m", padded)
}

fn filter_matches(ev: TuiEvent, filter_mode: str) -> bool
    uses []
{
    if str_eq(filter_mode, "susp") {
        return ev.susp >= 50 || ev.tarpit > 0
    }
    if str_eq(filter_mode, "err") {
        return ev.status == 401 || ev.status == 404 || ev.status == 429
    }
    if str_eq(filter_mode, "ring") {
        return is_ring_svc(ev.service)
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
        return "401/404/429"
    }
    if str_eq(filter_mode, "ring") {
        return "12-SVC RING"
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

fn box_bottom(inner_w: i64, border_col: str) -> str
    uses []
{
    let dashes = repeat_str("─", inner_w)
    let b1 = str_concat("╰", dashes)
    let b2 = str_concat(b1, "╯")
    return c_wrap(border_col, b2)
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

    let mut total_events: i64 = 0
    let mut total_404: i64 = 0
    let mut total_401: i64 = 0
    let mut total_429: i64 = 0
    let mut max_susp: i64 = 0
    let mut max_tarpit: i64 = 0
    let mut total_bytes_out: i64 = 0
    let mut latest_svc = "landing"

    let mut i: i64 = 0
    while i < lines_in.len() {
        let ln = str_trim(lines_in[i])
        if str_len(ln) > 2 && json_validate(ln) {
            total_events = total_events + 1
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
            latest_svc = svc

            let add_404: i64 = if status == 404 && str_eq(svc, "unknown_host") { 1 } else { 0 }
            let add_401: i64 = if status == 401 { 1 } else { 0 }
            let add_429: i64 = if status == 429 { 1 } else { 0 }
            total_404 = total_404 + add_404
            total_401 = total_401 + add_401
            total_429 = total_429 + add_429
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

    // Color palette
    let col_bdr = "38;5;240m"
    let col_accent = "1;38;5;45m"
    let col_ok = "38;5;84m"
    let col_ok_b = "1;38;5;84m"
    let col_warn = "38;5;220m"
    let col_err = "1;38;5;203m"
    let col_ring = "38;5;141m"
    let col_dim = "38;5;245m"
    let col_white = "1;38;5;255m"
    let col_arrow = "38;5;39m"
    let vbar = c_wrap(col_bdr, "│")

    let mut out: vec[str] = vec[str]()

    // =========================================================================
    // 1. ASCII ART BANNER + LIVE STATUS (136 cols, inner = 134: 2 + 58 + 3 + 71)
    // =========================================================================
    let top_dashes = repeat_str("─", 134)
    let bv = c_wrap("38;5;39m", "│")
    out.push(c_wrap("38;5;39m", str_concat(str_concat("╭", top_dashes), "╮")))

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

    let art1 = c_wrap("1;38;5;51m",  "████████╗██████╗  █████╗ ██████╗ ██████╗  █████╗ ████████╗")
    let art2 = c_wrap("1;38;5;45m",  "╚══██╔══╝██╔══██╗██╔══██╗██╔══██╗██╔══██╗██╔══██╗╚══██╔══╝")
    let art3 = c_wrap("1;38;5;39m",  "   ██║   ██████╔╝███████║██████╔╝██████╔╝███████║   ██║   ")
    let art4 = c_wrap("1;38;5;141m", "   ██║   ██╔══██╗██╔══██║██╔═══╝ ██╔══██╗██╔══██║   ██║   ")
    let art5 = c_wrap("1;38;5;135m", "   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝   ")

    // Right side (exact 71 visible cols per row)
    let r1_tail = pad_right(str_concat(str_concat("  TRAPRAT VISUAL SOC", delta_tag), "  |  Endless Honeypot Maze"), 61)
    let r1_full = str_concat(c_wrap(badge_col, badge_txt), c_wrap(col_white, r1_tail))

    let r2_full = c_wrap("38;5;252m", pad_right("Engine    : Pure Nomancry (Zero-Python / Zero-FFI / Zero-Proc)", 71))
    let r3_full = c_wrap("38;5;183m", pad_right("Topology  : 12 Services x 3^d Fractal Shards  |  Endless /v1/dump/*", 71))

    let r4_a = str_concat("Filter    : ", flbl)
    let r4_b = str_concat(str_concat(r4_a, "  |  Refresh: "), str_concat(i64_to_str(refresh_ms), "ms"))
    let r4_c = str_concat(str_concat(r4_b, "  |  UTC "), ctime)
    let r4_full = c_wrap("38;5;117m", pad_right(r4_c, 71))

    let est_tokens = total_bytes_out / 4
    let kb_out = total_bytes_out / 1024
    let tok_s = fmt_tokens_compact(est_tokens)
    let cost_s = fmt_cost_usd_3per1m(est_tokens)
    let r5_a = str_concat("TokenBurn : ~", tok_s)
    let r5_b = str_concat(str_concat(r5_a, " tok  |  "), str_concat(i64_to_str(kb_out), " KB served  |  Est. Drain: "))
    let r5_c = str_concat(r5_b, cost_s)
    let r5_col = if est_tokens > 0 { "1;38;5;214m" } else { col_dim }
    let r5_full = c_wrap(r5_col, pad_right(r5_c, 71))

    out.push(str_concat(str_concat(str_concat(bv, "  "), art1), str_concat(str_concat("   ", r1_full), bv)))
    out.push(str_concat(str_concat(str_concat(bv, "  "), art2), str_concat(str_concat("   ", r2_full), bv)))
    out.push(str_concat(str_concat(str_concat(bv, "  "), art3), str_concat(str_concat("   ", r3_full), bv)))
    out.push(str_concat(str_concat(str_concat(bv, "  "), art4), str_concat(str_concat("   ", r4_full), bv)))
    out.push(str_concat(str_concat(str_concat(bv, "  "), art5), str_concat(str_concat("   ", r5_full), bv)))
    out.push(c_wrap("38;5;39m", str_concat(str_concat("╰", top_dashes), "╯")))

    // =========================================================================
    // 2. KPI CARDS ROW (32 + 1 + 32 + 1 + 34 + 1 + 35 = 136 cols)
    // =========================================================================
    let kt1 = str_concat(box_top("EVENTS & PROBES", 30, col_bdr, col_accent), " ")
    let kt2 = str_concat(kt1, box_top("AUTH & LIMITER", 30, col_bdr, col_accent))
    let kt3 = str_concat(kt2, " ")
    let kt4 = str_concat(kt3, box_top("PHYSICS ENGINE", 32, col_bdr, col_accent))
    let kt5 = str_concat(kt4, " ")
    out.push(str_concat(kt5, box_top("THREAT INTEL", 33, col_bdr, col_accent)))

    let c1_s = str_concat(str_concat(" Total: ", i64_to_str(total_events)), str_concat("  |  404-Guess: ", i64_to_str(total_404)))
    let c1_row = str_concat(str_concat(vbar, c_wrap(col_white, pad_right(c1_s, 30))), vbar)

    let c2_s = str_concat(str_concat(" 401-Auth: ", i64_to_str(total_401)), str_concat("  |  429-Limit: ", i64_to_str(total_429)))
    let c2_row = str_concat(str_concat(vbar, c_wrap(col_warn, pad_right(c2_s, 30))), vbar)

    let c3_s = str_concat(str_concat(" MaxSusp: ", i64_to_str(max_susp)), str_concat("%  |  Tarpit: ", str_concat(i64_to_str(max_tarpit), "ms")))
    let c3_row = str_concat(str_concat(vbar, c_wrap(col_ring, pad_right(c3_s, 32))), vbar)

    let c4_s = str_concat(str_concat(" Blocklist: ", i64_to_str(blk_count)), str_concat("  |  Tracked: ", i64_to_str(sorted_agents.len())))
    let c4_col = if blk_count > 0 { col_err } else { col_ok_b }
    let c4_row = str_concat(str_concat(vbar, c_wrap(c4_col, pad_right(c4_s, 33))), vbar)

    let km1 = str_concat(str_concat(c1_row, " "), c2_row)
    let km2 = str_concat(str_concat(km1, " "), c3_row)
    out.push(str_concat(str_concat(km2, " "), c4_row))

    let kb1 = str_concat(str_concat(box_bottom(30, col_bdr), " "), box_bottom(30, col_bdr))
    let kb2 = str_concat(str_concat(kb1, " "), box_bottom(32, col_bdr))
    out.push(str_concat(str_concat(kb2, " "), box_bottom(33, col_bdr)))

    // =========================================================================
    // 3. VISUAL MIDDLE SPLIT:
    //    Left  = 64 total (62 inner) -> LIVE 12-SERVICE RING MAP (11 inner rows)
    //    Gap   = 1
    //    Right = 71 total (69 inner) -> VISUAL THREAT GAUGES + TOP BLOCKLIST (11 inner rows)
    // =========================================================================
    let m_left_top = box_top("12-SERVICE RING MAP (visual topology)", 62, col_bdr, col_accent)
    let m_right_top = box_top("THREAT GAUGES & TOP BLOCKLIST", 69, col_bdr, col_accent)
    out.push(str_concat(str_concat(m_left_top, " "), m_right_top))

    // Build Left 11 rows (each EXACTLY 62 visible columns!)
    let mut left_lines: vec[str] = vec[str]()
    let ar_r = c_wrap(col_arrow, " ──▶ ")
    let ar_l = c_wrap(col_arrow, " ◀── ")
    let ar_up = c_wrap(col_arrow, "▲")
    let ar_dn = c_wrap(col_arrow, "▼")
    let ar_vl = c_wrap(col_arrow, "│")

    // L0: api -> git -> ci -> vault (2 + 11 + 5 + 11 + 5 + 11 + 5 + 11 + 1 = 62)
    let n_api = ring_node_chip("api", svc_count_of(svc_rows, "api"), latest_svc)
    let n_git = ring_node_chip("git", svc_count_of(svc_rows, "git"), latest_svc)
    let n_ci = ring_node_chip("ci", svc_count_of(svc_rows, "ci"), latest_svc)
    let n_vault = ring_node_chip("vault", svc_count_of(svc_rows, "vault"), latest_svc)
    let l0_a = str_concat(str_concat("  ", n_api), ar_r)
    let l0_b = str_concat(str_concat(l0_a, n_git), ar_r)
    let l0_c = str_concat(str_concat(l0_b, n_ci), ar_r)
    left_lines.push(str_concat(str_concat(l0_c, n_vault), " "))

    // L1: vertical connectors (7 + 1 + 46 + 1 + 7 = 62)
    let sp7 = repeat_str(" ", 7)
    let sp46 = repeat_str(" ", 46)
    left_lines.push(str_concat(str_concat(str_concat(sp7, ar_up), sp46), str_concat(ar_vl, sp7)))

    // L2: center landing box top (7 + 1 + 13 + 20 + 13 + 1 + 7 = 62)
    let land_col = if str_eq(latest_svc, "landing") { "1;38;5;226m" } else { "38;5;39m" }
    let sp13 = repeat_str(" ", 13)
    let cbox_top = c_wrap(land_col, "╭──────────────────╮")
    left_lines.push(str_concat(str_concat(str_concat(sp7, ar_vl), sp13), str_concat(str_concat(cbox_top, sp13), str_concat(ar_dn, sp7))))

    // L3: jira | landing:NN | reg (2 + 11 + 8 + 1 + 18 + 1 + 9 + 11 + 1 = 62)
    let n_jira = ring_node_chip("jira", svc_count_of(svc_rows, "jira"), latest_svc)
    let n_reg = ring_node_chip("reg", svc_count_of(svc_rows, "reg"), latest_svc)
    let land_txt = str_concat("landing : ", i64_to_str(svc_count_of(svc_rows, "landing")))
    let land_mid = c_wrap(if str_eq(latest_svc, "landing") { "1;38;5;16;48;5;226m" } else { "1;38;5;117m" }, pad_center(land_txt, 18))
    let land_v = c_wrap(land_col, "│")
    let l3_a = str_concat(str_concat("  ", n_jira), repeat_str(" ", 8))
    let l3_b = str_concat(str_concat(l3_a, land_v), str_concat(land_mid, land_v))
    let l3_c = str_concat(str_concat(l3_b, repeat_str(" ", 9)), n_reg)
    left_lines.push(str_concat(l3_c, " "))

    // L4: center landing box bottom (7 + 1 + 13 + 20 + 13 + 1 + 7 = 62)
    let cbox_bot = c_wrap(land_col, "╰──────────────────╯")
    left_lines.push(str_concat(str_concat(str_concat(sp7, ar_up), sp13), str_concat(str_concat(cbox_bot, sp13), str_concat(ar_vl, sp7))))

    // L5: vertical connectors (7 + 1 + 46 + 1 + 7 = 62)
    left_lines.push(str_concat(str_concat(str_concat(sp7, ar_vl), sp46), str_concat(ar_dn, sp7)))

    // L6: wiki | [404:13] [429:9] | k8s (2 + 11 + 3 + 14 + 3 + 14 + 3 + 11 + 1 = 62)
    let n_wiki = ring_node_chip("wiki", svc_count_of(svc_rows, "wiki"), latest_svc)
    let n_k8s = ring_node_chip("k8s", svc_count_of(svc_rows, "k8s"), latest_svc)
    let unk_cnt = svc_count_of(svc_rows, "unknown_host")
    let rl_cnt = svc_count_of(svc_rows, "rate_limited")
    let a404_raw = pad_center(str_concat(str_concat("[404:", i64_to_str(unk_cnt)), "]"), 14)
    let a429_raw = pad_center(str_concat(str_concat("[429:", i64_to_str(rl_cnt)), "]"), 14)
    let a404_c = c_wrap(if str_eq(latest_svc, "unknown_host") { "1;38;5;255;48;5;196m" } else { if unk_cnt > 0 { col_err } else { col_dim } }, a404_raw)
    let a429_c = c_wrap(if str_eq(latest_svc, "rate_limited") { "1;38;5;255;48;5;196m" } else { if rl_cnt > 0 { col_err } else { col_dim } }, a429_raw)
    let l6_a = str_concat(str_concat("  ", n_wiki), "   ")
    let l6_b = str_concat(str_concat(l6_a, a404_c), "   ")
    let l6_c = str_concat(str_concat(l6_b, a429_c), "   ")
    left_lines.push(str_concat(str_concat(l6_c, n_k8s), " "))

    // L7: vertical connectors
    left_lines.push(str_concat(str_concat(str_concat(sp7, ar_up), sp46), str_concat(ar_vl, sp7)))

    // L8: vertical connectors
    left_lines.push(str_concat(str_concat(str_concat(sp7, ar_vl), sp46), str_concat(ar_dn, sp7)))

    // L9: metrics <- mail <- db <- s3 (2 + 11 + 5 + 11 + 5 + 11 + 5 + 11 + 1 = 62)
    let n_met = ring_node_chip("metrics", svc_count_of(svc_rows, "metrics"), latest_svc)
    let n_mail = ring_node_chip("mail", svc_count_of(svc_rows, "mail"), latest_svc)
    let n_db = ring_node_chip("db", svc_count_of(svc_rows, "db"), latest_svc)
    let n_s3 = ring_node_chip("s3", svc_count_of(svc_rows, "s3"), latest_svc)
    let l9_a = str_concat(str_concat("  ", n_met), ar_l)
    let l9_b = str_concat(str_concat(l9_a, n_mail), ar_l)
    let l9_c = str_concat(str_concat(l9_b, n_db), ar_l)
    left_lines.push(str_concat(str_concat(l9_c, n_s3), " "))

    // L10: visual legend (exact 62 visible cols)
    let lg1 = c_wrap("1;38;5;16;48;5;45m", " LATEST ")
    let lg2 = c_wrap("1;38;5;183m", " [hit] ")
    let lg3 = c_wrap(col_dim, "  Latest node: ")
    let lg4 = c_wrap(col_white, pad_right(latest_svc, 15))
    let lg_sp = repeat_str(" ", 14)
    left_lines.push(str_concat(str_concat(str_concat("  ", lg1), str_concat(" ", lg2)), str_concat(str_concat(lg3, lg4), lg_sp)))

    // Build Right 11 rows (each EXACTLY 69 visible columns!)
    let mut right_lines: vec[str] = vec[str]()

    // R0: Suspicion visual gauge
    let s_col = if max_susp >= 70 { col_err } else { if max_susp >= 40 { col_warn } else { col_ok } }
    let s_lvl = if max_susp >= 70 { "CRITICAL" } else { if max_susp >= 40 { "ELEVATED" } else { "LOW     " } }
    let s_bar = make_unicode_bar(max_susp, 100, 28, s_col)
    let r0_a = c_wrap(col_white, " SUSPICION  [")
    let r0_b = str_concat(str_concat("] ", fmt_pct_right(max_susp, 4)), str_concat("  (", str_concat(s_lvl, ")")))
    let r0_c = c_wrap(s_col, pad_right(r0_b, 28))
    right_lines.push(str_concat(str_concat(r0_a, s_bar), r0_c))

    // R1: Tarpit visual gauge (scale 200ms)
    let t_bar = make_unicode_bar(max_tarpit, 200, 28, "38;5;39m")
    let r1_a = c_wrap(col_white, " TARPIT     [")
    let r1_b = str_concat(str_concat("] ", fmt_ms_right(max_tarpit, 5)), " / 200ms cap")
    let r1_c = c_wrap("38;5;117m", pad_right(r1_b, 28))
    right_lines.push(str_concat(str_concat(r1_a, t_bar), r1_c))

    // R2: subtle divider (69 cols)
    right_lines.push(c_wrap(col_bdr, repeat_str("─", 69)))

    // R3: Top visitors header (69 cols)
    right_lines.push(c_wrap("1;4;38;5;250m", pad_right(" STATUS     TOT  404 429 SUSP  METER    USER-AGENT", 69)))

    // R4..R10: Top 7 visitors with mini visual meter (8 cols)
    let mut vi: i64 = 0
    while vi < 7 {
        if vi < sorted_agents.len() {
            let ag = sorted_agents[vi]
            let is_blk = agent_is_blocklist(ag)
            let tag_s = if is_blk { "BLOCKLIST" } else { "normal   " }
            let row_col = if is_blk { col_err } else { col_ok }
            let m_col = if ag.max_susp >= 50 { col_err } else { if ag.max_susp >= 30 { col_warn } else { col_ok } }
            let mini_bar = make_unicode_bar(ag.max_susp, 100, 8, m_col)
            let pre1 = str_concat(" ", tag_s)
            let pre2 = str_concat(str_concat(pre1, " "), fmt_i64_right(ag.total, 4))
            let pre3 = str_concat(str_concat(pre2, " "), fmt_i64_right(ag.g404, 4))
            let pre4 = str_concat(str_concat(pre3, " "), fmt_i64_right(ag.r429, 3))
            let pre5 = str_concat(str_concat(pre4, " "), fmt_pct_right(ag.max_susp, 4))
            let pre6 = str_concat(pre5, "  ")
            let suf = str_concat("  ", pad_right(ag.ua, 28))
            let row_s = str_concat(str_concat(c_wrap(row_col, pre6), mini_bar), c_wrap(row_col, suf))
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
    // 4. LIVE EVENT STREAM (Full width = 136, inner = 134, 14 rows)
    // =========================================================================
    let ev_cnt_s = i64_to_str(all_events.len())
    let ev_title = str_concat(str_concat("LIVE EVENT STREAM (newest first | ", ev_cnt_s), " matching)")
    out.push(box_top(ev_title, 134, col_bdr, col_accent))

    let ev_hdr = pad_right(" TIME     ST  SVC          SUSP    TP  HOST                                     PATH                               USER-AGENT        ", 134)
    out.push(str_concat(str_concat(vbar, c_wrap("1;4;38;5;250m", ev_hdr)), vbar))

    let max_ev_rows: i64 = 11
    let mut shown: i64 = 0
    let mut eidx: i64 = all_events.len() - 1
    while eidx >= 0 && shown < max_ev_rows {
        let ev = all_events[eidx]
        let is_new = shown < new_count
        let ev_col = if is_new {
            if ev.status == 404 || ev.status == 429 || ev.susp >= 50 { "1;38;5;203m" } else { "1;38;5;118m" }
        } else {
            if ev.status == 404 || ev.status == 429 || ev.susp >= 50 {
                col_err
            } else {
                if ev.status == 401 { col_warn } else { col_ok }
            }
        }
        let lead_mark = if is_new { ">" } else { " " }
        let s1 = str_concat(lead_mark, short_time(ev.ts))
        let s2 = str_concat(str_concat(s1, " "), fmt_i64_right(ev.status, 3))
        let s3 = str_concat(str_concat(s2, " "), pad_right(ev.service, 12))
        let s4 = str_concat(str_concat(s3, " "), fmt_pct_right(ev.susp, 4))
        let s5 = str_concat(str_concat(s4, " "), fmt_ms_right(ev.tarpit, 5))
        let s6 = str_concat(str_concat(s5, "  "), pad_right(ev.host, 40))
        let s7 = str_concat(str_concat(s6, " "), pad_right(ev.path, 34))
        let s8 = str_concat(str_concat(s7, " "), pad_right(ev.ua, 18))
        let s9 = str_concat(s8, " ")
        let line_c = c_wrap(ev_col, pad_right(s9, 134))
        out.push(str_concat(str_concat(vbar, line_c), vbar))
        shown = shown + 1
        eidx = eidx - 1
    }

    if shown == 0 {
        let empty_msg = pad_right(" (no matching events yet — waiting for traffic in events.jsonl)", 134)
        out.push(str_concat(str_concat(vbar, c_wrap(col_dim, empty_msg)), vbar))
    }
    out.push(box_bottom(134, col_bdr))

    // =========================================================================
    // 5. FOOTER STATUS LINE
    // =========================================================================
    let f1 = str_concat("  Log: ", events_path)
    let f2 = str_concat(str_concat(f1, "  |  Refresh: "), i64_to_str(refresh_ms))
    let f3 = str_concat(f2, "ms  |  TRAPRAT_TUI_FILTER=all|susp|err|ring  |  TRAPRAT_MODE=trace  |  Ctrl+C quit")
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
