mod report

import json_codec

// Pure-NC Threat-Intel & Blocklist Report generator for Traprat.
// Uses native str_split and in-place vector updates for O(N) parsing speed.

pub struct AgentStats {
    ua: str,
    total: i64,
    guessed_404: i64,
    auth_401: i64,
    rate_429: i64,
    max_suspicion_pct: i64,
    max_tarpit_ms: i64,
}

fn is_blocklist_candidate(st: AgentStats) -> bool
    uses []
{
    return st.max_suspicion_pct >= 70 || st.guessed_404 >= 3 || st.rate_429 >= 1
}

fn format_agent_json(st: AgentStats) -> str
    uses []
{
    let mut f: vec[str] = vec[str]()
    f.push(json_field_str("user_agent", st.ua))
    f.push(json_field_i64("total_requests", st.total))
    f.push(json_field_i64("guessed_host_404", st.guessed_404))
    f.push(json_field_i64("auth_fail_401", st.auth_401))
    f.push(json_field_i64("rate_limited_429", st.rate_429))
    f.push(json_field_i64("max_suspicion_pct", st.max_suspicion_pct))
    f.push(json_field_i64("max_tarpit_ms", st.max_tarpit_ms))
    f.push(json_field_bool("recommend_block", is_blocklist_candidate(st)))
    return json_object_fields(f)
}

pub fn analyze_events_jsonl(raw_jsonl: str) -> str
    uses []
{
    let lines = str_split(raw_jsonl, "\n")
    let mut stats: vec[AgentStats] = vec[AgentStats]()
    let mut total_events: i64 = 0
    let mut total_404: i64 = 0
    let mut total_401: i64 = 0
    let mut total_429: i64 = 0

    let mut i = 0
    while i < lines.len() {
        let ln = str_trim(lines[i])
        if str_len(ln) > 2 && json_validate(ln) {
            total_events = total_events + 1
            let ua = match json_get_str_field(ln, "user_agent") { Some(v) => v, None => "unknown" }
            let svc = match json_get_str_field(ln, "service") { Some(v) => v, None => "" }
            let status = match json_get_i64_field(ln, "status") { Some(v) => v, None => 0 }
            let susp = match json_get_i64_field(ln, "suspicion_pct") { Some(v) => v, None => 0 }
            let tarpit = match json_get_i64_field(ln, "tarpit_ms") { Some(v) => v, None => 0 }

            let add_404: i64 = if status == 404 && str_eq(svc, "unknown_host") { 1 } else { 0 }
            let add_401: i64 = if status == 401 { 1 } else { 0 }
            let add_429: i64 = if status == 429 { 1 } else { 0 }
            total_404 = total_404 + add_404
            total_401 = total_401 + add_401
            total_429 = total_429 + add_429

            let mut found: i64 = -1
            let mut j = 0
            while j < stats.len() {
                if str_eq(stats[j].ua, ua) {
                    found = j
                    j = stats.len()
                } else {
                    j = j + 1
                }
            }

            if found >= 0 {
                let cur = stats[found]
                let ms = if susp > cur.max_suspicion_pct { susp } else { cur.max_suspicion_pct }
                let mt = if tarpit > cur.max_tarpit_ms { tarpit } else { cur.max_tarpit_ms }
                stats[found] = AgentStats {
                    ua: cur.ua,
                    total: cur.total + 1,
                    guessed_404: cur.guessed_404 + add_404,
                    auth_401: cur.auth_401 + add_401,
                    rate_429: cur.rate_429 + add_429,
                    max_suspicion_pct: ms,
                    max_tarpit_ms: mt,
                }
            } else {
                stats.push(AgentStats {
                    ua: ua,
                    total: 1,
                    guessed_404: add_404,
                    auth_401: add_401,
                    rate_429: add_429,
                    max_suspicion_pct: susp,
                    max_tarpit_ms: tarpit,
                })
            }
        }
        i = i + 1
    }

    let mut all_agents: vec[str] = vec[str]()
    let mut blocklist: vec[str] = vec[str]()
    let mut m = 0
    while m < stats.len() {
        let st = stats[m]
        all_agents.push(format_agent_json(st))
        if is_blocklist_candidate(st) {
            blocklist.push(json_str(st.ua))
        }
        m = m + 1
    }

    let mut root: vec[str] = vec[str]()
    root.push(json_field_str("report_type", "traprat_threat_intel"))
    root.push(json_field_i64("total_events", total_events))
    root.push(json_field_i64("total_guessed_host_404", total_404))
    root.push(json_field_i64("total_auth_fail_401", total_401))
    root.push(json_field_i64("total_rate_limited_429", total_429))
    root.push(json_field_raw("blocklist_candidates", json_array_items(blocklist)))
    root.push(json_field_raw("agents", json_array_items(all_agents)))
    return json_object_fields(root)
}

pub fn generate_report_from_file(events_path: str) -> res[str, str]
    uses [FS.Read]
{
    match fs_read(events_path) {
        Ok(raw) => return Ok(analyze_events_jsonl(raw)),
        Err(e) => return Err(e),
    }
}
