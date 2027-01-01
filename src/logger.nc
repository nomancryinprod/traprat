mod logger

import http_router
import json_codec

// Structured JSONL event logger for events.jsonl.
// Records timestamp, HTTP method, normalized path (query stripped), sanitized
// host, service classification, status code, user agent, suspicion score (%),
// applied viscous tarpit delay (ms), and response payload size (bytes_out).
// Never accepts or records request bodies or query strings.

pub fn sanitize_log_text(raw: str, max_len: i64) -> str
    uses []
{
    let cleaned = str_replace(str_replace(str_replace(raw, "\r", " "), "\n", " "), "\t", " ")
    let trimmed = str_trim(cleaned)
    let n = str_len(trimmed)
    if n <= max_len {
        return trimmed
    }
    return str_slice(trimmed, 0, max_len)
}

pub fn format_event_jsonl_with_bytes(
    ts_utc: str,
    method: str,
    raw_path: str,
    host: str,
    service: str,
    status: i64,
    user_agent: str,
    suspicion_pct: i64,
    tarpit_ms: i64,
    bytes_out: i64
) -> str
    uses []
{
    let mut clean_path = normalize_route_path(raw_path)
    if str_len(clean_path) == 0 {
        clean_path = "/"
    }
    let clean_method = sanitize_log_text(method, 16)
    let clean_host = sanitize_log_text(host, 128)
    let clean_svc = sanitize_log_text(service, 32)
    let clean_ua = sanitize_log_text(user_agent, 200)
    let safe_bytes = if bytes_out < 0 { 0 } else { bytes_out }

    let mut fields: vec[str] = vec[str]()
    fields.push(json_field_str("ts", ts_utc))
    fields.push(json_field_str("method", clean_method))
    fields.push(json_field_str("path", clean_path))
    fields.push(json_field_str("host", clean_host))
    fields.push(json_field_str("service", clean_svc))
    fields.push(json_field_i64("status", status))
    fields.push(json_field_str("user_agent", clean_ua))
    fields.push(json_field_i64("suspicion_pct", suspicion_pct))
    fields.push(json_field_i64("tarpit_ms", tarpit_ms))
    fields.push(json_field_i64("bytes_out", safe_bytes))
    return json_object_fields(fields)
}

pub fn format_event_jsonl(
    ts_utc: str,
    method: str,
    raw_path: str,
    host: str,
    service: str,
    status: i64,
    user_agent: str,
    suspicion_pct: i64,
    tarpit_ms: i64
) -> str
    uses []
{
    return format_event_jsonl_with_bytes(
        ts_utc,
        method,
        raw_path,
        host,
        service,
        status,
        user_agent,
        suspicion_pct,
        tarpit_ms,
        0
    )
}

pub fn append_event_jsonl(log_path: str, line: str) -> res[i64, str]
    uses [FS.Write]
{
    return fs_append(log_path, str_concat(line, "\n"))
}
