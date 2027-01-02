mod limiter

import rate_limit

// Per-visitor token-bucket rate limiter backed by the built-in `rate_limit`
// package. Uses in-place bucket updates on hit (zero per-request table clone)
// and monotonic timestamp clamping to prevent spurious 429s under multi-worker
// thread scheduling.

pub struct VisitorLimiter {
    keys: vec[str],
    buckets: vec[TokenBucket],
    capacity: i64,
    refill_per_sec: i64,
    max_visitors: i64,
    next_evict: i64,
}

pub struct LimiterDecision {
    state: VisitorLimiter,
    allowed: bool,
    limit: i64,
    remaining: i64,
    retry_after_ms: i64,
}

pub fn limiter_new(capacity: i64, refill_per_sec: i64, max_visitors: i64) -> VisitorLimiter
    uses []
{
    let mut cap = capacity
    if cap < 1 {
        cap = 1
    }
    let mut rate = refill_per_sec
    if rate < 1 {
        rate = 1
    }
    let mut max_v = max_visitors
    if max_v < 16 {
        max_v = 16
    }
    let keys: vec[str] = vec[str]()
    let buckets: vec[TokenBucket] = vec[TokenBucket]()
    return VisitorLimiter {
        keys: keys,
        buckets: buckets,
        capacity: cap,
        refill_per_sec: rate,
        max_visitors: max_v,
        next_evict: 0,
    }
}

pub fn limiter_check(state: VisitorLimiter, visitor_key: str, now_ms: i64) -> LimiterDecision
    uses []
{
    let mut keys = state.keys
    let mut buckets = state.buckets
    let mut found_idx: i64 = -1
    let mut i = 0
    while i < keys.len() {
        if str_eq(keys[i], visitor_key) {
            found_idx = i
            i = keys.len()
        } else {
            i = i + 1
        }
    }

    if found_idx >= 0 {
        let cur_b = buckets[found_idx]
        let mut eff_now = now_ms
        if eff_now < cur_b.last_refill_ms {
            eff_now = cur_b.last_refill_ms
        }
        let res = token_bucket_consume(cur_b, eff_now, 1)
        buckets[found_idx] = res.bucket
        let next_state = VisitorLimiter {
            keys: keys,
            buckets: buckets,
            capacity: state.capacity,
            refill_per_sec: state.refill_per_sec,
            max_visitors: state.max_visitors,
            next_evict: state.next_evict,
        }
        return LimiterDecision {
            state: next_state,
            allowed: res.allowed,
            limit: state.capacity,
            remaining: res.remaining,
            retry_after_ms: res.retry_after_ms,
        }
    }

    // New visitor: O(1) circular ring-buffer eviction when full.
    let fresh = token_bucket_new(state.capacity, state.refill_per_sec, now_ms)
    let res = token_bucket_consume(fresh, now_ms, 1)
    let mut evict_idx = state.next_evict
    if keys.len() >= state.max_visitors {
        if evict_idx < 0 || evict_idx >= keys.len() {
            evict_idx = 0
        }
        keys[evict_idx] = visitor_key
        buckets[evict_idx] = res.bucket
        evict_idx = (evict_idx + 1) % state.max_visitors
    } else {
        keys.push(visitor_key)
        buckets.push(res.bucket)
    }

    let next_state = VisitorLimiter {
        keys: keys,
        buckets: buckets,
        capacity: state.capacity,
        refill_per_sec: state.refill_per_sec,
        max_visitors: state.max_visitors,
        next_evict: evict_idx,
    }
    return LimiterDecision {
        state: next_state,
        allowed: res.allowed,
        limit: state.capacity,
        remaining: res.remaining,
        retry_after_ms: res.retry_after_ms,
    }
}

pub fn visitor_shard_index(vkey: str, num_shards: i64) -> i64
    uses []
{
    if num_shards <= 1 || str_len(vkey) == 0 {
        return 0
    }
    let ch = str_slice(vkey, 0, 1)
    let v = if str_eq(ch, "1") { 1 }
        else if str_eq(ch, "2") { 2 }
        else if str_eq(ch, "3") { 3 }
        else if str_eq(ch, "4") { 4 }
        else if str_eq(ch, "5") { 5 }
        else if str_eq(ch, "6") { 6 }
        else if str_eq(ch, "7") { 7 }
        else if str_eq(ch, "8") { 8 }
        else if str_eq(ch, "9") { 9 }
        else if str_eq(ch, "a") || str_eq(ch, "A") { 10 }
        else if str_eq(ch, "b") || str_eq(ch, "B") { 11 }
        else if str_eq(ch, "c") || str_eq(ch, "C") { 12 }
        else if str_eq(ch, "d") || str_eq(ch, "D") { 13 }
        else if str_eq(ch, "e") || str_eq(ch, "E") { 14 }
        else if str_eq(ch, "f") || str_eq(ch, "F") { 15 }
        else { 0 }
    return v % num_shards
}
