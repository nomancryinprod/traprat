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
        }
        return LimiterDecision {
            state: next_state,
            allowed: res.allowed,
            limit: state.capacity,
            remaining: res.remaining,
            retry_after_ms: res.retry_after_ms,
        }
    }

    // New visitor: evict oldest slot if table reached max_visitors.
    let fresh = token_bucket_new(state.capacity, state.refill_per_sec, now_ms)
    let res = token_bucket_consume(fresh, now_ms, 1)
    if keys.len() >= state.max_visitors {
        let mut new_keys: vec[str] = vec[str]()
        let mut new_buckets: vec[TokenBucket] = vec[TokenBucket]()
        let mut k = 1
        while k < keys.len() {
            new_keys.push(keys[k])
            new_buckets.push(buckets[k])
            k = k + 1
        }
        new_keys.push(visitor_key)
        new_buckets.push(res.bucket)
        keys = new_keys
        buckets = new_buckets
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
    }
    return LimiterDecision {
        state: next_state,
        allowed: res.allowed,
        limit: state.capacity,
        remaining: res.remaining,
        retry_after_ms: res.retry_after_ms,
    }
}
