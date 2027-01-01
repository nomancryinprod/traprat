mod physics

import nc_reflex

// Applied physics and mathematics kernel for Traprat (pure `uses []`).
// Implements:
// 1. Information-theoretic & statistical visitor profiling (Shannon entropy,
//    Welford online mean/variance, EWMA, CUSUM cadence drift) with in-place
//    table updates (zero per-request vector cloning on visitor hit).
// 2. Shear-thickening viscous tarpit delay with rational sigmoid + Little's Law
//    worker-saturation safety bound.
// 3. Number-theoretic coprime modular permutation (full-period cycle guarantee,
//    preventing short maze loops).
// 4. Fixed-point Newton's Law of Cooling for physically coherent cold-chain
//    reefer container temperature telemetry.

pub struct VisitorPhysics {
    count: i64,
    last_ms: i64,
    dt_stats: WelfordState,
    rate_cusum: CusumState,
    entropy_ewma: EwmaState,
    guess_strikes: i64,
    suspicion: f64,
}

pub struct PhysicsTable {
    keys: vec[str],
    states: vec[VisitorPhysics],
    max_visitors: i64,
    next_evict: i64,
}

pub struct PhysicsDecision {
    table: PhysicsTable,
    suspicion: f64,
    entropy_bits: f64,
    tarpit_ms: i64,
    cusum_alarm: bool,
}

fn phys_i64_to_f64(n: i64) -> f64
    uses []
{
    if n == 0 { return 0.0 }
    if n < 0 { return 0.0 - phys_i64_to_f64(0 - n) }
    let mut acc: f64 = 0.0
    let mut rem: i64 = n
    let mut step: f64 = 1.0
    while rem > 0 {
        if rem % 2 == 1 {
            acc = acc + step
        }
        rem = rem / 2
        step = step * 2.0
    }
    return acc
}

// Deterministic rational sigmoid mapping (-inf, +inf) -> (0.0, 1.0).
// Strictly monotone, zero libm dependency, never produces NaN or Inf.
pub fn rational_sigmoid(z: f64) -> f64
    uses []
{
    let az = math_abs_f64(z)
    let frac = z / (1.0 + az)
    return math_clamp_f64(0.5 * (1.0 + frac), 0.0, 1.0)
}

// ---- 1. Visitor Physics & Information-Theoretic Anomaly Scoring ----

pub fn visitor_physics_new(now_ms: i64) -> VisitorPhysics
    uses []
{
    return VisitorPhysics {
        count: 0,
        last_ms: now_ms,
        dt_stats: welford_new(),
        rate_cusum: cusum_new(2.0, 1.0, 8.0),
        entropy_ewma: ewma_new(0.25),
        guess_strikes: 0,
        suspicion: 0.0,
    }
}

pub fn visitor_physics_update(
    st: VisitorPhysics,
    now_ms: i64,
    path: str,
    host: str,
    guessed_host: bool
) -> VisitorPhysics
    uses []
{
    let sample = str_concat(host, path)
    let ent = shannon_entropy_bits(sample)
    let next_ent = ewma_update(st.entropy_ewma, ent)

    let mut next_dt_stats = st.dt_stats
    let mut next_cusum = st.rate_cusum
    let mut eff_now = now_ms
    if eff_now < st.last_ms {
        eff_now = st.last_ms
    }
    if st.count > 0 {
        let mut dt = eff_now - st.last_ms
        if dt < 1 {
            dt = 1
        }
        if dt > 60000 {
            dt = 60000
        }
        let dt_f = phys_i64_to_f64(dt)
        next_dt_stats = welford_update(st.dt_stats, dt_f)
        let inst_rate = 1000.0 / dt_f
        let capped_rate = math_clamp_f64(inst_rate, 0.0, 50.0)
        next_cusum = cusum_update(st.rate_cusum, capped_rate)
    }

    let mut strikes = st.guess_strikes
    if guessed_host {
        strikes = strikes + 1
    }

    let mut score: f64 = 0.0
    if cusum_is_alarm(next_cusum) {
        score = score + 0.40
    } else if next_cusum.pos > 0.0 {
        score = score + math_clamp_f64(next_cusum.pos / 20.0, 0.0, 0.30)
    }
    if next_dt_stats.count >= 4 {
        let mean_dt = welford_mean(next_dt_stats)
        if mean_dt > 1.0 && mean_dt < 800.0 {
            let cv = welford_std(next_dt_stats) / mean_dt
            if cv < 0.25 {
                score = score + 0.25
            }
        }
    }
    if next_ent.value > 4.2 {
        score = score + math_clamp_f64((next_ent.value - 4.2) * 0.20, 0.0, 0.25)
    }
    if strikes > 0 {
        score = score + math_clamp_f64(phys_i64_to_f64(strikes) * 0.20, 0.0, 0.50)
    }

    let clamped = math_clamp_f64(score, 0.0, 1.0)
    return VisitorPhysics {
        count: st.count + 1,
        last_ms: eff_now,
        dt_stats: next_dt_stats,
        rate_cusum: next_cusum,
        entropy_ewma: next_ent,
        guess_strikes: strikes,
        suspicion: clamped,
    }
}

// ---- 2. Viscous Shear-Thickening Tarpit Delay (Little's Law Bounded) ----

pub fn viscous_tarpit_ms(suspicion: f64, max_delay_ms: i64, workers: i64) -> i64
    uses []
{
    if max_delay_ms <= 0 {
        return 0
    }
    let mut w = workers
    if w < 1 {
        w = 1
    }
    let littles_cap = w * 250
    let mut cap = max_delay_ms
    if cap > littles_cap {
        cap = littles_cap
    }
    let s = math_clamp_f64(suspicion, 0.0, 1.0)
    if s < 0.20 {
        return 0
    }
    let z = 6.0 * (s - 0.50)
    let sig = rational_sigmoid(z)
    let target = phys_i64_to_f64(cap) * sig
    let mut out: i64 = 0
    let mut acc: f64 = 0.0
    while acc + 1.0 <= target && out < cap {
        acc = acc + 1.0
        out = out + 1
    }
    return out
}

// Depth-aware shear-thickening delay for endless /v1/dump/* pagination.
// Concave saturating curve d/(d+4) ensures even single rotated-IP requests
// experience a realistic non-zero delay while staying strictly Little's-Law bounded.
pub fn dump_viscous_delay_ms(suspicion: f64, page: i64, max_delay_ms: i64, workers: i64) -> i64
    uses []
{
    if max_delay_ms <= 0 {
        return 0
    }
    let eff_page = if page < 1 { 1 } else { page }
    let pf = phys_i64_to_f64(eff_page)
    let depth_pressure = pf / (pf + 4.0)
    let base_floor = 0.42 + (0.50 * depth_pressure)
    let s = math_clamp_f64(suspicion, 0.0, 1.0)
    let eff_susp = if s > base_floor { s } else { base_floor }
    return viscous_tarpit_ms(eff_susp, max_delay_ms, workers)
}

pub fn physics_table_new(max_visitors: i64) -> PhysicsTable
    uses []
{
    let mut mv = max_visitors
    if mv < 16 {
        mv = 16
    }
    let keys: vec[str] = vec[str]()
    let states: vec[VisitorPhysics] = vec[VisitorPhysics]()
    return PhysicsTable { keys: keys, states: states, max_visitors: mv, next_evict: 0 }
}

pub fn physics_table_observe(
    tbl: PhysicsTable,
    visitor_key: str,
    now_ms: i64,
    path: str,
    host: str,
    guessed_host: bool,
    max_delay_ms: i64,
    workers: i64
) -> PhysicsDecision
    uses []
{
    let mut keys = tbl.keys
    let mut states = tbl.states
    let mut found: i64 = -1
    let mut i = 0
    while i < keys.len() {
        if str_eq(keys[i], visitor_key) {
            found = i
            i = keys.len()
        } else {
            i = i + 1
        }
    }

    let mut updated = visitor_physics_new(now_ms)
    if found >= 0 {
        updated = visitor_physics_update(states[found], now_ms, path, host, guessed_host)
        states[found] = updated
    } else {
        updated = visitor_physics_update(visitor_physics_new(now_ms), now_ms, path, host, guessed_host)
        if keys.len() >= tbl.max_visitors {
            let mut ei = tbl.next_evict
            if ei < 0 || ei >= keys.len() {
                ei = 0
            }
            keys[ei] = visitor_key
            states[ei] = updated
            let next_ei = (ei + 1) % tbl.max_visitors
            let delay_e = viscous_tarpit_ms(updated.suspicion, max_delay_ms, workers)
            let next_tbl_e = PhysicsTable {
                keys: keys,
                states: states,
                max_visitors: tbl.max_visitors,
                next_evict: next_ei,
            }
            return PhysicsDecision {
                table: next_tbl_e,
                suspicion: updated.suspicion,
                entropy_bits: updated.entropy_ewma.value,
                tarpit_ms: delay_e,
                cusum_alarm: cusum_is_alarm(updated.rate_cusum),
            }
        } else {
            keys.push(visitor_key)
            states.push(updated)
        }
    }

    let delay = viscous_tarpit_ms(updated.suspicion, max_delay_ms, workers)
    let next_tbl = PhysicsTable {
        keys: keys,
        states: states,
        max_visitors: tbl.max_visitors,
        next_evict: tbl.next_evict,
    }
    return PhysicsDecision {
        table: next_tbl,
        suspicion: updated.suspicion,
        entropy_bits: updated.entropy_ewma.value,
        tarpit_ms: delay,
        cusum_alarm: cusum_is_alarm(updated.rate_cusum),
    }
}

// ---- 3. Number Theory: Coprime Modular Permutation (Full-Period Maze) ----

pub fn gcd_i64(a: i64, b: i64) -> i64
    uses []
{
    let mut x = a
    let mut y = b
    if x < 0 { x = 0 - x }
    if y < 0 { y = 0 - y }
    while y != 0 {
        let t = x % y
        x = y
        y = t
    }
    return x
}

pub fn ensure_coprime_stride(raw: i64, modulus: i64) -> i64
    uses []
{
    if modulus <= 2 {
        return 1
    }
    let mut s = raw % modulus
    if s < 0 {
        s = s + modulus
    }
    if s < 1 {
        s = 1
    }
    let mut tries = 0
    while gcd_i64(s, modulus) != 1 && tries < modulus {
        s = s + 1
        if s >= modulus {
            s = 1
        }
        tries = tries + 1
    }
    return s
}

pub fn modular_maze_step(current_idx: i64, stride: i64, modulus: i64) -> i64
    uses []
{
    if modulus <= 1 {
        return 0
    }
    let mut cur = current_idx % modulus
    if cur < 0 {
        cur = cur + modulus
    }
    let st = ensure_coprime_stride(stride, modulus)
    return (cur + st) % modulus
}

// ---- 4. Fixed-Point Newton's Law of Cooling (Cold-Chain Reefer Telemetry) ----

pub fn reefer_temp_tenths_c(setpoint_tenths: i64, delta0_tenths: i64, step: i64) -> i64
    uses []
{
    let mut d = delta0_tenths
    let mut i = 0
    while i < step && i < 64 {
        d = (d * 820) / 1000
        i = i + 1
    }
    return setpoint_tenths + d
}

pub fn format_tenths_c(tenths: i64) -> str
    uses []
{
    let mut neg = false
    let mut v = tenths
    if v < 0 {
        neg = true
        v = 0 - v
    }
    let whole = v / 10
    let frac = v % 10
    let core = str_concat(i64_to_str(whole), str_concat(".", i64_to_str(frac)))
    if neg {
        return str_concat("-", core)
    }
    return core
}

// Maps cargo description to its physically accurate setpoint in tenths of deg C.
pub fn cargo_setpoint_tenths(cargo: str) -> i64
    uses []
{
    if str_contains(cargo, "-18C") { return -180 }
    if str_contains(cargo, "(2C)") { return 20 }
    if str_contains(cargo, "(4C)") { return 40 }
    return 200
}

pub fn suspicion_to_pct(s: f64) -> i64
    uses []
{
    let c = math_clamp_f64(s, 0.0, 1.0)
    let scaled = c * 100.0
    let mut out: i64 = 0
    let mut acc: f64 = 0.0
    while acc + 1.0 <= scaled && out < 100 {
        acc = acc + 1.0
        out = out + 1
    }
    return out
}
