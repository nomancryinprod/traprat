#!/usr/bin/env python3
"""Reproducible live benchmark for the compiled pure-NC Traprat server."""

import concurrent.futures
import http.client
import json
import os
import re
import signal
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.parse


def percentile(sorted_vals, p):
    if not sorted_vals:
        return 0.0
    idx = int((len(sorted_vals) - 1) * p)
    return sorted_vals[idx]


def read_rss_kb(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as fh:
            for ln in fh:
                if ln.startswith("VmRSS:"):
                    return int(ln.split()[1])
    except OSError:
        pass
    return 0


def start_server(binary: str, tmpdir: str, extra_env: dict):
    secret_file = os.path.join(tmpdir, "bench.secret")
    events_file = os.path.join(tmpdir, "bench_events.jsonl")
    env = os.environ.copy()
    env.update({
        "TRAPRAT_HOST": "127.0.0.1",
        "TRAPRAT_PORT": "0",
        "TRAPRAT_DOMAIN": "kestrelfreight.localhost",
        "TRAPRAT_SECRET_FILE": secret_file,
        "TRAPRAT_EVENTS_FILE": events_file,
    })
    env.update(extra_env)
    proc = subprocess.Popen(
        [binary],
        cwd=tmpdir,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    port = None
    deadline = time.time() + 10.0
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line:
            break
        m = re.search(r"http://127\.0\.0\.1:(\d+)", line)
        if m:
            port = int(m.group(1))
            break
    if port is None:
        proc.terminate()
        raise RuntimeError("Traprat failed to start")
    return proc, port, events_file, env


def single_req(port: int, path: str, host: str, headers=None):
    t0 = time.perf_counter()
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Host": host, "User-Agent": "TrapratBench/1.0"}
    if headers:
        h.update(headers)
    c.request("GET", path, headers=h)
    r = c.getresponse()
    body = r.read()
    c.close()
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return r.status, len(body), dt_ms


def run_load(port: int, path: str, host: str, headers: dict, total_reqs: int, concurrency: int):
    latencies = []
    total_bytes = 0
    statuses = {}
    t_start = time.perf_counter()

    def worker(idx):
        h = dict(headers)
        h["X-Client-Id"] = f"bench-c-{idx % concurrency}"
        return single_req(port, path, host, h)

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:
        for st, nbytes, dt_ms in ex.map(worker, range(total_reqs)):
            latencies.append(dt_ms)
            total_bytes += nbytes
            statuses[st] = statuses.get(st, 0) + 1

    elapsed = time.perf_counter() - t_start
    latencies.sort()
    return {
        "reqs": total_reqs,
        "concurrency": concurrency,
        "elapsed_s": elapsed,
        "rps": total_reqs / elapsed if elapsed > 0 else 0.0,
        "mb_per_s": (total_bytes / (1024 * 1024)) / elapsed if elapsed > 0 else 0.0,
        "avg_bytes": total_bytes // max(total_reqs, 1),
        "p50_ms": percentile(latencies, 0.50),
        "p95_ms": percentile(latencies, 0.95),
        "p99_ms": percentile(latencies, 0.99),
        "mean_ms": statistics.mean(latencies),
        "statuses": statuses,
    }


def main() -> int:
    repo_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    binary = os.path.join(repo_dir, "traprat")
    if not os.path.isfile(binary):
        print(f"ERROR: binary not found at {binary}", file=sys.stderr)
        return 1

    # ---- Benchmark A: Raw Throughput & Latency (Tarpit=0, RateLimit=high) ----
    with tempfile.TemporaryDirectory(prefix="traprat_bench_raw_") as tmpdir:
        proc, port, events_file, env = start_server(binary, tmpdir, {
            "TRAPRAT_RATE_BURST": "100000",
            "TRAPRAT_RATE_PER_SEC": "100000",
            "TRAPRAT_MAX_TARPIT_MS": "0",
        })
        try:
            rss_idle = read_rss_kb(proc.pid)
            # Discover first valid API host + token
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("GET", "/internal/edi-status.json", headers={"Host": f"localhost:{port}"})
            doc = json.loads(c.getresponse().read().decode("utf-8"))
            c.close()
            api_host = doc["upstream_host"]
            api_tok = doc["x_api_key"]

            scenarios = [
                ("Landing HTML (GET /)", "/", f"localhost:{port}", {}, 400, 1),
                ("Landing HTML (GET /, c=8)", "/", f"localhost:{port}", {}, 800, 8),
                ("EDI API + HMAC + Coprime (c=8)", "/v1/integrations", api_host, {"X-API-Key": api_tok}, 800, 8),
                ("Token-Burn 24-ev Audit (c=8)", "/v1/audit/events", api_host, {"X-API-Key": api_tok}, 600, 8),
                ("Guessed Host 404 Reject (c=8)", "/", "admin.kestrelfreight.localhost", {}, 800, 8),
            ]

            print("=== [A] Raw Capacity Benchmark (TRAPRAT_MAX_TARPIT_MS=0, 4 workers) ===")
            print(f"Idle RSS: {rss_idle} KB")
            for name, path, host, hdrs, n, conc in scenarios:
                res = run_load(port, path, host, hdrs, n, conc)
                rss_now = read_rss_kb(proc.pid)
                print(
                    f"- {name:34s} | {res['rps']:7.1f} req/s | "
                    f"p50={res['p50_ms']:5.2f}ms p95={res['p95_ms']:5.2f}ms p99={res['p99_ms']:5.2f}ms | "
                    f"{res['avg_bytes']:5d} B/req ({res['mb_per_s']:.2f} MB/s) | RSS={rss_now} KB | {res['statuses']}"
                )
        finally:
            proc.send_signal(signal.SIGTERM)
            proc.communicate(timeout=5)

        # ---- Benchmark C: Pure-NC Report Mode on generated events.jsonl ----
        with open(events_file, "r", encoding="utf-8") as fh:
            n_lines = sum(1 for _ in fh)
        rep_env = env.copy()
        rep_env["TRAPRAT_MODE"] = "report"
        t0 = time.perf_counter()
        rep_raw = subprocess.check_output([binary], cwd=tmpdir, env=rep_env, text=True)
        rep_ms = (time.perf_counter() - t0) * 1000.0
        rep_doc = json.loads(rep_raw)
        print(f"\n=== [B] Pure-NC TRAPRAT_MODE=report Benchmark ===")
        print(f"- Parsed {rep_doc['total_events']} events ({n_lines} lines) in {rep_ms:.1f} ms ({rep_doc['total_events'] / (rep_ms / 1000.0):.0f} events/s)")

    # ---- Benchmark B: Viscous Tarpit Escalation (Production default 200ms) ----
    with tempfile.TemporaryDirectory(prefix="traprat_bench_tarpit_") as tmpdir:
        proc, port, _, _ = start_server(binary, tmpdir, {
            "TRAPRAT_RATE_BURST": "1000",
            "TRAPRAT_RATE_PER_SEC": "100",
            "TRAPRAT_MAX_TARPIT_MS": "200",
        })
        try:
            _, _, human_ms = single_req(port, "/", f"localhost:{port}", {"X-Client-Id": "human-1", "User-Agent": "Mozilla/5.0"})
            probe_times = []
            for i in range(6):
                st, _, dt = single_req(port, "/", f"guess-{i}.kestrelfreight.localhost", {"X-Client-Id": "scanner-1", "User-Agent": "Scanner/1.0"})
                probe_times.append((i + 1, st, dt))
            rss_after = read_rss_kb(proc.pid)
            print(f"\n=== [C] Viscous Tarpit Escalation (TRAPRAT_MAX_TARPIT_MS=200) ===")
            print(f"- Normal visitor (1st GET /): {human_ms:.2f} ms")
            for idx, st, dt in probe_times:
                print(f"- Scanner guessed-host probe #{idx} -> HTTP {st}: {dt:.2f} ms")
            print(f"- Server RSS after tarpit test: {rss_after} KB")
        finally:
            proc.send_signal(signal.SIGTERM)
            proc.communicate(timeout=5)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
