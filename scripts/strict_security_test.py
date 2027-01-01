#!/usr/bin/env python3
"""Strict adversarial & concurrency security verification suite for Traprat."""

import concurrent.futures
import http.client
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time

WORKDIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(WORKDIR, "traprat")
PORT = int(os.environ.get("TRAPRAT_STRICT_PORT", "18105"))
DOMAIN = "strict.trap.local"


def start_srv(events_path, secret_path, admin_tok, max_events_bytes=52428800, burst=5, rate=0, max_tarpit=30):
    env = os.environ.copy()
    env["TRAPRAT_HOST"] = "127.0.0.1"
    env["TRAPRAT_PORT"] = str(PORT)
    env["TRAPRAT_DOMAIN"] = DOMAIN
    env["TRAPRAT_SECRET_FILE"] = secret_path
    env["TRAPRAT_EVENTS_FILE"] = events_path
    env["TRAPRAT_RATE_BURST"] = str(burst)
    env["TRAPRAT_RATE_PER_SEC"] = str(rate)
    env["TRAPRAT_MAX_TARPIT_MS"] = str(max_tarpit)
    env["TRAPRAT_HEALTH_ENABLED"] = "1"
    env["TRAPRAT_ADMIN_TOKEN"] = admin_tok
    env["TRAPRAT_MAX_EVENTS_BYTES"] = str(max_events_bytes)
    p = subprocess.Popen([BIN], cwd=WORKDIR, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.5)
    return p


def raw_get(path, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=4)
    conn.request("GET", path, headers=headers or {})
    r = conn.getresponse()
    body = r.read().decode("utf-8", errors="replace")
    conn.close()
    return r.status, body


def get_rss_kb(pid):
    with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    return 0


def main():
    if not os.path.isfile(BIN):
        raise SystemExit(f"binary not found: {BIN} (run: nc build -o traprat)")

    tmp = tempfile.mkdtemp(prefix="traprat_strict_")
    events = os.path.join(tmp, "events.jsonl")
    cap_events = os.path.join(tmp, "cap_events.jsonl")
    secret = os.path.join(tmp, "traprat.secret")
    admin_tok = secrets.token_hex(16)
    results = []

    def check(name, ok, detail=""):
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] {name}" + (f" — {detail}" if detail else ""))
        results.append((name, ok))

    try:
        # 1-6. Core adversarial, auth, input hardening, concurrency, clean shutdown
        p = start_srv(events, secret, admin_tok, burst=5, rate=0, max_tarpit=10)
        try:
            statuses = [
                raw_get("/", {
                    "Host": DOMAIN,
                    "X-Forwarded-For": "203.0.113.77",
                    "X-Client-Id": f"spoof-{i}-{secrets.token_hex(4)}",
                    "User-Agent": f"RotatedBot/{i}.{secrets.token_hex(3)}",
                })[0]
                for i in range(10)
            ]
            check("1. Anti-spoof rate limit (rotating X-Client-Id + UA, same XFF IP)",
                  statuses.count(200) == 5 and statuses.count(429) == 5, f"statuses={statuses}")

            st_other, _ = raw_get("/", {"Host": DOMAIN, "X-Forwarded-For": "198.51.100.42", "User-Agent": "Other/1.0"})
            check("2. Separate XFF IP unaffected by attacker rate limit", st_other == 200, f"status={st_other}")

            flip_tok = admin_tok[:-1] + ("0" if admin_tok[-1] != "0" else "1")
            neg_cases = [
                {},
                {"Authorization": f"Bearer {flip_tok}"},
                {"Authorization": f"Basic {admin_tok}"},
                {"Authorization": f"Bearer {admin_tok[:8]}"},
            ]
            neg_results = [raw_get("/__traprat/metrics", h) for h in neg_cases]
            neg_ok = all(
                st == 404 and "traprat_requests_total" not in b
                for st, b in neg_results
            )
            st_pos, body_pos = raw_get("/__traprat/metrics", {"Authorization": f"Bearer {admin_tok}"})
            check("3. Admin endpoint auth hardening (4 negative -> 404, valid -> 200)",
                  neg_ok and st_pos == 200 and "traprat_requests_total" in body_pos, f"valid_status={st_pos}")

            st_trav, _ = raw_get("/../../etc/passwd", {"Host": DOMAIN, "X-Forwarded-For": "198.51.100.55"})
            st_forge, _ = raw_get("/", {"Host": f"admin-deadbeef.{DOMAIN}", "X-Forwarded-For": "198.51.100.56"})
            try:
                conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=4)
                conn.request("POST", "/", body="A" * 70000, headers={"Host": DOMAIN, "Content-Length": "70000"})
                st_big = conn.getresponse().status
                conn.close()
            except Exception:
                st_big = -1
            check("4. Path traversal / forged host / oversized 70KB body",
                  st_trav == 404 and st_forge == 404 and st_big in (400, 413, -1),
                  f"trav={st_trav}, forged={st_forge}, big_body={st_big}")

            def hit(idx):
                return raw_get("/.env.bak", {"Host": DOMAIN, "X-Forwarded-For": f"192.0.2.{idx+1}", "User-Agent": f"Stress/{idx}"})[0]

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                futs = [ex.submit(hit, i) for i in range(16)]
                hz_fut = ex.submit(raw_get, "/__traprat/healthz", {})
                c_codes = [f.result() for f in futs]
                hz_code, _ = hz_fut.result()
            rss = get_rss_kb(p.pid)
            check("5. Concurrency stress (16 parallel + healthz, RSS < 2MB)",
                  all(c == 200 for c in c_codes) and hz_code == 200 and rss < 2048,
                  f"healthz={hz_code}, ok={c_codes.count(200)}/16, rss={rss}KB")
        finally:
            p.terminate()
            rc = p.wait(timeout=4)
            check("6. Clean SIGTERM shutdown", rc == 0, f"exit_code={rc}")

        # 7. Persistent anti-disk-fill cap across restart (fresh file)
        cap_bytes = 500
        p1 = start_srv(cap_events, secret, admin_tok, max_events_bytes=cap_bytes, burst=50, rate=10, max_tarpit=5)
        try:
            for i in range(6):
                raw_get("/", {"Host": DOMAIN, "X-Forwarded-For": f"192.0.2.{100+i}"})
            size_after_p1 = os.path.getsize(cap_events)
        finally:
            p1.terminate()
            p1.wait(timeout=4)

        p2 = start_srv(cap_events, secret, admin_tok, max_events_bytes=cap_bytes, burst=50, rate=10, max_tarpit=5)
        try:
            post_codes = [raw_get("/", {"Host": DOMAIN, "X-Forwarded-For": f"192.0.2.{120+i}"})[0] for i in range(6)]
            size_after_p2 = os.path.getsize(cap_events)
        finally:
            p2.terminate()
            p2.wait(timeout=4)

        check("7. Persistent events.jsonl disk cap survives restart (honeypot stays 200 OK)",
              size_after_p2 == size_after_p1 and all(s == 200 for s in post_codes),
              f"before_restart={size_after_p1}B, after_restart={size_after_p2}B, cap={cap_bytes}B")

        # 8. Log JSONL integrity
        with open(events, "r", encoding="utf-8") as f:
            lines = [ln.strip() for ln in f if ln.strip()]
        valid = bool(lines) and all(json.loads(ln).get("ts") for ln in lines)
        check("8. events.jsonl integrity (all lines valid JSON, no injection)", valid, f"lines={len(lines)}")

        passed = sum(1 for _, ok in results if ok)
        print(f"\nSTRICT SUITE: {passed}/{len(results)} PASSED")
        if passed != len(results):
            raise SystemExit(1)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
