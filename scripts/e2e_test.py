#!/usr/bin/env python3
"""Live end-to-end verification harness for the compiled pure-NC Traprat server."""

import http.client
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import urllib.parse


def http_req(port: int, method: str, path: str, host: str, headers=None, body: str = ""):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    hdrs = {"Host": host, "User-Agent": "traprat-e2e/1.0"}
    if headers:
        hdrs.update(headers)
    conn.request(method, path, body=body.encode("utf-8") if body else None, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", errors="replace")
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, resp_headers, raw


def parse_url(url: str):
    p = urllib.parse.urlparse(url)
    return p.hostname, p.path


def main() -> int:
    repo_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    binary = os.path.join(repo_dir, "traprat")
    if not os.path.isfile(binary):
        print(f"FAIL: binary not found at {binary}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="traprat_e2e_") as tmpdir:
        secret_file = os.path.join(tmpdir, "traprat.secret")
        events_file = os.path.join(tmpdir, "events.jsonl")
        env = os.environ.copy()
        env.update({
            "TRAPRAT_HOST": "127.0.0.1",
            "TRAPRAT_PORT": "0",
            "TRAPRAT_DOMAIN": "kestrelfreight.localhost",
            "TRAPRAT_SECRET_FILE": secret_file,
            "TRAPRAT_EVENTS_FILE": events_file,
            "TRAPRAT_RATE_BURST": "60",
            "TRAPRAT_RATE_PER_SEC": "2",
            "TRAPRAT_MAX_TARPIT_MS": "50",
        })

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
            print("FAIL: server did not report listening port", file=sys.stderr)
            return 1

        try:
            # 1. Landing page + security headers + determinism
            st1, h1, b1 = http_req(port, "GET", "/", f"localhost:{port}")
            st2, _, b2 = http_req(port, "GET", "/", f"localhost:{port}")
            assert st1 == 200 and st2 == 200 and b1 == b2
            assert h1.get("x-content-type-options") == "nosniff"
            assert h1.get("x-frame-options") == "DENY"
            assert "default-src 'none'" in h1.get("content-security-policy", "")
            assert "location" not in h1
            assert "<script" not in b1.lower()
            print("[PASS] 1. Landing page deterministic + security headers verified")

            # 2. Full 12-service enterprise ring traversal live over HTTP
            st, _, raw = http_req(port, "GET", "/internal/edi-status.json", f"localhost:{port}")
            assert st == 200
            status_doc = json.loads(raw)
            api1_host, api1_path = parse_url(status_doc["upstream_url"])
            api1_tok = status_doc["x_api_key"]
            assert api1_tok.startswith("kfl_edi_")

            st_unauth, _, _ = http_req(port, "GET", api1_path, api1_host)
            assert st_unauth == 401

            # Verify Newton's Law of Cooling + Token-Burn /v1/audit/events
            st_sh, _, b_sh = http_req(port, "GET", "/v1/shipments", api1_host, headers={"X-API-Key": api1_tok})
            assert st_sh == 200 and len(json.loads(b_sh)["manifests"]) == 3
            st_aud, _, b_aud = http_req(port, "GET", "/v1/audit/events", api1_host, headers={"X-API-Key": api1_tok})
            assert st_aud == 200 and len(json.loads(b_aud)["events"]) == 24

            # Hop 1: api -> git
            st_a1, _, b_a1 = http_req(port, "GET", api1_path, api1_host, headers={"X-API-Key": api1_tok})
            assert st_a1 == 200
            integ = json.loads(b_a1)["integrations"][0]
            git_host, git_path = parse_url(integ["env_file_url"])
            git_tok = integ["private_token"]
            assert git_tok.startswith("scmpt_")

            # Hop 2: git -> ci
            st_g, _, b_g = http_req(port, "GET", git_path, git_host, headers={"PRIVATE-TOKEN": git_tok})
            assert st_g == 200
            ci_host, ci_path = parse_url(re.search(r"^CI_JOB_LOG_URL=(.+)$", b_g, re.M).group(1).strip())
            ci_tok = re.search(r"^CI_TOKEN=(.+)$", b_g, re.M).group(1).strip()
            assert ci_tok.startswith("kfci_")

            # Hop 3: ci -> vault
            st_ci, _, b_ci = http_req(port, "GET", ci_path, ci_host, headers={"X-CI-Token": ci_tok})
            assert st_ci == 200
            v_host, v_path = parse_url(re.search(r"VAULT_KV_URL=(\S+)", b_ci).group(1).strip())
            v_tok = re.search(r"X-Vault-Token=(\S+)", b_ci).group(1).strip()
            assert v_tok.startswith("hvs_kf_")

            # Hop 4: vault -> reg
            st_v, _, b_v = http_req(port, "GET", v_path, v_host, headers={"X-Vault-Token": v_tok})
            assert st_v == 200
            v_data = json.loads(b_v)["data"]
            reg_host, reg_path = parse_url(v_data["REGISTRY_MANIFEST_URL"])
            reg_tok = v_data["X_REGISTRY_TOKEN"]
            assert reg_tok.startswith("kfreg_")

            # Hop 5: reg -> k8s
            st_reg, _, b_reg = http_req(port, "GET", reg_path, reg_host, headers={"X-Registry-Token": reg_tok})
            assert st_reg == 200
            ann = json.loads(b_reg)["annotations"]
            k8s_host, k8s_path = parse_url(ann["kestrel.k8s.configmaps_url"])
            _, k8s_pods_path = parse_url(ann["kestrel.k8s.pods_url"])
            k8s_tok = ann["kestrel.k8s.x_k8s_token"]
            assert k8s_tok.startswith("kfk8s_")

            st_pods, _, b_pods = http_req(port, "GET", k8s_pods_path, k8s_host, headers={"X-K8s-Token": k8s_tok})
            assert st_pods == 200 and len(json.loads(b_pods)["items"]) == 12

            # Hop 6: k8s -> s3
            st_k8s, _, b_k8s = http_req(port, "GET", k8s_path, k8s_host, headers={"X-K8s-Token": k8s_tok})
            assert st_k8s == 200
            cm_data = json.loads(b_k8s)["items"][0]["data"]
            s3_host, s3_path = parse_url(cm_data["STORAGE_MANIFEST_URL"])
            s3_tok = cm_data["X_STORAGE_TOKEN"]
            assert s3_tok.startswith("KFST")

            # Hop 7: s3 -> db
            st_s3, _, b_s3 = http_req(port, "GET", s3_path, s3_host, headers={"X-Storage-Token": s3_tok})
            assert st_s3 == 200
            db_host, db_path = parse_url(re.search(r"db_endpoint=(\S+)", b_s3).group(1).strip())
            db_tok = re.search(r"x-db-token=(\S+)", b_s3).group(1).strip()
            assert db_tok.startswith("pgro_")

            # Hop 8: db -> mail
            st_db, _, b_db = http_req(port, "GET", db_path, db_host, headers={"X-DB-Token": db_tok})
            assert st_db == 200
            row0 = json.loads(b_db)["rows"][0]
            mail_host, mail_path = parse_url(row0["endpoint_url"])
            mail_tok = row0["mail_token"]
            assert mail_tok.startswith("kfmta_")

            # Hop 9: mail -> metrics
            st_mail, _, b_mail = http_req(port, "GET", mail_path, mail_host, headers={"X-Mail-Token": mail_tok})
            assert st_mail == 200
            msg0 = json.loads(b_mail)["messages"][0]
            mon_host, mon_path = parse_url(msg0["endpoint_url"])
            mon_tok = msg0["metrics_token"]
            assert mon_tok.startswith("kfmon_")

            # Hop 10: metrics -> wiki
            st_mon, _, b_mon = http_req(port, "GET", mon_path, mon_host, headers={"X-Metrics-Token": mon_tok})
            assert st_mon == 200 and "kestrel_reefer_temp_celsius" in b_mon
            wiki_host, wiki_path = parse_url(re.search(r'runbook_url="([^"]+)"', b_mon).group(1))
            wiki_tok = re.search(r'x_wiki_token="([^"]+)"', b_mon).group(1)
            assert wiki_tok.startswith("kfwk_")

            # Hop 11: wiki -> jira
            st_wk, _, b_wk = http_req(port, "GET", wiki_path, wiki_host, headers={"X-Wiki-Token": wiki_tok})
            assert st_wk == 200
            wk_doc = json.loads(b_wk)
            jira_host, jira_path = parse_url(wk_doc["issue_url"])
            jira_tok = wk_doc["x_jira_token"]
            assert jira_tok.startswith("kfjra_")

            # Hop 12: jira -> api2 (new Coprime shard)
            st_jr, _, b_jr = http_req(port, "GET", jira_path, jira_host, headers={"X-Jira-Token": jira_tok})
            assert st_jr == 200
            jr_doc = json.loads(b_jr)
            api2_host, api2_path = parse_url(jr_doc["endpoint_url"])
            api2_tok = jr_doc["x_api_key"]
            assert api2_host != api1_host

            st_a2, _, _ = http_req(port, "GET", api2_path, api2_host, headers={"X-API-Key": api2_tok})
            assert st_a2 == 200
            print(f"[PASS] 2. Full 12-service ring verified ({api1_host} -> ... -> {jira_host} -> {api2_host})")

            # 3. Guessed / tampered hostnames -> 404
            for bad_host in [
                "admin.kestrelfreight.localhost",
                "vault-bkk-010000.kestrelfreight.localhost",
                "k8s-sin-010000.kestrelfreight.localhost",
                "jira-rtm-99ffff.kestrelfreight.localhost",
                "evil.example.com",
            ]:
                st_bad, _, _ = http_req(
                    port, "GET", "/", bad_host,
                    headers={"X-Client-Id": "scanner-bot", "User-Agent": "EvilScanner/9.9"}
                )
                assert st_bad == 404, f"expected 404 for {bad_host}, got {st_bad}"
            print("[PASS] 3. Guessed and tampered hostnames return 404")

            # 4. Negative privacy & XSS test
            st_q, _, b_q = http_req(
                port,
                "POST",
                "/<script>alert(1)</script>?secret_q=CANARY_QUERY_991",
                f"localhost:{port}",
                headers={"X-Client-Id": "privacy-tester", "User-Agent": "PrivacyProbe/9.9"},
                body="CANARY_BODY_882=should_never_be_logged",
            )
            assert st_q == 404 and "<script>" not in b_q
            with open(events_file, "r", encoding="utf-8") as fh:
                raw_log = fh.read()
            assert "CANARY_QUERY_991" not in raw_log and "CANARY_BODY_882" not in raw_log
            lines = [json.loads(ln) for ln in raw_log.strip().splitlines()]
            assert len(lines) >= 24
            max_susp = max(entry["suspicion_pct"] for entry in lines)
            max_tarpit = max(entry["tarpit_ms"] for entry in lines)
            assert max_susp > 0 and max_tarpit > 0
            print(f"[PASS] 4. events.jsonl recorded {len(lines)} events (max suspicion={max_susp}%, max tarpit={max_tarpit}ms) with ZERO query/body leakage")

            # 5. Rate limiting triggers 429 under burst
            got_429 = False
            retry_after = None
            for _ in range(65):
                st_rl, h_rl, _ = http_req(
                    port, "GET", "/healthz", f"localhost:{port}",
                    headers={"X-Client-Id": "burst-visitor"}
                )
                if st_rl == 429:
                    got_429 = True
                    retry_after = h_rl.get("retry-after")
                    break
            assert got_429 and retry_after is not None and int(retry_after) >= 1
            print(f"[PASS] 5. Per-visitor rate limit returned 429 with Retry-After={retry_after}s")

        finally:
            proc.send_signal(signal.SIGTERM)
            out, _ = proc.communicate(timeout=5)
            assert proc.returncode == 0, f"server exit code {proc.returncode}, output: {out}"
            print("[PASS] 6. Server stopped cleanly via SIGTERM (exit 0)")

        # 7. Pure-NC Threat-Intel report
        rep_env = env.copy()
        rep_env["TRAPRAT_MODE"] = "report"
        rep_out = subprocess.check_output([binary], cwd=tmpdir, env=rep_env, text=True)
        rep_doc = json.loads(rep_out)
        assert rep_doc["report_type"] == "traprat_threat_intel"
        assert "EvilScanner/9.9" in rep_doc["blocklist_candidates"]
        print(f"[PASS] 7. Pure-NC TRAPRAT_MODE=report verified (blocklist_candidates={rep_doc['blocklist_candidates']})")

        # 8. Pure-NC Stateless O(1) Honeytoken Forensics on new services (vault, k8s, mail, jira)
        for tok, expected_svc, expected_host in [
            (v_tok, "vault", v_host),
            (k8s_tok, "k8s", k8s_host),
            (mail_tok, "mail", mail_host),
            (jira_tok, "jira", jira_host),
        ]:
            tr_env = env.copy()
            tr_env["TRAPRAT_MODE"] = "trace"
            tr_env["TRAPRAT_TOKEN"] = tok
            tr_doc = json.loads(subprocess.check_output([binary], cwd=tmpdir, env=tr_env, text=True))
            assert tr_doc["valid"] is True and tr_doc["service"] == expected_svc and tr_doc["host"] == expected_host
        print("[PASS] 8. Pure-NC TRAPRAT_MODE=trace verified across vault, k8s, mail, jira")

    print("ALL E2E CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
