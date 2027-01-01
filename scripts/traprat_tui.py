#!/usr/bin/env python3
"""Traprat Interactive Terminal TUI (Zero-dependency Python 3 stdlib + curses).

Monitors Traprat's privacy-safe events.jsonl in real time, visualizes the
8-service enterprise ring, highlights high-suspicion scanners / blocklist
candidates, and integrates directly with the compiled pure-NC `traprat` binary
for O(1) honeytoken forensics (`TRAPRAT_MODE=trace`) and Threat-Intel export
(`TRAPRAT_MODE=report`).
"""

import argparse
import collections
import curses
import json
import os
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple


SERVICES_ORDER = [
    "landing",
    "api",
    "git",
    "ci",
    "vault",
    "reg",
    "k8s",
    "s3",
    "db",
    "mail",
    "metrics",
    "wiki",
    "jira",
    "unknown_host",
    "rate_limited",
]

FILTER_MODES = [
    ("ALL", "All events"),
    ("SUSP", "Suspicious (>=50% or tarpit>0)"),
    ("ERR", "404 / 401 / 429 only"),
    ("RING", "12-Service Ring only"),
]


class EventStore:
    """Incrementally reads events.jsonl and computes live SOC metrics."""

    def __init__(self, path: str, max_events: int = 5000) -> None:
        self.path = path
        self.max_events = max_events
        self.offset = 0
        self.inode: Optional[int] = None
        self.events: collections.deque = collections.deque(maxlen=max_events)
        self.total_events = 0
        self.total_404 = 0
        self.total_401 = 0
        self.total_429 = 0
        self.max_susp = 0
        self.max_tarpit = 0
        self.svc_counts: Dict[str, int] = collections.Counter()
        self.ua_stats: Dict[str, Dict[str, Any]] = {}
        self.parse_errors = 0

    def reset(self) -> None:
        self.offset = 0
        self.events.clear()
        self.total_events = 0
        self.total_404 = 0
        self.total_401 = 0
        self.total_429 = 0
        self.max_susp = 0
        self.max_tarpit = 0
        self.svc_counts.clear()
        self.ua_stats.clear()
        self.parse_errors = 0

    def _ingest(self, ev: Dict[str, Any]) -> None:
        svc = str(ev.get("service", "unknown"))
        status = int(ev.get("status", 0) or 0)
        susp = int(ev.get("suspicion_pct", 0) or 0)
        tarpit = int(ev.get("tarpit_ms", 0) or 0)
        ua = str(ev.get("user_agent", "") or "(empty)")

        norm = {
            "ts": str(ev.get("ts", "")),
            "method": str(ev.get("method", "GET")),
            "path": str(ev.get("path", "/")),
            "host": str(ev.get("host", "")),
            "service": svc,
            "status": status,
            "user_agent": ua,
            "suspicion_pct": susp,
            "tarpit_ms": tarpit,
        }
        self.events.append(norm)
        self.total_events += 1
        self.svc_counts[svc] += 1

        is_guessed_404 = (status == 404 and svc == "unknown_host")
        if is_guessed_404:
            self.total_404 += 1
        if status == 401:
            self.total_401 += 1
        if status == 429:
            self.total_429 += 1
        if susp > self.max_susp:
            self.max_susp = susp
        if tarpit > self.max_tarpit:
            self.max_tarpit = tarpit

        st = self.ua_stats.get(ua)
        if st is None:
            st = {
                "ua": ua,
                "total": 0,
                "guessed_404": 0,
                "auth_401": 0,
                "rate_429": 0,
                "max_susp": 0,
                "max_tarpit": 0,
            }
            self.ua_stats[ua] = st
        st["total"] += 1
        if is_guessed_404:
            st["guessed_404"] += 1
        if status == 401:
            st["auth_401"] += 1
        if status == 429:
            st["rate_429"] += 1
        if susp > st["max_susp"]:
            st["max_susp"] = susp
        if tarpit > st["max_tarpit"]:
            st["max_tarpit"] = tarpit

    def poll(self) -> int:
        if not os.path.isfile(self.path):
            return 0
        try:
            st = os.stat(self.path)
        except OSError:
            return 0

        if self.inode is not None and (st.st_ino != self.inode or st.st_size < self.offset):
            self.reset()
        self.inode = st.st_ino

        if st.st_size == self.offset:
            return 0

        added = 0
        try:
            with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
                fh.seek(self.offset)
                for line in fh:
                    raw = line.strip()
                    if not raw:
                        continue
                    try:
                        obj = json.loads(raw)
                        if isinstance(obj, dict):
                            self._ingest(obj)
                            added += 1
                    except json.JSONDecodeError:
                        self.parse_errors += 1
                self.offset = fh.tell()
        except OSError:
            return 0
        return added

    def is_blocklist(self, st: Dict[str, Any]) -> bool:
        return st["max_susp"] >= 50 or st["guessed_404"] >= 1 or st["rate_429"] >= 1

    def blocklist_count(self) -> int:
        return sum(1 for st in self.ua_stats.values() if self.is_blocklist(st))

    def ranked_agents(self) -> List[Dict[str, Any]]:
        def sort_key(st: Dict[str, Any]) -> Tuple[int, int, int, int, int]:
            return (
                1 if self.is_blocklist(st) else 0,
                st["max_susp"],
                st["guessed_404"] + st["rate_429"],
                st["auth_401"],
                st["total"],
            )
        return sorted(self.ua_stats.values(), key=sort_key, reverse=True)

    def filtered_events(self, mode_code: str) -> List[Dict[str, Any]]:
        ring_svcs = {"api", "git", "ci", "vault", "reg", "k8s", "s3", "db", "mail", "metrics", "wiki", "jira"}
        out = []
        for ev in reversed(self.events):
            if mode_code == "SUSP":
                if ev["suspicion_pct"] < 50 and ev["tarpit_ms"] <= 0:
                    continue
            elif mode_code == "ERR":
                if ev["status"] not in (401, 404, 429):
                    continue
            elif mode_code == "RING":
                if ev["service"] not in ring_svcs:
                    continue
            out.append(ev)
        return out


def run_traprat_trace(binary: str, secret_file: str, domain: str, token: str) -> Dict[str, Any]:
    if not os.path.isfile(binary):
        return {"valid": False, "error": f"binary not found: {binary}"}
    env = os.environ.copy()
    env["TRAPRAT_MODE"] = "trace"
    env["TRAPRAT_TOKEN"] = token.strip()
    env["TRAPRAT_SECRET_FILE"] = secret_file
    env["TRAPRAT_DOMAIN"] = domain
    try:
        out = subprocess.check_output([binary], env=env, stderr=subprocess.STDOUT, text=True, timeout=5)
        for line in reversed(out.strip().splitlines()):
            s = line.strip()
            if s.startswith("{"):
                return json.loads(s)
        return {"valid": False, "error": out.strip() or "empty trace output"}
    except Exception as exc:
        return {"valid": False, "error": str(exc)}


def run_traprat_report(binary: str, events_file: str, out_path: str) -> Tuple[bool, str]:
    if not os.path.isfile(binary):
        return False, f"binary not found: {binary}"
    env = os.environ.copy()
    env["TRAPRAT_MODE"] = "report"
    env["TRAPRAT_EVENTS_FILE"] = events_file
    try:
        out = subprocess.check_output([binary], env=env, stderr=subprocess.STDOUT, text=True, timeout=10)
        json_line = ""
        for line in reversed(out.strip().splitlines()):
            s = line.strip()
            if s.startswith("{"):
                json_line = s
                break
        if not json_line:
            return False, "no JSON report produced"
        parsed = json.loads(json_line)
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(parsed, fh, indent=2)
            fh.write("\n")
        cands = len(parsed.get("blocklist_candidates", []))
        return True, f"Exported {out_path} ({parsed.get('total_events', 0)} events, {cands} blocklist candidates)"
    except Exception as exc:
        return False, f"report failed: {exc}"


def safe_addstr(win: Any, y: int, x: int, text: str, attr: int = 0) -> None:
    try:
        h, w = win.getmaxyx()
        if y < 0 or y >= h or x >= w:
            return
        avail = max(0, w - x - 1)
        if avail <= 0:
            return
        win.addnstr(y, x, text, avail, attr)
    except curses.error:
        pass


def trunc(text: str, width: int) -> str:
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    if width == 1:
        return "…"
    return text[: width - 1] + "…"


def make_bar(count: int, max_count: int, width: int) -> str:
    if width <= 0:
        return ""
    if max_count <= 0 or count <= 0:
        return "." * width
    filled = max(1, int(round((count / max_count) * width)))
    filled = min(width, filled)
    return ("#" * filled) + ("." * (width - filled))


def render_snapshot(store: EventStore, filter_code: str, width: int = 104) -> str:
    """Plain/ANSI one-shot snapshot render for --once or non-TTY inspection."""
    lines: List[str] = []
    sep = "=" * width
    sub = "-" * width
    lines.append(sep)
    lines.append(
        f" TRAPRAT SOC TUI (snapshot) | file={os.path.basename(store.path)} "
        f"| events={store.total_events} | filter={filter_code}"
    )
    lines.append(sep)
    lines.append(
        f" KPI | Total: {store.total_events:<6} | Guessed-404: {store.total_404:<5} "
        f"| Auth-401: {store.total_401:<5} | Rate-429: {store.total_429:<5} "
        f"| MaxSusp: {store.max_susp:>3}% | MaxTarpit: {store.max_tarpit:>4}ms "
        f"| Blocklist: {store.blocklist_count()}"
    )
    lines.append(sub)
    lines.append(" 12-SERVICE ENTERPRISE RING ACTIVITY")
    max_svc = max((store.svc_counts.get(s, 0) for s in SERVICES_ORDER), default=1)
    for svc in SERVICES_ORDER:
        cnt = store.svc_counts.get(svc, 0)
        if cnt == 0 and svc in ("rate_limited",):
            continue
        bar = make_bar(cnt, max_svc, 36)
        lines.append(f"   {svc:<13} [{bar}] {cnt}")
    lines.append(sub)
    lines.append(" TOP VISITORS / THREAT-INTEL CANDIDATES")
    lines.append(f"   {'STATUS':<11} {'TOT':>5} {'404':>5} {'401':>5} {'429':>5} {'SUSP':>5} {'TARPIT':>7}  USER-AGENT")
    for st in store.ranked_agents()[:8]:
        tag = "[BLOCKLIST]" if store.is_blocklist(st) else "[normal]   "
        lines.append(
            f"   {tag:<11} {st['total']:>5} {st['guessed_404']:>5} {st['auth_401']:>5} "
            f"{st['rate_429']:>5} {st['max_susp']:>4}% {st['max_tarpit']:>5}ms  {st['ua'][:42]}"
        )
    lines.append(sub)
    lines.append(" RECENT EVENTS (newest first)")
    lines.append(f"   {'TIME':<8} {'ST':>3} {'SERVICE':<12} {'SUSP':>4} {'TP':>5}  {'HOST':<36} PATH")
    for ev in store.filtered_events(filter_code)[:12]:
        tshort = ev["ts"][11:19] if len(ev["ts"]) >= 19 else ev["ts"][:8]
        lines.append(
            f"   {tshort:<8} {ev['status']:>3} {ev['service']:<12} "
            f"{ev['suspicion_pct']:>3}% {ev['tarpit_ms']:>3}ms  {ev['host'][:36]:<36} {ev['path'][:30]}"
        )
    lines.append(sep)
    return "\n".join(lines)


def trace_modal(stdscr: Any, binary: str, secret_file: str, domain: str) -> str:
    h, w = stdscr.getmaxyx()
    mh = min(14, max(8, h - 4))
    mw = min(78, max(44, w - 4))
    my = max(0, (h - mh) // 2)
    mx = max(0, (w - mw) // 2)

    win = curses.newwin(mh, mw, my, mx)
    win.keypad(True)
    win.box()
    safe_addstr(win, 1, 2, "HONEYTOKEN FORENSICS (Stateless O(1) TRAPRAT_MODE=trace)", curses.A_BOLD)
    safe_addstr(win, 3, 2, "Paste/type token and press Enter (ESC to cancel):")
    safe_addstr(win, 5, 2, "> ")
    win.refresh()

    curses.echo()
    curses.curs_set(1)
    stdscr.nodelay(False)
    try:
        raw = win.getstr(5, 4, max(10, mw - 7))
        token = raw.decode("utf-8", errors="replace").strip()
    except Exception:
        token = ""
    finally:
        curses.noecho()
        curses.curs_set(0)
        stdscr.nodelay(True)

    if not token:
        return "Trace cancelled."

    res = run_traprat_trace(binary, secret_file, domain, token)
    win.erase()
    win.box()
    safe_addstr(win, 1, 2, "HONEYTOKEN TRACE RESULT", curses.A_BOLD)
    if res.get("valid"):
        safe_addstr(win, 3, 2, f"VALID HONEYTOKEN  | service={res.get('service')}  region={res.get('region')}  slot={res.get('slot')}")
        safe_addstr(win, 4, 2, f"Leaked Host : {res.get('host')}")
        safe_addstr(win, 5, 2, f"Node / Path : {res.get('node')}  {res.get('hint_path')}")
        safe_addstr(win, 6, 2, f"Next Target : {res.get('next_service')} -> {res.get('next_host')}")
        summary = f"Trace VALID: {res.get('service')} @ {res.get('host')} -> {res.get('next_host')}"
    else:
        safe_addstr(win, 3, 2, f"INVALID / FORGED TOKEN: {res.get('error', 'unknown')}")
        safe_addstr(win, 4, 2, f"Candidate: {token[:mw - 16]}")
        summary = f"Trace INVALID: {res.get('error', 'unknown')}"
    safe_addstr(win, mh - 2, 2, "Press any key to return to live TUI...")
    win.refresh()
    win.getch()
    return summary


def run_curses_tui(
    stdscr: Any,
    store: EventStore,
    binary: str,
    secret_file: str,
    domain: str,
    report_out: str,
    refresh_sec: float,
) -> None:
    curses.curs_set(0)
    stdscr.nodelay(True)
    stdscr.keypad(True)

    has_colors = curses.has_colors()
    if has_colors:
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_BLACK, curses.COLOR_CYAN)    # Header
        curses.init_pair(2, curses.COLOR_GREEN, -1)                   # 200 OK / Normal
        curses.init_pair(3, curses.COLOR_YELLOW, -1)                  # 401 / Warn
        curses.init_pair(4, curses.COLOR_RED, -1)                     # 404 / 429 / Blocklist
        curses.init_pair(5, curses.COLOR_CYAN, -1)                    # Section titles
        curses.init_pair(6, curses.COLOR_MAGENTA, -1)                 # Ring services

    c_hdr = curses.color_pair(1) | curses.A_BOLD if has_colors else curses.A_REVERSE
    c_ok = curses.color_pair(2) if has_colors else 0
    c_warn = curses.color_pair(3) if has_colors else curses.A_BOLD
    c_err = curses.color_pair(4) | curses.A_BOLD if has_colors else curses.A_BOLD
    c_sec = curses.color_pair(5) | curses.A_BOLD if has_colors else curses.A_BOLD
    c_ring = curses.color_pair(6) if has_colors else 0

    paused = False
    filter_idx = 0
    scroll = 0
    status_msg = "Keys: [q] Quit  [p] Pause  [f] Filter  [t] Trace Token  [r] Export Report  [Up/Down] Scroll"
    last_poll = 0.0

    while True:
        now = time.monotonic()
        if not paused and (now - last_poll >= refresh_sec):
            store.poll()
            last_poll = now

        h, w = stdscr.getmaxyx()
        stdscr.erase()

        f_code, f_label = FILTER_MODES[filter_idx]
        state_badge = "PAUSED" if paused else "LIVE"
        hdr_txt = f" TRAPRAT SOC TUI [{state_badge}] | {os.path.basename(store.path)} | Filter: {f_label} | {time.strftime('%H:%M:%S')} "
        safe_addstr(stdscr, 0, 0, hdr_txt.ljust(max(0, w - 1)), c_hdr)

        # Row 2: KPI Strip
        kpi = (
            f" Total: {store.total_events}  |  404-Guess: {store.total_404}  |  "
            f"401-Auth: {store.total_401}  |  429-Limit: {store.total_429}  |  "
            f"MaxSusp: {store.max_susp}%  |  MaxTarpit: {store.max_tarpit}ms  |  "
            f"Blocklist: {store.blocklist_count()}"
        )
        safe_addstr(stdscr, 1, 0, kpi, curses.A_BOLD)

        # Middle split: Left = 12-Service Ring Heatbar, Right = Top Visitors
        mid_top = 3
        mid_h = min(len(SERVICES_ORDER) + 1, max(6, (h * 42) // 100))
        left_w = min(44, max(28, w // 2 - 1))
        right_x = left_w + 2

        safe_addstr(stdscr, mid_top, 1, "12-SERVICE RING + HONEYPOT HITS", c_sec)
        max_svc = max((store.svc_counts.get(s, 0) for s in SERVICES_ORDER), default=1)
        bar_w = max(8, left_w - 22)
        row_y = mid_top + 1
        for svc in SERVICES_ORDER:
            if row_y >= mid_top + mid_h:
                break
            cnt = store.svc_counts.get(svc, 0)
            bar = make_bar(cnt, max_svc, bar_w)
            attr = c_err if svc in ("unknown_host", "rate_limited") and cnt > 0 else c_ring
            safe_addstr(stdscr, row_y, 1, f"{svc:<12} [{bar}] {cnt:>4}", attr)
            row_y += 1

        if w >= 68:
            safe_addstr(stdscr, mid_top, right_x, "TOP VISITORS / BLOCKLIST CANDIDATES", c_sec)
            wide_right = (w - right_x) >= 64
            if wide_right:
                hdr_r = f"{'TAG':<9} {'TOT':>4} {'404':>4} {'401':>4} {'429':>4} {'SUSP':>4} {'TARPIT':>6}  USER-AGENT"
                ua_avail = max(10, w - right_x - 45)
            else:
                hdr_r = f"{'TAG':<9} {'TOT':>4} {'404':>4} {'429':>4} {'SUSP':>4}  USER-AGENT"
                ua_avail = max(8, w - right_x - 32)
            safe_addstr(stdscr, mid_top + 1, right_x, hdr_r, curses.A_UNDERLINE)
            uy = mid_top + 2
            for st in store.ranked_agents():
                if uy >= mid_top + mid_h:
                    break
                is_blk = store.is_blocklist(st)
                tag = "BLOCKLIST" if is_blk else "normal"
                ua_s = trunc(st["ua"], ua_avail)
                if wide_right:
                    line = (
                        f"{tag:<9} {st['total']:>4} {st['guessed_404']:>4} {st['auth_401']:>4} "
                        f"{st['rate_429']:>4} {st['max_susp']:>3}% {st['max_tarpit']:>4}ms  {ua_s}"
                    )
                else:
                    line = f"{tag:<9} {st['total']:>4} {st['guessed_404']:>4} {st['rate_429']:>4} {st['max_susp']:>3}%  {ua_s}"
                safe_addstr(stdscr, uy, right_x, line, c_err if is_blk else c_ok)
                uy += 1

        # Bottom Panel: Live Event Feed (dynamic column widths to avoid truncation)
        feed_top = mid_top + mid_h + 1
        if feed_top < h - 2:
            evs = store.filtered_events(f_code)
            max_scroll = max(0, len(evs) - max(1, (h - feed_top - 3)))
            if scroll > max_scroll:
                scroll = max_scroll
            safe_addstr(
                stdscr,
                feed_top,
                1,
                f"LIVE EVENTS ({len(evs)} shown, offset={scroll})",
                c_sec,
            )
            # Fixed prefix: TIME(8)+1 + ST(3)+1 + SVC(12)+1 + SUSP(4)+1 + TP(5)+2 = 38 chars
            rem = max(30, w - 41)
            host_w = max(18, min(42, int(rem * 0.44)))
            ua_w = max(14, min(22, int(rem * 0.22)))
            path_w = max(14, rem - host_w - ua_w - 2)
            safe_addstr(
                stdscr,
                feed_top + 1,
                1,
                f"{'TIME':<8} {'ST':>3} {'SVC':<12} {'SUSP':>4} {'TP':>5}  {'HOST':<{host_w}} {'PATH':<{path_w}} UA",
                curses.A_UNDERLINE,
            )
            ey = feed_top + 2
            for ev in evs[scroll:]:
                if ey >= h - 1:
                    break
                tshort = ev["ts"][11:19] if len(ev["ts"]) >= 19 else ev["ts"][:8]
                st_code = ev["status"]
                if st_code in (404, 429) or ev["suspicion_pct"] >= 50:
                    attr = c_err
                elif st_code == 401:
                    attr = c_warn
                else:
                    attr = c_ok
                h_s = trunc(ev["host"], host_w)
                p_s = trunc(ev["path"], path_w)
                u_s = trunc(ev["user_agent"], ua_w)
                line = (
                    f"{tshort:<8} {st_code:>3} {ev['service']:<12} "
                    f"{ev['suspicion_pct']:>3}% {ev['tarpit_ms']:>3}ms  "
                    f"{h_s:<{host_w}} {p_s:<{path_w}} {u_s}"
                )
                safe_addstr(stdscr, ey, 1, line, attr)
                ey += 1

        # Footer Status Bar
        safe_addstr(stdscr, h - 1, 0, f" {status_msg} ".ljust(max(0, w - 1)), c_hdr)
        stdscr.refresh()

        ch = stdscr.getch()
        if ch == -1:
            time.sleep(0.05)
            continue
        if ch in (ord("q"), ord("Q")):
            break
        if ch in (ord("p"), ord("P")):
            paused = not paused
            status_msg = "Live tail PAUSED (press p to resume)" if paused else "Live tail RESUMED"
        elif ch in (ord("f"), ord("F")):
            filter_idx = (filter_idx + 1) % len(FILTER_MODES)
            scroll = 0
            status_msg = f"Filter switched to: {FILTER_MODES[filter_idx][1]}"
        elif ch in (ord("t"), ord("T")):
            status_msg = trace_modal(stdscr, binary, secret_file, domain)
        elif ch in (ord("r"), ord("R")):
            ok, msg = run_traprat_report(binary, store.path, report_out)
            status_msg = msg if ok else f"ERROR: {msg}"
        elif ch in (curses.KEY_DOWN, ord("j")):
            scroll += 1
        elif ch in (curses.KEY_UP, ord("k")):
            scroll = max(0, scroll - 1)
        elif ch == curses.KEY_NPAGE:
            scroll += 10
        elif ch == curses.KEY_PPAGE:
            scroll = max(0, scroll - 10)
        elif ch == ord("g"):
            scroll = 0


def main() -> int:
    repo_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    parser = argparse.ArgumentParser(description="Traprat Interactive Terminal TUI")
    parser.add_argument("--events", default=os.path.join(repo_dir, "events.jsonl"), help="Path to events.jsonl")
    parser.add_argument("--binary", default=os.path.join(repo_dir, "traprat"), help="Path to compiled traprat binary")
    parser.add_argument("--secret", default=os.path.join(repo_dir, "traprat.secret"), help="Path to traprat.secret")
    parser.add_argument("--domain", default=os.environ.get("TRAPRAT_DOMAIN", "kestrelfreight.localhost"), help="Traprat domain")
    parser.add_argument("--report-out", default=os.path.join(repo_dir, "threat_report.json"), help="Output path for 'r' export")
    parser.add_argument("--refresh", type=float, default=0.5, help="Refresh interval in seconds")
    parser.add_argument("--filter", choices=[m[0] for m in FILTER_MODES], default="ALL", help="Initial event filter")
    parser.add_argument("--once", action="store_true", help="Render one-shot snapshot to stdout and exit")
    parser.add_argument("--trace", default="", help="Run one-shot O(1) honeytoken trace and exit")
    args = parser.parse_args()

    if args.trace:
        res = run_traprat_trace(args.binary, args.secret, args.domain, args.trace)
        print(json.dumps(res, indent=2))
        return 0 if res.get("valid") else 2

    store = EventStore(args.events)
    store.poll()

    if args.once or not sys.stdout.isatty():
        print(render_snapshot(store, args.filter))
        return 0

    curses.wrapper(
        run_curses_tui,
        store,
        args.binary,
        args.secret,
        args.domain,
        args.report_out,
        args.refresh,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
