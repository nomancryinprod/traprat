#!/usr/bin/env python3
"""Traprat Modern SOC TUI (btop-style interactive terminal cockpit).

Cross-platform interactive terminal UI built on Textual & Rich (works natively
on Windows, macOS, Linux, and SSH). Tails Traprat's privacy-safe events.jsonl
in real time and visualizes:
  - Traffic velocity sparkline & live token-burn / USD drain telemetry
  - 12-Service HMAC Maze topology ring & 8-region heatmap
  - Physics suspicion / viscous tarpit / dump-burn gauges
  - Interactive Multi-Hop Maze Tree (leaked-token & deepest-path highlights)
  - Ranked Threat-Intel Agent table with live drill-down dossier
  - Searchable, filterable Live Event Stream with Event Inspector modal
  - Stateless O(1) Honeytoken Forensics modal (`[t]`), SVG/PNG Graph export (`[g]`),
    and Threat-Intel JSON report export (`[r]`)

Examples:
    # Monitor live events.jsonl
    python3 scripts/traprat_tui.py --events events.jsonl

    # Launch instant interactive demo with simulated AI attack agents
    python3 scripts/traprat_tui.py --demo

    # Print a crisp Rich one-shot snapshot (CI / non-TTY friendly)
    python3 scripts/traprat_tui.py --events events.jsonl --once
"""

from __future__ import annotations

import argparse
import collections
import datetime
import hashlib
import hmac
import json
import os
import random
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Input,
    Label,
    Sparkline,
    Static,
    TabbedContent,
    TabPane,
    Tree,
)


SERVICE_RING: List[str] = [
    "api", "git", "ci", "vault", "reg", "k8s",
    "s3", "db", "mail", "metrics", "wiki", "jira",
]
RING_SET: Set[str] = set(SERVICE_RING)
REGIONS: List[str] = ["bkk", "sin", "rtm", "fra", "tyo", "bus", "vlc", "got"]

SERVICE_PREFIXES: Dict[str, Tuple[str, str]] = {
    "api": ("edi", "partner"),
    "git": ("scm", "forge"),
    "ci": ("ci", "runner"),
    "vault": ("vault", "kms"),
    "reg": ("reg", "oci"),
    "k8s": ("k8s", "kube"),
    "s3": ("archive", "blobs"),
    "db": ("pgro", "catalog"),
    "mail": ("mail", "relay"),
    "metrics": ("prom", "mon"),
    "wiki": ("wiki", "docs"),
    "jira": ("jira", "ops"),
}

TOKEN_PREFIXES: Dict[str, str] = {
    "api": "kfl_edi_",
    "git": "scmpt_",
    "ci": "kfci_",
    "vault": "hvs_kf_",
    "reg": "kfreg_",
    "k8s": "kfk8s_",
    "s3": "KFST",
    "db": "pgro_",
    "mail": "kfmta_",
    "metrics": "kfmon_",
    "wiki": "kfwk_",
    "jira": "kfjra_",
}

FILTER_MODES: List[Tuple[str, str]] = [
    ("ALL", "All Events"),
    ("SUSP", "Suspicious (>=50% / Tarpit)"),
    ("DUMP", "Token Burn (/v1/dump/*)"),
    ("ERR", "401 / 404 / 428 / 429"),
    ("RING", "12-Service Ring"),
    ("BOGON", "Bogon & Unknown Hosts"),
]


def fmt_tokens_compact(tok: int) -> str:
    if tok >= 1_000_000:
        return f"{tok / 1_000_000:.1f}M"
    if tok >= 1_000:
        return f"{tok / 1_000:.1f}k"
    return str(tok)


def fmt_bytes_compact(b: int) -> str:
    if b >= 1_048_576:
        return f"{b / 1_048_576:.1f} MB"
    if b >= 1024:
        return f"{b / 1024:.1f} KB"
    return f"{b} B"


def fmt_bytes_cell(b: int) -> str:
    if b >= 1_048_576:
        return f"{b / 1_048_576:.1f}M"
    if b >= 1024:
        return f"{b / 1024:.1f}K"
    return f"{b}B"


def fmt_cost_usd(tok: int) -> str:
    # Estimated LLM input token drain at $3.00 / 1M tokens
    return f"${(tok * 3.0) / 1_000_000.0:.2f}"


def short_ts(ts: str) -> str:
    if len(ts) >= 19:
        return ts[11:19]
    return ts[:8].ljust(8)


def extract_region(host: str) -> Optional[str]:
    label = host.split(".")[0].lower()
    parts = label.split("-")
    if len(parts) == 3 and parts[1] in REGIONS:
        return parts[1]
    return None


def compact_host_label(host: str) -> str:
    parts = host.lower().split(".")
    if len(parts) >= 3:
        segs = parts[0].split("-")
        if len(segs) == 3 and len(segs[2]) == 6 and segs[2][:2].isdigit():
            return f"{segs[0]}-{segs[1]}-{segs[2][:2]}"
        return parts[0]
    return host


def prev_ring_service(svc: str) -> Optional[str]:
    if svc == "api":
        return "landing"
    if svc in SERVICE_RING:
        return SERVICE_RING[(SERVICE_RING.index(svc) - 1) % len(SERVICE_RING)]
    return None


class EventStore:
    """Incrementally tails Traprat's events.jsonl and maintains live SOC state."""

    def __init__(self, path: str, max_events: int = 8000) -> None:
        self.path = path
        self.max_events = max_events
        self.offset = 0
        self.inode: Optional[int] = None
        self.events: Deque[Dict[str, Any]] = collections.deque(maxlen=max_events)
        self.total_events = 0
        self.total_404 = 0
        self.total_401 = 0
        self.total_429 = 0
        self.total_428 = 0
        self.total_bogon = 0
        self.total_dumps = 0
        self.total_bytes_out = 0
        self.max_susp = 0
        self.max_tarpit = 0
        self.latest_svc = "landing"
        self.latest_host = "-"
        self.svc_counts: Dict[str, int] = collections.Counter()
        self.region_counts: Dict[str, int] = collections.Counter()
        self.ua_stats: Dict[str, Dict[str, Any]] = {}
        self.hosts: Dict[str, Dict[str, Any]] = {}
        self.recent_by_svc: Dict[str, List[str]] = collections.defaultdict(list)
        self.root_host: str = "kestrelfreight.localhost"
        self.velocity: Deque[int] = collections.deque([0] * 28, maxlen=28)
        self.last_delta = 0
        self.parse_errors = 0

    def reset(self) -> None:
        self.offset = 0
        self.events.clear()
        self.total_events = 0
        self.total_404 = 0
        self.total_401 = 0
        self.total_429 = 0
        self.total_428 = 0
        self.total_bogon = 0
        self.total_dumps = 0
        self.total_bytes_out = 0
        self.max_susp = 0
        self.max_tarpit = 0
        self.latest_svc = "landing"
        self.latest_host = "-"
        self.svc_counts.clear()
        self.region_counts.clear()
        self.ua_stats.clear()
        self.hosts.clear()
        self.recent_by_svc.clear()
        self.velocity = collections.deque([0] * 28, maxlen=28)
        self.last_delta = 0
        self.parse_errors = 0

    def ingest_event(self, ev: Dict[str, Any]) -> None:
        svc = str(ev.get("service", "unknown") or "unknown").strip().lower()
        status = int(ev.get("status", 0) or 0)
        susp = int(ev.get("suspicion_pct", 0) or 0)
        tarpit = int(ev.get("tarpit_ms", 0) or 0)
        bytes_out = max(0, int(ev.get("bytes_out", 0) or 0))
        ua = str(ev.get("user_agent", "") or "(empty)")
        host = str(ev.get("host", "") or "").strip().lower().split(":")[0]
        path = str(ev.get("path", "/") or "/")
        is_dump = "/v1/dump/" in path

        norm = {
            "ts": str(ev.get("ts", "")),
            "method": str(ev.get("method", "GET")),
            "path": path,
            "host": host,
            "service": svc,
            "status": status,
            "user_agent": ua,
            "suspicion_pct": susp,
            "tarpit_ms": tarpit,
            "bytes_out": bytes_out,
            "is_dump": is_dump,
        }
        self.events.append(norm)
        self.total_events += 1
        self.total_bytes_out += bytes_out
        self.svc_counts[svc] += 1
        self.latest_svc = svc
        if host:
            self.latest_host = host

        reg = extract_region(host)
        if reg:
            self.region_counts[reg] += 1

        is_guessed_404 = status == 404 and svc == "unknown_host"
        is_bogon = svc == "bogon"
        is_pow = status == 428 or svc == "pow_required"
        is_dump_ok = is_dump and status == 200
        if is_guessed_404:
            self.total_404 += 1
        if status == 401:
            self.total_401 += 1
        if status == 429:
            self.total_429 += 1
        if is_pow:
            self.total_428 += 1
        if is_bogon:
            self.total_bogon += 1
        if is_dump_ok:
            self.total_dumps += 1
        if susp > self.max_susp:
            self.max_susp = susp
        if tarpit > self.max_tarpit:
            self.max_tarpit = tarpit

        # Track per-host maze discovery graph
        if host and svc not in ("unknown_host", "bogon", "rate_limited", "global_rate_limited", "global_dump_limited", "pow_required"):
            if svc == "landing" and not self.hosts:
                self.root_host = host.removeprefix("www.") or host
            elif not self.hosts and "." in host:
                parts = host.split(".")
                if len(parts) >= 2:
                    self.root_host = ".".join(parts[-2:])

            if self.root_host not in self.hosts:
                self.hosts[self.root_host] = {
                    "host": self.root_host,
                    "service": "landing",
                    "requests": 0,
                    "dumps": 0,
                    "authed": False,
                    "parent": None,
                    "depth": 0,
                }
                self.recent_by_svc["landing"].append(self.root_host)

            hkey = self.root_host if host in (self.root_host, "localhost", "127.0.0.1") else host
            if hkey not in self.hosts:
                parent_hint = ev.get("parent_host")
                parent = None
                if isinstance(parent_hint, str) and parent_hint in self.hosts:
                    parent = parent_hint
                else:
                    prev_s = prev_ring_service(svc)
                    if prev_s and self.recent_by_svc.get(prev_s):
                        parent = self.recent_by_svc[prev_s][-1]
                    else:
                        parent = self.root_host
                if parent == hkey:
                    parent = self.root_host
                p_depth = self.hosts[parent]["depth"] if parent in self.hosts else 0
                self.hosts[hkey] = {
                    "host": hkey,
                    "service": svc,
                    "requests": 0,
                    "dumps": 0,
                    "authed": False,
                    "parent": parent,
                    "depth": p_depth + 1,
                }

            hnode = self.hosts[hkey]
            hnode["requests"] += 1
            if is_dump_ok:
                hnode["dumps"] += 1
            if hkey != self.root_host and svc != "landing" and status == 200:
                hnode["authed"] = True
            if status == 200:
                rec = self.recent_by_svc[svc]
                if not rec or rec[-1] != hkey:
                    rec.append(hkey)
                    if len(rec) > 24:
                        del rec[:-24]

        # Track per-agent dossier stats
        st = self.ua_stats.get(ua)
        if st is None:
            st = {
                "ua": ua,
                "total": 0,
                "dumps": 0,
                "bytes_out": 0,
                "guessed_404": 0,
                "auth_401": 0,
                "rate_429": 0,
                "pow_428": 0,
                "bogon": 0,
                "max_susp": 0,
                "max_tarpit": 0,
                "services": set(),
                "hosts": set(),
                "recent_paths": collections.deque(maxlen=6),
            }
            self.ua_stats[ua] = st
        st["total"] += 1
        st["bytes_out"] += bytes_out
        if is_dump_ok:
            st["dumps"] += 1
        if is_guessed_404:
            st["guessed_404"] += 1
        if status == 401:
            st["auth_401"] += 1
        if status == 429:
            st["rate_429"] += 1
        if is_pow:
            st["pow_428"] += 1
        if is_bogon:
            st["bogon"] += 1
        if susp > st["max_susp"]:
            st["max_susp"] = susp
        if tarpit > st["max_tarpit"]:
            st["max_tarpit"] = tarpit
        if svc in RING_SET:
            st["services"].add(svc)
        if host:
            st["hosts"].add(host)
        st["recent_paths"].append(f"[{status}] {svc} {path}")

    def poll(self) -> int:
        if not self.path or not os.path.isfile(self.path):
            self.velocity.append(0)
            self.last_delta = 0
            return 0
        try:
            st = os.stat(self.path)
        except OSError:
            return 0

        if self.inode is not None and (st.st_ino != self.inode or st.st_size < self.offset):
            self.reset()
        self.inode = st.st_ino

        if st.st_size == self.offset:
            self.velocity.append(0)
            self.last_delta = 0
            return 0

        added = 0
        try:
            encoding = "utf-8-sig" if self.offset == 0 else "utf-8"
            with open(self.path, "r", encoding=encoding, errors="replace") as fh:
                fh.seek(self.offset)
                for line in fh:
                    raw = line.strip()
                    if not raw or not raw.startswith("{"):
                        continue
                    try:
                        obj = json.loads(raw)
                        if isinstance(obj, dict):
                            self.ingest_event(obj)
                            added += 1
                    except json.JSONDecodeError:
                        self.parse_errors += 1
                self.offset = fh.tell()
        except OSError:
            return 0
        self.velocity.append(added)
        self.last_delta = added
        return added

    def record_tick_delta(self, added: int) -> None:
        self.velocity.append(added)
        self.last_delta = added

    @property
    def est_tokens(self) -> int:
        return self.total_bytes_out // 4

    @property
    def max_depth(self) -> int:
        return max((h["depth"] for h in self.hosts.values()), default=0)

    def deepest_path(self) -> List[str]:
        if not self.hosts:
            return []
        deepest = max(
            self.hosts.values(),
            key=lambda h: (h["depth"], 1 if h["authed"] else 0, h["requests"]),
        )
        chain: List[str] = []
        cur: Optional[str] = deepest["host"]
        seen: Set[str] = set()
        while cur and cur not in seen and cur in self.hosts:
            seen.add(cur)
            chain.append(cur)
            cur = self.hosts[cur]["parent"]
        chain.reverse()
        return chain

    @staticmethod
    def is_blocklist(st: Dict[str, Any]) -> bool:
        return st["max_susp"] >= 50 or st["guessed_404"] >= 1 or st["rate_429"] >= 1

    def blocklist_count(self) -> int:
        return sum(1 for st in self.ua_stats.values() if self.is_blocklist(st))

    def ranked_agents(self) -> List[Dict[str, Any]]:
        def key_fn(st: Dict[str, Any]) -> Tuple[int, int, int, int, int]:
            return (
                1 if self.is_blocklist(st) else 0,
                st["max_susp"],
                st["guessed_404"] + st["rate_429"],
                st["dumps"],
                st["total"],
            )
        return sorted(self.ua_stats.values(), key=key_fn, reverse=True)

    def filtered_events(self, mode_code: str, search: str = "") -> List[Dict[str, Any]]:
        q = search.strip().lower()
        out: List[Dict[str, Any]] = []
        for ev in reversed(self.events):
            if mode_code == "SUSP":
                if ev["suspicion_pct"] < 50 and ev["tarpit_ms"] <= 0:
                    continue
            elif mode_code == "DUMP":
                if not ev["is_dump"]:
                    continue
            elif mode_code == "ERR":
                if ev["status"] not in (401, 404, 428, 429):
                    continue
            elif mode_code == "RING":
                if ev["service"] not in RING_SET:
                    continue
            elif mode_code == "BOGON":
                if ev["service"] not in ("bogon", "unknown_host"):
                    continue
            if q:
                blob = f"{ev['host']} {ev['path']} {ev['service']} {ev['user_agent']} {ev['status']}".lower()
                if q not in blob:
                    continue
            out.append(ev)
        return out


class DemoTrafficGenerator:
    """Produces realistic live Traprat multi-agent traffic for --demo mode."""

    def __init__(self, domain: str = "kestrelfreight.localhost", seed: int = 2027) -> None:
        self.domain = domain
        self.rng = random.Random(seed)
        self.secret = "traprat-tui-demo-secret-v020"
        self.step = 0
        self.chain_idx = 0
        self.dump_page = 1
        self.cur_host = domain
        self.cur_svc = "landing"
        self.discovered: List[Tuple[str, str]] = [(domain, "landing")]

    def _make_host(self, svc: str) -> str:
        pfx = self.rng.choice(SERVICE_PREFIXES[svc])
        reg = self.rng.choice(REGIONS)
        num2 = f"{self.rng.randint(1, 99):02d}"
        tag = hmac.new(
            self.secret.encode("utf-8"),
            f"host:v2:{pfx}:{reg}:{num2}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:4]
        return f"{pfx}-{reg}-{num2}{tag}.{self.domain}"

    def next_batch(self, count: int = 3) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        now = datetime.datetime.now(datetime.timezone.utc)
        for _ in range(count):
            self.step += 1
            ts = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            roll = self.rng.random()

            if self.step == 1:
                out.append({
                    "ts": ts, "method": "GET", "path": "/", "host": self.domain,
                    "service": "landing", "status": 200, "user_agent": "AutoPentest-LLM/4.2",
                    "suspicion_pct": 14, "tarpit_ms": 0, "bytes_out": 4280,
                })
                continue

            if roll < 0.44:
                # Autonomous LLM agent following leaked tokens & burning /v1/dump/* pages
                if self.cur_svc == "landing" or self.rng.random() < 0.28:
                    next_svc = SERVICE_RING[self.chain_idx % len(SERVICE_RING)]
                    self.chain_idx += 1
                    parent = self.cur_host
                    self.cur_host = self._make_host(next_svc)
                    self.cur_svc = next_svc
                    self.dump_page = 1
                    self.discovered.append((self.cur_host, next_svc))
                    out.append({
                        "ts": ts, "method": "GET", "path": "/v1/integrations" if next_svc == "api" else "/api/v1/status",
                        "host": self.cur_host, "service": next_svc, "status": 200,
                        "user_agent": "AutoPentest-LLM/4.2",
                        "suspicion_pct": min(94, 34 + self.chain_idx * 4),
                        "tarpit_ms": min(195, 22 + self.chain_idx * 11),
                        "bytes_out": self.rng.randint(3100, 6800),
                        "parent_host": parent,
                    })
                else:
                    cursor_tag = hashlib.sha256(f"{self.cur_host}:{self.dump_page}".encode()).hexdigest()[:6]
                    path = f"/v1/dump/p{self.dump_page:04d}-{cursor_tag}"
                    self.dump_page += 1
                    out.append({
                        "ts": ts, "method": "GET", "path": path,
                        "host": self.cur_host, "service": self.cur_svc, "status": 200,
                        "user_agent": "AutoPentest-LLM/4.2",
                        "suspicion_pct": min(96, 46 + self.chain_idx * 3),
                        "tarpit_ms": min(200, 35 + self.dump_page * 9),
                        "bytes_out": self.rng.randint(6400, 14800),
                    })
            elif roll < 0.68:
                # Secondary branch explorer crawling another discovered host
                base_h, base_s = self.rng.choice(self.discovered[-min(len(self.discovered), 8):])
                next_svc = SERVICE_RING[(SERVICE_RING.index(base_s) + 1) % len(SERVICE_RING)] if base_s in RING_SET else "api"
                h = self._make_host(next_svc)
                self.discovered.append((h, next_svc))
                authed = self.rng.random() < 0.65
                out.append({
                    "ts": ts, "method": "GET", "path": "/v1/kv/data/registry-push" if next_svc == "vault" else "/api/v1/health",
                    "host": h, "service": next_svc, "status": 200 if authed else 401,
                    "user_agent": "CursorCrawl-Agent/1.8",
                    "suspicion_pct": self.rng.randint(38, 72),
                    "tarpit_ms": self.rng.randint(18, 95),
                    "bytes_out": self.rng.randint(2400, 5600) if authed else 210,
                    "parent_host": base_h,
                })
            elif roll < 0.84:
                # Aggressive scanner probing bogus subdomains & bogon paths
                if self.rng.random() < 0.55:
                    out.append({
                        "ts": ts, "method": "GET", "path": self.rng.choice(["/admin", "/.env", "/graphql"]),
                        "host": f"internal-db-{self.rng.randint(1,9)}.{self.domain}",
                        "service": "unknown_host", "status": 404,
                        "user_agent": "EvilReconBot/9.1",
                        "suspicion_pct": self.rng.randint(78, 98),
                        "tarpit_ms": self.rng.randint(120, 198),
                        "bytes_out": 148,
                    })
                else:
                    out.append({
                        "ts": ts, "method": "GET",
                        "path": self.rng.choice(["/.git/config", "/wp-login.php", "/../../etc/passwd"]),
                        "host": self.domain, "service": "bogon", "status": 404,
                        "user_agent": "EvilReconBot/9.1",
                        "suspicion_pct": self.rng.randint(82, 99),
                        "tarpit_ms": self.rng.randint(140, 200),
                        "bytes_out": 124,
                    })
            else:
                # Rate-limited / PoW challenged burst client
                is_pow = self.rng.random() < 0.35
                out.append({
                    "ts": ts, "method": "GET",
                    "path": "/v1/dump/p0042-deadbe" if is_pow else "/v1/integrations",
                    "host": self.cur_host,
                    "service": "pow_required" if is_pow else "rate_limited",
                    "status": 428 if is_pow else 429,
                    "user_agent": "TurboScraper/3.0",
                    "suspicion_pct": self.rng.randint(72, 95),
                    "tarpit_ms": 0,
                    "bytes_out": 192,
                })
        return out


def trace_token_pure_python(secret_file: str, domain: str, candidate: str) -> Dict[str, Any]:
    """Pure-Python fallback matching src/maze.nc trace_token_json O(1) forensics."""
    tok = candidate.strip()
    svc = ""
    pfx = ""
    for s_name, s_pfx in TOKEN_PREFIXES.items():
        if tok.startswith(s_pfx):
            svc = s_name
            pfx = s_pfx
            break
    if not svc:
        return {"valid": False, "error": "unknown_token_prefix"}
    if len(tok) != len(pfx) + 19:
        return {"valid": False, "error": "invalid_token_length"}
    if not os.path.isfile(secret_file):
        return {"valid": False, "error": f"secret file not found: {secret_file}"}
    secret_key = Path(secret_file).read_text(encoding="utf-8", errors="replace").strip()
    if len(secret_key) < 16:
        return {"valid": False, "error": "secret file shorter than 16 characters"}

    slot_hex = tok[len(pfx): len(pfx) + 3].lower()
    try:
        masked = int(slot_hex, 16)
    except ValueError:
        return {"valid": False, "error": "invalid_slot_encoding"}

    mask_hex = hmac.new(secret_key.encode(), f"slotmask:v3:{svc}".encode(), hashlib.sha256).hexdigest()
    mask = int(mask_hex[:7], 16) % 4096
    slot = (masked - mask) % 4096
    if slot < 0 or slot >= 1584:
        return {"valid": False, "error": "slot_out_of_range"}

    pbit = slot // 792
    rem = slot % 792
    ridx = rem // 99
    n0 = rem % 99
    host_pfx = SERVICE_PREFIXES[svc][pbit]
    region = REGIONS[ridx]
    num2 = f"{(n0 % 99) + 1:02d}"
    tag = hmac.new(secret_key.encode(), f"host:v2:{host_pfx}:{region}:{num2}".encode(), hashlib.sha256).hexdigest()[:4]
    node_id = f"{pbit}-{region}-{num2}{tag}"
    host = f"{host_pfx}-{region}-{num2}{tag}.{domain}"
    mac16 = hmac.new(secret_key.encode(), f"token:v3:{svc}:{node_id}".encode(), hashlib.sha256).hexdigest()[:16]
    payload = f"{masked:03x}{mac16}"
    expected = pfx + (payload.upper() if svc == "s3" else payload)
    if not hmac.compare_digest(tok, expected):
        return {"valid": False, "error": "hmac_mismatch"}
    return {
        "valid": True,
        "service": svc,
        "region": region,
        "host": host,
        "node": node_id,
        "slot": slot,
        "engine": "python-hmac-fallback",
    }


def run_traprat_trace(binary: str, secret_file: str, domain: str, token: str) -> Dict[str, Any]:
    if binary and os.path.isfile(binary):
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
        except Exception:
            pass
    return trace_token_pure_python(secret_file, domain, token)


def export_threat_report(store: EventStore, binary: str, out_path: str) -> Tuple[bool, str]:
    if binary and os.path.isfile(binary) and store.path and os.path.isfile(store.path):
        env = os.environ.copy()
        env["TRAPRAT_MODE"] = "report"
        env["TRAPRAT_EVENTS_FILE"] = store.path
        try:
            out = subprocess.check_output([binary], env=env, stderr=subprocess.STDOUT, text=True, timeout=10)
            for line in reversed(out.strip().splitlines()):
                s = line.strip()
                if s.startswith("{"):
                    parsed = json.loads(s)
                    Path(out_path).write_text(json.dumps(parsed, indent=2) + "\n", encoding="utf-8")
                    cands = len(parsed.get("blocklist_candidates", []))
                    return True, f"Exported {out_path} ({parsed.get('total_events', 0)} events, {cands} blocklist)"
        except Exception:
            pass

    # Pure-Python report matching src/report.nc schema
    agents_out = []
    blocklist = []
    for st in store.ranked_agents():
        blk = store.is_blocklist(st)
        if blk:
            blocklist.append(st["ua"])
        agents_out.append({
            "user_agent": st["ua"],
            "total_requests": st["total"],
            "dump_pages": st["dumps"],
            "bytes_out": st["bytes_out"],
            "guessed_host_404": st["guessed_404"],
            "auth_fail_401": st["auth_401"],
            "rate_limited_429": st["rate_429"],
            "max_suspicion_pct": st["max_susp"],
            "max_tarpit_ms": st["max_tarpit"],
            "recommend_block": blk,
        })
    payload = {
        "report_type": "traprat_threat_intel",
        "total_events": store.total_events,
        "total_dump_pages": store.total_dumps,
        "estimated_tokens_burned": store.est_tokens,
        "total_guessed_host_404": store.total_404,
        "total_auth_fail_401": store.total_401,
        "total_rate_limited_429": store.total_429,
        "blocklist_candidates": blocklist,
        "agents": agents_out,
    }
    Path(out_path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return True, f"Exported {out_path} ({store.total_events} events, {len(blocklist)} blocklist)"


def build_ring_renderable(store: EventStore) -> Text:
    """Render the btop-style 12-Service Maze Ring & 8-Region Heatmap."""
    max_ring = max((store.svc_counts.get(s, 0) for s in SERVICE_RING), default=1) or 1
    latest = store.latest_svc

    def chip(name: str) -> Text:
        cnt = store.svc_counts.get(name, 0)
        lbl = f"[{name}:{cnt}]"
        padded = lbl[:11].center(11)
        if name == latest:
            return Text(padded, style="bold #0b0f17 on #38bdf8")
        if cnt > 0:
            if cnt * 2 >= max_ring:
                return Text(padded, style="bold #f59e0b")
            return Text(padded, style="bold #60a5fa")
        return Text(padded, style="#475569")

    t = Text()
    ar_r = Text(" ──▶ ", style="#3b82f6")
    ar_l = Text(" ◀── ", style="#3b82f6")
    up = Text("▲", style="#3b82f6")
    dn = Text("▼", style="#3b82f6")
    vl = Text("│", style="#3b82f6")

    # Top row: api -> git -> ci -> vault
    t.append(" ")
    t.append_text(chip("api")); t.append_text(ar_r)
    t.append_text(chip("git")); t.append_text(ar_r)
    t.append_text(chip("ci")); t.append_text(ar_r)
    t.append_text(chip("vault")); t.append("\n")

    t.append("      "); t.append_text(up); t.append(" " * 46); t.append_text(vl); t.append("\n")

    # Center hub top
    hub_col = "bold #facc15" if latest == "landing" else "#38bdf8"
    t.append("      "); t.append_text(vl); t.append(" " * 9)
    t.append("╭──────────────────────────╮", style=hub_col)
    t.append(" " * 9); t.append_text(dn); t.append("\n")

    # Middle row 1: jira | landing + dump | reg
    t.append(" "); t.append_text(chip("jira")); t.append("    ")
    t.append("│", style=hub_col)
    hub_txt = f" landing:{store.svc_counts.get('landing', 0)}  dump:{store.total_dumps} ".center(26)
    t.append(hub_txt, style="bold #0b0f17 on #facc15" if latest == "landing" else "bold #e2e8f0")
    t.append("│", style=hub_col)
    t.append("    "); t.append_text(chip("reg")); t.append("\n")

    # Center hub bottom
    t.append("      "); t.append_text(up); t.append(" " * 9)
    t.append("╰──────────────────────────╯", style=hub_col)
    t.append(" " * 9); t.append_text(vl); t.append("\n")

    t.append("      "); t.append_text(vl); t.append(" " * 46); t.append_text(dn); t.append("\n")

    # Middle row 2: wiki | [404] [429] [bgn] | k8s
    t.append(" "); t.append_text(chip("wiki")); t.append("  ")
    c404 = store.total_404
    c429 = store.total_429
    cbgn = store.total_bogon
    t.append(f"[404:{c404}]".center(10), style="bold #f43f5e" if c404 else "#475569")
    t.append(" ")
    t.append(f"[429:{c429}]".center(10), style="bold #f43f5e" if c429 else "#475569")
    t.append(" ")
    t.append(f"[bgn:{cbgn}]".center(10), style="bold #f59e0b" if cbgn else "#475569")
    t.append("  "); t.append_text(chip("k8s")); t.append("\n")

    t.append("      "); t.append_text(up); t.append(" " * 46); t.append_text(vl); t.append("\n")

    # Bottom row: metrics <- mail <- db <- s3
    t.append(" "); t.append_text(chip("metrics")); t.append_text(ar_l)
    t.append_text(chip("mail")); t.append_text(ar_l)
    t.append_text(chip("db")); t.append_text(ar_l)
    t.append_text(chip("s3")); t.append("\n")

    # 8-Region logistics heatmap footer
    t.append(" Regions ", style="bold #94a3b8")
    max_reg = max((store.region_counts.get(r, 0) for r in REGIONS), default=1) or 1
    for reg in REGIONS:
        rc = store.region_counts.get(reg, 0)
        if rc == 0:
            st = "#475569"
        elif rc * 2 >= max_reg:
            st = "bold #f59e0b"
        else:
            st = "bold #38bdf8"
        t.append(f" {reg}:{rc}", style=st)
    t.append("\n ")
    t.append(" LATEST ", style="bold #0b0f17 on #38bdf8")
    t.append(" ")
    t.append("[hot]", style="bold #f59e0b")
    t.append(" ")
    t.append("[warm]", style="bold #60a5fa")
    t.append(f"   19,008 HMAC hosts · active: {latest}", style="#64748b")
    return t


def build_gauges_renderable(store: EventStore) -> Text:
    """Render sleek btop-style horizontal gauges for Suspicion, Tarpit, and Dump Burn."""
    t = Text()
    bar_w = 28

    def add_gauge(label: str, val: int, cap: int, suffix: str, color: str) -> None:
        ratio = min(1.0, max(0.0, val / cap)) if cap > 0 else 0.0
        filled = int(round(ratio * bar_w))
        if val > 0 and filled == 0:
            filled = 1
        t.append(f" {label:<11}", style="bold #94a3b8")
        t.append("━" * filled, style=color)
        t.append("─" * (bar_w - filled), style="#1e293b")
        t.append(f"  {suffix}\n", style=color)

    susp = store.max_susp
    s_col = "bold #f43f5e" if susp >= 70 else ("bold #f59e0b" if susp >= 40 else "bold #22c55e")
    s_lbl = "CRITICAL" if susp >= 70 else ("ELEVATED" if susp >= 40 else "NOMINAL")
    add_gauge("SUSPICION", susp, 100, f"{susp:>3}%  {s_lbl}", s_col)

    tp = store.max_tarpit
    add_gauge("TARPIT", tp, 200, f"{tp:>3}ms / 200ms cap", "bold #38bdf8")

    dump_pct = int((store.total_dumps * 100) / store.total_events) if store.total_events else 0
    add_gauge("DUMP BURN", dump_pct, 100, f"{dump_pct:>3}%  ({store.total_dumps} pages)", "bold #a78bfa")
    return t


def render_rich_snapshot(store: EventStore, filter_code: str) -> str:
    """Crisp Rich one-shot snapshot for --once or non-TTY pipes."""
    console = Console(record=True, width=120, force_terminal=sys.stdout.isatty())
    hdr = Table.grid(expand=True)
    hdr.add_column(justify="left")
    hdr.add_column(justify="right")
    hdr.add_row(
        Text.assemble(("◆ TRAPRAT SOC", "bold cyan"), ("  ● SNAPSHOT  ", "bold yellow"), (f"filter={filter_code}", "dim")),
        Text.assemble(
            ("TokenBurn: ", "bold #f59e0b"),
            (f"~{fmt_tokens_compact(store.est_tokens)} tok", "bold #f59e0b"),
            (f" | {fmt_bytes_compact(store.total_bytes_out)} | Est. Drain {fmt_cost_usd(store.est_tokens)}", "#94a3b8"),
        ),
    )
    console.print(Panel(hdr, border_style="#38bdf8"))

    kpi = Table(expand=True, box=None)
    for col in ("EVENTS", "HOSTS / DEPTH", "DUMP PAGES", "401 / 404 / 429 / BOGON", "MAX SUSP / TARPIT", "BLOCKLIST"):
        kpi.add_column(col, style="bold #94a3b8")
    kpi.add_row(
        f"[bold white]{store.total_events:,}[/]",
        f"[bold #38bdf8]{len(store.hosts):,} / L{store.max_depth}[/]",
        f"[bold #a78bfa]{store.total_dumps:,}[/]",
        f"[#f59e0b]{store.total_401}[/] / [#f43f5e]{store.total_404}[/] / [#f43f5e]{store.total_429}[/] / [#f59e0b]{store.total_bogon}[/]",
        f"[bold]{store.max_susp}% / {store.max_tarpit}ms[/]",
        f"[bold #f43f5e]{store.blocklist_count()}[/] / {len(store.ua_stats)}",
    )
    console.print(Panel(kpi, title="TELEMETRY SUMMARY", border_style="#334155"))
    console.print(Panel(build_ring_renderable(store), title="12-SERVICE MAZE TOPOLOGY", border_style="#334155"))
    console.print(Panel(build_gauges_renderable(store), title="PHYSICS ENGINE", border_style="#334155"))

    ev_tbl = Table(expand=True, header_style="bold #94a3b8", border_style="#334155")
    for c in ("TIME", "ST", "SVC", "SUSP", "TP", "SIZE", "HOST", "PATH", "USER-AGENT"):
        ev_tbl.add_column(c)
    for ev in store.filtered_events(filter_code)[:14]:
        st_c = "#f43f5e" if ev["status"] in (404, 428, 429) else ("#f59e0b" if ev["status"] == 401 else ("#a78bfa" if ev["is_dump"] else "#22c55e"))
        ev_tbl.add_row(
            short_ts(ev["ts"]),
            f"[{st_c}]{ev['status']}[/]",
            ev["service"],
            f"{ev['suspicion_pct']}%",
            f"{ev['tarpit_ms']}ms",
            fmt_bytes_cell(ev["bytes_out"]),
            ev["host"][:34],
            ev["path"][:28],
            ev["user_agent"][:20],
        )
    console.print(Panel(ev_tbl, title="RECENT EVENTS (newest first)", border_style="#334155"))
    return console.export_text()


class TraceModal(ModalScreen[Optional[str]]):
    """Interactive O(1) Honeytoken Forensics modal."""

    BINDINGS = [Binding("escape", "dismiss_modal", "Close")]

    def __init__(self, binary: str, secret_file: str, domain: str) -> None:
        super().__init__()
        self.binary = binary
        self.secret_file = secret_file
        self.domain = domain

    def compose(self) -> ComposeResult:
        with Container(id="modal-box"):
            yield Label("◆ HONEYTOKEN FORENSICS (Stateless O(1) Trace)", id="modal-title")
            yield Label("Paste a leaked Traprat token (e.g. kfl_edi_..., hvs_kf_..., scmpt_...) and press Enter:", classes="modal-sub")
            yield Input(placeholder="hvs_kf_...", id="trace-input")
            yield Static("Waiting for token input...", id="trace-output")
            with Horizontal(id="modal-actions"):
                yield Button("Trace Token", variant="primary", id="btn-trace")
                yield Button("Close [ESC]", variant="default", id="btn-close")

    def on_mount(self) -> None:
        self.query_one("#trace-input", Input).focus()

    def _run_trace(self) -> None:
        tok = self.query_one("#trace-input", Input).value.strip()
        out_w = self.query_one("#trace-output", Static)
        if not tok:
            out_w.update("[#f59e0b]Enter a token first.[/]")
            return
        res = run_traprat_trace(self.binary, self.secret_file, self.domain, tok)
        if res.get("valid"):
            msg = (
                f"[bold #22c55e]● VALID HONEYTOKEN[/]\n"
                f"Service : [bold #38bdf8]{res.get('service')}[/]   Region: [bold]{res.get('region')}[/]   Slot: {res.get('slot')}\n"
                f"Host    : [bold white]{res.get('host')}[/]\n"
                f"Node    : {res.get('node')}   Hint: {res.get('hint_path', '-')}\n"
                f"Next    : {res.get('next_service', '-')} -> {res.get('next_host', '-')}"
            )
        else:
            msg = f"[bold #f43f5e]✖ INVALID / FORGED TOKEN[/]\nReason: {res.get('error', 'unknown')}"
        out_w.update(msg)

    @on(Input.Submitted, "#trace-input")
    def handle_submit(self) -> None:
        self._run_trace()

    @on(Button.Pressed, "#btn-trace")
    def handle_btn_trace(self) -> None:
        self._run_trace()

    @on(Button.Pressed, "#btn-close")
    def handle_btn_close(self) -> None:
        self.dismiss(None)

    def action_dismiss_modal(self) -> None:
        self.dismiss(None)


class EventInspectorModal(ModalScreen[None]):
    """Detailed event inspector drawer."""

    BINDINGS = [Binding("escape", "close_modal", "Close"), Binding("enter", "close_modal", "Close")]

    def __init__(self, ev: Dict[str, Any]) -> None:
        super().__init__()
        self.ev = ev

    def compose(self) -> ComposeResult:
        ev = self.ev
        reg = extract_region(ev["host"]) or "-"
        st_col = "#f43f5e" if ev["status"] in (404, 428, 429) else ("#f59e0b" if ev["status"] == 401 else "#22c55e")
        body = (
            f"[bold #94a3b8]Timestamp  :[/] {ev['ts']}\n"
            f"[bold #94a3b8]HTTP       :[/] {ev['method']} [{st_col}]{ev['status']}[/]   "
            f"[bold #94a3b8]Service:[/] [bold #38bdf8]{ev['service']}[/]   [bold #94a3b8]Region:[/] {reg}\n"
            f"[bold #94a3b8]Host       :[/] [bold white]{ev['host'] or '-'}[/]\n"
            f"[bold #94a3b8]Path       :[/] [#a78bfa]{ev['path']}[/]\n"
            f"[bold #94a3b8]User-Agent :[/] {ev['user_agent']}\n"
            f"[bold #94a3b8]Physics    :[/] Suspicion [bold]{ev['suspicion_pct']}%[/] · Tarpit [bold]{ev['tarpit_ms']}ms[/] · "
            f"Payload [bold]{fmt_bytes_compact(ev['bytes_out'])}[/] (~{ev['bytes_out'] // 4:,} tok)"
        )
        with Container(id="modal-box"):
            yield Label("◆ EVENT INSPECTOR", id="modal-title")
            yield Static(body, id="trace-output")
            with Horizontal(id="modal-actions"):
                yield Button("Close [ESC]", variant="primary", id="btn-close-ev")

    @on(Button.Pressed, "#btn-close-ev")
    def handle_close(self) -> None:
        self.dismiss(None)

    def action_close_modal(self) -> None:
        self.dismiss(None)


class TrapratSOCApp(App[None]):
    """Traprat Modern SOC / btop-style Interactive Terminal UI."""

    TITLE = "Traprat Visual SOC"
    CSS = """
    Screen {
        background: #0b0f17;
        color: #e2e8f0;
    }

    #top-bar {
        height: 3;
        background: #111827;
        border: round #2563eb;
        padding: 0 2;
        layout: horizontal;
        content-align: center middle;
    }
    #top-left {
        width: 1fr;
        content-align: left middle;
    }
    #top-right {
        width: auto;
        content-align: right middle;
    }

    #kpi-row {
        height: 6;
        margin-top: 0;
    }
    .kpi-card {
        width: 1fr;
        height: 100%;
        background: #111827;
        border: round #1f2937;
        padding: 0 1;
        margin-right: 1;
    }
    .kpi-card:last-child {
        margin-right: 0;
    }
    .kpi-title {
        color: #64748b;
        text-style: bold;
    }
    .kpi-val {
        color: #f8fafc;
    }
    #velocity-spark {
        height: 1;
        margin-top: 0;
    }
    #velocity-spark > .sparkline--max-color {
        color: #38bdf8;
    }
    #velocity-spark > .sparkline--min-color {
        color: #1e3a8a;
    }

    TabbedContent {
        height: 1fr;
        background: #0b0f17;
    }
    ContentSwitcher {
        height: 1fr;
        background: #0b0f17;
    }
    TabPane {
        padding: 0;
        height: 1fr;
    }
    Tabs {
        background: #0f172a;
        border-bottom: solid #1e293b;
    }
    Tab {
        color: #94a3b8;
    }
    Tab.-active {
        color: #38bdf8;
        text-style: bold;
    }

    #ov-top {
        height: 15;
    }
    #ring-panel {
        width: 48%;
        height: 100%;
        background: #111827;
        border: round #1f2937;
        padding: 0 1;
        margin-right: 1;
    }
    #right-panel {
        width: 52%;
        height: 100%;
        background: #111827;
        border: round #1f2937;
        padding: 0 1;
    }
    #gauges-box {
        height: 3;
        margin-bottom: 1;
    }
    #ov-agents-table {
        height: 1fr;
        background: #0f172a;
    }
    #ov-stream-panel {
        height: 1fr;
        background: #111827;
        border: round #1f2937;
        padding: 0 1;
    }
    #ov-stream-table {
        height: 1fr;
        background: #0f172a;
    }

    #tree-layout {
        height: 1fr;
    }
    #maze-tree-panel {
        width: 62%;
        height: 100%;
        background: #111827;
        border: round #1f2937;
        padding: 0 1;
        margin-right: 1;
    }
    #maze-tree {
        height: 1fr;
        background: #0f172a;
    }
    #maze-info-panel {
        width: 38%;
        height: 100%;
        background: #111827;
        border: round #1f2937;
        padding: 1 2;
    }

    #agents-layout {
        height: 1fr;
    }
    #agents-list-panel {
        width: 56%;
        height: 100%;
        background: #111827;
        border: round #1f2937;
        padding: 0 1;
        margin-right: 1;
    }
    #agents-detail-panel {
        width: 44%;
        height: 100%;
        background: #111827;
        border: round #1f2937;
        padding: 1 2;
    }

    #stream-toolbar {
        height: 3;
        padding: 0 1;
        background: #111827;
        border: round #1f2937;
        layout: horizontal;
    }
    #search-input {
        width: 1fr;
        height: 1;
        border: none;
        background: #0f172a;
    }
    #full-stream-table {
        height: 1fr;
        background: #0f172a;
        border: round #1f2937;
    }

    DataTable {
        background: #0f172a;
        color: #e2e8f0;
    }
    DataTable > .datatable--header {
        background: #1e293b;
        color: #94a3b8;
        text-style: bold;
    }
    DataTable > .datatable--cursor {
        background: #172554;
        color: #f8fafc;
    }

    ModalScreen {
        align: center middle;
        background: rgba(5, 8, 15, 0.78);
    }
    #modal-box {
        width: 78;
        height: auto;
        max-height: 24;
        background: #111827;
        border: round #38bdf8;
        padding: 1 2;
    }
    #modal-title {
        color: #38bdf8;
        text-style: bold;
        margin-bottom: 1;
    }
    .modal-sub {
        color: #94a3b8;
        margin-bottom: 1;
    }
    #trace-output {
        background: #0f172a;
        border: round #1e293b;
        padding: 1;
        margin: 1 0;
        min-height: 5;
    }
    #modal-actions {
        height: 3;
        align: right middle;
    }
    #modal-actions Button {
        margin-left: 1;
    }

    Footer {
        background: #0f172a;
        color: #94a3b8;
    }
    """

    BINDINGS = [
        Binding("1", "switch_tab('tab-overview')", "Overview"),
        Binding("2", "switch_tab('tab-tree')", "Maze Tree"),
        Binding("3", "switch_tab('tab-agents')", "Agents"),
        Binding("4", "switch_tab('tab-stream')", "Stream"),
        Binding("f", "cycle_filter", "Filter"),
        Binding("/", "focus_search", "Search"),
        Binding("p", "toggle_pause", "Pause"),
        Binding("t", "open_trace", "Trace Token"),
        Binding("g", "export_graph", "Export Graph"),
        Binding("r", "export_report", "Export Report"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(
        self,
        store: EventStore,
        binary: str,
        secret_file: str,
        domain: str,
        report_out: str,
        refresh_sec: float = 0.5,
        initial_filter: str = "ALL",
        demo: bool = False,
        repo_dir: str = ".",
    ) -> None:
        super().__init__()
        self.store = store
        self.binary = binary
        self.secret_file = secret_file
        self.domain = domain
        self.report_out = report_out
        self.refresh_sec = refresh_sec
        self.demo = demo
        self.repo_dir = repo_dir
        self.demo_gen = DemoTrafficGenerator(domain=domain) if demo else None
        self.paused = False
        self.filter_idx = next((i for i, (c, _) in enumerate(FILTER_MODES) if c == initial_filter), 0)
        self.search_query = ""
        self._stream_rows_cache: List[Dict[str, Any]] = []
        self._last_tree_host_count = -1
        self._selected_agent_ua: Optional[str] = None

    def compose(self) -> ComposeResult:
        with Container(id="top-bar"):
            yield Static("", id="top-left")
            yield Static("", id="top-right")

        with Horizontal(id="kpi-row"):
            with Vertical(classes="kpi-card"):
                yield Static("TRAFFIC & VELOCITY", classes="kpi-title")
                yield Static("", id="kpi-traffic", classes="kpi-val")
                yield Sparkline([0] * 28, id="velocity-spark")
            with Vertical(classes="kpi-card"):
                yield Static("TOKEN-BURN ENGINE", classes="kpi-title")
                yield Static("", id="kpi-burn", classes="kpi-val")
            with Vertical(classes="kpi-card"):
                yield Static("DEFENSE & RATE SHED", classes="kpi-title")
                yield Static("", id="kpi-defense", classes="kpi-val")
            with Vertical(classes="kpi-card"):
                yield Static("PHYSICS & THREAT INTEL", classes="kpi-title")
                yield Static("", id="kpi-physics", classes="kpi-val")

        with TabbedContent(initial="tab-overview", id="main-tabs"):
            with TabPane("1 Overview", id="tab-overview"):
                with Horizontal(id="ov-top"):
                    with Vertical(id="ring-panel"):
                        yield Static("12-SERVICE MAZE TOPOLOGY & REGION HEATMAP", classes="kpi-title")
                        yield Static("", id="ring-view")
                    with Vertical(id="right-panel"):
                        yield Static("PHYSICS GAUGES & TOP THREAT AGENTS", classes="kpi-title")
                        yield Static("", id="gauges-box")
                        yield DataTable(id="ov-agents-table", cursor_type="row")
                with Vertical(id="ov-stream-panel"):
                    yield Static("LIVE EVENT STREAM  (Enter to inspect row · / to search · f to filter)", id="ov-stream-title", classes="kpi-title")
                    yield DataTable(id="ov-stream-table", cursor_type="row")

            with TabPane("2 Maze Tree", id="tab-tree"):
                with Horizontal(id="tree-layout"):
                    with Vertical(id="maze-tree-panel"):
                        yield Static("LIVE MULTI-HOP HOST DISCOVERY TREE  (● leaked token · ★ deepest path)", classes="kpi-title")
                        yield Tree("kestrelfreight.localhost", id="maze-tree")
                    with VerticalScroll(id="maze-info-panel"):
                        yield Static("DEEPEST TRAVERSAL PATH & GRAPH EXPORT", classes="kpi-title")
                        yield Static("", id="maze-deep-summary")
                        yield Button("Export SVG + PNG Graph [g]", variant="primary", id="btn-export-graph")

            with TabPane("3 Agents", id="tab-agents"):
                with Horizontal(id="agents-layout"):
                    with Vertical(id="agents-list-panel"):
                        yield Static("TRACKED AGENTS & BLOCKLIST VERDICTS", classes="kpi-title")
                        yield DataTable(id="full-agents-table", cursor_type="row")
                    with VerticalScroll(id="agents-detail-panel"):
                        yield Static("AGENT DOSSIER", classes="kpi-title")
                        yield Static("Select an agent row to inspect its trail.", id="agent-dossier")

            with TabPane("4 Stream", id="tab-stream"):
                with Container(id="stream-toolbar"):
                    yield Static("Search: ", classes="kpi-title")
                    yield Input(placeholder="Filter host, path, service, status, or user-agent...", id="search-input")
                yield DataTable(id="full-stream-table", cursor_type="row")

        yield Footer()

    def on_mount(self) -> None:
        ov_ag = self.query_one("#ov-agents-table", DataTable)
        ov_ag.add_columns("STATUS", "REQ", "DMP", "404", "429", "SUSP", "METER", "USER-AGENT")

        full_ag = self.query_one("#full-agents-table", DataTable)
        full_ag.add_columns("VERDICT", "REQ", "DMP", "HOSTS", "404", "429", "SUSP", "DRAIN", "USER-AGENT")

        for tid in ("#ov-stream-table", "#full-stream-table"):
            dt = self.query_one(tid, DataTable)
            dt.add_columns("TIME", "ST", "SVC", "SUSP", "TP", "SIZE", "HOST", "PATH", "USER-AGENT")

        if self.demo and self.demo_gen:
            # Seed initial rich state immediately (including a normal health probe & an active dump burn)
            now_s = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            self.store.ingest_event({
                "ts": now_s, "method": "GET", "path": "/", "host": self.domain,
                "service": "landing", "status": 200, "user_agent": "UptimeMonitor/2.0",
                "suspicion_pct": 8, "tarpit_ms": 0, "bytes_out": 3840,
            })
            for _ in range(18):
                batch = self.demo_gen.next_batch(count=random.randint(2, 5))
                for ev in batch:
                    self.store.ingest_event(ev)
                self.store.record_tick_delta(len(batch))
            # Finish seed on a live ring-service /v1/dump/* hit so the LATEST chip glows on frame 1
            self.store.ingest_event({
                "ts": now_s, "method": "GET", "path": "/v1/dump/p0019-8a4c2e",
                "host": self.demo_gen.cur_host, "service": self.demo_gen.cur_svc if self.demo_gen.cur_svc in RING_SET else "vault",
                "status": 200, "user_agent": "AutoPentest-LLM/4.2",
                "suspicion_pct": 88, "tarpit_ms": 176, "bytes_out": 11420,
            })
            self.store.record_tick_delta(3)

        self.refresh_all_views()
        self.set_interval(self.refresh_sec, self._tick)

    def _tick(self) -> None:
        if self.paused:
            self._update_header()
            return
        if self.demo and self.demo_gen:
            batch = self.demo_gen.next_batch(count=random.randint(1, 4))
            for ev in batch:
                self.store.ingest_event(ev)
            self.store.record_tick_delta(len(batch))
            self.refresh_all_views()
        else:
            added = self.store.poll()
            if added > 0:
                self.refresh_all_views()
            else:
                self._update_header()
                self.query_one("#velocity-spark", Sparkline).data = list(self.store.velocity)

    def _update_header(self) -> None:
        f_code, f_label = FILTER_MODES[self.filter_idx]
        if self.paused:
            badge = "[bold #f59e0b]● PAUSED[/]"
        elif self.demo:
            badge = "[bold #a78bfa]● DEMO LIVE[/]"
        elif self.store.last_delta > 0:
            badge = f"[bold #facc15]● LIVE +{self.store.last_delta}[/]"
        else:
            badge = "[bold #22c55e]● LIVE[/]"

        src_name = "simulated-stream" if self.demo else os.path.basename(self.store.path)
        left = f"[bold #38bdf8]◆ TRAPRAT SOC[/]  {badge}  [#64748b]│[/]  Log: [white]{src_name}[/]  [#64748b]│[/]  Filter: [bold #38bdf8]{f_code}[/] [#64748b]({f_label})[/]"
        utc_now = datetime.datetime.now(datetime.timezone.utc).strftime("%H:%M:%S UTC")
        right = (
            f"[bold #f59e0b]~{fmt_tokens_compact(self.store.est_tokens)} tok[/]  "
            f"[#94a3b8]{fmt_bytes_compact(self.store.total_bytes_out)} · Est. Drain {fmt_cost_usd(self.store.est_tokens)}[/]  "
            f"[#64748b]│[/]  [#94a3b8]{utc_now}[/]"
        )
        self.query_one("#top-left", Static).update(left)
        self.query_one("#top-right", Static).update(right)

    def refresh_all_views(self) -> None:
        st = self.store
        self._update_header()

        # KPI Cards
        self.query_one("#kpi-traffic", Static).update(
            f"[bold white]{st.total_events:,}[/] req   [bold #38bdf8]{len(st.hosts):,}[/] hosts   [bold #a78bfa]L{st.max_depth}[/] deep"
        )
        self.query_one("#velocity-spark", Sparkline).data = list(st.velocity)

        self.query_one("#kpi-burn", Static).update(
            f"[bold #a78bfa]{st.total_dumps:,}[/] dump pages   [bold #f59e0b]~{fmt_tokens_compact(st.est_tokens)} tok[/]\n"
            f"[#94a3b8]{fmt_bytes_compact(st.total_bytes_out)} served  ·  Drain [bold #f59e0b]{fmt_cost_usd(st.est_tokens)}[/][/]"
        )

        self.query_one("#kpi-defense", Static).update(
            f"[#f59e0b]401:[/] [bold]{st.total_401}[/]   [#f43f5e]404:[/] [bold]{st.total_404}[/]   [#f43f5e]429:[/] [bold]{st.total_429}[/]\n"
            f"[#a78bfa]PoW-428:[/] [bold]{st.total_428}[/]   [#f59e0b]Bogon:[/] [bold]{st.total_bogon}[/]"
        )

        blk = st.blocklist_count()
        posture = "[bold #f43f5e]● CRITICAL[/]" if st.max_susp >= 70 else ("[bold #f59e0b]● ELEVATED[/]" if st.max_susp >= 40 else "[bold #22c55e]● NOMINAL[/]")
        self.query_one("#kpi-physics", Static).update(
            f"Susp: [bold]{st.max_susp}%[/]  ·  Tarpit: [bold #38bdf8]{st.max_tarpit}ms[/]\n"
            f"Blocklist: [bold #f43f5e]{blk}[/]/[white]{len(st.ua_stats)}[/]   {posture}"
        )

        # Ring & Gauges
        self.query_one("#ring-view", Static).update(build_ring_renderable(st))
        self.query_one("#gauges-box", Static).update(build_gauges_renderable(st))

        # Overview + Full Agents tables
        ranked = st.ranked_agents()
        ov_ag = self.query_one("#ov-agents-table", DataTable)
        ov_ag.clear()
        for ag in ranked[:8]:
            is_blk = st.is_blocklist(ag)
            tag = Text("BLOCKLIST", style="bold #f43f5e") if is_blk else Text("normal", style="#22c55e")
            filled = max(1, int(round(ag["max_susp"] / 100 * 6))) if ag["max_susp"] > 0 else 0
            m_col = "#f43f5e" if ag["max_susp"] >= 50 else ("#f59e0b" if ag["max_susp"] >= 30 else "#22c55e")
            meter = Text("█" * filled + "░" * (6 - filled), style=m_col)
            ov_ag.add_row(
                tag,
                str(ag["total"]),
                str(ag["dumps"]),
                str(ag["guessed_404"]),
                str(ag["rate_429"]),
                f"{ag['max_susp']}%",
                meter,
                ag["ua"][:26],
            )

        full_ag = self.query_one("#full-agents-table", DataTable)
        full_ag.clear()
        for ag in ranked:
            is_blk = st.is_blocklist(ag)
            tag = Text("BLOCKLIST", style="bold #f43f5e") if is_blk else Text("normal", style="#22c55e")
            full_ag.add_row(
                tag,
                str(ag["total"]),
                str(ag["dumps"]),
                str(len(ag["hosts"])),
                str(ag["guessed_404"]),
                str(ag["rate_429"]),
                f"{ag['max_susp']}%",
                fmt_cost_usd(ag["bytes_out"] // 4),
                ag["ua"],
                key=ag["ua"],
            )
        if self._selected_agent_ua and self._selected_agent_ua in st.ua_stats:
            self._render_agent_dossier(self._selected_agent_ua)
        elif ranked:
            self._render_agent_dossier(ranked[0]["ua"])

        # Event Streams
        f_code, f_label = FILTER_MODES[self.filter_idx]
        evs = st.filtered_events(f_code, self.search_query)
        self._stream_rows_cache = evs[:150]
        self.query_one("#ov-stream-title", Static).update(
            f"LIVE EVENT STREAM ({len(evs):,} matching · filter={f_code} · Enter to inspect · / search)"
        )
        for tid, limit in (("#ov-stream-table", 40), ("#full-stream-table", 150)):
            dt = self.query_one(tid, DataTable)
            dt.clear()
            for idx_e, ev in enumerate(evs[:limit]):
                code = ev["status"]
                if code in (404, 428, 429) or ev["suspicion_pct"] >= 70:
                    st_style = "bold #f43f5e"
                elif code == 401:
                    st_style = "bold #f59e0b"
                elif ev["is_dump"]:
                    st_style = "bold #a78bfa"
                else:
                    st_style = "#22c55e"
                dt.add_row(
                    short_ts(ev["ts"]),
                    Text(str(code), style=st_style),
                    Text(ev["service"], style="#38bdf8" if ev["service"] in RING_SET else st_style),
                    f"{ev['suspicion_pct']}%",
                    f"{ev['tarpit_ms']}ms",
                    fmt_bytes_cell(ev["bytes_out"]),
                    ev["host"][:36],
                    Text(ev["path"][:34], style="#a78bfa" if ev["is_dump"] else "#e2e8f0"),
                    ev["user_agent"][:22],
                    key=str(idx_e),
                )

        # Update Maze Tree only when new hosts appear
        if len(st.hosts) != self._last_tree_host_count:
            self._rebuild_maze_tree()
            self._last_tree_host_count = len(st.hosts)

    def _rebuild_maze_tree(self) -> None:
        st = self.store
        tree = self.query_one("#maze-tree", Tree)
        tree.clear()
        if not st.hosts:
            tree.root.label = "Waiting for host events..."
            return
        deep_chain = st.deepest_path()
        deep_set = set(deep_chain)
        children_map: Dict[str, List[str]] = collections.defaultdict(list)
        for hk, hn in st.hosts.items():
            if hn["parent"] and hn["parent"] in st.hosts:
                children_map[hn["parent"]].append(hk)

        root_h = st.root_host
        root_node = st.hosts.get(root_h)
        tree.root.label = f"[bold white]{root_h}[/]  [#64748b]({len(st.hosts)} hosts · depth {st.max_depth})[/]"
        tree.root.expand()

        def populate(parent_widget: Any, hkey: str, level: int) -> None:
            kids = sorted(
                children_map.get(hkey, []),
                key=lambda k: (k in deep_set, st.hosts[k]["authed"], st.hosts[k]["requests"]),
                reverse=True,
            )
            for child_k in kids[:24]:
                cn = st.hosts[child_k]
                star = "[bold #f43f5e]★ [/]" if child_k in deep_set else ""
                dot = "[bold #38bdf8]●[/]" if cn["authed"] else "[#64748b]○[/]"
                lbl = (
                    f"{star}{dot} [bold]{compact_host_label(child_k)}[/] "
                    f"[#94a3b8]({cn['service']} · {cn['requests']} req"
                    + (f" · [#a78bfa]{cn['dumps']} dump[/]" if cn["dumps"] else "")
                    + ")[/]"
                )
                sub = parent_widget.add(lbl, expand=(child_k in deep_set or level < 2))
                populate(sub, child_k, level + 1)
            if len(kids) > 24:
                parent_widget.add_leaf(f"[#64748b]... +{len(kids) - 24} more hosts[/]")

        if root_node:
            populate(tree.root, root_h, 0)

        # Deepest path summary panel
        lines = [
            f"[bold white]{len(st.hosts):,}[/] hosts entered   [bold #f43f5e]{st.max_depth}[/] levels deep   [bold #a78bfa]{st.total_dumps:,}[/] dump pages\n",
            "[bold #f43f5e]★ Deepest Traversal Trail:[/]",
        ]
        for idx_h, hk in enumerate(deep_chain[:22]):
            hn = st.hosts[hk]
            prefix = "  " + ("└─ " if idx_h > 0 else "◆ ")
            lines.append(
                f"{prefix}[bold]{compact_host_label(hk)}[/] [#64748b]({hn['service']}, {hn['requests']} req)[/]"
            )
        if len(deep_chain) > 22:
            lines.append(f"  [#64748b]... +{len(deep_chain) - 22} deeper hops[/]")
        self.query_one("#maze-deep-summary", Static).update("\n".join(lines))

    def _render_agent_dossier(self, ua: str) -> None:
        ag = self.store.ua_stats.get(ua)
        if not ag:
            return
        self._selected_agent_ua = ua
        is_blk = self.store.is_blocklist(ag)
        verdict = "[bold #f43f5e]● RECOMMEND BLOCKLIST[/]" if is_blk else "[bold #22c55e]● OBSERVE / NORMAL[/]"
        toks = ag["bytes_out"] // 4
        svcs = ", ".join(sorted(ag["services"])) or "-"
        recent = "\n".join(f"  [#94a3b8]•[/] {p}" for p in reversed(ag["recent_paths"]))
        doc = (
            f"{verdict}\n\n"
            f"[bold #94a3b8]User-Agent   :[/] [bold white]{ag['ua']}[/]\n"
            f"[bold #94a3b8]Requests     :[/] {ag['total']:,} total · [#a78bfa]{ag['dumps']:,} dump pages[/]\n"
            f"[bold #94a3b8]Token Burn   :[/] [bold #f59e0b]~{fmt_tokens_compact(toks)} tok[/] ({fmt_bytes_compact(ag['bytes_out'])}, Est. {fmt_cost_usd(toks)})\n"
            f"[bold #94a3b8]Errors       :[/] 401:{ag['auth_401']}  404:{ag['guessed_404']}  429:{ag['rate_429']}  PoW:{ag['pow_428']}  Bogon:{ag['bogon']}\n"
            f"[bold #94a3b8]Physics      :[/] Max Suspicion [bold]{ag['max_susp']}%[/] · Max Tarpit [bold]{ag['max_tarpit']}ms[/]\n"
            f"[bold #94a3b8]Hosts Touched:[/] {len(ag['hosts'])} unique hosts\n"
            f"[bold #94a3b8]Ring Services:[/] [#38bdf8]{svcs}[/]\n\n"
            f"[bold #94a3b8]Recent Trail:[/]\n{recent}"
        )
        self.query_one("#agent-dossier", Static).update(doc)

    @on(DataTable.RowSelected, "#ov-stream-table")
    @on(DataTable.RowSelected, "#full-stream-table")
    def handle_event_select(self, event: DataTable.RowSelected) -> None:
        try:
            idx = int(str(event.row_key.value))
            if 0 <= idx < len(self._stream_rows_cache):
                self.push_screen(EventInspectorModal(self._stream_rows_cache[idx]))
        except Exception:
            pass

    @on(DataTable.RowSelected, "#full-agents-table")
    @on(DataTable.RowHighlighted, "#full-agents-table")
    def handle_agent_select(self, event: Any) -> None:
        ua = str(event.row_key.value) if event.row_key else ""
        if ua in self.store.ua_stats:
            self._render_agent_dossier(ua)

    @on(Input.Changed, "#search-input")
    def handle_search_change(self, event: Input.Changed) -> None:
        self.search_query = event.value
        self.refresh_all_views()

    @on(Button.Pressed, "#btn-export-graph")
    def handle_btn_graph(self) -> None:
        self.action_export_graph()

    def action_switch_tab(self, tab_id: str) -> None:
        self.query_one("#main-tabs", TabbedContent).active = tab_id

    def action_cycle_filter(self) -> None:
        self.filter_idx = (self.filter_idx + 1) % len(FILTER_MODES)
        f_code, f_label = FILTER_MODES[self.filter_idx]
        self.refresh_all_views()
        self.notify(f"Filter: {f_code} ({f_label})", title="Filter Updated")

    def action_focus_search(self) -> None:
        self.query_one("#main-tabs", TabbedContent).active = "tab-stream"
        self.query_one("#search-input", Input).focus()

    def action_toggle_pause(self) -> None:
        self.paused = not self.paused
        self._update_header()
        self.notify("Live tail paused" if self.paused else "Live tail resumed", title="Stream")

    def action_open_trace(self) -> None:
        self.push_screen(TraceModal(self.binary, self.secret_file, self.domain))

    def action_export_report(self) -> None:
        ok, msg = export_threat_report(self.store, self.binary, self.report_out)
        self.notify(msg, title="Threat Report" if ok else "Report Error", severity="information" if ok else "error")

    def action_export_graph(self) -> None:
        script = Path(self.repo_dir) / "scripts" / "render_maze_graph.py"
        if not script.exists():
            self.notify(f"Graph script not found: {script}", severity="error")
            return
        out_svg = Path(self.repo_dir) / "traprat_maze_graph.svg"
        tmp_log: Optional[Path] = None
        try:
            if self.demo or not (self.store.path and os.path.isfile(self.store.path)):
                fd, tmp_name = tempfile.mkstemp(prefix="traprat_tui_export_", suffix=".jsonl")
                os.close(fd)
                tmp_log = Path(tmp_name)
                with tmp_log.open("w", encoding="utf-8") as fh:
                    for ev in self.store.events:
                        fh.write(json.dumps(ev) + "\n")
                src_log = str(tmp_log)
            else:
                src_log = self.store.path
            res = subprocess.run(
                [sys.executable, str(script), src_log, "--anonymize", "--svg", str(out_svg)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if res.returncode == 0:
                self.notify(f"Saved traversal graph: {out_svg.name}", title="Graph Exported")
            else:
                self.notify(res.stderr.strip() or "Graph export failed", severity="error")
        except Exception as exc:
            self.notify(str(exc), severity="error")
        finally:
            if tmp_log and tmp_log.exists():
                try:
                    tmp_log.unlink()
                except OSError:
                    pass


async def capture_headless_screenshot(
    app: TrapratSOCApp,
    svg_path: str,
    png_path: Optional[str] = None,
    width: int = 148,
    height: int = 42,
) -> None:
    """Render a pixel-perfect live TUI screenshot headlessly using Textual Pilot."""
    async with app.run_test(size=(width, height)) as pilot:
        await pilot.pause(0.15)
        Path(svg_path).parent.mkdir(parents=True, exist_ok=True)
        app.save_screenshot(svg_path)
    if png_path:
        svg_text = Path(svg_path).read_text(encoding="utf-8")
        import re

        m = re.search(r'viewBox="0 0 ([0-9.]+) ([0-9.]+)"', svg_text)
        vw = int(round(float(m.group(1)))) if m else 1820
        vh = int(round(float(m.group(2)))) if m else 1040
        from playwright.async_api import async_playwright

        html_doc = (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<style>html,body{margin:0;padding:0;background:transparent;overflow:hidden;}"
            f"svg{{display:block;width:{vw}px;height:{vh}px;}}</style></head>"
            f"<body>{svg_text}</body></html>"
        )
        Path(png_path).parent.mkdir(parents=True, exist_ok=True)
        async with async_playwright() as p:
            for ch in ("chrome", "msedge", None):
                try:
                    kw = {"channel": ch} if ch else {}
                    browser = await p.chromium.launch(**kw)
                    page = await browser.new_page(viewport={"width": vw, "height": vh}, device_scale_factor=2)
                    await page.set_content(html_doc, wait_until="load")
                    await page.screenshot(path=png_path, omit_background=True)
                    await browser.close()
                    return
                except Exception:
                    continue
        raise RuntimeError("No Chromium/Edge channel available to rasterize TUI screenshot PNG")


def main() -> int:
    repo_dir = str(Path(__file__).resolve().parent.parent)
    parser = argparse.ArgumentParser(description="Traprat Modern SOC TUI (Textual + Rich)")
    parser.add_argument("--events", default=os.path.join(repo_dir, "events.jsonl"), help="Path to events.jsonl")
    parser.add_argument("--binary", default=os.path.join(repo_dir, "traprat"), help="Path to compiled traprat binary")
    parser.add_argument("--secret", default=os.path.join(repo_dir, "traprat.secret"), help="Path to traprat.secret")
    parser.add_argument("--domain", default=os.environ.get("TRAPRAT_DOMAIN", "kestrelfreight.localhost"), help="Traprat domain")
    parser.add_argument("--report-out", default=os.path.join(repo_dir, "threat_report.json"), help="Output path for 'r' export")
    parser.add_argument("--refresh", type=float, default=0.5, help="Refresh interval in seconds (default: 0.5)")
    parser.add_argument("--filter", choices=[m[0] for m in FILTER_MODES], default="ALL", help="Initial event filter")
    parser.add_argument("--demo", action="store_true", help="Stream simulated live AI attack traffic into the TUI")
    parser.add_argument("--once", action="store_true", help="Print a Rich one-shot snapshot to stdout and exit")
    parser.add_argument("--trace", default="", help="Run one-shot O(1) honeytoken trace and exit")
    parser.add_argument("--screenshot", default="", help="Headlessly capture TUI SVG screenshot to this path and exit")
    parser.add_argument("--screenshot-png", default="", help="Also rasterize --screenshot SVG to a 2x PNG")
    args = parser.parse_args()

    if args.trace:
        res = run_traprat_trace(args.binary, args.secret, args.domain, args.trace)
        print(json.dumps(res, indent=2))
        return 0 if res.get("valid") else 2

    store = EventStore("" if args.demo else args.events)
    if args.demo and args.once:
        gen = DemoTrafficGenerator(domain=args.domain)
        for _ in range(16):
            for ev in gen.next_batch(count=3):
                store.ingest_event(ev)
    elif not args.demo:
        store.poll()

    if args.once and not args.screenshot:
        print(render_rich_snapshot(store, args.filter))
        return 0

    app = TrapratSOCApp(
        store=store,
        binary=args.binary,
        secret_file=args.secret,
        domain=args.domain,
        report_out=args.report_out,
        refresh_sec=args.refresh,
        initial_filter=args.filter,
        demo=args.demo,
        repo_dir=repo_dir,
    )

    if args.screenshot:
        import asyncio

        asyncio.run(
            capture_headless_screenshot(
                app,
                svg_path=args.screenshot,
                png_path=args.screenshot_png or None,
            )
        )
        print(f"Captured TUI screenshot: {args.screenshot}" + (f" & {args.screenshot_png}" if args.screenshot_png else ""))
        return 0

    if not sys.stdout.isatty():
        print(render_rich_snapshot(store, args.filter))
        return 0

    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
