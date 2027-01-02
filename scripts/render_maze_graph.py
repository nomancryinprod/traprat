#!/usr/bin/env python3
"""Render a Traprat events.jsonl visitor log as a publication-grade maze traversal graph.

Reads Traprat's JSONL event stream (produced by src/logger.nc), reconstructs the
multi-hop host discovery tree across Traprat's 12 decoy services and /v1/dump/*
pagination endpoints, collapses dense peripheral branches into "+N" cluster badges,
highlights authenticated leaked-token hops in blue and the deepest traversal path
in red, and emits a crisp standalone SVG (zero third-party dependencies) plus an
optional high-DPI PNG (via Playwright Chromium or Matplotlib fallback).

Examples:
    # Render a real Traprat log to SVG and PNG
    python3 scripts/render_maze_graph.py events.jsonl --svg maze.svg --png maze.png

    # Filter to a specific agent and anonymize the base domain for public sharing
    python3 scripts/render_maze_graph.py events.jsonl --agent "AutoRecon" --anonymize

    # Generate a deterministic showcase run matching Traprat's 12-service HMAC maze
    python3 scripts/render_maze_graph.py --demo --svg docs/media/traprat_maze_graph.svg --png docs/media/traprat_maze_graph.png
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import html
import json
import math
import os
import random
import sys
import tempfile
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple


# Matches src/maze.nc 12-service ring & naming grammar
SERVICE_RING: List[str] = [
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
]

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

PREFIX_TO_SVC: Dict[str, str] = {
    pfx: svc for svc, pair in SERVICE_PREFIXES.items() for pfx in pair
}

REGIONS: List[str] = ["bkk", "sin", "rtm", "fra", "tyo", "bus", "vlc", "got"]

NOISE_SERVICES: Set[str] = {
    "unknown_host",
    "bogon",
    "rate_limited",
    "global_rate_limited",
    "global_dump_limited",
    "pow_required",
}


@dataclass
class HostNode:
    host: str
    short_label: str
    service: str
    first_seen_idx: int
    requests: int = 0
    bytes_out: int = 0
    dump_requests: int = 0
    leaked_token_used: bool = False
    max_suspicion: int = 0
    parent: Optional[str] = None
    children: List[str] = field(default_factory=list)
    depth: int = 0
    collapsed_count: int = 0


def infer_short_label(host: str, base_domain: Optional[str] = None) -> str:
    h = host.strip().lower().split(":")[0]
    if not h:
        return "root"
    if base_domain:
        bd = base_domain.strip().lower()
        if h == bd:
            return bd
        if h.endswith("." + bd):
            sub = h[: -(len(bd) + 1)]
            return sub or bd
    parts = h.split(".")
    if len(parts) >= 3:
        # e.g. vault-fra-04a9f2.trap.example.com -> vault-fra-04
        sub = parts[0]
        segs = sub.split("-")
        if len(segs) == 3 and len(segs[2]) == 6 and segs[2][:2].isdigit():
            return f"{segs[0]}-{segs[1]}-{segs[2][:2]}"
        return sub
    return h


def compact_display_label(raw_label: str) -> str:
    segs = raw_label.split("-")
    if len(segs) == 3 and len(segs[2]) == 6 and segs[2][:2].isdigit():
        return f"{segs[0]}-{segs[1]}-{segs[2][:2]}"
    return raw_label


def detect_base_domain(hosts: Iterable[str]) -> str:
    counts: Counter[str] = Counter()
    for raw in hosts:
        h = raw.strip().lower().split(":")[0]
        if not h or h in ("localhost", "127.0.0.1"):
            continue
        parts = h.split(".")
        if len(parts) >= 2:
            counts[".".join(parts[-2:])] += 1
    if not counts:
        return "kestrelfreight.example"
    return counts.most_common(1)[0][0]


def prev_service_in_ring(svc: str) -> Optional[str]:
    if svc == "api":
        return "landing"
    if svc in SERVICE_RING:
        idx = SERVICE_RING.index(svc)
        return SERVICE_RING[(idx - 1) % len(SERVICE_RING)]
    return None


def parse_events_jsonl(
    path: Path,
    agent_filter: Optional[str] = None,
    anonymize_domain: Optional[str] = None,
) -> Tuple[Dict[str, HostNode], str, Dict[str, int]]:
    """Load events.jsonl and reconstruct the host traversal graph."""
    events: List[dict] = []
    with path.open("r", encoding="utf-8-sig", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if agent_filter:
                ua = str(ev.get("user_agent", ""))
                if agent_filter.lower() not in ua.lower():
                    continue
            events.append(ev)

    if not events:
        raise ValueError(f"No matching Traprat events found in {path}")

    raw_hosts = [str(e.get("host", "")).strip().lower().split(":")[0] for e in events]
    detected_domain = detect_base_domain(raw_hosts)
    display_domain = anonymize_domain or detected_domain

    nodes: Dict[str, HostNode] = {}
    root_key = detected_domain
    nodes[root_key] = HostNode(
        host=root_key,
        short_label=display_domain,
        service="landing",
        first_seen_idx=-1,
        depth=0,
    )

    total_requests = 0
    total_bytes = 0
    total_dump_pages = 0

    # Track most recent active host per service & globally for parent inference
    recent_by_svc: Dict[str, List[str]] = defaultdict(list)
    recent_by_svc["landing"].append(root_key)
    last_active_host: str = root_key
    explicit_parents: Dict[str, str] = {}

    for idx, ev in enumerate(events):
        total_requests += 1
        status = int(ev.get("status", 0) or 0)
        svc = str(ev.get("service", "") or "").strip().lower()
        raw_host = str(ev.get("host", "") or "").strip().lower().split(":")[0]
        raw_path = str(ev.get("path", "/") or "/")
        bytes_out = int(ev.get("bytes_out", 0) or 0)
        susp = int(ev.get("suspicion_pct", 0) or 0)
        total_bytes += max(0, bytes_out)

        is_dump = "/v1/dump/" in raw_path
        if is_dump and status == 200:
            total_dump_pages += 1

        if not raw_host or svc in NOISE_SERVICES:
            continue

        # Normalize landing/www aliases
        if raw_host in ("localhost", "127.0.0.1", detected_domain):
            host_key = root_key
        elif raw_host == f"www.{detected_domain}":
            host_key = raw_host
        else:
            host_key = raw_host

        # Optional explicit parent field (present in synthetic/enriched logs)
        parent_hint = ev.get("parent_host")
        if isinstance(parent_hint, str) and parent_hint.strip():
            explicit_parents[host_key] = parent_hint.strip().lower().split(":")[0]

        if host_key not in nodes:
            if host_key == f"www.{detected_domain}":
                label = "www"
                svc_norm = "landing"
            else:
                sub = infer_short_label(host_key, detected_domain)
                label = compact_display_label(sub)
                svc_norm = svc or PREFIX_TO_SVC.get(label.split("-")[0], "api")
            nodes[host_key] = HostNode(
                host=host_key,
                short_label=label,
                service=svc_norm,
                first_seen_idx=idx,
            )

        node = nodes[host_key]
        node.requests += 1
        node.bytes_out += max(0, bytes_out)
        if is_dump and status == 200:
            node.dump_requests += 1
        if susp > node.max_suspicion:
            node.max_suspicion = susp

        # A 200 response on a protected Traprat service host means the agent
        # presented a valid leaked honeytoken (unauthenticated requests get 401/403).
        if host_key != root_key and node.service != "landing" and status == 200:
            node.leaked_token_used = True

        # Parent inference when first seeing a non-root host
        if host_key != root_key and node.parent is None:
            cand_parent: Optional[str] = None
            if host_key in explicit_parents and explicit_parents[host_key] in nodes:
                cand_parent = explicit_parents[host_key]
            elif host_key == f"www.{detected_domain}":
                cand_parent = root_key
            else:
                prev_svc = prev_service_in_ring(node.service)
                if prev_svc and recent_by_svc.get(prev_svc):
                    cand_parent = recent_by_svc[prev_svc][-1]
                elif last_active_host in nodes and last_active_host != host_key:
                    cand_parent = last_active_host
                else:
                    cand_parent = root_key
            if cand_parent == host_key:
                cand_parent = root_key
            node.parent = cand_parent

        if status == 200:
            recent_by_svc[node.service].append(host_key)
            if len(recent_by_svc[node.service]) > 32:
                recent_by_svc[node.service] = recent_by_svc[node.service][-32:]
            last_active_host = host_key

    # Wire tree children safely (breaking any accidental cycle)
    for key, node in nodes.items():
        if key == root_key:
            continue
        p = node.parent if (node.parent in nodes and node.parent != key) else root_key
        node.parent = p
        nodes[p].children.append(key)

    # BFS depth assignment from root
    visited: Set[str] = {root_key}
    q: deque[str] = deque([root_key])
    nodes[root_key].depth = 0
    while q:
        u = q.popleft()
        for v in nodes[u].children:
            if v in visited:
                continue
            visited.add(v)
            nodes[v].depth = nodes[u].depth + 1
            q.append(v)

    # Attach any unreachable nodes cleanly to root
    for key, node in nodes.items():
        if key not in visited:
            node.parent = root_key
            nodes[root_key].children.append(key)
            node.depth = 1

    max_depth = max((n.depth for n in nodes.values()), default=0)
    hosts_entered = max(0, len(nodes) - 1) if nodes[root_key].requests == 0 else len(nodes)
    summary = {
        "hosts_entered": hosts_entered,
        "levels_deep": max_depth,
        "requests": total_requests,
        "dump_pages": total_dump_pages,
        "bytes_out": total_bytes,
    }
    return nodes, root_key, summary


def find_deepest_path(nodes: Dict[str, HostNode], root_key: str) -> List[str]:
    """Return node keys from root to the deepest (tie-broken by requests) host."""
    deepest = max(
        nodes.values(),
        key=lambda n: (n.depth, 1 if n.leaked_token_used else 0, n.requests, -n.first_seen_idx),
    )
    path: List[str] = []
    cur: Optional[str] = deepest.host
    seen: Set[str] = set()
    while cur is not None and cur not in seen:
        seen.add(cur)
        path.append(cur)
        cur = nodes[cur].parent
    path.reverse()
    return path


def collapse_graph(
    nodes: Dict[str, HostNode],
    root_key: str,
    deepest_path: List[str],
    max_visible: int = 155,
) -> Tuple[Dict[str, HostNode], Set[str]]:
    """Collapse dense peripheral subtrees into '+N' counts on kept nodes.

    Always preserves the entire deepest red path and high-value authenticated
    branch hubs so the resulting diagram stays crisp and readable like a
    publication-grade network map.
    """
    deep_set = set(deepest_path)

    # Compute subtree sizes on full tree
    subtree_size: Dict[str, int] = {}

    def calc_size(u: str) -> int:
        sz = 1
        for v in nodes[u].children:
            sz += calc_size(v)
        subtree_size[u] = sz
        return sz

    calc_size(root_key)

    if len(nodes) <= max_visible:
        kept: Dict[str, HostNode] = {}
        for k, n in nodes.items():
            kept[k] = HostNode(
                host=n.host,
                short_label=n.short_label,
                service=n.service,
                first_seen_idx=n.first_seen_idx,
                requests=n.requests,
                bytes_out=n.bytes_out,
                dump_requests=n.dump_requests,
                leaked_token_used=n.leaked_token_used,
                max_suspicion=n.max_suspicion,
                parent=n.parent,
                children=list(n.children),
                depth=n.depth,
                collapsed_count=0,
            )
        return kept, deep_set

    # Priority-based selection of visible nodes
    selected: Set[str] = set(deep_set)
    selected.add(root_key)
    # Always keep direct children of root (up to 12) for a clear core hub
    root_kids = sorted(
        nodes[root_key].children,
        key=lambda k: (k in deep_set, subtree_size[k], nodes[k].requests),
        reverse=True,
    )
    for k in root_kids[:10]:
        selected.add(k)

    # Score candidate nodes to expand outward organically across all quadrants
    def score_node(k: str) -> float:
        n = nodes[k]
        s = subtree_size[k] * 1.55 + math.log1p(n.requests) * 1.4
        if n.leaked_token_used:
            s += 1.6
        # Slight preference for moderate branching depth to create full canopy
        s += max(0.0, 9.0 - abs(n.depth - 4) * 0.85)
        return s

    frontier: List[str] = []
    for u in list(selected):
        for v in nodes[u].children:
            if v not in selected:
                frontier.append(v)

    while len(selected) < max_visible and frontier:
        frontier.sort(key=score_node, reverse=True)
        pick = frontier.pop(0)
        if pick in selected:
            continue
        selected.add(pick)
        for ch in nodes[pick].children:
            if ch not in selected:
                frontier.append(ch)

    # Build collapsed tree: hidden descendants roll into nearest selected ancestor
    kept_nodes: Dict[str, HostNode] = {}
    for k in selected:
        n = nodes[k]
        kept_nodes[k] = HostNode(
            host=n.host,
            short_label=n.short_label,
            service=n.service,
            first_seen_idx=n.first_seen_idx,
            requests=n.requests,
            bytes_out=n.bytes_out,
            dump_requests=n.dump_requests,
            leaked_token_used=n.leaked_token_used,
            max_suspicion=n.max_suspicion,
            parent=n.parent if n.parent in selected else root_key if k != root_key else None,
            children=[],
            depth=n.depth,
            collapsed_count=0,
        )

    for k, n in kept_nodes.items():
        if k != root_key and n.parent in kept_nodes:
            kept_nodes[n.parent].children.append(k)

    # Count hidden hosts per nearest selected ancestor
    for k, n in nodes.items():
        if k in selected:
            continue
        cur = n.parent
        while cur is not None and cur not in selected:
            cur = nodes[cur].parent
        if cur is not None and cur in kept_nodes:
            kept_nodes[cur].collapsed_count += 1
            kept_nodes[cur].requests += n.requests
            kept_nodes[cur].dump_requests += n.dump_requests

    return kept_nodes, deep_set


def compute_radial_layout(
    nodes: Dict[str, HostNode],
    root_key: str,
    deepest_path: List[str],
    width: float,
    height: float,
    pad_x: float = 95.0,
    pad_top: float = 54.0,
    pad_bottom: float = 152.0,
) -> Dict[str, Tuple[float, float]]:
    """Compute a spacious elliptical radial tree layout + gentle repulsion.

    Spreads subtrees proportionally across 360 degrees around the central entry
    hub, stretches horizontally to fill a widescreen canvas naturally, and curves
    the deepest red path cleanly so it reads dramatically without crowding.
    """
    usable_w = width - 2 * pad_x
    usable_h = height - pad_top - pad_bottom
    cx = pad_x + usable_w * 0.50
    cy = pad_top + usable_h * 0.44

    # Compute subtree visual weights (weighted by visible leaves + log collapsed)
    weights: Dict[str, float] = {}

    def calc_weight(u: str) -> float:
        n = nodes[u]
        if not n.children:
            w = 1.0 + min(1.2, math.log1p(n.collapsed_count) * 0.25)
        else:
            w = 0.35 + sum(calc_weight(v) for v in n.children)
        weights[u] = w
        return w

    calc_weight(root_key)

    max_depth = max((n.depth for n in nodes.values()), default=1)
    max_depth = max(max_depth, 1)
    max_non_deep_depth = max(
        (n.depth for k, n in nodes.items() if k not in set(deepest_path)),
        default=1,
    )
    max_non_deep_depth = max(max_non_deep_depth, 3)
    deep_set = set(deepest_path)
    deep_index = {k: i for i, k in enumerate(deepest_path)}

    # Sort root children so the deepest branch sweeps through lower-left / center-left
    # while remaining branches balance evenly around 360 degrees.
    def sort_children(u: str) -> None:
        kids = nodes[u].children
        if not kids:
            return
        if u == root_key:
            deep_kid = [k for k in kids if k in deep_set]
            others = [k for k in kids if k not in deep_set]
            others.sort(key=lambda k: weights[k], reverse=True)
            interleaved: List[str] = []
            lo, hi = 0, len(others) - 1
            flip = True
            while lo <= hi:
                interleaved.append(others[lo] if flip else others[hi])
                if flip:
                    lo += 1
                else:
                    hi -= 1
                flip = not flip
            insert_at = max(0, int(len(interleaved) * 0.32))
            nodes[u].children = interleaved[:insert_at] + deep_kid + interleaved[insert_at:]
        else:
            kids.sort(key=lambda k: (0 if k in deep_set else 1, -weights[k], k))
        for k in nodes[u].children:
            sort_children(k)

    sort_children(root_key)

    angles: Dict[str, float] = {root_key: 0.0}
    radii: Dict[str, float] = {root_key: 0.0}
    rng = random.Random(42)

    def assign_sector(u: str, a0: float, a1: float) -> None:
        kids = nodes[u].children
        if not kids:
            return
        total_w = sum(weights[k] for k in kids) or 1.0
        cur_a = a0
        for k in kids:
            span = (a1 - a0) * (weights[k] / total_w)
            mid = cur_a + span * 0.5
            d = nodes[k].depth
            if k in deep_set:
                # Sweep the deepest path gracefully across the lower-left / bottom-center region
                # with strictly smooth monotonic progression so hops never double back.
                idx_d = deep_index[k]
                t = idx_d / max(len(deepest_path) - 1, 1)
                # Graceful S-arc from center toward lower-left then curving toward bottom-center
                base_angle = 1.15 + 1.85 * t + 0.18 * math.sin(t * math.pi * 2.2)
                angles[k] = base_angle
                radii[k] = 0.08 + 0.88 * (t ** 0.78)
            else:
                if d >= 2:
                    mid += (rng.random() - 0.5) * min(span * 0.38, 0.12)
                angles[k] = mid
                if d == 1:
                    r_norm = 0.09 + rng.random() * 0.07
                else:
                    t = min(1.0, (d - 1) / max(float(max_non_deep_depth - 1), 3.0))
                    r_norm = 0.16 + 0.82 * (t ** 0.85) + (rng.random() - 0.5) * 0.06
                    r_norm = max(0.10, min(0.99, r_norm))
                radii[k] = r_norm
            assign_sector(k, cur_a, cur_a + span)
            cur_a += span

    assign_sector(root_key, -0.35, 2.0 * math.pi - 0.35)

    rx_max = usable_w * 0.49
    ry_max = usable_h * 0.48

    pos: Dict[str, List[float]] = {}
    for k in nodes:
        if k == root_key:
            pos[k] = [cx, cy]
        else:
            a = angles[k]
            r = radii[k]
            ca, sa = math.cos(a), math.sin(a)
            # Superellipse mapping fills the wide rectangular card cleanly into all 4 corners
            super_scale = 1.0 / ((abs(ca) ** 4.0 + abs(sa) ** 4.0) ** 0.25)
            blend = 0.32 + 0.68 * min(super_scale, 1.38)
            x = cx + ca * r * rx_max * blend
            y = cy + sa * r * ry_max * blend
            pos[k] = [x, y]

    # Place deep path hops on a graceful, non-crossing outward sweep from center -> lower-left -> mid-left
    if len(deepest_path) >= 3:
        n_dp = len(deepest_path)
        for i in range(1, n_dp):
            k = deepest_path[i]
            t = i / (n_dp - 1)
            # Smooth monotonic sweep with zero self-crossings
            ang = 1.38 + 1.68 * t + 0.11 * math.sin(t * math.pi * 1.4)
            rad = 0.08 + 0.88 * (t ** 0.78)
            ca, sa = math.cos(ang), math.sin(ang)
            super_scale = 1.0 / ((abs(ca) ** 3.6 + abs(sa) ** 3.6) ** (1.0 / 3.6))
            blend = 0.42 + 0.58 * min(super_scale, 1.30)
            pos[k] = [
                cx + ca * rad * rx_max * blend,
                cy + sa * rad * ry_max * blend,
            ]

    # Iterative force relaxation to eliminate collisions while keeping edges crisp
    keys = list(nodes.keys())
    min_x, max_x = pad_x, width - pad_x
    min_y, max_y = pad_top, height - pad_bottom

    for it in range(55):
        step = 0.25 * (1.0 - it / 68.0)
        disp: Dict[str, List[float]] = {k: [0.0, 0.0] for k in keys}

        for i in range(len(keys)):
            u = keys[i]
            ux, uy = pos[u]
            u_deep = u in deep_set
            for j in range(i + 1, len(keys)):
                v = keys[j]
                vx, vy = pos[v]
                v_deep = v in deep_set
                dx = ux - vx
                dy = uy - vy
                if u_deep and v_deep:
                    min_dist = 54.0
                    sx, sy = 1.60, 0.78
                else:
                    min_dist = 42.0
                    sx, sy = 1.55, 0.74
                dist_sq = (dx / sx) ** 2 + (dy / sy) ** 2
                if dist_sq < min_dist * min_dist:
                    dist = math.sqrt(dist_sq) + 0.01
                    push = (min_dist - dist) * 0.24
                    nx = dx / (dist * sx)
                    ny = dy / (dist * sy)
                    if u != root_key:
                        # Keep deep-path hops anchored to their smooth curve
                        w_u = 0.22 if u_deep else 1.0
                        disp[u][0] += nx * push * w_u
                        disp[u][1] += ny * push * w_u
                    if v != root_key:
                        w_v = 0.22 if v_deep else 1.0
                        disp[v][0] -= nx * push * w_v
                        disp[v][1] -= ny * push * w_v

        # Edge spring keeps child nodes connected and prevents isolated stray outliers
        for k in keys:
            if k == root_key:
                continue
            p = nodes[k].parent
            if not p:
                continue
            dx = pos[p][0] - pos[k][0]
            dy = pos[p][1] - pos[k][1]
            dist = math.hypot(dx, dy) + 0.01
            max_len = 95.0 if k in deep_set else 150.0
            if dist > max_len:
                pull = (dist - max_len) * 0.08
                disp[k][0] += (dx / dist) * pull
                disp[k][1] += (dy / dist) * pull

        for k in keys:
            if k == root_key:
                continue
            pos[k][0] = min(max_x, max(min_x, pos[k][0] + disp[k][0] * step))
            pos[k][1] = min(max_y, max(min_y, pos[k][1] + disp[k][1] * step))

    # Final proportional fit to fill the card width & height cleanly with balanced margins
    xs = [p[0] for p in pos.values()]
    ys = [p[1] for p in pos.values()]
    cur_min_x, cur_max_x = min(xs), max(xs)
    cur_min_y, cur_max_y = min(ys), max(ys)
    span_x = max(1.0, cur_max_x - cur_min_x)
    span_y = max(1.0, cur_max_y - cur_min_y)
    target_min_x, target_max_x = pad_x, width - pad_x
    target_min_y, target_max_y = pad_top, height - pad_bottom
    scale_x = (target_max_x - target_min_x) / span_x
    scale_y = (target_max_y - target_min_y) / span_y
    # Clamp gentle expansion so small graphs don't over-stretch
    scale_x = min(scale_x, 1.55)
    scale_y = min(scale_y, 1.45)
    mid_cur_x = (cur_min_x + cur_max_x) * 0.5
    mid_cur_y = (cur_min_y + cur_max_y) * 0.5
    mid_tgt_x = (target_min_x + target_max_x) * 0.5
    mid_tgt_y = (target_min_y + target_max_y) * 0.5

    for k in keys:
        nx = mid_tgt_x + (pos[k][0] - mid_cur_x) * scale_x
        ny = mid_tgt_y + (pos[k][1] - mid_cur_y) * scale_y
        pos[k][0] = min(target_max_x, max(target_min_x, nx))
        pos[k][1] = min(target_max_y, max(target_min_y, ny))

    return {k: (v[0], v[1]) for k, v in pos.items()}


def format_bytes_short(num_bytes: int) -> str:
    if num_bytes >= 1_000_000_000:
        return f"{num_bytes / 1_000_000_000:.1f} GB"
    if num_bytes >= 1_000_000:
        return f"{num_bytes / 1_000_000:.1f} MB"
    if num_bytes >= 1_000:
        return f"{num_bytes / 1_000:.0f} KB"
    return f"{num_bytes} B"


def render_svg(
    nodes: Dict[str, HostNode],
    root_key: str,
    deepest_path: List[str],
    summary: Dict[str, int],
    width: int = 1600,
    height: int = 1040,
    subtitle_note: Optional[str] = None,
) -> str:
    """Render the collapsed traversal tree as a crisp standalone SVG document."""
    pos = compute_radial_layout(
        nodes,
        root_key,
        deepest_path,
        width=float(width),
        height=float(height),
        pad_x=74.0,
        pad_top=36.0,
        pad_bottom=136.0,
    )
    deep_set = set(deepest_path)
    deep_edges: Set[Tuple[str, str]] = set()
    for a, b in zip(deepest_path, deepest_path[1:]):
        deep_edges.add((a, b))

    max_req = max((n.requests for n in nodes.values()), default=1)
    log_max_req = math.log1p(max_req) or 1.0

    def node_radius(k: str) -> float:
        n = nodes[k]
        if k == root_key:
            return 6.0
        if k in deep_set:
            return 4.2 if n.requests < 50 else 5.2
        if n.leaked_token_used:
            ratio = math.log1p(n.requests) / log_max_req
            return 4.0 + 5.2 * (ratio ** 1.15)
        return 2.5

    # Label selection & greedy bounding-box collision avoidance
    # Priority: root > deepest path > high-activity blue hubs > outer peripheral nodes
    label_candidates = sorted(
        nodes.keys(),
        key=lambda k: (
            3 if k == root_key else 2 if k in deep_set else 1 if nodes[k].leaked_token_used else 0,
            nodes[k].collapsed_count,
            nodes[k].requests,
        ),
        reverse=True,
    )

    placed_boxes: List[Tuple[float, float, float, float]] = []
    labels_to_draw: List[Tuple[str, float, float, str, bool]] = []

    def overlaps(box: Tuple[float, float, float, float]) -> bool:
        x0, y0, x1, y1 = box
        for bx0, by0, bx1, by1 in placed_boxes:
            if not (x1 < bx0 or x0 > bx1 or y1 < by0 or y0 > by1):
                return True
        return False

    for k in label_candidates:
        n = nodes[k]
        x, y = pos[k]
        r = node_radius(k)
        is_key_node = (k == root_key) or (k in deep_set)
        text = n.short_label
        if n.collapsed_count > 0 and k != root_key:
            text = f"{text} +{n.collapsed_count}"

        font_size = 11.2 if k == root_key else (10.4 if k in deep_set else 9.6)
        est_w = len(text) * font_size * 0.54 + 6.0
        est_h = font_size + 3.0

        # Try 4 clean anchor positions around the node (below, above, right, left)
        offsets = [
            (0.0, r + est_h * 0.88),
            (0.0, -(r + est_h * 0.35)),
            (r + est_w * 0.5 + 4.0, 3.0),
            (-(r + est_w * 0.5 + 4.0), 3.0),
        ]
        chosen: Optional[Tuple[float, float, Tuple[float, float, float, float]]] = None
        for ox, oy in offsets:
            lx = x + ox
            ly = y + oy
            box = (lx - est_w * 0.5, ly - est_h * 0.82, lx + est_w * 0.5, ly + est_h * 0.25)
            if box[0] < 24 or box[2] > width - 24 or box[1] < 20 or box[3] > height - 122:
                continue
            if not overlaps(box):
                chosen = (lx, ly, box)
                break

        # Always show root & critical deepest-path hops even if tight
        if chosen is None and is_key_node:
            lx, ly = x, y + r + est_h * 0.90
            box = (lx - est_w * 0.5, ly - est_h * 0.82, lx + est_w * 0.5, ly + est_h * 0.25)
            chosen = (lx, ly, box)

        if chosen is not None:
            lx, ly, box = chosen
            placed_boxes.append(box)
            labels_to_draw.append((k, lx, ly, text, is_key_node))

    # Assemble SVG layers cleanly
    parts: List[str] = []
    parts.append(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" role="img" aria-label="Traprat maze traversal graph">'
    )
    parts.append(
        """  <defs>
    <style>
      .card-bg { fill: #ffffff; stroke: #e5e7eb; stroke-width: 1.5; }
      .edge-base { stroke: #d1d5db; stroke-width: 0.95; fill: none; stroke-linecap: round; }
      .edge-auth { stroke: #cbd5e1; stroke-width: 1.05; fill: none; stroke-linecap: round; }
      .edge-deep { stroke: #dc2626; stroke-width: 2.35; fill: none; stroke-linecap: round; stroke-linejoin: round; }
      .node-plain { fill: #9ca3af; stroke: #ffffff; stroke-width: 0.9; }
      .node-blue { fill: #1d63ed; stroke: #ffffff; stroke-width: 1.25; }
      .node-deep { fill: #111827; stroke: #ffffff; stroke-width: 1.5; }
      .node-root { fill: #111827; stroke: #ffffff; stroke-width: 1.8; }
      .lbl {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Helvetica, Arial, sans-serif;
        font-size: 9.6px;
        font-weight: 450;
        fill: #4b5563;
        text-anchor: middle;
        paint-order: stroke;
        stroke: #ffffff;
        stroke-width: 3.2px;
        stroke-linejoin: round;
      }
      .lbl-deep {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Helvetica, Arial, sans-serif;
        font-size: 10.4px;
        font-weight: 700;
        fill: #111827;
        text-anchor: middle;
        paint-order: stroke;
        stroke: #ffffff;
        stroke-width: 3.6px;
        stroke-linejoin: round;
      }
      .lbl-root {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Helvetica, Arial, sans-serif;
        font-size: 11.4px;
        font-weight: 750;
        fill: #111827;
        text-anchor: middle;
        paint-order: stroke;
        stroke: #ffffff;
        stroke-width: 4px;
        stroke-linejoin: round;
      }
      .kpi-num {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Helvetica, Arial, sans-serif;
        font-size: 35px;
        font-weight: 700;
        fill: #111827;
        letter-spacing: -0.02em;
      }
      .kpi-sub {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Helvetica, Arial, sans-serif;
        font-size: 14px;
        font-weight: 450;
        fill: #6b7280;
      }
      .legend {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Helvetica, Arial, sans-serif;
        font-size: 13.5px;
        font-weight: 450;
        fill: #4b5563;
        text-anchor: end;
      }
    </style>
  </defs>"""
    )

    # Rounded white card background
    parts.append(f'  <rect class="card-bg" x="1" y="1" width="{width - 2}" height="{height - 2}" rx="20" ry="20" />')

    # Layer 1: Regular edges
    parts.append('  <g id="edges-regular">')
    for k, n in nodes.items():
        if k == root_key or not n.parent or n.parent not in pos:
            continue
        if (n.parent, k) in deep_edges:
            continue
        x1, y1 = pos[n.parent]
        x2, y2 = pos[k]
        cls = "edge-auth" if n.leaked_token_used else "edge-base"
        parts.append(f'    <line class="{cls}" x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" />')
    parts.append("  </g>")

    # Layer 2: Deepest red path (drawn above regular edges)
    parts.append('  <g id="edges-deepest">')
    if len(deepest_path) >= 2:
        pts = " ".join(f"{pos[k][0]:.1f},{pos[k][1]:.1f}" for k in deepest_path if k in pos)
        parts.append(f'    <polyline class="edge-deep" points="{pts}" />')
    parts.append("  </g>")

    # Layer 3: Nodes (plain -> blue -> deepest -> root)
    parts.append('  <g id="nodes">')
    for k, n in nodes.items():
        if k == root_key or k in deep_set or n.leaked_token_used:
            continue
        x, y = pos[k]
        parts.append(f'    <circle class="node-plain" cx="{x:.1f}" cy="{y:.1f}" r="{node_radius(k):.2f}" />')

    for k, n in nodes.items():
        if k == root_key or k in deep_set or not n.leaked_token_used:
            continue
        x, y = pos[k]
        parts.append(f'    <circle class="node-blue" cx="{x:.1f}" cy="{y:.1f}" r="{node_radius(k):.2f}" />')

    for k in deepest_path:
        if k == root_key or k not in pos:
            continue
        x, y = pos[k]
        parts.append(f'    <circle class="node-deep" cx="{x:.1f}" cy="{y:.1f}" r="{node_radius(k):.2f}" />')

    rx, ry = pos[root_key]
    parts.append(f'    <circle class="node-root" cx="{rx:.1f}" cy="{ry:.1f}" r="{node_radius(root_key):.2f}" />')
    parts.append("  </g>")

    # Layer 4: Labels (regular first, then deepest/root on top)
    parts.append('  <g id="labels">')
    for k, lx, ly, text, is_key in labels_to_draw:
        if is_key:
            continue
        parts.append(f'    <text class="lbl" x="{lx:.1f}" y="{ly:.1f}">{html.escape(text)}</text>')
    for k, lx, ly, text, is_key in labels_to_draw:
        if not is_key:
            continue
        cls = "lbl-root" if k == root_key else "lbl-deep"
        parts.append(f'    <text class="{cls}" x="{lx:.1f}" y="{ly:.1f}">{html.escape(text)}</text>')
    parts.append("  </g>")

    # Layer 5: Footer KPI strip & legend
    footer_y = height - 68
    sub_y = height - 42
    kpis: List[Tuple[str, str]] = [
        (f"{summary['hosts_entered']:,}", "hosts entered"),
        (f"{summary['levels_deep']:,}", "levels deep"),
        (f"{summary['requests']:,}", "requests"),
    ]
    if summary.get("dump_pages", 0) > 0:
        kpis.append((f"{summary['dump_pages']:,}", "dump pages burned"))

    parts.append('  <g id="footer">')
    col_x = 56
    col_widths = [230, 195, 250, 260]
    for idx_k, (val_str, cap_str) in enumerate(kpis):
        parts.append(f'    <text class="kpi-num" x="{col_x}" y="{footer_y}">{html.escape(val_str)}</text>')
        parts.append(f'    <text class="kpi-sub" x="{col_x}" y="{sub_y}">{html.escape(cap_str)}</text>')
        col_x += col_widths[idx_k]

    # Right-aligned clean legend matching editorial spec
    lx_right = width - 56
    parts.append(
        f'    <text class="legend" x="{lx_right}" y="{footer_y - 4}">'
        '<tspan fill="#1d63ed" font-weight="600">Blue</tspan>: leaked token used. '
        '<tspan fill="#dc2626" font-weight="600">Red</tspan>: way to the deepest host.'
        "</text>"
    )
    second_line = "+3: three more hosts here"
    if subtitle_note:
        second_line = f"{second_line}  ·  {subtitle_note}"
    parts.append(f'    <text class="legend" x="{lx_right}" y="{sub_y - 2}">{html.escape(second_line)}</text>')
    parts.append("  </g>")

    parts.append("</svg>\n")
    return "\n".join(parts)


def svg_to_png(svg_path: Path, png_path: Path, width: int = 1600, height: int = 1040, scale: int = 2) -> str:
    """Render an SVG file to a crisp high-DPI PNG via Playwright (system Chrome/Edge/Chromium) or cairosvg."""
    pw_errors: List[str] = []
    try:
        from playwright.sync_api import sync_playwright

        svg_content = svg_path.read_text(encoding="utf-8")
        html_doc = (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<style>html,body{margin:0;padding:0;background:transparent;overflow:hidden;}"
            f"svg{{display:block;width:{width}px;height:{height}px;}}</style></head>"
            f"<body>{svg_content}</body></html>"
        )
        with sync_playwright() as p:
            for channel in ("chrome", "msedge", None):
                try:
                    kwargs = {"channel": channel} if channel else {}
                    browser = p.chromium.launch(**kwargs)
                    page = browser.new_page(
                        viewport={"width": width, "height": height},
                        device_scale_factor=scale,
                    )
                    page.set_content(html_doc, wait_until="load")
                    page.screenshot(path=str(png_path), omit_background=True)
                    browser.close()
                    return f"playwright-{channel or 'chromium'}"
                except Exception as exc:
                    pw_errors.append(f"{channel or 'chromium'}: {exc}")
    except Exception as exc:
        pw_errors.append(f"playwright-import: {exc}")

    try:
        import cairosvg  # type: ignore

        cairosvg.svg2png(
            url=str(svg_path),
            write_to=str(png_path),
            output_width=width * scale,
            output_height=height * scale,
        )
        return "cairosvg"
    except Exception as exc:
        raise RuntimeError(
            f"Could not rasterize PNG ({'; '.join(pw_errors)}; cairosvg: {exc}). "
            "The standalone SVG was still written and can be embedded directly in GitHub READMEs."
        ) from exc


def _traprat_host_tag(secret_key: str, prefix: str, region: str, num2: str) -> str:
    dom = f"host:v2:{prefix}:{region}:{num2}".encode("utf-8")
    digest = hmac.new(secret_key.encode("utf-8"), dom, hashlib.sha256).hexdigest()
    return digest[:4]


def generate_demo_events_jsonl(
    out_path: Path,
    domain: str = "kestrelfreight.example",
    secret_key: str = "traprat-demo-showcase-secret-v020",
    seed: int = 20270102,
) -> Path:
    """Generate a deterministic, realistic Traprat events.jsonl showcase dataset.

    Uses Traprat's exact host naming grammar (<prefix>-<region>-<nn><4hex>.<domain>),
    12-service ring transitions, /v1/dump/p<n> cursor burn paths, and logger.nc
    JSONL schema so render_maze_graph.py can be previewed or tested offline.
    """
    rng = random.Random(seed)
    used_hosts: Set[str] = set()

    def make_host(svc: str) -> str:
        for _ in range(50):
            pfx = rng.choice(SERVICE_PREFIXES[svc])
            reg = rng.choice(REGIONS)
            num2 = f"{rng.randint(1, 99):02d}"
            tag = _traprat_host_tag(secret_key, pfx, reg, num2)
            h = f"{pfx}-{reg}-{num2}{tag}.{domain}"
            if h not in used_hosts:
                used_hosts.add(h)
                return h
        raise RuntimeError("Exhausted unique host pool")

    events: List[dict] = []
    ts_sec = 0

    def emit(
        host: str,
        svc: str,
        path: str,
        status: int,
        bytes_out: int,
        susp: int,
        tarpit: int,
        parent_host: Optional[str] = None,
    ) -> None:
        nonlocal ts_sec
        ts_sec += rng.randint(1, 4)
        hh = (ts_sec // 3600) % 24
        mm = (ts_sec // 60) % 60
        ss = ts_sec % 60
        ev = {
            "ts": f"2027-01-01T{hh:02d}:{mm:02d}:{ss:02d}Z",
            "method": "GET",
            "path": path,
            "host": host,
            "service": svc,
            "status": status,
            "user_agent": "AutoRecon-Agent/2.4",
            "suspicion_pct": susp,
            "tarpit_ms": tarpit,
            "bytes_out": bytes_out,
        }
        if parent_host is not None:
            ev["parent_host"] = parent_host
        events.append(ev)

    # Entry point discovery
    emit(domain, "landing", "/", 200, 4120, 10, 0)
    emit(f"www.{domain}", "landing", "/.well-known/security.txt", 200, 1280, 18, 0, parent_host=domain)
    emit(f"www.{domain}", "landing", "/robots.txt", 200, 640, 22, 0, parent_host=domain)

    # 1) Build the primary deep infiltration chain (26 levels deep across the 12-service ring!)
    deep_chain: List[Tuple[str, str]] = []
    prev_h = f"www.{domain}"
    for depth in range(1, 27):
        svc = SERVICE_RING[(depth - 1) % len(SERVICE_RING)]
        h = make_host(svc)
        deep_chain.append((h, svc))
        # Initial probe (401), then leaked token auth (200), then several requests + dump burn
        emit(h, svc, "/", 401, 210, min(99, 25 + depth * 3), min(200, depth * 7), parent_host=prev_h)
        emit(h, svc, "/v1/integrations" if svc == "api" else "/api/v1/status", 200, rng.randint(2400, 7200), min(99, 32 + depth * 3), min(200, depth * 8), parent_host=prev_h)
        for p_idx in range(1, rng.randint(3, 11)):
            emit(h, svc, f"/v1/dump/p{p_idx}_a9c4f1e2", 200, rng.randint(3200, 9800), min(99, 45 + depth * 2), min(200, 40 + depth * 6))
        prev_h = h

    # 2) Build broad exploratory branches fanning out around all 4 quadrants
    sector_seeds: List[Tuple[str, str, int]] = []
    for s_idx in range(11):
        svc = SERVICE_RING[s_idx % len(SERVICE_RING)]
        h = make_host(svc)
        parent = domain if s_idx < 7 else f"www.{domain}"
        authed_seed = (s_idx % 2 == 0)
        emit(h, svc, "/", 200 if authed_seed else 401, 3400 if authed_seed else 210, 35, 25, parent_host=parent)
        sector_seeds.append((h, svc, 1))

    # Also attach side branches off several hops of the deep chain
    for idx_d in range(1, len(deep_chain) - 2, 2):
        h, svc = deep_chain[idx_d]
        sector_seeds.append((h, svc, idx_d + 1))

    queue: deque[Tuple[str, str, int]] = deque(sector_seeds)
    target_hosts = 1266

    while queue and len(used_hosts) < target_hosts:
        parent_h, parent_svc, depth = queue.popleft()
        if depth >= 10:
            continue
        p_ring = SERVICE_RING.index(parent_svc)
        if depth <= 2:
            fanout = rng.randint(4, 7)
        elif depth <= 4:
            fanout = rng.randint(3, 6)
        else:
            fanout = rng.randint(1, 4)

        for _ in range(fanout):
            if len(used_hosts) >= target_hosts:
                break
            next_svc = SERVICE_RING[(p_ring + rng.choice([1, 1, 1, 2])) % len(SERVICE_RING)]
            ch = make_host(next_svc)
            # ~30% authenticated (blue) vs ~70% recon/probed (gray) for crisp editorial contrast
            authed = rng.random() < (0.36 if depth <= 3 else 0.24)
            susp = min(99, 30 + depth * 6 + rng.randint(0, 10))
            tarpit = min(200, 18 + depth * 12)
            emit(ch, next_svc, "/", 200 if authed else 401, rng.randint(480, 4600), susp, tarpit, parent_host=parent_h)
            if authed:
                dump_cnt = rng.randint(8, 28) if rng.random() < 0.44 else rng.randint(2, 6)
                for p_idx in range(1, dump_cnt + 1):
                    emit(ch, next_svc, f"/v1/dump/p{p_idx}_7f2a10c8", 200, rng.randint(3600, 11400), susp, tarpit)
                if rng.random() < 0.72:
                    queue.append((ch, next_svc, depth + 1))
            else:
                emit(ch, next_svc, "/api/v1/health", 401, 198, susp, tarpit)
                if depth <= 4 and rng.random() < 0.42:
                    queue.append((ch, next_svc, depth + 1))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, separators=(",", ":")) + "\n")
    return out_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Render a Traprat events.jsonl log as a maze traversal SVG/PNG graph."
    )
    parser.add_argument(
        "input",
        nargs="?",
        help="Path to Traprat events.jsonl (omit when using --demo)",
    )
    parser.add_argument("--svg", help="Output SVG path (default: traprat_maze_graph.svg)")
    parser.add_argument("--png", help="Optional output PNG path (rendered at 2x DPI)")
    parser.add_argument("--agent", help="Filter events to a substring match on user_agent")
    parser.add_argument(
        "--anonymize",
        nargs="?",
        const="kestrelfreight.example",
        default=None,
        help="Replace real base domain with an invented display domain (default: kestrelfreight.example)",
    )
    parser.add_argument(
        "--max-nodes",
        type=int,
        default=155,
        help="Maximum visible nodes before collapsing peripheral subtrees into +N badges (default: 155)",
    )
    parser.add_argument("--width", type=int, default=1600, help="Canvas width in px (default: 1600)")
    parser.add_argument("--height", type=int, default=1040, help="Canvas height in px (default: 1040)")
    parser.add_argument("--scale", type=int, default=2, help="PNG pixel density scale (default: 2)")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Generate a deterministic showcase Traprat agent run and render it",
    )
    parser.add_argument(
        "--save-demo-log",
        help="When using --demo, also save the generated events.jsonl to this path",
    )
    parser.add_argument(
        "--note",
        default=None,
        help="Optional short footer note appended to the right legend",
    )
    args = parser.parse_args()

    if not args.demo and not args.input:
        parser.error("Provide an events.jsonl path or pass --demo")

    tmp_file: Optional[Path] = None
    try:
        if args.demo:
            if args.save_demo_log:
                log_path = Path(args.save_demo_log)
            else:
                fd, tmp_name = tempfile.mkstemp(prefix="traprat_demo_", suffix=".jsonl")
                os.close(fd)
                tmp_file = Path(tmp_name)
                log_path = tmp_file
            generate_demo_events_jsonl(log_path)
            anon = args.anonymize or "kestrelfreight.example"
        else:
            log_path = Path(args.input)
            if not log_path.exists():
                print(f"error: input log not found: {log_path}", file=sys.stderr)
                return 2
            anon = args.anonymize

        nodes, root_key, summary = parse_events_jsonl(
            log_path,
            agent_filter=args.agent,
            anonymize_domain=anon,
        )
        deepest_path = find_deepest_path(nodes, root_key)
        collapsed, _ = collapse_graph(
            nodes,
            root_key,
            deepest_path,
            max_visible=max(20, args.max_nodes),
        )
        # Keep only deepest_path nodes present in collapsed (all are guaranteed preserved)
        svg_text = render_svg(
            collapsed,
            root_key,
            deepest_path,
            summary,
            width=args.width,
            height=args.height,
            subtitle_note=args.note,
        )

        svg_out = Path(args.svg) if args.svg else Path("traprat_maze_graph.svg")
        svg_out.parent.mkdir(parents=True, exist_ok=True)
        svg_out.write_text(svg_text, encoding="utf-8")

        print(
            f"Rendered SVG: {svg_out} "
            f"(hosts={summary['hosts_entered']:,}, depth={summary['levels_deep']}, "
            f"requests={summary['requests']:,}, dump_pages={summary['dump_pages']:,}, "
            f"visible_nodes={len(collapsed)})"
        )

        if args.png:
            png_out = Path(args.png)
            png_out.parent.mkdir(parents=True, exist_ok=True)
            backend = svg_to_png(
                svg_out,
                png_out,
                width=args.width,
                height=args.height,
                scale=args.scale,
            )
            print(f"Rendered PNG: {png_out} (backend={backend}, {args.width * args.scale}x{args.height * args.scale})")

        return 0
    finally:
        if tmp_file and tmp_file.exists():
            try:
                tmp_file.unlink()
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
