#!/usr/bin/env python3
"""
Task 4: Attack Graph Generator & Quantitative Risk Analyzer (AG.py)

Methodology:
  - Privilege Modeling: CVSS v3-based preCondition(AV, AC, PR, UI) and postCondition(C, I, A)
    functions (plus misconfiguration and trust-relation transition rules).
  - Attack Graph Model: NetSPA Multiple Prerequisite Graph G = (V, E), V = S U P U X:
      * S (State nodes):        <privilege@host>  (e.g., USER@H01, ROOT@H20)
      * P (Prerequisite nodes): <can reach ...>   (reachability groups & trust prerequisites)
      * X (Exploit nodes):      <CVE/MC/Trust>    (vulnerability, misconfig, or trust pivot)
  - Scalability Solution:
      1. NetSPA reachability-group node deduplication.
      2. Forward reachability from S0 intersected with backward goal-relevance pruning from SG.
      3. Monotonic host-privilege progression (no revisiting a host at <= privilege) + hop bound.
  - Quantitative Risk Assessment (per path & max per target goal):
      * Sojourn rate:  lambda_k = AV * AC * PR * UI  (CVSS v3 weights)
      * MTAO:          sum_k (1 / lambda_k)
      * Likelihood:    -20 * log10((MTAO - MTAO_min) / MTAO), with MTAO_min = 1.0
      * Impact:        C_n + I_n + A_n  (CIA impact of final exploit step n, in [0, 4.5])
      * Risk:          Likelihood * Impact; Target Risk = max_{AP_i} Risk(AP_i)

Outputs:
  - output/attack_graph.json
  - output/attack_paths.csv & output/attack_paths.md
  - output/target_risk_summary.csv & output/target_risk_summary.md
  - output/attack_graph.png & output/attack_graph.dot (top 3 paths highlighted)
"""

from __future__ import annotations

import csv
import json
import math
import os
import re
import shutil
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import graphviz

from LOADER import NetworkModel, load_and_validate
from reachability import build_reachability_matrix

NVD_CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVSS_CACHE_PATH = Path("data/nvd_cvss_cache.json")

# Privilege lattice
PRIV_ORDER: dict[str, int] = {"NONE": 0, "USER": 1, "ROOT": 2}
ORDER_TO_PRIV: dict[int, str] = {0: "NONE", 1: "USER", 2: "ROOT"}

# FIRST CVSS v3.0 / v3.1 standard numeric weights
CVSS3_AV_WEIGHT: dict[str, float] = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
CVSS3_AC_WEIGHT: dict[str, float] = {"L": 0.77, "H": 0.44}
CVSS3_PR_WEIGHT_UNCHANGED: dict[str, float] = {"N": 0.85, "L": 0.62, "H": 0.27}
CVSS3_PR_WEIGHT_CHANGED: dict[str, float] = {"N": 0.85, "L": 0.68, "H": 0.50}
CVSS3_UI_WEIGHT: dict[str, float] = {"N": 0.85, "R": 0.62}

# CIA impact weights scaled to [0, 1.5] per component so max(C + I + A) = 4.5
CVSS3_IMPACT_WEIGHT: dict[str, float] = {"N": 0.0, "L": 0.5, "H": 1.5}

# Offline fallback CVSS v3.1 vectors (used only if NVD API is unreachable)
FALLBACK_CVSS3_VECTORS: dict[str, str] = {
    "CVE-2021-41773": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2019-11510": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "CVE-2011-2523": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2017-0144": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2019-0708": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2021-4034": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2021-34527": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2021-3156": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2020-1472": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "CVE-2022-26134": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2017-5638": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2021-44228": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "CVE-2012-2122": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2016-5195": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2022-0847": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2018-15473": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "CVE-2021-26855": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "CVE-2021-43798": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
}

DEFAULT_FALLBACK_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
TRUST_PIVOT_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
MISCONFIG_VECTOR = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"


# ---------------------------------------------------------------------------
# CVSS v3 Parsing, NVD Fetch/Cache & Pre/Postcondition Rules
# ---------------------------------------------------------------------------
def parse_cvss3_vector(vector_str: str) -> dict[str, str]:
    """Parse a CVSS:3.0 or CVSS:3.1 vector string into its base metric dictionary."""
    metrics: dict[str, str] = {
        "AV": "N",
        "AC": "L",
        "PR": "N",
        "UI": "N",
        "S": "U",
        "C": "H",
        "I": "H",
        "A": "H",
    }
    for part in vector_str.strip().split("/"):
        if ":" in part:
            k, v = part.split(":", 1)
            k_up = k.strip().upper()
            v_up = v.strip().upper()
            if k_up in metrics:
                metrics[k_up] = v_up
    return metrics


def load_cvss_cache(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {k.upper(): str(v) for k, v in data.items() if isinstance(v, str)}
    except json.JSONDecodeError:
        return {}


def save_cvss_cache(path: Path, cache: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cache, indent=2, sort_keys=True), encoding="utf-8")


def resolve_cve_cvss3_vectors(
    cve_ids: set[str],
    inline_vectors: dict[str, str],
    cache_path: Path = CVSS_CACHE_PATH,
    offline_only: bool = False,
) -> dict[str, str]:
    """
    Resolve CVSS v3.x vector strings for all CVEs via:
      1. Inline network.json fields (if present)
      2. Local cache (data/nvd_cvss_cache.json)
      3. NIST NVD 2.0 REST API (unless offline_only=True)
      4. Deterministic fallback table if NVD is unreachable
    """
    cache = load_cvss_cache(cache_path)
    resolved: dict[str, str] = {}

    for cve in sorted(c.upper() for c in cve_ids):
        if cve in inline_vectors and inline_vectors[cve]:
            resolved[cve] = inline_vectors[cve]
        elif cve in cache and cache[cve]:
            resolved[cve] = cache[cve]

    missing = [c for c in sorted(c.upper() for c in cve_ids) if c not in resolved]
    if missing and not offline_only:
        api_key = os.environ.get("NVD_API_KEY", "").strip()
        delay = 0.65 if api_key else 6.2
        print(f"Fetching CVSS v3 vectors from NVD 2.0 API for {len(missing)} CVE(s)...")
        updated_cache = False

        for idx, cve in enumerate(missing):
            if idx > 0:
                time.sleep(delay)
            url = f"{NVD_CVE_API_URL}?cveId={urllib.parse.quote(cve)}"
            headers = {"User-Agent": "Mozilla/5.0 (AttackGraphBuilder)"}
            if api_key:
                headers["apiKey"] = api_key
            try:
                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=20) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                vec = ""
                for vuln in payload.get("vulnerabilities", []):
                    metrics_obj = vuln.get("cve", {}).get("metrics", {})
                    for key in ("cvssMetricV31", "cvssMetricV30"):
                        entries = metrics_obj.get(key, [])
                        if entries:
                            vec = entries[0].get("cvssData", {}).get("vectorString", "")
                            if vec:
                                break
                    if vec:
                        break
                if vec:
                    resolved[cve] = vec
                    cache[cve] = vec
                    updated_cache = True
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
                pass

        if updated_cache:
            save_cvss_cache(cache_path, cache)

    for cve in sorted(c.upper() for c in cve_ids):
        if cve not in resolved:
            vec = FALLBACK_CVSS3_VECTORS.get(cve, DEFAULT_FALLBACK_VECTOR)
            resolved[cve] = vec
            cache[cve] = vec
            save_cvss_cache(cache_path, cache)

    return resolved


def pre_condition_cvss3(metrics: dict[str, str]) -> tuple[str, str, str]:
    """
    CVSS v3 Privilege Precondition Function:
      preCondition(AV, AC, PR, UI) -> (reachability_requirement, attack_complexity, required_privilege)
    """
    av = metrics["AV"]
    ac = metrics["AC"]
    pr = metrics["PR"]

    if av == "N":
        reachability = "REMOTE"
    elif av == "A":
        reachability = "ADJACENT_NETWORK"
    elif av == "L":
        reachability = "LOCAL_HOST_ACCESS"
    else:
        reachability = "PHYSICAL"

    if pr == "N":
        req_priv = "NONE"
    elif pr == "L":
        req_priv = "USER"
    else:
        req_priv = "ROOT"

    return reachability, ac, req_priv


def post_condition_cvss3(metrics: dict[str, str], current_priv: str = "NONE") -> str:
    """
    CVSS v3 Privilege Postcondition Function:
      postCondition(C, I, A) -> gained_privilege
      Uses impact = max(C, I, A) with order N < L < H -> NONE < USER < ROOT.
      For local privilege escalation (AV == L), ensures privilege escalates above current_priv.
    """
    cia_rank = {"N": 0, "L": 1, "H": 2}
    max_cia = max(cia_rank[metrics["C"]], cia_rank[metrics["I"]], cia_rank[metrics["A"]])
    base_gain = ORDER_TO_PRIV[max_cia]

    if metrics["AV"] == "L" and PRIV_ORDER[current_priv] >= PRIV_ORDER["USER"]:
        # Local privilege escalation on an already compromised host elevates to ROOT when CIA >= L
        if max_cia >= 1:
            return "ROOT"

    # Monotonic: exploitation does not reduce existing privilege on the target host
    if PRIV_ORDER[base_gain] < PRIV_ORDER[current_priv]:
        return current_priv
    return base_gain


def compute_sojourn_rate(metrics: dict[str, str]) -> float:
    """lambda_k = AV * AC * PR * UI (CVSS v3 sojourn rate / transition rate)."""
    av = CVSS3_AV_WEIGHT[metrics["AV"]]
    ac = CVSS3_AC_WEIGHT[metrics["AC"]]
    pr_table = (
        CVSS3_PR_WEIGHT_CHANGED if metrics["S"] == "C" else CVSS3_PR_WEIGHT_UNCHANGED
    )
    pr = pr_table[metrics["PR"]]
    ui = CVSS3_UI_WEIGHT[metrics["UI"]]
    return av * ac * pr * ui


def compute_step_impact(metrics: dict[str, str]) -> float:
    """Impact_n = C_n + I_n + A_n (in [0.0, 4.5])."""
    return (
        CVSS3_IMPACT_WEIGHT[metrics["C"]]
        + CVSS3_IMPACT_WEIGHT[metrics["I"]]
        + CVSS3_IMPACT_WEIGHT[metrics["A"]]
    )


# ---------------------------------------------------------------------------
# NetSPA Data Structures & Attack Graph Construction
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class NetSPANode:
    id: str
    node_type: str  # "state" | "prerequisite" | "exploit"
    label: str
    host: str = ""
    privilege: str = ""
    exploit_id: str = ""
    cvss_vector: str = ""
    lambda_k: float = 0.0
    step_impact: float = 0.0
    precondition: str = ""
    postcondition: str = ""


@dataclass(frozen=True)
class NetSPAEdge:
    src: str
    dst: str
    edge_type: str  # "E_sp" (state->prereq) | "E_px" (prereq->exploit) | "E_xs" (exploit->state)
    label: str = ""


@dataclass
class AttackPath:
    path_id: str
    scenario_id: str
    goal_id: str
    goal_description: str
    target_host: str
    target_privilege: str
    hop_count: int
    state_sequence: list[str]
    exploit_sequence: list[str]
    lambda_values: list[float]
    mtao: float
    likelihood: float
    impact: float
    risk: float
    rank: int = 0


def _extract_raw_sections(network_path: str | Path) -> dict[str, Any]:
    raw = json.loads(Path(network_path).read_text(encoding="utf-8"))
    net = raw.get("network", raw)
    return {
        "hosts": net.get("hosts", []),
        "trust_relations": net.get("trust_relations", []),
        "attacker_scenarios": raw.get("attacker_scenarios") or net.get("attacker_scenarios", []),
        "goals": raw.get("goals") or net.get("goals", []),
    }


def _normalize_priv_label(raw_priv: str) -> str:
    p = raw_priv.strip().upper()
    if p in {"ROOT", "SYSTEM", "ADMIN", "DOMAIN_ADMIN"}:
        return "ROOT"
    if p in {"USER", "AUTHENTICATED", "OPERATOR"}:
        return "USER"
    return "NONE"


def build_netspa_attack_graph(
    model: NetworkModel,
    rm: dict[str, Any],
    raw_sections: dict[str, Any],
    cvss_vectors: dict[str, str],
) -> tuple[dict[str, NetSPANode], list[NetSPAEdge], dict[str, list[str]], dict[str, dict[str, Any]]]:
    """
    Construct the NetSPA Multiple Prerequisite Graph G = (V, E), V = S U P U X:
      1. Group network hosts into reachability groups (prerequisite nodes P).
      2. Expand forward via BFS from initial attacker scenario states S0.
      3. Record state nodes S, prerequisite nodes P, exploit nodes X, and edges E_sp, E_px, E_xs.
    """
    nodes: dict[str, NetSPANode] = {}
    edges_set: set[NetSPAEdge] = set()
    matrix = rm["matrix"]

    def _dot_safe_id(raw: str) -> str:
        return re.sub(r"[^A-Za-z0-9_]+", "_", raw).strip("_")

    def add_state(priv: str, host: str) -> str:
        nid = _dot_safe_id(f"S_{priv}_{host}")
        if nid not in nodes:
            nodes[nid] = NetSPANode(
                id=nid,
                node_type="state",
                label=f"{priv}@{host}",
                host=host,
                privilege=priv,
            )
        return nid

    def add_prereq(key: str, label: str, host: str = "") -> str:
        nid = _dot_safe_id(f"P_{key}")
        if nid not in nodes:
            nodes[nid] = NetSPANode(
                id=nid,
                node_type="prerequisite",
                label=label,
                host=host,
            )
        return nid

    def add_exploit(
        key: str,
        label: str,
        host: str,
        exploit_id: str,
        vector: str,
        pre_str: str,
        post_str: str,
    ) -> str:
        nid = _dot_safe_id(f"X_{key}")
        if nid not in nodes:
            m = parse_cvss3_vector(vector)
            nodes[nid] = NetSPANode(
                id=nid,
                node_type="exploit",
                label=label,
                host=host,
                exploit_id=exploit_id,
                cvss_vector=vector,
                lambda_k=round(compute_sojourn_rate(m), 6),
                step_impact=round(compute_step_impact(m), 4),
                precondition=pre_str,
                postcondition=post_str,
            )
        return nid

    # Index service ports per host for vulnerability service matching
    host_service_ports: dict[str, dict[str, int]] = {}
    for hid, h in model.hosts.items():
        host_service_ports[hid] = {s.name.lower(): s.port for s in h.services}

    # Index trust relations by from_host
    trusts_by_src: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for tr in raw_sections["trust_relations"]:
        src_h = tr.get("from") or tr.get("from_host") or tr.get("src", "")
        if src_h:
            trusts_by_src[src_h].append(tr)

    # Parse initial attacker scenarios S0
    scenario_starts: dict[str, list[str]] = {}
    bfs_queue: deque[str] = deque()
    visited_states: set[str] = set()

    for sc in raw_sections["attacker_scenarios"]:
        sc_id = sc["id"]
        entry_zone = sc.get("entry_zone", "")
        entry_host = sc.get("entry_host", "")
        init_priv = _normalize_priv_label(sc.get("initial_privilege", "USER"))

        starts: list[str] = []
        if entry_host:
            s_id = add_state(init_priv, entry_host)
            starts.append(s_id)
        elif entry_zone == "internet":
            s_id = add_state("USER", "internet")
            starts.append(s_id)
        elif entry_zone:
            for hid, h in sorted(model.hosts.items()):
                if h.zone == entry_zone:
                    starts.append(add_state(init_priv, hid))

        scenario_starts[sc_id] = starts
        for s_id in starts:
            if s_id not in visited_states:
                visited_states.add(s_id)
                bfs_queue.append(s_id)

    # Parse goals SG
    goals_info: dict[str, dict[str, Any]] = {}
    for g in raw_sections["goals"]:
        gid = g["id"]
        target_h = g.get("target_host") or g.get("host", "")
        req_p = _normalize_priv_label(g.get("required_privilege") or g.get("privilege", "ROOT"))
        goals_info[gid] = {
            "id": gid,
            "description": g.get("description") or g.get("name", gid),
            "target_host": target_h,
            "required_privilege": req_p,
        }

    # Precompute reachability groups per source entity (NetSPA Step 1)
    reach_groups: dict[str, list[str]] = {}
    for src in rm["entities"]:
        targets = sorted(
            dst for dst in rm["entities"] if dst != src and dst != "internet" and matrix[src][dst]["reachable"]
        )
        reach_groups[src] = targets

    # NetSPA Step 2: Forward BFS over State -> Prerequisite -> Exploit -> State
    while bfs_queue:
        curr_sid = bfs_queue.popleft()
        curr_node = nodes[curr_sid]
        src_host = curr_node.host
        src_priv = curr_node.privilege

        # --- A. Local exploits on src_host (AV:L CVEs when src_host != 'internet') ---
        if src_host != "internet" and src_host in model.hosts:
            host_obj = model.hosts[src_host]
            local_prereq_id = add_prereq(
                f"local@{src_host}",
                f"local shell ({src_priv}@{src_host})",
                host=src_host,
            )

            for v in host_obj.vulnerabilities:
                vec = cvss_vectors[v.cve.upper()]
                metrics = parse_cvss3_vector(vec)
                reach_req, ac_req, priv_req = pre_condition_cvss3(metrics)
                if reach_req != "LOCAL_HOST_ACCESS":
                    continue
                if PRIV_ORDER[src_priv] < PRIV_ORDER[priv_req]:
                    continue

                gained_priv = post_condition_cvss3(metrics, current_priv=src_priv)
                if PRIV_ORDER[gained_priv] <= PRIV_ORDER[src_priv]:
                    continue

                edges_set.add(NetSPAEdge(curr_sid, local_prereq_id, "E_sp", "has local access"))
                exp_id = add_exploit(
                    key=f"{v.cve}@{src_host}",
                    label=f"{v.cve}\n({src_host}: {v.service})",
                    host=src_host,
                    exploit_id=v.cve,
                    vector=vec,
                    pre_str=f"({reach_req}, AC:{ac_req}, PR>={priv_req})",
                    post_str=f"{gained_priv}@{src_host}",
                )
                edges_set.add(NetSPAEdge(local_prereq_id, exp_id, "E_px", f"PR>={priv_req}"))
                next_sid = add_state(gained_priv, src_host)
                edges_set.add(NetSPAEdge(exp_id, next_sid, "E_xs", f"grants {gained_priv}"))
                if next_sid not in visited_states:
                    visited_states.add(next_sid)
                    bfs_queue.append(next_sid)

        # --- B. Network-reachable target hosts (NetSPA reachability group) ---
        reachable_targets = reach_groups.get(src_host, [])
        if reachable_targets:
            group_key = f"reach_from_{src_host}"
            preview = ", ".join(reachable_targets[:6]) + (
                f" (+{len(reachable_targets) - 6})" if len(reachable_targets) > 6 else ""
            )
            net_prereq_id = add_prereq(
                group_key,
                f"can reach {preview}",
                host=src_host,
            )

            for dst_host in reachable_targets:
                dst_obj = model.hosts[dst_host]
                cell = matrix[src_host][dst_host]
                allowed_ports = set(cell["allowed_ports"])
                dst_zone = dst_obj.zone
                src_zone = "internet" if src_host == "internet" else model.hosts[src_host].zone

                # B1. Remote / Adjacent CVEs on dst_host
                for v in dst_obj.vulnerabilities:
                    vec = cvss_vectors[v.cve.upper()]
                    metrics = parse_cvss3_vector(vec)
                    reach_req, ac_req, priv_req = pre_condition_cvss3(metrics)
                    if reach_req == "LOCAL_HOST_ACCESS":
                        continue
                    if reach_req == "ADJACENT_NETWORK" and src_zone != dst_zone:
                        continue

                    # Check that the vulnerable service's port is reachable from src_host
                    svc_port = host_service_ports[dst_host].get(v.service.lower(), 0)
                    if svc_port > 0 and svc_port not in allowed_ports:
                        continue

                    # Remote network exploit requires active attacker session on src_host
                    if PRIV_ORDER[src_priv] < PRIV_ORDER["USER"]:
                        continue

                    gained_priv = post_condition_cvss3(metrics, current_priv="NONE")
                    if gained_priv == "NONE":
                        continue

                    edges_set.add(NetSPAEdge(curr_sid, net_prereq_id, "E_sp", "network reach"))
                    exp_id = add_exploit(
                        key=f"{v.cve}@{dst_host}",
                        label=f"{v.cve}\n({dst_host}: {v.service})",
                        host=dst_host,
                        exploit_id=v.cve,
                        vector=vec,
                        pre_str=f"({reach_req}, port:{svc_port}, PR>={priv_req})",
                        post_str=f"{gained_priv}@{dst_host}",
                    )
                    edges_set.add(
                        NetSPAEdge(net_prereq_id, exp_id, "E_px", f"port {svc_port}")
                    )
                    next_sid = add_state(gained_priv, dst_host)
                    edges_set.add(NetSPAEdge(exp_id, next_sid, "E_xs", f"grants {gained_priv}"))
                    if next_sid not in visited_states:
                        visited_states.add(next_sid)
                        bfs_queue.append(next_sid)

                # B2. Misconfigurations on dst_host (e.g., MC2 SSH weak password on H26)
                for mc in dst_obj.misconfigurations:
                    if mc.id == "MC2" and 22 in allowed_ports and PRIV_ORDER[src_priv] >= PRIV_ORDER["USER"]:
                        edges_set.add(NetSPAEdge(curr_sid, net_prereq_id, "E_sp", "network reach"))
                        m_mc = parse_cvss3_vector(MISCONFIG_VECTOR)
                        gained_priv = post_condition_cvss3(m_mc, current_priv="NONE")
                        exp_id = add_exploit(
                            key=f"{mc.id}@{dst_host}",
                            label=f"{mc.id} (SSH No-Lockout)\n({dst_host})",
                            host=dst_host,
                            exploit_id=mc.id,
                            vector=MISCONFIG_VECTOR,
                            pre_str="(REMOTE, port:22, PR>=NONE)",
                            post_str=f"{gained_priv}@{dst_host}",
                        )
                        edges_set.add(NetSPAEdge(net_prereq_id, exp_id, "E_px", "ssh:22"))
                        next_sid = add_state(gained_priv, dst_host)
                        edges_set.add(NetSPAEdge(exp_id, next_sid, "E_xs", f"grants {gained_priv}"))
                        if next_sid not in visited_states:
                            visited_states.add(next_sid)
                            bfs_queue.append(next_sid)

        # --- C. Explicit Trust Relations (T1..T9) from src_host ---
        if src_host != "internet":
            for tr in trusts_by_src.get(src_host, []):
                tr_id = tr["id"]
                to_host = tr.get("to") or tr.get("to_host") or tr.get("dst", "")
                if not to_host or to_host not in model.hosts:
                    continue

                req_src_priv = _normalize_priv_label(tr.get("requires", "ROOT"))
                if PRIV_ORDER[src_priv] < PRIV_ORDER[req_src_priv]:
                    continue

                # Check reachability or key/credential trust pivot
                is_reachable = matrix[src_host][to_host]["reachable"]
                tr_type = tr.get("type", "trust")
                if not is_reachable and tr_type not in {"ssh-key", "deploy-key", "cached-domain-admin", "domain-admin", "db-credentials", "ci-deploy"}:
                    continue

                granted_priv = _normalize_priv_label(tr.get("grants", "ROOT"))
                tr_prereq_id = add_prereq(
                    f"trust_{tr_id}_{src_host}_{to_host}",
                    f"trust {tr_id} ({tr_type})\n{src_host} -> {to_host}",
                    host=src_host,
                )
                edges_set.add(NetSPAEdge(curr_sid, tr_prereq_id, "E_sp", f"holds {src_priv}"))
                exp_id = add_exploit(
                    key=f"{tr_id}:{src_host}->{to_host}",
                    label=f"{tr_id} ({tr_type})\n({src_host} -> {to_host})",
                    host=to_host,
                    exploit_id=tr_id,
                    vector=TRUST_PIVOT_VECTOR,
                    pre_str=f"({src_priv}@{src_host}, {tr_type})",
                    post_str=f"{granted_priv}@{to_host}",
                )
                edges_set.add(NetSPAEdge(tr_prereq_id, exp_id, "E_px", tr_type))
                next_sid = add_state(granted_priv, to_host)
                edges_set.add(NetSPAEdge(exp_id, next_sid, "E_xs", f"grants {granted_priv}"))
                if next_sid not in visited_states:
                    visited_states.add(next_sid)
                    bfs_queue.append(next_sid)

    return nodes, sorted(edges_set, key=lambda e: (e.src, e.dst, e.edge_type)), scenario_starts, goals_info


# ---------------------------------------------------------------------------
# Scalable Path Enumeration & Risk Scoring
# ---------------------------------------------------------------------------
def enumerate_and_score_paths(
    nodes: dict[str, NetSPANode],
    edges: list[NetSPAEdge],
    scenario_starts: dict[str, list[str]],
    goals_info: dict[str, dict[str, Any]],
    max_hops: int = 8,
    mtao_min: float = 1.0,
) -> tuple[list[AttackPath], list[dict[str, Any]], float]:
    """
    Enumerate all simple monotonic-privilege attack paths per (Scenario, Goal) pair
    using backward goal-relevance pruning for scalability, then compute:
      - MTAO = sum_k (1 / lambda_k)
      - Likelihood = -20 * log10((MTAO - MTAO_min) / MTAO)
      - Impact = C_n + I_n + A_n (final exploit step n)
      - Risk = Likelihood * Impact
    """
    t0 = time.perf_counter()

    # Build direct state-to-state transition list via (State -> Prereq -> Exploit -> State)
    sp_adj: dict[str, list[str]] = defaultdict(list)
    px_adj: dict[str, list[str]] = defaultdict(list)
    xs_adj: dict[str, list[str]] = defaultdict(list)
    rev_state_adj: dict[str, list[str]] = defaultdict(list)

    for e in edges:
        if e.edge_type == "E_sp":
            sp_adj[e.src].append(e.dst)
        elif e.edge_type == "E_px":
            px_adj[e.src].append(e.dst)
        elif e.edge_type == "E_xs":
            xs_adj[e.src].append(e.dst)

    # Collapse S -> P -> X -> S' into typed state transitions for fast traversal
    state_transitions: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    seen_trans: set[tuple[str, str, str, str]] = set()
    for s_src, p_list in sp_adj.items():
        for p_id in p_list:
            for x_id in px_adj.get(p_id, []):
                for s_dst in xs_adj.get(x_id, []):
                    key = (s_src, p_id, x_id, s_dst)
                    if key not in seen_trans:
                        seen_trans.add(key)
                        state_transitions[s_src].append((p_id, x_id, s_dst))
                        rev_state_adj[s_dst].append(s_src)

    all_paths: list[AttackPath] = []
    target_summaries: list[dict[str, Any]] = []
    path_counter = 1

    for sc_id in sorted(scenario_starts.keys()):
        starts = scenario_starts[sc_id]
        for gid in sorted(goals_info.keys()):
            g = goals_info[gid]
            t_host = g["target_host"]
            req_p = g["required_privilege"]

            goal_states = {
                nid
                for nid, n in nodes.items()
                if n.node_type == "state"
                and n.host == t_host
                and PRIV_ORDER[n.privilege] >= PRIV_ORDER[req_p]
            }

            # Scalability Step: Backward BFS from goal_states to prune irrelevant branches
            relevant_states: set[str] = set(goal_states)
            rq = deque(goal_states)
            while rq:
                curr = rq.popleft()
                for prev_s in rev_state_adj.get(curr, []):
                    if prev_s not in relevant_states:
                        relevant_states.add(prev_s)
                        rq.append(prev_s)

            t_pair_start = time.perf_counter()
            pair_paths: list[AttackPath] = []

            # DFS/BFS enumeration with monotonic privilege progression per host
            for start_sid in starts:
                if start_sid not in relevant_states:
                    continue
                start_node = nodes[start_sid]
                init_host_priv = {start_node.host: PRIV_ORDER[start_node.privilege]}

                # Stack items: (curr_state, state_seq, exploit_seq, host_max_priv_dict)
                stack: list[tuple[str, list[str], list[str], dict[str, int]]] = [
                    (start_sid, [start_sid], [], init_host_priv)
                ]

                while stack:
                    curr_s, s_seq, x_seq, host_privs = stack.pop()

                    if curr_s in goal_states and x_seq:
                        lambdas = [nodes[xid].lambda_k for xid in x_seq]
                        mtao = sum(1.0 / lk for lk in lambdas if lk > 0)
                        ratio = max((mtao - mtao_min) / mtao, 1e-6)
                        likelihood = -20.0 * math.log10(ratio)
                        impact = nodes[x_seq[-1]].step_impact
                        risk = likelihood * impact

                        pair_paths.append(
                            AttackPath(
                                path_id=f"AP-{path_counter:04d}",
                                scenario_id=sc_id,
                                goal_id=gid,
                                goal_description=g["description"],
                                target_host=t_host,
                                target_privilege=req_p,
                                hop_count=len(x_seq),
                                state_sequence=list(s_seq),
                                exploit_sequence=list(x_seq),
                                lambda_values=[round(v, 4) for v in lambdas],
                                mtao=round(mtao, 4),
                                likelihood=round(likelihood, 4),
                                impact=round(impact, 4),
                                risk=round(risk, 4),
                            )
                        )
                        path_counter += 1
                        continue

                    if len(x_seq) >= max_hops:
                        continue

                    for _p_id, x_id, next_s in state_transitions.get(curr_s, []):
                        if next_s not in relevant_states:
                            continue
                        if next_s in s_seq:
                            continue
                        nxt_node = nodes[next_s]
                        nxt_rank = PRIV_ORDER[nxt_node.privilege]
                        prev_rank = host_privs.get(nxt_node.host, -1)
                        # Monotonicity: only visit nxt_node.host if strictly increasing privilege
                        if nxt_rank <= prev_rank:
                            continue

                        new_privs = dict(host_privs)
                        new_privs[nxt_node.host] = nxt_rank
                        stack.append((next_s, s_seq + [next_s], x_seq + [x_id], new_privs))

            pair_elapsed_ms = (time.perf_counter() - t_pair_start) * 1000.0
            pair_paths.sort(key=lambda p: (-p.risk, p.hop_count, p.mtao, p.path_id))
            for r_idx, p in enumerate(pair_paths, start=1):
                p.rank = r_idx
            all_paths.extend(pair_paths)

            max_risk = pair_paths[0].risk if pair_paths else 0.0
            best_path_id = pair_paths[0].path_id if pair_paths else "N/A (Unreachable)"
            target_summaries.append(
                {
                    "Scenario": sc_id,
                    "Goal ID": gid,
                    "Goal Description": g["description"],
                    "Target State": f"{req_p}@{t_host}",
                    "Path Count": len(pair_paths),
                    "Target Risk (Max)": round(max_risk, 4),
                    "Top Path ID": best_path_id,
                    "Min Hops": min((p.hop_count for p in pair_paths), default=0),
                    "Enumeration Time (ms)": round(pair_elapsed_ms, 3),
                }
            )

    total_elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return all_paths, target_summaries, total_elapsed_ms


# ---------------------------------------------------------------------------
# Visualization (NetSPA Graph with Top-3 Paths Highlighted)
# ---------------------------------------------------------------------------
def render_netspa_graph(
    nodes: dict[str, NetSPANode],
    edges: list[NetSPAEdge],
    all_paths: list[AttackPath],
    out_png: Path,
) -> Path:
    """
    Render the NetSPA Multiple Prerequisite Graph using lecture-slide shapes:
      - State nodes (<priv@host>): circle
      - Prerequisite nodes (<can reach ...>): box
      - Exploit nodes (<CVE/Trust>): invtriangle
    Highlights the Top 3 highest-risk attack paths across the network.
    """
    ranked_global = sorted(all_paths, key=lambda p: (-p.risk, p.hop_count, p.mtao))
    top3 = ranked_global[:3]

    top_colors = ["#D32F2F", "#F57C00", "#1976D2"]  # Rank 1 (Red), Rank 2 (Orange), Rank 3 (Blue)
    node_highlight: dict[str, str] = {}
    edge_highlight: dict[tuple[str, str], tuple[str, str]] = {}

    # Index P nodes linking S -> P -> X so prerequisite nodes on top-3 paths also highlight
    sp_lookup: dict[str, list[str]] = defaultdict(list)
    px_lookup: dict[str, set[str]] = defaultdict(set)
    for e in edges:
        if e.edge_type == "E_sp":
            sp_lookup[e.src].append(e.dst)
        elif e.edge_type == "E_px":
            px_lookup[e.src].add(e.dst)

    # Apply in reverse rank order (3 -> 2 -> 1) so Rank #1 color wins on shared edges
    for idx in range(len(top3) - 1, -1, -1):
        p = top3[idx]
        color = top_colors[idx]
        rank_tag = f"#{idx + 1} ({p.path_id})"
        for sid in p.state_sequence:
            node_highlight[sid] = color
        for i, xid in enumerate(p.exploit_sequence):
            s_from = p.state_sequence[i]
            s_to = p.state_sequence[i + 1]
            node_highlight[xid] = color
            edge_highlight[(xid, s_to)] = (color, rank_tag)
            for pid in sp_lookup.get(s_from, []):
                if xid in px_lookup.get(pid, set()):
                    node_highlight[pid] = color
                    edge_highlight[(s_from, pid)] = (color, "")
                    edge_highlight[(pid, xid)] = (color, rank_tag)

    dot = graphviz.Digraph(name="NetSPA_Attack_Graph", format="png", engine="dot")
    legend_items = " | ".join(
        f"Rank #{i + 1}: {p.path_id} [{p.scenario_id}->{p.goal_id}, Risk={p.risk:.2f}]"
        for i, p in enumerate(top3)
    )
    dot.attr(
        rankdir="TB",
        splines="polyline",
        nodesep="0.35",
        ranksep="0.65",
        dpi="180",
        bgcolor="white",
        fontname="Helvetica",
        label=f"NetSPA Multiple Prerequisite Attack Graph (Top-3 Paths Highlighted)\n{legend_items}",
        labelloc="t",
        fontsize="13",
    )
    dot.attr("node", fontname="Helvetica", fontsize="9")
    dot.attr("edge", fontname="Helvetica", fontsize="8")

    for nid, n in sorted(nodes.items()):
        hl_color = node_highlight.get(nid)
        if n.node_type == "state":
            dot.node(
                nid,
                label=n.label,
                shape="circle",
                style="filled",
                fillcolor="#FFEBEE" if hl_color == "#D32F2F" else ("#FFF3E0" if hl_color else "#EEF5FC"),
                color=hl_color or "#37474F",
                penwidth="2.4" if hl_color else "1.1",
            )
        elif n.node_type == "prerequisite":
            dot.node(
                nid,
                label=n.label,
                shape="box",
                style="filled",
                fillcolor="#FFFDE7" if hl_color else "#F5F5F5",
                color=hl_color or "#78909C",
                penwidth="2.2" if hl_color else "1.0",
            )
        else:  # exploit
            lbl = f"{n.label}\n[λ={n.lambda_k:.3f}, Imp={n.step_impact:.1f}]"
            dot.node(
                nid,
                label=lbl,
                shape="invtriangle",
                style="filled",
                fillcolor="#FFCDD2" if hl_color == "#D32F2F" else ("#FFE0B2" if hl_color else "#FCE4EC"),
                color=hl_color or "#880E4F",
                penwidth="2.4" if hl_color else "1.1",
            )

    for e in edges:
        hl = edge_highlight.get((e.src, e.dst))
        if hl:
            color, tag = hl
            lbl = f"{e.label} {tag}".strip()
            dot.edge(e.src, e.dst, label=lbl, color=color, fontcolor=color, penwidth="2.6")
        else:
            dot.edge(e.src, e.dst, label=e.label, color="#B0BEC5", fontcolor="#78909C", penwidth="0.9")

    out_png.parent.mkdir(parents=True, exist_ok=True)
    dot_path = out_png.with_suffix(".dot")
    dot_path.write_text(dot.source, encoding="utf-8")

    if shutil.which("dot") is None:
        print(f"[INFO] Graphviz 'dot' binary not found; saved DOT source to {dot_path}.")
        return dot_path

    rendered = Path(dot.render(filename=out_png.stem, directory=str(out_png.parent), cleanup=True))
    return rendered


# ---------------------------------------------------------------------------
# Export Helpers & CLI Entrypoint
# ---------------------------------------------------------------------------
def write_csv(rows: list[dict[str, Any]], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        return
    with out_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def write_markdown_table(title: str, intro: str, rows: list[dict[str, Any]], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"# {title}", ""]
    if intro:
        lines.extend([intro, ""])
    if not rows:
        lines.append("_No entries generated._")
        out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return
    headers = list(rows[0].keys())
    lines.append("| " + " | ".join(headers) + " |")
    lines.append("| " + " | ".join("---" for _ in headers) + " |")
    for r in rows:
        escaped = [str(r[h]).replace("|", "\\|").replace("\n", " ") for h in headers]
        lines.append("| " + " | ".join(escaped) + " |")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    offline = "--offline" in sys.argv
    args = [a for a in sys.argv[1:] if a != "--offline"]
    net_path = Path(args[0]) if args else Path("network.json")
    out_dir = Path(args[1]) if len(args) >= 2 else Path("output")

    t_total_start = time.perf_counter()
    model = load_and_validate(net_path)
    rm = build_reachability_matrix(model, allow_intra_trusted_lan=True)
    raw_sections = _extract_raw_sections(net_path)

    # Collect all CVEs and any inline CVSS v3 vectors from network.json
    all_cves: set[str] = set()
    inline_vectors: dict[str, str] = {}
    for h_raw in raw_sections["hosts"]:
        for v_raw in h_raw.get("vulnerabilities", []):
            cve = v_raw.get("cve", "").upper()
            if cve:
                all_cves.add(cve)
                vec = v_raw.get("cvss_v3") or v_raw.get("cvss_vector") or ""
                if isinstance(vec, str) and vec.startswith("CVSS:3"):
                    inline_vectors[cve] = vec

    cvss_vectors = resolve_cve_cvss3_vectors(all_cves, inline_vectors, offline_only=offline)

    t_graph_start = time.perf_counter()
    nodes, edges, scenario_starts, goals_info = build_netspa_attack_graph(
        model, rm, raw_sections, cvss_vectors
    )
    graph_build_ms = (time.perf_counter() - t_graph_start) * 1000.0

    all_paths, target_summaries, enum_ms = enumerate_and_score_paths(
        nodes, edges, scenario_starts, goals_info, max_hops=8, mtao_min=1.0
    )
    total_ms = (time.perf_counter() - t_total_start) * 1000.0

    # Export attack_paths.{csv,md}
    path_rows: list[dict[str, Any]] = []
    for p in all_paths:
        state_chain = " -> ".join(nodes[s].label for s in p.state_sequence)
        exploit_chain = " -> ".join(nodes[x].exploit_id for x in p.exploit_sequence)
        path_rows.append(
            {
                "Path ID": p.path_id,
                "Scenario": p.scenario_id,
                "Goal ID": p.goal_id,
                "Target": f"{p.target_privilege}@{p.target_host}",
                "Goal Rank": p.rank,
                "Hops": p.hop_count,
                "State Sequence": state_chain,
                "Exploit Chain": exploit_chain,
                "Step Lambdas": "; ".join(f"{v:.4f}" for v in p.lambda_values),
                "MTAO": f"{p.mtao:.4f}",
                "Likelihood": f"{p.likelihood:.4f}",
                "Impact": f"{p.impact:.4f}",
                "Risk": f"{p.risk:.4f}",
            }
        )

    write_csv(path_rows, out_dir / "attack_paths.csv")
    write_markdown_table(
        "Enumerated Attack Paths & Quantitative Risk Ranking",
        f"Total paths enumerated: {len(all_paths)} | Graph build: {graph_build_ms:.2f} ms | "
        f"Path enumeration & risk scoring: {enum_ms:.2f} ms.",
        path_rows,
        out_dir / "attack_paths.md",
    )

    write_csv(target_summaries, out_dir / "target_risk_summary.csv")
    write_markdown_table(
        "Target Goal Risk Summary (Maximum Risk over Attack Paths)",
        "Target risk per (Scenario, Goal) pair computed as max_{AP_i} Risk(AP_i).",
        target_summaries,
        out_dir / "target_risk_summary.md",
    )

    # Export full structured JSON for Task 5 (MITIGATE.py)
    ag_json = {
        "metrics": {
            "total_nodes": len(nodes),
            "state_nodes": sum(1 for n in nodes.values() if n.node_type == "state"),
            "prerequisite_nodes": sum(1 for n in nodes.values() if n.node_type == "prerequisite"),
            "exploit_nodes": sum(1 for n in nodes.values() if n.node_type == "exploit"),
            "total_edges": len(edges),
            "total_paths": len(all_paths),
            "graph_build_ms": round(graph_build_ms, 3),
            "path_enumeration_ms": round(enum_ms, 3),
            "total_runtime_ms": round(total_ms, 3),
        },
        "cvss_v3_vectors": cvss_vectors,
        "nodes": {nid: asdict(n) for nid, n in nodes.items()},
        "edges": [asdict(e) for e in edges],
        "target_summaries": target_summaries,
        "paths": [asdict(p) for p in all_paths],
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "attack_graph.json").write_text(json.dumps(ag_json, indent=2), encoding="utf-8")

    rendered_path = render_netspa_graph(nodes, edges, all_paths, out_dir / "attack_graph.png")

    print("\n=== TASK 4: NETSPA ATTACK GRAPH & RISK SUMMARY ===")
    print(
        f"Graph size: {len(nodes)} nodes "
        f"({ag_json['metrics']['state_nodes']} state, "
        f"{ag_json['metrics']['prerequisite_nodes']} prerequisite, "
        f"{ag_json['metrics']['exploit_nodes']} exploit) | {len(edges)} edges"
    )
    print(
        f"Timing: graph build = {graph_build_ms:.2f} ms | "
        f"path enumeration & risk = {enum_ms:.2f} ms | total = {total_ms:.2f} ms"
    )
    print(f"Total paths enumerated across all (Scenario, Goal) pairs: {len(all_paths)}\n")
    for row in target_summaries:
        print(
            f"  [{row['Scenario']} -> {row['Goal ID']} ({row['Target State']})]: "
            f"{row['Path Count']} path(s) | Target Risk = {row['Target Risk (Max)']:.4f} | "
            f"Top = {row['Top Path ID']} | Time = {row['Enumeration Time (ms)']:.2f} ms"
        )
    print(f"\nVisualized graph saved to: {rendered_path}")


if __name__ == "__main__":
    main()
