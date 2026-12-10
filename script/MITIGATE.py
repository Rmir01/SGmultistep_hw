#!/usr/bin/env python3
"""
Task 5: Mitigation Selection, Optimization & Residual Risk Analyzer (MITIGATE.py)

Capabilities:
  1. Applies any subset of mitigations to the NetSPA attack graph model via four mechanisms:
       - remove_cve:        Patches/removes specific (host, CVE) pairs
       - remove_link:       Revokes trust relations, misconfigurations, or firewall flows
       - reduce_likelihood: Scales sojourn rate lambda_k -> alpha * lambda_k (e.g., M14 EDR)
       - reduce_impact:     Scales terminal step impact Impact_n -> beta * Impact_n
     Supports CLI inspection of any arbitrary subset via `--apply M07,M10`.
  2. Solves budget-constrained mitigation selection at 30% and 60% of total catalog cost:
       - Greedy Baseline:      Iterative highest (Delta_Total_Target_Risk / Cost)
       - Exact Optimal Solver: Branch-and-Bound over bitmask path-signature evaluator,
                               verified against the full NetSPA attack graph
  3. Generates before-and-after tables (risk per goal, surviving paths, budget spent).
  4. Ranks every exploit/link by paths broken to identify the critical bottleneck and
     demonstrate why highest-CVSS patching is suboptimal.
  5. Evaluates residual risk against Task 2 STRIDE threats (output/stride_threats.csv)
     and maps uncovered threats to Reduce, Avoid, Transfer, or Accept treatments.

Outputs:
  - output/mitigation_catalog.{csv,md}
  - output/mitigation_comparison.{csv,md}
  - output/critical_elements_ranking.{csv,md}
  - output/residual_stride_risk.{csv,md}
  - output/mitigation_results.json
"""

from __future__ import annotations

import copy
import csv
import json
import math
import re
import sys
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from AG import (
    CVSS3_AV_WEIGHT,
    _extract_raw_sections,
    build_netspa_attack_graph,
    enumerate_and_score_paths,
    parse_cvss3_vector,
    resolve_cve_cvss3_vectors,
)
from LOADER import NetworkModel, load_and_validate
from reachability import build_reachability_matrix


@dataclass(frozen=True)
class Mitigation:
    id: str
    name: str
    raw_type: str
    mechanism: str  # "remove_cve" | "remove_link" | "reduce_likelihood" | "reduce_impact" | "detect_only"
    cost: float
    attack_coa: str
    target_host_cves: tuple[tuple[str, str], ...] = ()  # ((host_id, cve_id), ...)
    target_exploits: tuple[str, ...] = ()               # ("T6", "MC2", ...)
    blocked_flows: tuple[tuple[str, str, int], ...] = ()  # ((src_zone_or_host, dst_zone_or_host, port), ...)
    target_hosts: tuple[str, ...] = ()
    factor: float = 1.0  # alpha (<1) for likelihood scaling, beta (<1) for impact scaling
    description: str = ""


@dataclass(frozen=True)
class PathSignature:
    """
    Compressed path equivalence class for O(1) bitmask evaluation in Branch-and-Bound.
    """

    scenario_id: str
    goal_id: str
    host_cve_pairs: frozenset[tuple[str, str]]
    exploit_ids: frozenset[str]
    step_transitions: tuple[tuple[str, str, str, int], ...]  # (src_host, dst_host, exploit_id, port)
    final_host: str
    base_step_inv_lambdas: tuple[float, ...]
    base_impact: float
    multiplicity: int


# ---------------------------------------------------------------------------
# Parse Mitigation Catalog Directly from network.json
# ---------------------------------------------------------------------------
def build_mitigation_catalog(net_path: Path, all_host_ids: list[str]) -> list[Mitigation]:
    raw = json.loads(net_path.read_text(encoding="utf-8"))
    raw_mits = raw.get("mitigations") or raw.get("network", {}).get("mitigations") or []

    catalog: list[Mitigation] = []
    for m in raw_mits:
        mid = str(m["id"])
        name = str(m["name"])
        raw_type = str(m.get("type", "")).strip().lower()
        cost = float(m["cost"])

        if raw_type == "patch":
            pairs = tuple(
                (str(t[0]), str(t[1]).upper())
                for t in m.get("targets", [])
                if isinstance(t, (list, tuple)) and len(t) >= 2
            )
            catalog.append(
                Mitigation(
                    id=mid,
                    name=name,
                    raw_type=raw_type,
                    mechanism="remove_cve",
                    cost=cost,
                    attack_coa="M1051: Update Software",
                    target_host_cves=pairs,
                    description=f"Patch {', '.join(f'{c} on {h}' for h, c in pairs)}.",
                )
            )
        elif raw_type == "block_flow":
            flows = tuple(
                (str(f[0]), str(f[1]), int(f[2]))
                for f in m.get("flows", [])
                if isinstance(f, (list, tuple)) and len(f) >= 3
            )
            catalog.append(
                Mitigation(
                    id=mid,
                    name=name,
                    raw_type=raw_type,
                    mechanism="remove_link",
                    cost=cost,
                    attack_coa="M1030: Network Segmentation",
                    blocked_flows=flows,
                    description=f"Block firewall flows: {', '.join(f'{s}->{d}:{p}' for s, d, p in flows)}.",
                )
            )
        elif raw_type == "remove_trust":
            trusts = tuple(str(t).upper() for t in m.get("trusts", []))
            catalog.append(
                Mitigation(
                    id=mid,
                    name=name,
                    raw_type=raw_type,
                    mechanism="remove_link",
                    cost=cost,
                    attack_coa="M1026: Privileged Account Management",
                    target_exploits=trusts,
                    description=f"Revoke trust relations {', '.join(trusts)}.",
                )
            )
        elif raw_type == "fix_misconfig":
            mcs = tuple(str(t).upper() for t in m.get("targets", []))
            catalog.append(
                Mitigation(
                    id=mid,
                    name=name,
                    raw_type=raw_type,
                    mechanism="remove_link",
                    cost=cost,
                    attack_coa="M1032: Multi-factor Authentication / Hardening",
                    target_exploits=mcs,
                    description=f"Remediate misconfiguration(s) {', '.join(mcs)}.",
                )
            )
        elif raw_type == "scale_time":
            time_mult = float(m.get("factor", 1.0))
            alpha = (1.0 / time_mult) if time_mult > 0 else 1.0
            scope = str(m.get("scope", "all-hosts")).strip().lower()
            hosts_affected = tuple(sorted(all_host_ids)) if scope == "all-hosts" else tuple(m.get("hosts", []))
            catalog.append(
                Mitigation(
                    id=mid,
                    name=name,
                    raw_type=raw_type,
                    mechanism="reduce_likelihood",
                    cost=cost,
                    attack_coa="M1040: Behavior Prevention on Endpoint",
                    target_hosts=hosts_affected,
                    factor=round(alpha, 6),
                    description=f"Scale mean time to exploit by {time_mult}x (lambda_k * {alpha:.2f}) across {scope}.",
                )
            )
        elif raw_type == "reduce_impact":
            beta = float(m.get("factor", 1.0))
            hosts_affected = tuple(m.get("hosts", all_host_ids))
            catalog.append(
                Mitigation(
                    id=mid,
                    name=name,
                    raw_type=raw_type,
                    mechanism="reduce_impact",
                    cost=cost,
                    attack_coa="M1022: Restrict File and Directory Permissions",
                    target_hosts=hosts_affected,
                    factor=beta,
                    description=f"Scale terminal impact by {beta:.2f}.",
                )
            )
        else:
            catalog.append(
                Mitigation(
                    id=mid,
                    name=name,
                    raw_type=raw_type or "detect_only",
                    mechanism="detect_only",
                    cost=cost,
                    attack_coa="M1047: Audit / Network Intrusion Detection",
                    description="Passive detection only; does not alter path feasibility or sojourn rates.",
                )
            )

    return catalog


def _flow_matches_edge(
    flow: tuple[str, str, int],
    src_host: str,
    dst_host: str,
    port: int,
    host_to_zone: dict[str, str],
) -> bool:
    f_src, f_dst, f_port = flow
    if port != f_port:
        return False
    src_zone = "internet" if src_host == "internet" else host_to_zone.get(src_host, "")
    dst_zone = "internet" if dst_host == "internet" else host_to_zone.get(dst_host, "")
    src_ok = f_src in {"*", src_host, src_zone}
    dst_ok = f_dst in {"*", dst_host, dst_zone}
    return src_ok and dst_ok


# ---------------------------------------------------------------------------
# Full Model Mitigation Application & Exact Re-evaluation
# ---------------------------------------------------------------------------
def evaluate_subset_on_full_model(
    base_model: NetworkModel,
    base_raw_sections: dict[str, Any],
    base_cvss_vectors: dict[str, str],
    selected: list[Mitigation],
) -> tuple[list[Any], list[dict[str, Any]]]:
    """
    Apply a subset of mitigations directly to the network model, reachability matrix,
    and NetSPA attack graph, then re-enumerate paths and recompute exact risk per goal.
    """
    removed_host_cves: set[tuple[str, str]] = set()
    removed_exploit_ids: set[str] = set()
    blocked_flows: list[tuple[str, str, int]] = []
    lambda_mult_by_host: dict[str, float] = defaultdict(lambda: 1.0)
    impact_mult_by_host: dict[str, float] = defaultdict(lambda: 1.0)

    for m in selected:
        if m.mechanism == "remove_cve":
            removed_host_cves.update((h, c.upper()) for h, c in m.target_host_cves)
        elif m.mechanism == "remove_link":
            removed_exploit_ids.update(e.upper() for e in m.target_exploits)
            blocked_flows.extend(m.blocked_flows)
        elif m.mechanism == "reduce_likelihood":
            for h in m.target_hosts:
                lambda_mult_by_host[h] *= m.factor
        elif m.mechanism == "reduce_impact":
            for h in m.target_hosts:
                impact_mult_by_host[h] *= m.factor

    mod_model = copy.deepcopy(base_model)
    for hid, host in mod_model.hosts.items():
        if removed_host_cves:
            host.vulnerabilities = [
                v for v in host.vulnerabilities if (hid, v.cve.upper()) not in removed_host_cves
            ]
        if removed_exploit_ids:
            host.misconfigurations = [
                mc for mc in host.misconfigurations if mc.id.upper() not in removed_exploit_ids
            ]

    mod_raw = copy.deepcopy(base_raw_sections)
    if removed_exploit_ids:
        mod_raw["trust_relations"] = [
            tr
            for tr in mod_raw["trust_relations"]
            if tr.get("id", "").upper() not in removed_exploit_ids
        ]

    mod_rm = build_reachability_matrix(mod_model, allow_intra_trusted_lan=True)
    if blocked_flows:
        host_to_zone = {hid: h.zone for hid, h in mod_model.hosts.items()}
        for src_h in mod_rm["entities"]:
            for dst_h in mod_rm["entities"]:
                cell = mod_rm["matrix"][src_h][dst_h]
                if not cell["reachable"] or not cell["allowed_ports"]:
                    continue
                new_ports = [
                    p
                    for p in cell["allowed_ports"]
                    if not any(
                        _flow_matches_edge(bf, src_h, dst_h, p, host_to_zone)
                        for bf in blocked_flows
                    )
                ]
                if len(new_ports) != len(cell["allowed_ports"]):
                    cell["allowed_ports"] = new_ports
                    if not new_ports:
                        cell["reachable"] = False

    nodes, edges, starts, goals = build_netspa_attack_graph(
        mod_model, mod_rm, mod_raw, base_cvss_vectors
    )

    if lambda_mult_by_host or impact_mult_by_host:
        for nid, n in list(nodes.items()):
            if n.node_type == "exploit":
                l_scale = lambda_mult_by_host.get(n.host, 1.0)
                i_scale = impact_mult_by_host.get(n.host, 1.0)
                if l_scale != 1.0 or i_scale != 1.0:
                    nodes[nid] = replace(
                        n,
                        lambda_k=round(n.lambda_k * l_scale, 6),
                        step_impact=round(n.step_impact * i_scale, 4),
                    )

    paths, summaries, _ = enumerate_and_score_paths(
        nodes, edges, starts, goals, max_hops=8, mtao_min=1.0
    )
    return paths, summaries


# ---------------------------------------------------------------------------
# Compressed Path Signatures & Bitmask Optimization (Greedy vs. Exact B&B)
# ---------------------------------------------------------------------------
def build_path_signatures(
    baseline_paths: list[Any],
    nodes_dict: dict[str, dict[str, Any]],
    model: NetworkModel,
) -> tuple[list[PathSignature], list[tuple[str, str]]]:
    sg_pairs = sorted({(p.scenario_id, p.goal_id) for p in baseline_paths})
    host_svc_port: dict[tuple[str, str], int] = {}
    for hid, h in model.hosts.items():
        for s in h.services:
            host_svc_port[(hid, s.name.lower())] = s.port

    grouped: dict[tuple[Any, ...], dict[str, Any]] = {}
    for p in baseline_paths:
        steps: list[tuple[str, str, str, int]] = []
        hc_pairs: set[tuple[str, str]] = set()
        ex_ids: set[str] = set()

        for i, xid_node in enumerate(p.exploit_sequence):
            s_src = nodes_dict[p.state_sequence[i]]["host"]
            s_dst = nodes_dict[p.state_sequence[i + 1]]["host"]
            xn = nodes_dict[xid_node]
            eid = xn["exploit_id"].upper()
            ex_ids.add(eid)
            if eid.startswith("CVE-"):
                hc_pairs.add((xn["host"], eid))

            # Extract service port from precondition string if present
            m_port = re.search(r"port:(\d+)", xn.get("precondition", ""))
            port = int(m_port.group(1)) if m_port else 0
            steps.append((s_src, s_dst, eid, port))

        final_host = nodes_dict[p.exploit_sequence[-1]]["host"]
        key = (
            p.scenario_id,
            p.goal_id,
            frozenset(hc_pairs),
            frozenset(ex_ids),
            tuple(steps),
            final_host,
        )
        inv_lams = tuple(1.0 / lk for lk in p.lambda_values)

        if key not in grouped:
            grouped[key] = {
                "steps": tuple(steps),
                "hc_pairs": frozenset(hc_pairs),
                "ex_ids": frozenset(ex_ids),
                "final_host": final_host,
                "inv_lams": inv_lams,
                "impact": p.impact,
                "risk": p.risk,
                "count": 1,
            }
        else:
            grouped[key]["count"] += 1
            if p.risk > grouped[key]["risk"]:
                grouped[key]["inv_lams"] = inv_lams
                grouped[key]["impact"] = p.impact
                grouped[key]["risk"] = p.risk

    sigs = [
        PathSignature(
            scenario_id=k[0],
            goal_id=k[1],
            host_cve_pairs=v["hc_pairs"],
            exploit_ids=v["ex_ids"],
            step_transitions=v["steps"],
            final_host=v["final_host"],
            base_step_inv_lambdas=v["inv_lams"],
            base_impact=v["impact"],
            multiplicity=v["count"],
        )
        for k, v in grouped.items()
    ]
    return sigs, sg_pairs


def build_bitmask_evaluator(
    sigs: list[PathSignature],
    sg_pairs: list[tuple[str, str]],
    catalog: list[Mitigation],
    host_to_zone: dict[str, str],
    mtao_min: float = 1.0,
):
    n_mit = len(catalog)
    n_sigs = len(sigs)
    sg_to_idx = {sg: idx for idx, sg in enumerate(sg_pairs)}

    cut_masks = [0] * n_sigs
    for i, m in enumerate(catalog):
        bit = 1 << i
        if m.mechanism == "remove_cve":
            rem_pairs = set(m.target_host_cves)
            for k, s in enumerate(sigs):
                if s.host_cve_pairs & rem_pairs:
                    cut_masks[k] |= bit
        elif m.mechanism == "remove_link":
            rem_ex = set(m.target_exploits)
            for k, s in enumerate(sigs):
                if rem_ex and (s.exploit_ids & rem_ex):
                    cut_masks[k] |= bit
                    continue
                if m.blocked_flows:
                    if any(
                        port > 0 and _flow_matches_edge(bf, src_h, dst_h, port, host_to_zone)
                        for (src_h, dst_h, _eid, port) in s.step_transitions
                        for bf in m.blocked_flows
                    ):
                        cut_masks[k] |= bit

    sig_sg = [sg_to_idx[(s.scenario_id, s.goal_id)] for s in sigs]
    sig_base_mtao = [sum(s.base_step_inv_lambdas) for s in sigs]
    sig_dst_hosts = [tuple(dst_h for (_src_h, dst_h, _eid, _p) in s.step_transitions) for s in sigs]
    sig_final_host = [s.final_host for s in sigs]
    num_sg = len(sg_pairs)

    def evaluate_mask(chosen_mask: int) -> tuple[float, int, list[float]]:
        lambda_mult_host: dict[str, float] = {}
        impact_mult_host: dict[str, float] = {}
        for i in range(n_mit):
            if chosen_mask & (1 << i):
                m = catalog[i]
                if m.mechanism == "reduce_likelihood":
                    for h in m.target_hosts:
                        lambda_mult_host[h] = lambda_mult_host.get(h, 1.0) * m.factor
                elif m.mechanism == "reduce_impact":
                    for h in m.target_hosts:
                        impact_mult_host[h] = impact_mult_host.get(h, 1.0) * m.factor

        max_sg = [0.0] * num_sg
        surviving = 0
        has_l = bool(lambda_mult_host)
        has_i = bool(impact_mult_host)

        for k in range(n_sigs):
            if cut_masks[k] & chosen_mask:
                continue
            s = sigs[k]
            surviving += s.multiplicity

            if not has_l:
                mtao = sig_base_mtao[k]
            else:
                mtao = sum(
                    inv_l / lambda_mult_host.get(h, 1.0)
                    for h, inv_l in zip(sig_dst_hosts[k], s.base_step_inv_lambdas)
                )

            ratio = max((mtao - mtao_min) / mtao, 1e-6)
            likelihood = -20.0 * math.log10(ratio)
            impact = (
                s.base_impact * impact_mult_host.get(sig_final_host[k], 1.0)
                if has_i
                else s.base_impact
            )
            risk = likelihood * impact
            sgi = sig_sg[k]
            if risk > max_sg[sgi]:
                max_sg[sgi] = risk

        return sum(max_sg), surviving, max_sg

    return evaluate_mask


def solve_greedy_selection(
    catalog: list[Mitigation],
    budget: float,
    evaluate_mask,
) -> tuple[list[Mitigation], float]:
    t0 = time.perf_counter()
    chosen_mask = 0
    rem_budget = budget
    curr_risk, curr_paths, _ = evaluate_mask(0)

    while True:
        best_i = -1
        best_score: tuple[float, float, float] = (0.0, 0.0, 0.0)

        for i, m in enumerate(catalog):
            if (chosen_mask & (1 << i)) or m.cost > rem_budget + 1e-9:
                continue
            new_risk, new_paths, _ = evaluate_mask(chosen_mask | (1 << i))
            delta_risk = max(0.0, curr_risk - new_risk)
            paths_cut = max(0, curr_paths - new_paths)
            if delta_risk <= 1e-6 and paths_cut == 0:
                continue
            score = (delta_risk / m.cost, paths_cut / m.cost, -m.cost)
            if score > best_score:
                best_score = score
                best_i = i

        if best_i < 0:
            break
        chosen_mask |= 1 << best_i
        rem_budget -= catalog[best_i].cost
        curr_risk, curr_paths, _ = evaluate_mask(chosen_mask)

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    selected = [m for i, m in enumerate(catalog) if chosen_mask & (1 << i)]
    return selected, elapsed_ms


def solve_exact_branch_and_bound(
    catalog: list[Mitigation],
    budget: float,
    evaluate_mask,
) -> tuple[list[Mitigation], float]:
    """
    Exact global optimization via Branch-and-Bound over bitmask signature evaluator.
    Tie-breaks equal risk by fewest surviving paths, then lowest total cost.
    """
    t0 = time.perf_counter()
    base_risk, base_paths, _ = evaluate_mask(0)

    active_items: list[tuple[float, float, int]] = []
    standalone_drop: dict[int, float] = {}
    for i, m in enumerate(catalog):
        r_i, p_i, _ = evaluate_mask(1 << i)
        drop = max(0.0, base_risk - r_i)
        p_cut = max(0, base_paths - p_i)
        if drop <= 1e-6 and p_cut == 0:
            continue
        standalone_drop[i] = drop
        active_items.append((drop / m.cost, p_cut / m.cost, i))

    active_items.sort(reverse=True)
    order = [idx for _, _, idx in active_items]
    n = len(order)

    best_risk = base_risk
    best_paths = base_paths
    best_cost = float("inf")
    best_mask = 0

    def dfs(
        pos: int,
        rem_budget: float,
        mask: int,
        curr_risk: float,
        curr_paths: int,
        curr_cost: float,
    ) -> None:
        nonlocal best_risk, best_paths, best_cost, best_mask

        better = (
            (curr_risk < best_risk - 1e-6)
            or (abs(curr_risk - best_risk) <= 1e-6 and curr_paths < best_paths)
            or (
                abs(curr_risk - best_risk) <= 1e-6
                and curr_paths == best_paths
                and curr_cost < best_cost - 1e-6
            )
        )
        if better:
            best_risk = curr_risk
            best_paths = curr_paths
            best_cost = curr_cost
            best_mask = mask

        if pos >= n or rem_budget <= 0:
            return

        # Admissible optimistic bound (fractional knapsack over standalone drops)
        optimistic_drop = 0.0
        b_left = rem_budget
        for j in range(pos, n):
            orig_i = order[j]
            c_j = catalog[orig_i].cost
            g_j = standalone_drop[orig_i]
            if c_j <= b_left:
                optimistic_drop += g_j
                b_left -= c_j
            else:
                optimistic_drop += g_j * (b_left / c_j)
                break

        if curr_risk - optimistic_drop > best_risk + 1e-6:
            return

        orig_i = order[pos]
        if catalog[orig_i].cost <= rem_budget + 1e-9:
            next_mask = mask | (1 << orig_i)
            next_risk, next_paths, _ = evaluate_mask(next_mask)
            dfs(
                pos + 1,
                rem_budget - catalog[orig_i].cost,
                next_mask,
                next_risk,
                next_paths,
                curr_cost + catalog[orig_i].cost,
            )

        dfs(pos + 1, rem_budget, mask, curr_risk, curr_paths, curr_cost)

    dfs(0, budget, 0, base_risk, base_paths, 0.0)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    selected = [m for i, m in enumerate(catalog) if best_mask & (1 << i)]
    return selected, elapsed_ms


# ---------------------------------------------------------------------------
# Critical Element Analysis (Paths Broken vs. CVSS Score)
# ---------------------------------------------------------------------------
def compute_cvss3_base_score(vector_str: str) -> float:
    m = parse_cvss3_vector(vector_str)
    av = CVSS3_AV_WEIGHT[m["AV"]]
    ac = {"L": 0.77, "H": 0.44}[m["AC"]]
    pr_tbl = {"N": 0.85, "L": 0.68, "H": 0.50} if m["S"] == "C" else {"N": 0.85, "L": 0.62, "H": 0.27}
    pr = pr_tbl[m["PR"]]
    ui = {"N": 0.85, "R": 0.62}[m["UI"]]
    exploitability = 8.22 * av * ac * pr * ui

    cia = {"N": 0.0, "L": 0.22, "H": 0.56}
    iss = 1.0 - ((1.0 - cia[m["C"]]) * (1.0 - cia[m["I"]]) * (1.0 - cia[m["A"]]))
    if iss <= 0:
        return 0.0
    impact = (6.42 * iss) if m["S"] == "U" else (7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15))
    raw = (impact + exploitability) if m["S"] == "U" else 1.08 * (impact + exploitability)
    return round(min(10.0, math.ceil(raw * 10.0) / 10.0), 1)


def analyze_critical_elements(
    baseline_paths: list[Any],
    nodes_dict: dict[str, dict[str, Any]],
    cvss_vectors: dict[str, str],
    base_total_risk: float,
) -> list[dict[str, Any]]:
    total_paths = len(baseline_paths)
    sg_pairs = sorted({(p.scenario_id, p.goal_id) for p in baseline_paths})

    exploit_paths_count: Counter[str] = Counter()
    exploit_goals_hit: dict[str, set[str]] = defaultdict(set)
    exploit_hosts: dict[str, set[str]] = defaultdict(set)

    all_exploits: set[str] = set()
    for xnode in nodes_dict.values():
        if xnode["node_type"] == "exploit":
            all_exploits.add(xnode["exploit_id"].upper())

    surviving_max_risk: dict[str, dict[tuple[str, str], float]] = {
        eid: {sg: 0.0 for sg in sg_pairs} for eid in all_exploits
    }

    for p in baseline_paths:
        x_ids = {nodes_dict[x]["exploit_id"].upper() for x in p.exploit_sequence}
        sg = (p.scenario_id, p.goal_id)
        for eid in x_ids:
            exploit_paths_count[eid] += 1
            exploit_goals_hit[eid].add(f"{p.scenario_id}->{p.goal_id}")
        for x in p.exploit_sequence:
            xn = nodes_dict[x]
            exploit_hosts[xn["exploit_id"].upper()].add(xn["host"])

        for eid in all_exploits:
            if eid not in x_ids and p.risk > surviving_max_risk[eid][sg]:
                surviving_max_risk[eid][sg] = p.risk

    rows: list[dict[str, Any]] = []
    for eid in sorted(all_exploits):
        broken = exploit_paths_count[eid]
        pct = (broken / total_paths * 100.0) if total_paths else 0.0
        new_tot_risk = sum(surviving_max_risk[eid].values())
        risk_drop = round(base_total_risk - new_tot_risk, 4)
        vec = cvss_vectors.get(eid, "")
        cvss_score = f"{compute_cvss3_base_score(vec):.1f}" if vec else "N/A (Trust/Config)"
        kind = (
            "CVE Vulnerability"
            if eid.startswith("CVE-")
            else ("Misconfiguration" if eid.startswith("MC") else "Trust Link")
        )
        rows.append(
            {
                "Element ID": eid,
                "Type": kind,
                "Target Host(s)": ", ".join(sorted(exploit_hosts[eid])) or "Unused/Pruned",
                "CVSS v3 Base": cvss_score,
                "Paths Broken": broken,
                "Share of All Paths (%)": f"{pct:.2f}%",
                "Affected (Scenario->Goal) Pairs": len(exploit_goals_hit[eid]),
                "Standalone Risk Reduction": f"{risk_drop:.4f}",
            }
        )

    rows.sort(key=lambda r: (-int(r["Paths Broken"]), -float(r["Standalone Risk Reduction"]), r["Element ID"]))
    reordered = [
        {"Criticality Rank": idx, **r}
        for idx, r in enumerate(rows, start=1)
    ]
    return reordered


# ---------------------------------------------------------------------------
# Residual Risk & Task 2 STRIDE Coverage Analysis
# ---------------------------------------------------------------------------
def analyze_residual_stride_threats(
    stride_csv: Path,
    selected_optimal_60: list[Mitigation],
) -> list[dict[str, Any]]:
    if not stride_csv.exists():
        return []

    patched_cves: set[str] = set()
    for m in selected_optimal_60:
        if m.mechanism == "remove_cve":
            patched_cves.update(c.upper() for (_h, c) in m.target_host_cves)

    with stride_csv.open("r", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))

    cve_re = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
    grouped: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"total": 0, "mitigated": 0, "uncovered_cve": 0, "uncovered_arch": 0, "examples": []}
    )

    for r in rows:
        cat = (r.get("stride_category") or r.get("STRIDE") or "Unknown").strip()
        ev = (r.get("evidence") or "").strip()
        el = (r.get("element_name") or r.get("element_id") or "").strip()
        cves = {c.upper() for c in cve_re.findall(ev)}

        g = grouped[cat]
        g["total"] += 1
        if cves and cves.issubset(patched_cves):
            g["mitigated"] += 1
        elif cves:
            g["uncovered_cve"] += 1
            if len(g["examples"]) < 2:
                g["examples"].append(f"{el} ({', '.join(sorted(cves))})")
        else:
            g["uncovered_arch"] += 1
            if len(g["examples"]) < 2:
                g["examples"].append(el)

    treatments: dict[str, tuple[str, str]] = {
        "Elevation of Privilege": (
            "REDUCE",
            "Enforce Tier-0/Tier-1 PAM, sudo least-privilege policies, and remaining OS kernel patching.",
        ),
        "Tampering": (
            "REDUCE",
            "Enforce mutual TLS (mTLS) on internal flows, code signing, and file integrity monitoring (FIM).",
        ),
        "Information Disclosure": (
            "REDUCE / AVOID",
            "Mandate TLS 1.3 and AES-256 encryption at rest; purge legacy unencrypted protocols (FTP/HTTP).",
        ),
        "Spoofing": (
            "REDUCE",
            "Deploy mutual certificate authentication and phishing-resistant MFA across administrative interfaces.",
        ),
        "Denial of Service": (
            "TRANSFER / REDUCE",
            "Offload external edge DDoS absorption to cloud CDN/DDoS scrubbing provider (Transfer) and add rate limits.",
        ),
        "Repudiation": (
            "ACCEPT (Low-Risk) / REDUCE (Tier-0)",
            "Centralize immutable syslog/SIEM forwarding on core servers; accept residual noise on low-value endpoints.",
        ),
    }

    report_rows: list[dict[str, Any]] = []
    for cat, stats in sorted(grouped.items(), key=lambda kv: -(kv[1]["total"] - kv[1]["mitigated"])):
        uncovered = stats["total"] - stats["mitigated"]
        cov_pct = (stats["mitigated"] / stats["total"] * 100.0) if stats["total"] else 0.0
        treat_type, treat_plan = ("REDUCE", "Apply compensating architectural security controls.")
        for k, val in treatments.items():
            if k.lower() in cat.lower():
                treat_type, treat_plan = val
                break

        report_rows.append(
            {
                "STRIDE Category": cat,
                "Total Task 2 Threats": stats["total"],
                "Covered by 60% Portfolio": stats["mitigated"],
                "Residual Uncovered Threats": uncovered,
                "Coverage Rate (%)": f"{cov_pct:.1f}%",
                "Uncovered Breakdown": f"{stats['uncovered_cve']} CVE-backed; {stats['uncovered_arch']} architectural",
                "Proposed Treatment": treat_type,
                "Actionable Governance Control": treat_plan,
                "Sample Uncovered Elements": "; ".join(stats["examples"]) or "None",
            }
        )

    return report_rows


# ---------------------------------------------------------------------------
# Export Helpers & CLI Main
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
    apply_ids: list[str] = []
    positional: list[str] = []
    it = iter(sys.argv[1:])
    for arg in it:
        if arg == "--apply":
            raw_list = next(it, "")
            apply_ids = [x.strip().upper() for x in raw_list.split(",") if x.strip()]
        elif arg.startswith("--apply="):
            apply_ids = [x.strip().upper() for x in arg.split("=", 1)[1].split(",") if x.strip()]
        else:
            positional.append(arg)

    net_path = Path(positional[0]) if positional else Path("network.json")
    out_dir = Path(positional[1]) if len(positional) >= 2 else Path("output")

    model = load_and_validate(net_path)
    rm = build_reachability_matrix(model, allow_intra_trusted_lan=True)
    raw_sections = _extract_raw_sections(net_path)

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

    cvss_vectors = resolve_cve_cvss3_vectors(all_cves, inline_vectors, offline_only=True)

    # Baseline evaluation (0% budget)
    base_nodes, base_edges, base_starts, base_goals = build_netspa_attack_graph(
        model, rm, raw_sections, cvss_vectors
    )
    base_paths, base_summaries, _ = enumerate_and_score_paths(
        base_nodes, base_edges, base_starts, base_goals, max_hops=8, mtao_min=1.0
    )

    nodes_dict = {nid: asdict(n) for nid, n in base_nodes.items()}
    host_to_zone = {hid: h.zone for hid, h in model.hosts.items()}

    catalog = build_mitigation_catalog(net_path, list(model.hosts.keys()))
    total_catalog_cost = sum(m.cost for m in catalog)
    budget_30 = round(0.30 * total_catalog_cost, 2)
    budget_60 = round(0.60 * total_catalog_cost, 2)

    catalog_rows = [
        {
            "ID": m.id,
            "Mitigation Name": m.name,
            "Type": m.raw_type,
            "Mechanism": m.mechanism,
            "Cost (EUR)": f"{m.cost:,.0f}",
            "ATT&CK Course of Action": m.attack_coa,
            "Description": m.description,
        }
        for m in catalog
    ]
    write_csv(catalog_rows, out_dir / "mitigation_catalog.csv")
    write_markdown_table(
        "Candidate Security Mitigation Catalog (network.json)",
        f"Total candidate mitigations: {len(catalog)} | Total catalog cost: EUR {total_catalog_cost:,.0f} | "
        f"30% Budget = EUR {budget_30:,.0f} | 60% Budget = EUR {budget_60:,.0f}.",
        catalog_rows,
        out_dir / "mitigation_catalog.md",
    )

    # Custom subset mode (--apply M07,M10,...)
    if apply_ids:
        by_id = {m.id.upper(): m for m in catalog}
        unknown = [mid for mid in apply_ids if mid not in by_id]
        if unknown:
            raise ValueError(f"Unknown mitigation ID(s): {unknown}. Valid IDs: {sorted(by_id)}")
        chosen = [by_id[mid] for mid in apply_ids]
        custom_paths, custom_sums = evaluate_subset_on_full_model(
            model, raw_sections, cvss_vectors, chosen
        )
        print(f"\n=== CUSTOM MITIGATION SUBSET APPLIED: {[m.id for m in chosen]} ===")
        print(f"Budget spent: EUR {sum(m.cost for m in chosen):,.0f} / EUR {total_catalog_cost:,.0f}")
        print(f"Total surviving paths: {len(custom_paths)} (from {len(base_paths)})")
        for s in custom_sums:
            print(
                f"  [{s['Scenario']} -> {s['Goal ID']} ({s['Target State']})]: "
                f"Paths = {s['Path Count']} | Risk = {s['Target Risk (Max)']:.4f}"
            )
        return

    # Solve 30% and 60% budget optimization problems (Greedy vs. Exact Branch-and-Bound)
    sigs, sg_pairs = build_path_signatures(base_paths, nodes_dict, model)
    evaluate_mask = build_bitmask_evaluator(sigs, sg_pairs, catalog, host_to_zone, mtao_min=1.0)

    greedy_30, t_g30 = solve_greedy_selection(catalog, budget_30, evaluate_mask)
    exact_30, t_e30 = solve_exact_branch_and_bound(catalog, budget_30, evaluate_mask)

    greedy_60, t_g60 = solve_greedy_selection(catalog, budget_60, evaluate_mask)
    exact_60, t_e60 = solve_exact_branch_and_bound(catalog, budget_60, evaluate_mask)

    strategies: list[tuple[str, str, float, list[Mitigation], float]] = [
        ("Baseline (0%)", "None", 0.0, [], 0.0),
        ("30% Budget — Greedy", "Greedy (Max ΔRisk/Cost)", budget_30, greedy_30, t_g30),
        ("30% Budget — Exact Optimal", "Exact Branch-and-Bound", budget_30, exact_30, t_e30),
        ("60% Budget — Greedy", "Greedy (Max ΔRisk/Cost)", budget_60, greedy_60, t_g60),
        ("60% Budget — Exact Optimal", "Exact Branch-and-Bound", budget_60, exact_60, t_e60),
    ]

    comparison_rows: list[dict[str, Any]] = []
    strategy_results: dict[str, Any] = {}
    base_risk_lookup = {(s["Scenario"], s["Goal ID"]): s["Target Risk (Max)"] for s in base_summaries}
    base_path_lookup = {(s["Scenario"], s["Goal ID"]): s["Path Count"] for s in base_summaries}
    base_total_risk = round(sum(base_risk_lookup.values()), 4)

    for label, algo, b_cap, chosen_list, solve_ms in strategies:
        if not chosen_list:
            paths_res, sums_res = base_paths, base_summaries
        else:
            paths_res, sums_res = evaluate_subset_on_full_model(
                model, raw_sections, cvss_vectors, chosen_list
            )

        spent = sum(m.cost for m in chosen_list)
        tot_risk = round(sum(s["Target Risk (Max)"] for s in sums_res), 4)
        tot_paths = len(paths_res)
        risk_red_pct = ((base_total_risk - tot_risk) / base_total_risk * 100.0) if base_total_risk else 0.0
        paths_cut_pct = ((len(base_paths) - tot_paths) / len(base_paths) * 100.0) if base_paths else 0.0

        strategy_results[label] = {
            "algorithm": algo,
            "budget_cap": b_cap,
            "budget_spent": spent,
            "budget_pct_of_total": round(spent / total_catalog_cost * 100.0, 2),
            "selected_ids": [m.id for m in chosen_list],
            "solve_ms": round(solve_ms, 3),
            "total_target_risk": tot_risk,
            "risk_reduction_pct": round(risk_red_pct, 2),
            "surviving_paths": tot_paths,
            "paths_broken_pct": round(paths_cut_pct, 2),
            "per_goal": sums_res,
        }

        for s in sums_res:
            key = (s["Scenario"], s["Goal ID"])
            b_r = base_risk_lookup[key]
            b_p = base_path_lookup[key]
            comparison_rows.append(
                {
                    "Strategy": label,
                    "Scenario": s["Scenario"],
                    "Goal ID": s["Goal ID"],
                    "Target State": s["Target State"],
                    "Baseline Risk": f"{b_r:.4f}",
                    "Post-Mitigation Risk": f"{s['Target Risk (Max)']:.4f}",
                    "Risk Reduction (%)": f"{((b_r - s['Target Risk (Max)']) / b_r * 100.0) if b_r else 0.0:.1f}%",
                    "Baseline Paths": b_p,
                    "Surviving Paths": s["Path Count"],
                    "Budget Spent": f"EUR {spent:,.0f} / {total_catalog_cost:,.0f} ({spent / total_catalog_cost * 100.0:.1f}%)",
                    "Selected Mitigations": ", ".join(m.id for m in chosen_list) or "None",
                }
            )

    write_csv(comparison_rows, out_dir / "mitigation_comparison.csv")
    write_markdown_table(
        "Before-and-After Mitigation Comparison (30% & 60% Budgets: Greedy vs. Exact Optimal)",
        f"Total mitigation catalog cost = EUR {total_catalog_cost:,.0f} (30% cap = EUR {budget_30:,.0f}, 60% cap = EUR {budget_60:,.0f}).",
        comparison_rows,
        out_dir / "mitigation_comparison.md",
    )

    # Critical Vulnerability / Edge Ranking
    critical_rows = analyze_critical_elements(base_paths, nodes_dict, cvss_vectors, base_total_risk)
    write_csv(critical_rows, out_dir / "critical_elements_ranking.csv")
    write_markdown_table(
        "Critical Vulnerability & Edge Ranking (Paths Broken vs. CVSS Base Score)",
        "Ranks every active CVE, misconfiguration, and trust link by total attack paths broken "
        "and standalone target risk reduction.",
        critical_rows,
        out_dir / "critical_elements_ranking.md",
    )

    # Residual Risk & Task 2 STRIDE Coverage
    residual_rows = analyze_residual_stride_threats(out_dir / "stride_threats.csv", exact_60)
    write_csv(residual_rows, out_dir / "residual_stride_risk.csv")
    write_markdown_table(
        "Residual Risk & Task 2 STRIDE Coverage Analysis (Post-60% Optimal Portfolio)",
        "Evaluates which Task 2 STRIDE threat categories remain uncovered after applying the "
        "60% Exact Optimal mitigation portfolio and assigns governance treatments.",
        residual_rows,
        out_dir / "residual_stride_risk.md",
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "mitigation_results.json").write_text(
        json.dumps(
            {
                "total_catalog_cost": total_catalog_cost,
                "budget_30": budget_30,
                "budget_60": budget_60,
                "strategies": strategy_results,
                "critical_elements": critical_rows,
                "residual_stride": residual_rows,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    print("\n=== TASK 5: MITIGATION SELECTION & RISK OPTIMIZATION SUMMARY ===")
    print(f"Candidate Mitigations: {len(catalog)} | Total Cost: EUR {total_catalog_cost:,.0f} | 30% = EUR {budget_30:,.0f} | 60% = EUR {budget_60:,.0f}\n")
    for label, info in strategy_results.items():
        print(
            f"  {label:<28} | Spent: EUR {info['budget_spent']:7,.0f} ({info['budget_pct_of_total']:4.1f}%) | "
            f"Total Risk: {info['total_target_risk']:7.4f} (-{info['risk_reduction_pct']:5.1f}%) | "
            f"Paths: {info['surviving_paths']:6d} (-{info['paths_broken_pct']:5.1f}%) | "
            f"Solve: {info['solve_ms']:6.2f} ms | Set: {info['selected_ids']}"
        )

    print("\nTop 5 Critical Exploits / Links (by Paths Broken):")
    for r in critical_rows[:5]:
        print(
            f"  #{r['Criticality Rank']} {r['Element ID']:<15} ({r['Type']:<17}) | "
            f"CVSS={r['CVSS v3 Base']:<18} | Paths Broken={r['Paths Broken']} ({r['Share of All Paths (%)']}) | "
            f"Standalone ΔRisk={r['Standalone Risk Reduction']}"
        )


if __name__ == "__main__":
    main()