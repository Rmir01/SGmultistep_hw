#!/usr/bin/env python3
"""
REACHABILITY: Computes the network and service reachability matrix from
firewall rules, zone topology, listening services, data flows, and trust relations.
Exports CSV (human-readable matrix) and JSON (for Task 4 Attack Graph generation).
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path
from typing import Any

from LOADER import NetworkModel, load_and_validate

TRUSTED_LAN_ZONES = {"corp-lan", "server-lan", "dev-lan", "db-zone", "mgmt"}

PROTOCOL_DEFAULT_PORTS: dict[str, int] = {
    "FTP": 21,
    "SSH": 22,
    "SMTP": 25,
    "DNS": 53,
    "HTTP": 80,
    "LDAP": 389,
    "HTTPS": 443,
    "SMB": 445,
    "MYSQL": 3306,
    "RDP": 3389,
    "POSTGRESQL": 5432,
}


def _entity_zone(entity: str, model: NetworkModel) -> str:
    return "internet" if entity == "internet" else model.hosts[entity].zone


def _matches_rule_endpoint(entity: str, rule_zone: str, rule_host: str, model: NetworkModel) -> bool:
    if _entity_zone(entity, model) != rule_zone:
        return False
    if rule_host == "*":
        return True
    return entity == rule_host


def build_reachability_matrix(
    model: NetworkModel,
    allow_intra_trusted_lan: bool = True,
) -> dict[str, Any]:
    """
    Compute directed reachability for all pairs (src, dst) across ['internet', 'H01'..'H27'].
    """
    entities = ["internet"] + sorted(model.hosts.keys())

    trusts_by_pair: dict[tuple[str, str], list[str]] = {}
    for tr in model.trust_relations.values():
        trusts_by_pair.setdefault((tr.from_host, tr.to_host), []).append(
            f"{tr.id}:{tr.type}->{tr.grants}"
        )

    flows_by_pair: dict[tuple[str, str], list[str]] = {}
    flow_ports_by_pair: dict[tuple[str, str], set[int]] = {}
    for df in model.data_flows.values():
        src_ep = "internet" if df.src.startswith("ext-") else df.src
        dst_ep = "internet" if df.dst.startswith("ext-") else df.dst
        flows_by_pair.setdefault((src_ep, dst_ep), []).append(f"{df.id}:{df.protocol}")
        default_port = PROTOCOL_DEFAULT_PORTS.get(df.protocol.upper())
        if default_port is not None:
            flow_ports_by_pair.setdefault((src_ep, dst_ep), set()).add(default_port)

    matrix: dict[str, dict[str, dict[str, Any]]] = {src: {} for src in entities}

    for src in entities:
        src_zone = _entity_zone(src, model)
        for dst in entities:
            if src == dst:
                matrix[src][dst] = {
                    "reachable": False,
                    "allowed_ports": [],
                    "reachable_services": [],
                    "trusts": [],
                    "data_flows": [],
                    "label": "-",
                }
                continue

            dst_zone = _entity_zone(dst, model)
            allowed_ports: set[int] = set()
            explicit_host_ports: set[int] = set()

            # 1. Explicit firewall rules (default-deny)
            for rule in model.firewall_rules:
                if rule.action != "allow":
                    continue
                if _matches_rule_endpoint(src, rule.src_zone, rule.src_host, model) and (
                    _matches_rule_endpoint(dst, rule.dst_zone, rule.dst_host, model)
                ):
                    allowed_ports.update(rule.ports)
                    if rule.src_host != "*" or rule.dst_host != "*":
                        explicit_host_ports.update(rule.ports)

            # 2. Intra-zone switched LAN connectivity for trusted internal zones
            if (
                allow_intra_trusted_lan
                and src != "internet"
                and dst != "internet"
                and src_zone == dst_zone
                and src_zone in TRUSTED_LAN_ZONES
            ):
                for svc in model.hosts[dst].services:
                    if svc.port > 0:
                        allowed_ports.add(svc.port)

            # 3. Match permitted ports with active services on destination, plus
            #    ports backed by declared data_flows / host-specific rules when omitted in JSON
            reachable_services: list[str] = []
            if dst == "internet":
                for p in sorted(allowed_ports):
                    proto = "https" if p == 443 else ("http" if p == 80 else "tcp")
                    reachable_services.append(f"{proto}:{p}")
            else:
                declared_by_port = {
                    svc.port: svc.name for svc in model.hosts[dst].services if svc.port > 0
                }
                implied_ports = allowed_ports & flow_ports_by_pair.get((src, dst), set())
                for p in sorted(allowed_ports):
                    if p in declared_by_port:
                        reachable_services.append(f"{declared_by_port[p]}:{p}")
                    elif p in implied_ports:
                        proto = "ssh" if p == 22 else "tcp"
                        reachable_services.append(f"{proto}:{p} (flow-implied)")

            pair_trusts = trusts_by_pair.get((src, dst), [])
            pair_flows = flows_by_pair.get((src, dst), [])
            is_reachable = len(reachable_services) > 0

            if is_reachable:
                details = list(reachable_services)
                if pair_trusts:
                    details.append(f"trust={','.join(t.split(':')[0] for t in pair_trusts)}")
                label = f"1 ({'; '.join(details)})"
            else:
                label = "0"

            matrix[src][dst] = {
                "reachable": is_reachable,
                "allowed_ports": sorted(allowed_ports),
                "reachable_services": reachable_services,
                "trusts": pair_trusts,
                "data_flows": pair_flows,
                "label": label,
            }

    return {"entities": entities, "matrix": matrix}


def export_reachability(rm: dict[str, Any], out_dir: Path) -> tuple[Path, Path]:
    """Write the reachability matrix to CSV and JSON."""
    out_dir.mkdir(parents=True, exist_ok=True)
    entities: list[str] = rm["entities"]
    matrix = rm["matrix"]

    csv_path = out_dir / "reachability_matrix.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["SRC \\ DST"] + entities)
        for src in entities:
            row = [src] + [matrix[src][dst]["label"] for dst in entities]
            writer.writerow(row)

    json_path = out_dir / "reachability_matrix.json"
    json_path.write_text(json.dumps(rm, indent=2), encoding="utf-8")
    return csv_path, json_path


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python script/reachability.py <network.json> [out_dir]", file=sys.stderr)
        sys.exit(2)

    out_dir = Path(sys.argv[2]) if len(sys.argv) >= 3 else Path("output")
    model = load_and_validate(sys.argv[1])
    rm = build_reachability_matrix(model, allow_intra_trusted_lan=True)
    csv_path, json_path = export_reachability(rm, out_dir)

    entities = rm["entities"]
    matrix = rm["matrix"]
    reachable_pairs = [
        (s, d) for s in entities for d in entities if matrix[s][d]["reachable"]
    ]
    internet_targets = [d for d in entities if matrix["internet"][d]["reachable"]]
    h22_inbound = [s for s in entities if matrix[s]["H22"]["reachable"]]

    print(f"[OK] Reachability matrix exported to: {csv_path} and {json_path}")
    print(f"     Directed reachable pairs: {len(reachable_pairs)} / {len(entities) * (len(entities) - 1)}")
    print(f"     Directly reachable from internet: {internet_targets}")
    print(f"     Inbound reachability to H22 (db-hr): {h22_inbound}")
    print(f"     Shadow firewall check — H01 -> H20: {matrix['H01']['H20']['label']}")


if __name__ == "__main__":
    main()
