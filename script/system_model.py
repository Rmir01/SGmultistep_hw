#!/usr/bin/env python3
"""
SYSTEM_MODEL: Builds a typed MultiDiGraph of zones, hosts, services, external entities,
data flows, trust relations, and firewall-permitted links from a validated NetworkModel.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import networkx as nx

from LOADER import Host, NetworkModel, load_and_validate


def _endpoint_node_id(endpoint: str) -> str:
    """Map a data_flow endpoint ('H01' or 'ext-customer') to its canonical graph node ID."""
    return f"external:{endpoint}" if endpoint.startswith("ext-") else f"host:{endpoint}"


def _endpoint_zone(endpoint: str, hosts: dict[str, Host]) -> str:
    """Return the security zone ID for a host or external entity."""
    if endpoint.startswith("ext-"):
        return "internet"
    return hosts[endpoint].zone


def _expand_zone_hosts(zone_id: str, host_selector: str, hosts: dict[str, Host]) -> list[str]:
    """Resolve '*' or a specific host ID within a zone into a list of host IDs."""
    if host_selector != "*":
        return [host_selector]
    if zone_id == "internet":
        return []
    return [h.id for h in hosts.values() if h.zone == zone_id]


def build_system_graph(model: NetworkModel) -> nx.MultiDiGraph:
    """Construct the heterogeneous system topology graph from a validated NetworkModel."""
    g = nx.MultiDiGraph(
        name=model.metadata["name"],
        version=model.metadata["version"],
        cvss_version=model.metadata["cvss_version"],
    )

    # 1. Zone nodes
    for zone in model.zones.values():
        g.add_node(
            f"zone:{zone.id}",
            node_type="zone",
            zone_id=zone.id,
            trusted=zone.trusted,
        )

    # 2. Host nodes + Zone -> Host containment edges + Service nodes + Host -> Service edges
    for host in model.hosts.values():
        host_node = f"host:{host.id}"
        g.add_node(
            host_node,
            node_type="host",
            host_id=host.id,
            name=host.name,
            zone=host.zone,
            trusted=model.zones[host.zone].trusted,
            os=host.os,
            role=host.role,
            criticality=host.criticality,
            accounts=[{"user": a.user, "privilege": a.privilege} for a in host.accounts],
            data_assets=list(host.data_assets),
            vulnerabilities=[{"cve": v.cve, "service": v.service} for v in host.vulnerabilities],
            misconfigurations=[
                {"id": m.id, "description": m.description, "service": m.service, "grants": m.grants}
                for m in host.misconfigurations
            ],
        )
        g.add_edge(f"zone:{host.zone}", host_node, edge_type="CONTAINS")

        for svc in host.services:
            svc_node = f"service:{host.id}:{svc.name}"
            g.add_node(
                svc_node,
                node_type="service",
                host_id=host.id,
                zone=host.zone,
                name=svc.name,
                product=svc.product,
                version=svc.version,
                port=svc.port,
                exposure="local" if svc.port == 0 else "network",
            )
            g.add_edge(host_node, svc_node, edge_type="CONTAINS")

    # 3. External entities and intended Data Flows (F1..F10)
    for flow in model.data_flows.values():
        for ep in (flow.src, flow.dst):
            if ep.startswith("ext-"):
                ext_node = f"external:{ep}"
                if ext_node not in g:
                    g.add_node(
                        ext_node,
                        node_type="external",
                        external_id=ep,
                        zone="internet",
                        trusted=False,
                    )
                    g.add_edge("zone:internet", ext_node, edge_type="CONTAINS")

        src_node = _endpoint_node_id(flow.src)
        dst_node = _endpoint_node_id(flow.dst)
        src_zone = _endpoint_zone(flow.src, model.hosts)
        dst_zone = _endpoint_zone(flow.dst, model.hosts)

        g.add_edge(
            src_node,
            dst_node,
            key=f"flow:{flow.id}",
            edge_type="DATA_FLOW",
            flow_id=flow.id,
            protocol=flow.protocol,
            data=flow.data,
            src_zone=src_zone,
            dst_zone=dst_zone,
            crosses_zone=src_zone != dst_zone,
            crosses_trust_boundary=(
                model.zones[src_zone].trusted != model.zones[dst_zone].trusted
            ),
        )

    # 4. Trust Relations (T1..T9)
    for tr in model.trust_relations.values():
        g.add_edge(
            f"host:{tr.from_host}",
            f"host:{tr.to_host}",
            key=f"trust:{tr.id}",
            edge_type="TRUST",
            trust_id=tr.id,
            trust_type=tr.type,
            grants=tr.grants,
            requires=tr.requires,
        )

    # 5. Firewall-permitted host/service edges (for Reachability Matrix & shadow-flow checks)
    external_nodes = [
        n for n, attrs in g.nodes(data=True) if attrs.get("node_type") == "external"
    ]
    for rule_idx, rule in enumerate(model.firewall_rules):
        if rule.action != "allow":
            continue

        if rule.src_zone == "internet" and rule.src_host == "*":
            src_nodes = external_nodes or ["zone:internet"]
        else:
            src_nodes = [
                f"host:{hid}"
                for hid in _expand_zone_hosts(rule.src_zone, rule.src_host, model.hosts)
            ]

        if rule.dst_zone == "internet" and rule.dst_host == "*":
            dst_nodes = external_nodes or ["zone:internet"]
        else:
            dst_nodes = [
                f"host:{hid}"
                for hid in _expand_zone_hosts(rule.dst_zone, rule.dst_host, model.hosts)
            ]

        for s_node in src_nodes:
            for d_node in dst_nodes:
                if s_node == d_node:
                    continue
                g.add_edge(
                    s_node,
                    d_node,
                    key=f"fw:{rule_idx}:{s_node}->{d_node}",
                    edge_type="FIREWALL_ALLOW",
                    ports=list(rule.ports),
                    src_zone=rule.src_zone,
                    dst_zone=rule.dst_zone,
                )

    return g


def summarize_graph(g: nx.MultiDiGraph) -> dict[str, Any]:
    """Compute node/edge counts and highlight firewall links without a backing data_flow."""
    node_counts: dict[str, int] = {}
    for _, attrs in g.nodes(data=True):
        ntype = attrs["node_type"]
        node_counts[ntype] = node_counts.get(ntype, 0) + 1

    edge_counts: dict[str, int] = {}
    flow_pairs: set[tuple[str, str]] = set()
    fw_pairs: set[tuple[str, str]] = set()

    for u, v, attrs in g.edges(data=True):
        etype = attrs["edge_type"]
        edge_counts[etype] = edge_counts.get(etype, 0) + 1
        if etype == "DATA_FLOW":
            flow_pairs.add((u, v))
        elif etype == "FIREWALL_ALLOW" and u.startswith("host:") and v.startswith("host:"):
            fw_pairs.add((u, v))

    unbacked_fw_links = sorted(fw_pairs - flow_pairs)
    return {
        "total_nodes": g.number_of_nodes(),
        "total_edges": g.number_of_edges(),
        "nodes_by_type": node_counts,
        "edges_by_type": edge_counts,
        "host_firewall_pairs_without_data_flow": len(unbacked_fw_links),
    }


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python script/system_model.py <network.json> [out_graph.json]", file=sys.stderr)
        sys.exit(2)

    model = load_and_validate(sys.argv[1])
    graph = build_system_graph(model)
    summary = summarize_graph(graph)

    print("[OK] System graph constructed:")
    print(f"     Nodes ({summary['total_nodes']}): {summary['nodes_by_type']}")
    print(f"     Edges ({summary['total_edges']}): {summary['edges_by_type']}")
    print(
        f"     Host-to-host firewall pairs without a declared data_flow: "
        f"{summary['host_firewall_pairs_without_data_flow']}"
    )

    if len(sys.argv) == 3:
        out_path = Path(sys.argv[2])
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = nx.node_link_data(graph, edges="edges")
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"[OK] Serialized graph to {out_path}")


if __name__ == "__main__":
    main()
