#!/usr/bin/env python3
"""
DFD_LEVEL1: Generates the automated Level-1 Data Flow Diagram (PNG + DOT)
and exports a structured DFD element manifest for Task 2 (STRIDE).
"""

from __future__ import annotations

import html
import json
import shutil
import sys
from pathlib import Path
from typing import Any

import graphviz
import networkx as nx

from LOADER import NetworkModel, load_and_validate
from system_model import build_system_graph

# Hierarchical Level-1 process numbering aligned with the Level-0 DFD
PROCESS_LABELS: dict[str, tuple[str, str]] = {
    "H01": ("1.1", "Serve Storefront"),
    "H17": ("1.2", "Process Backend Orders"),
    "H05": ("2.1", "Exchange Partner Files"),
    "H04": ("3.1", "Terminate VPN Sessions"),
    "H03": ("3.2", "Relay Email"),
    "H06": ("3.3", "Proxy Intranet Apps"),
    "H02": ("3.4", "Resolve Public DNS"),
    "H18": ("4.1", "Backup Enterprise Databases"),
    "H19": ("5.1", "Aggregate Audit Logs"),
    "H27": ("5.2", "Visualize Metrics"),
    "H16": ("6.1", "Host Git Repositories"),
    "H23": ("6.2", "Develop Application Code"),
    "H24": ("6.3", "Run Test CMS"),
    "H25": ("6.4", "Execute CI Pipelines"),
    "H13": ("7.1", "Authenticate Directory"),
    "H14": ("7.2", "Serve Shared Files"),
    "H15": ("8.1", "Host Intranet Wiki"),
    "H20": ("9.1", "Store Customer Data"),
    "H21": ("9.2", "Store Finance Data"),
    "H22": ("9.3", "Store HR Data"),
    "H07": ("10.1", "Operate Reception Endpoint"),
    "H08": ("10.2", "Operate Finance Endpoint"),
    "H09": ("10.3", "Operate Engineer Endpoint"),
    "H10": ("10.4", "Operate HR Endpoint"),
    "H11": ("10.5", "Administer Systems (Admin WS)"),
    "H12": ("10.6", "Print Office Documents"),
    "H26": ("11.1", "Broker Admin SSH Sessions"),
}

ZONE_ORDER = [
    "internet",
    "dmz",
    "corp-lan",
    "server-lan",
    "dev-lan",
    "db-zone",
    "mgmt",
]


def extract_dfd_elements(model: NetworkModel, sys_graph: nx.MultiDiGraph) -> dict[str, Any]:
    """Build a structured inventory of DFD elements and flows for rendering and STRIDE."""
    external_entities: list[dict[str, Any]] = []
    processes: list[dict[str, Any]] = []
    data_stores: list[dict[str, Any]] = []
    flows: list[dict[str, Any]] = []

    # 1. External Entities
    for node_id, attrs in sys_graph.nodes(data=True):
        if attrs.get("node_type") == "external":
            ext_id = attrs["external_id"]
            external_entities.append(
                {
                    "id": ext_id,
                    "dfd_type": "external_entity",
                    "label": ext_id,
                    "zone": "internet",
                    "trusted": False,
                }
            )

    # 2. Processes (Hosts) & Data Stores (Host data_assets)
    for host_id in sorted(model.hosts.keys()):
        host = model.hosts[host_id]
        proc_num, verb_obj = PROCESS_LABELS.get(host_id, (f"P_{host_id}", f"Run {host.name}"))
        net_services = [f"{s.name}:{s.port}" for s in host.services if s.port > 0]
        local_services = [s.name for s in host.services if s.port == 0]
        trusted = model.zones[host.zone].trusted

        processes.append(
            {
                "id": host_id,
                "dfd_type": "process",
                "process_number": proc_num,
                "name": verb_obj,
                "host_name": host.name,
                "zone": host.zone,
                "trusted": trusted,
                "criticality": host.criticality,
                "network_services": net_services,
                "local_services": local_services,
            }
        )

        if host.data_assets:
            ds_id = f"D_{host_id}"
            data_stores.append(
                {
                    "id": ds_id,
                    "dfd_type": "data_store",
                    "host_id": host_id,
                    "assets": list(host.data_assets),
                    "zone": host.zone,
                    "trusted": trusted,
                }
            )
            # Local read/write DFD flows between process and its data store
            flows.append(
                {
                    "id": f"{host_id}_WRITE_{ds_id}",
                    "kind": "store_access",
                    "src": host_id,
                    "src_type": "process",
                    "dst": ds_id,
                    "dst_type": "data_store",
                    "label": f"write ({', '.join(host.data_assets)})",
                    "protocol": "LOCAL_IO",
                    "src_zone": host.zone,
                    "dst_zone": host.zone,
                    "crosses_zone": False,
                    "crosses_trust_boundary": False,
                }
            )
            flows.append(
                {
                    "id": f"{ds_id}_READ_{host_id}",
                    "kind": "store_access",
                    "src": ds_id,
                    "src_type": "data_store",
                    "dst": host_id,
                    "dst_type": "process",
                    "label": f"read ({', '.join(host.data_assets)})",
                    "protocol": "LOCAL_IO",
                    "src_zone": host.zone,
                    "dst_zone": host.zone,
                    "crosses_zone": False,
                    "crosses_trust_boundary": False,
                }
            )

    # 3. Primary Declared Data Flows (F1..F10)
    declared_pairs: set[tuple[str, str]] = set()
    for df in model.data_flows.values():
        src_zone = "internet" if df.src.startswith("ext-") else model.hosts[df.src].zone
        dst_zone = "internet" if df.dst.startswith("ext-") else model.hosts[df.dst].zone
        src_type = "external_entity" if df.src.startswith("ext-") else "process"
        dst_type = "external_entity" if df.dst.startswith("ext-") else "process"
        declared_pairs.add((df.src, df.dst))

        flows.append(
            {
                "id": df.id,
                "kind": "data_flow",
                "src": df.src,
                "src_type": src_type,
                "dst": df.dst,
                "dst_type": dst_type,
                "label": f"[{df.id}] {df.data} ({df.protocol})",
                "data": df.data,
                "protocol": df.protocol,
                "src_zone": src_zone,
                "dst_zone": dst_zone,
                "crosses_zone": src_zone != dst_zone,
                "crosses_trust_boundary": (
                    model.zones[src_zone].trusted != model.zones[dst_zone].trusted
                ),
            }
        )

    # 4. Firewall-permitted service flows not already covered by F1..F10
    #    (kept distinct as 'firewall_service_flow' so isolated hosts connect cleanly)
    fw_edge_ports: dict[tuple[str, str], set[int]] = {}
    for u, v, attrs in sys_graph.edges(data=True):
        if attrs.get("edge_type") != "FIREWALL_ALLOW":
            continue
        if not (u.startswith("host:") and v.startswith("host:")):
            continue
        src_h = u.split(":", 1)[1]
        dst_h = v.split(":", 1)[1]
        if (src_h, dst_h) in declared_pairs:
            continue
        dst_open_ports = {s.port for s in model.hosts[dst_h].services if s.port > 0}
        matched_ports = set(attrs["ports"]) & dst_open_ports
        if matched_ports:
            fw_edge_ports.setdefault((src_h, dst_h), set()).update(matched_ports)

    for (src_h, dst_h), ports in sorted(fw_edge_ports.items()):
        src_zone = model.hosts[src_h].zone
        dst_zone = model.hosts[dst_h].zone
        svc_names = [
            f"{s.name}:{s.port}"
            for s in model.hosts[dst_h].services
            if s.port in ports
        ]
        flows.append(
            {
                "id": f"FW_{src_h}_{dst_h}",
                "kind": "firewall_service_flow",
                "src": src_h,
                "src_type": "process",
                "dst": dst_h,
                "dst_type": "process",
                "label": ", ".join(svc_names),
                "protocol": "TCP",
                "ports": sorted(ports),
                "src_zone": src_zone,
                "dst_zone": dst_zone,
                "crosses_zone": src_zone != dst_zone,
                "crosses_trust_boundary": (
                    model.zones[src_zone].trusted != model.zones[dst_zone].trusted
                ),
            }
        )

    return {
        "external_entities": external_entities,
        "processes": processes,
        "data_stores": data_stores,
        "flows": flows,
    }


def render_level1_dfd(
    model: NetworkModel,
    dfd: dict[str, Any],
    out_png: Path,
    include_fw_flows: bool = True,
) -> Path:
    """Build a Graphviz Digraph with zone trust-boundary clusters and export as PNG."""
    dot = graphviz.Digraph(
        name="ACME_Level1_DFD",
        format="png",
        engine="dot",
    )
    dot.attr(
        rankdir="LR",
        splines="polyline",
        nodesep="0.45",
        ranksep="1.05",
        dpi="200",
        bgcolor="white",
        fontname="Helvetica",
        label=f"{model.metadata['name']} — Level-1 Data Flow Diagram (Automated)",
        labelloc="t",
        fontsize="16",
    )
    dot.attr("node", fontname="Helvetica", fontsize="10")
    dot.attr("edge", fontname="Helvetica", fontsize="8.5")

    ext_by_zone: dict[str, list[dict[str, Any]]] = {}
    for ext in dfd["external_entities"]:
        ext_by_zone.setdefault(ext["zone"], []).append(ext)

    proc_by_zone: dict[str, list[dict[str, Any]]] = {}
    for proc in dfd["processes"]:
        proc_by_zone.setdefault(proc["zone"], []).append(proc)

    ds_by_zone: dict[str, list[dict[str, Any]]] = {}
    for ds in dfd["data_stores"]:
        ds_by_zone.setdefault(ds["zone"], []).append(ds)

    ordered_zones = [z for z in ZONE_ORDER if z in model.zones] + [
        z for z in model.zones if z not in ZONE_ORDER
    ]

    for z_id in ordered_zones:
        zone = model.zones[z_id]
        cluster_name = f"cluster_{z_id.replace('-', '_')}"
        trust_tag = "TRUSTED" if zone.trusted else "UNTRUSTED"
        border_color = "#2E7D32" if zone.trusted else "#C62828"
        bg_color = "#F7FBF8" if zone.trusted else "#FFF8F8"

        with dot.subgraph(name=cluster_name) as sub:
            sub.attr(
                label=f"TRUST BOUNDARY: {z_id} [{trust_tag}]",
                style="dashed,rounded",
                penwidth="2.0",
                color=border_color,
                bgcolor=bg_color,
                fontcolor=border_color,
                fontsize="11",
            )

            # External entities (rectangles)
            for ext in ext_by_zone.get(z_id, []):
                sub.node(
                    ext["id"],
                    label=f"{ext['id']}\n[External Entity]",
                    shape="box",
                    style="filled,bold",
                    fillcolor="#E3EDF7",
                    color="#1E4E79",
                )

            # Processes (ovals/ellipses per DFD standard)
            for proc in proc_by_zone.get(z_id, []):
                svc_str = ", ".join(proc["network_services"]) or "local-only"
                label = (
                    f"{proc['process_number']} {proc['name']}\n"
                    f"({proc['id']}: {proc['host_name']})\n"
                    f"[{svc_str}]"
                )
                sub.node(
                    proc["id"],
                    label=label,
                    shape="ellipse",
                    style="filled",
                    fillcolor="#FFFDF0",
                    color="#7A5C00",
                    penwidth="1.4",
                )

            # Data stores (parallel-line open-ended boxes via HTML SIDES="TB")
            for ds in ds_by_zone.get(z_id, []):
                assets_escaped = html.escape(", ".join(ds["assets"]))
                ds_id_escaped = html.escape(ds["id"])
                html_label = (
                    '<<TABLE BORDER="0" CELLBORDER="1" CELLSPACING="0" CELLPADDING="5">'
                    f'<TR><TD SIDES="TB" BGCOLOR="#E8F5E9" COLOR="#1B5E20">'
                    f'<FONT POINT-SIZE="9"><B>{ds_id_escaped}</B><BR/>{assets_escaped}</FONT>'
                    "</TD></TR></TABLE>>"
                )
                sub.node(ds["id"], label=html_label, shape="plaintext")

    # Edges
    for flow in dfd["flows"]:
        kind = flow["kind"]
        if kind == "store_access":
            # Render local read/write as a compact bidirectional pair or subtle green edge
            if flow["src_type"] == "process":
                dot.edge(
                    flow["src"],
                    flow["dst"],
                    label="read / write",
                    dir="both",
                    color="#2E7D32",
                    fontcolor="#1B5E20",
                    style="solid",
                    penwidth="1.0",
                )
        elif kind == "data_flow":
            if flow["crosses_trust_boundary"]:
                color = "#C62828"
                penwidth = "2.2"
            elif flow["crosses_zone"]:
                color = "#1565C0"
                penwidth = "1.8"
            else:
                color = "#37474F"
                penwidth = "1.6"

            dot.edge(
                flow["src"],
                flow["dst"],
                label=flow["label"],
                color=color,
                fontcolor=color,
                style="solid",
                penwidth=penwidth,
            )
        elif kind == "firewall_service_flow" and include_fw_flows:
            dot.edge(
                flow["src"],
                flow["dst"],
                label=flow["label"],
                color="#90A4AE",
                fontcolor="#607D8B",
                style="dashed",
                penwidth="0.9",
            )

    out_png.parent.mkdir(parents=True, exist_ok=True)
    dot_source_path = out_png.with_suffix(".dot")
    dot_source_path.write_text(dot.source, encoding="utf-8")

    if shutil.which("dot") is None:
        raise RuntimeError(
            f"Graphviz 'dot' executable not found on PATH. Saved DOT source to {dot_source_path}; "
            "install Graphviz system binaries to render PNG."
        )

    rendered = Path(dot.render(filename=out_png.stem, directory=str(out_png.parent), cleanup=True))
    return rendered


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python script/dfd_level1.py <network.json> [out_dir]", file=sys.stderr)
        sys.exit(2)

    out_dir = Path(sys.argv[2]) if len(sys.argv) >= 3 else Path("output")
    model = load_and_validate(sys.argv[1])
    sys_graph = build_system_graph(model)
    dfd = extract_dfd_elements(model, sys_graph)

    elements_json = out_dir / "dfd_level1_elements.json"
    out_dir.mkdir(parents=True, exist_ok=True)
    elements_json.write_text(json.dumps(dfd, indent=2), encoding="utf-8")

    png_path = render_level1_dfd(model, dfd, out_dir / "dfd_level1.png", include_fw_flows=True)
    print(f"[OK] Level-1 DFD PNG exported to: {png_path}")
    print(f"[OK] Level-1 DFD element manifest exported to: {elements_json}")
    print(
        f"     External entities: {len(dfd['external_entities'])} | "
        f"Processes: {len(dfd['processes'])} | "
        f"Data stores: {len(dfd['data_stores'])} | "
        f"Flows: {len(dfd['flows'])}"
    )


if __name__ == "__main__":
    main()
