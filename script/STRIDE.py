#!/usr/bin/env python3
"""
STRIDE: Automated STRIDE-per-Element threat elicitation over the Level-1 DFD,
filtered by network reachability, active services, CVEs, misconfigurations,
and transport protocols so infeasible threats are excluded.

Outputs:
  - output/stride_threats.csv
  - output/stride_threats.json
"""

from __future__ import annotations

import csv
import json
import sys
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from dfd_level1 import extract_dfd_elements
from LOADER import Host, NetworkModel, load_and_validate
from reachability import build_reachability_matrix
from system_model import build_system_graph

VIOLATED_PROPERTY: dict[str, str] = {
    "Spoofing": "Authentication",
    "Tampering": "Integrity",
    "Repudiation": "Non-Repudiation",
    "Information Disclosure": "Confidentiality",
    "Denial of Service": "Availability",
    "Elevation of Privilege": "Authorization",
}

CLEARTEXT_PROTOCOLS = {"HTTP", "FTP", "SMTP", "DNS", "LDAP", "SMB", "MYSQL", "POSTGRESQL", "LOGSTASH"}
ENCRYPTED_PROTOCOLS = {"HTTPS", "SSH"}


@dataclass(frozen=True)
class ThreatEntry:
    id: str
    element: str
    element_id: str
    element_type: str
    zone_context: str
    stride_category: str
    violated_property: str
    description: str
    trust_boundary_crossed: str
    severity: str
    evidence: str


def compute_attacker_reachable_hosts(
    model: NetworkModel, rm: dict[str, Any]
) -> dict[str, set[str]]:
    """
    BFS over reachability + trust edges from attacker scenarios (S1, S2) to identify
    which hosts an adversary can potentially reach (multi-hop upper bound).
    """
    matrix = rm["matrix"]
    adj: dict[str, set[str]] = {e: set() for e in rm["entities"]}

    for src in rm["entities"]:
        for dst in rm["entities"]:
            if src != dst and matrix[src][dst]["reachable"]:
                adj[src].add(dst)

    for tr in model.trust_relations.values():
        adj[tr.from_host].add(tr.to_host)

    reached_by_scenario: dict[str, set[str]] = {}
    for sc in model.attacker_scenarios.values():
        starts: list[str] = []
        if sc.entry_zone == "internet":
            starts.append("internet")
        elif sc.entry_zone:
            starts.extend(h.id for h in model.hosts.values() if h.zone == sc.entry_zone)
        if sc.entry_host:
            starts.append(sc.entry_host)

        visited: set[str] = set()
        queue = deque(starts)
        while queue:
            curr = queue.popleft()
            if curr in visited:
                continue
            visited.add(curr)
            for nxt in adj.get(curr, set()):
                if nxt not in visited:
                    queue.append(nxt)

        reached_by_scenario[sc.id] = {n for n in visited if n != "internet"}

    return reached_by_scenario


def _boundary_label(src_zone: str, dst_zone: str, model: NetworkModel) -> str:
    if src_zone == dst_zone:
        return f"No (intra-zone: {src_zone})"
    src_trusted = model.zones[src_zone].trusted
    dst_trusted = model.zones[dst_zone].trusted
    if src_trusted != dst_trusted:
        return f"Yes ({src_zone} -> {dst_zone})"
    return f"Zone-boundary ({src_zone} -> {dst_zone}, both trusted)"


def _process_severity(host: Host, category: str) -> str:
    has_vuln_or_mc = bool(host.vulnerabilities or host.misconfigurations)
    if category == "Elevation of Privilege":
        if host.criticality >= 4 and has_vuln_or_mc:
            return "Critical"
        return "High" if has_vuln_or_mc else "Medium"
    if category in {"Information Disclosure", "Tampering"}:
        if host.criticality == 5:
            return "Critical"
        if host.criticality >= 3 and has_vuln_or_mc:
            return "High"
        return "Medium"
    if category in {"Spoofing", "Denial of Service"}:
        if host.zone == "dmz" and host.criticality >= 3:
            return "High"
        return "Medium"
    return "Low"


def enumerate_stride_threats(
    model: NetworkModel,
    dfd: dict[str, Any],
    rm: dict[str, Any],
) -> tuple[list[ThreatEntry], list[dict[str, str]]]:
    """
    Enumerate feasible STRIDE threats per DFD element and record pruned infeasible cases.
    """
    threats: list[ThreatEntry] = []
    pruned: list[dict[str, str]] = []
    counter = 1

    def add_threat(
        element: str,
        element_id: str,
        element_type: str,
        zone_context: str,
        category: str,
        description: str,
        trust_boundary_crossed: str,
        severity: str,
        evidence: str,
    ) -> None:
        nonlocal counter
        threats.append(
            ThreatEntry(
                id=f"TH-{counter:03d}",
                element=element,
                element_id=element_id,
                element_type=element_type,
                zone_context=zone_context,
                stride_category=category,
                violated_property=VIOLATED_PROPERTY[category],
                description=description,
                trust_boundary_crossed=trust_boundary_crossed,
                severity=severity,
                evidence=evidence,
            )
        )
        counter += 1

    reached_map = compute_attacker_reachable_hosts(model, rm)
    all_reachable_hosts = set().union(*reached_map.values()) if reached_map else set()
    matrix = rm["matrix"]

    # Pre-index inbound flows and inbound trusts per host
    inbound_flows_by_dst: dict[str, list[dict[str, Any]]] = {}
    for fl in dfd["flows"]:
        if fl["kind"] in {"data_flow", "firewall_service_flow"}:
            inbound_flows_by_dst.setdefault(fl["dst"], []).append(fl)

    inbound_trusts_by_dst: dict[str, list[Any]] = {}
    for tr in model.trust_relations.values():
        inbound_trusts_by_dst.setdefault(tr.to_host, []).append(tr)

    # ------------------------------------------------------------------
    # 1. EXTERNAL ENTITIES (STRIDE-per-Element: Spoofing, Repudiation)
    # ------------------------------------------------------------------
    for ext in dfd["external_entities"]:
        ext_id = ext["id"]
        outgoing = [fl for fl in dfd["flows"] if fl["src"] == ext_id and fl["kind"] == "data_flow"]
        targets = ", ".join(f"{fl['dst']} ({fl['data']})" for fl in outgoing)
        el_label = f"ExternalEntity {ext_id}"

        add_threat(
            element=el_label,
            element_id=ext_id,
            element_type="external_entity",
            zone_context="internet -> dmz",
            category="Spoofing",
            description=(
                f"An adversary on the internet impersonates {ext_id} to initiate unauthorized "
                f"sessions toward {targets}."
            ),
            trust_boundary_crossed="Yes (internet -> dmz)",
            severity="High" if ext_id == "ext-employee" else "Medium",
            evidence=f"Untrusted internet terminator interacting with DMZ ({targets})",
        )
        add_threat(
            element=el_label,
            element_id=ext_id,
            element_type="external_entity",
            zone_context="internet -> dmz",
            category="Repudiation",
            description=(
                f"Malicious or disputed transactions submitted by {ext_id} to {targets} "
                f"cannot be cryptographically attributed to a verified identity."
            ),
            trust_boundary_crossed="Yes (internet -> dmz)",
            severity="Medium",
            evidence=f"External input crossing internet -> dmz boundary ({targets})",
        )

    # ------------------------------------------------------------------
    # 2. PROCESSES (Hosts H01..H27: S, T, R, I, D, E filtered by feasibility)
    # ------------------------------------------------------------------
    for proc in dfd["processes"]:
        hid = proc["id"]
        host = model.hosts[hid]
        el_label = f"Process {proc['process_number']} ({hid}: {host.name})"
        in_flows = inbound_flows_by_dst.get(hid, [])
        crosses_tb = any(fl["crosses_trust_boundary"] for fl in in_flows)
        tb_str = (
            "Yes (untrusted -> trusted)"
            if crosses_tb
            else ("Yes (internet -> dmz)" if host.zone == "dmz" else f"No (intra-zone: {host.zone})")
        )

        # Feasibility Gate A: Is the host reachable at all from any attacker scenario?
        if hid not in all_reachable_hosts:
            pruned.append(
                {
                    "element": el_label,
                    "reason": (
                        f"Host {hid} has zero network-listening ports ({proc['network_services'] or 'none'}), "
                        f"zero inbound trust edges, and is unreachable from both S1 (internet) and S2 (H10)."
                    ),
                }
            )
            continue

        cve_list = [v.cve for v in host.vulnerabilities]
        mc_list = [f"{m.id} ({m.description})" for m in host.misconfigurations]
        in_trusts = inbound_trusts_by_dst.get(hid, [])
        net_svcs = [s for s in host.services if s.port > 0]

        # S - Spoofing (feasible when host accepts network auth/connections or has weak auth)
        if net_svcs or in_trusts:
            if any(m.id == "MC2" for m in host.misconfigurations):
                s_desc = (
                    f"Brute-force or credential stuffing against SSH password authentication (MC2, no lockout) "
                    f"on {hid} ({host.name}) allows an attacker to spoof an administrative operator."
                )
                s_sev = "Critical"
            elif any(v.cve == "CVE-2012-2122" for v in host.vulnerabilities):
                s_desc = (
                    f"Authentication bypass vulnerability CVE-2012-2122 in MySQL 5.5.22 on {hid} "
                    f"allows an attacker to authenticate as root without valid credentials."
                )
                s_sev = "Critical"
            elif any(v.cve == "CVE-2020-1472" for v in host.vulnerabilities):
                s_desc = (
                    f"Zerologon (CVE-2020-1472) in Netlogon on {hid} ({host.name}) allows spoofing "
                    f"domain controller machine identity and resetting the AD computer password."
                )
                s_sev = "Critical"
            else:
                svc_names = ", ".join(f"{s.name}:{s.port}" for s in net_svcs) or "trusted-peer"
                s_desc = (
                    f"Service endpoint ({svc_names}) on {hid} ({host.name}) accepts sessions without "
                    f"mutual authentication, enabling client or session spoofing."
                )
                s_sev = _process_severity(host, "Spoofing")

            add_threat(
                element=el_label,
                element_id=hid,
                element_type="process",
                zone_context=host.zone,
                category="Spoofing",
                description=s_desc,
                trust_boundary_crossed=tb_str,
                severity=s_sev,
                evidence=", ".join(cve_list + mc_list) or f"Services: {proc['network_services']}",
            )

        # T - Tampering (feasible when process modifies state/code/logs or has RCE/file-write flaws)
        if host.data_assets or cve_list or mc_list:
            t_desc = (
                f"An attacker exploiting {', '.join(cve_list + mc_list) or 'exposed interfaces'} on "
                f"{hid} ({host.name}) can tamper with application execution, configuration, or "
                f"managed assets ({', '.join(host.data_assets) or 'runtime state'})."
            )
            add_threat(
                element=el_label,
                element_id=hid,
                element_type="process",
                zone_context=host.zone,
                category="Tampering",
                description=t_desc,
                trust_boundary_crossed=tb_str,
                severity=_process_severity(host, "Tampering"),
                evidence=", ".join(cve_list + mc_list) or f"Assets: {host.data_assets}",
            )

        # R - Repudiation (feasible when shared accounts, unauthenticated services, or log tampering exist)
        r_desc = (
            f"Actions executed on {hid} ({host.name}) under shared service account "
            f"'{host.accounts[0].user}' lack non-repudiable per-user attribution"
            + (
                " and central log ingestion on H19 is itself vulnerable to CVE-2021-44228."
                if hid == "H19"
                else "."
            )
        )
        add_threat(
            element=el_label,
            element_id=hid,
            element_type="process",
            zone_context=host.zone,
            category="Repudiation",
            description=r_desc,
            trust_boundary_crossed=tb_str,
            severity="Medium" if hid in {"H13", "H19", "H20", "H21", "H26"} else "Low",
            evidence=f"Account '{host.accounts[0].user}' ({host.accounts[0].privilege})",
        )

        # I - Information Disclosure (feasible when process holds data_assets, credentials, or info-leak CVEs)
        if host.data_assets or cve_list or mc_list:
            i_desc = (
                f"Compromise or path/memory disclosure on {hid} ({host.name}) exposes sensitive "
                f"assets ({', '.join(host.data_assets) or 'service memory/config'}) to unauthorized actors."
            )
            if any(v.cve == "CVE-2019-11510" for v in host.vulnerabilities):
                i_desc = (
                    f"Pre-auth arbitrary file read (CVE-2019-11510) on Pulse Connect Secure {hid} "
                    f"leaks plaintext VPN session tokens and credentials (vpn-credentials)."
                )
            elif any(v.cve == "CVE-2021-43798" for v in host.vulnerabilities):
                i_desc = (
                    f"Directory traversal (CVE-2021-43798) in Grafana 8.3.0 on {hid} exposes "
                    f"internal configuration files, credentials, and monitoring dashboards."
                )
            add_threat(
                element=el_label,
                element_id=hid,
                element_type="process",
                zone_context=host.zone,
                category="Information Disclosure",
                description=i_desc,
                trust_boundary_crossed=tb_str,
                severity=_process_severity(host, "Information Disclosure"),
                evidence=", ".join(cve_list + mc_list) or f"Assets: {host.data_assets}",
            )

        # D - Denial of Service (feasible for any process with network-listening services)
        if net_svcs:
            svc_names = ", ".join(f"{s.name}:{s.port}" for s in net_svcs)
            d_desc = (
                f"Resource exhaustion or malformed protocol traffic targeting {svc_names} on "
                f"{hid} ({host.name}) degrades or halts {host.role.lower()} availability."
            )
            add_threat(
                element=el_label,
                element_id=hid,
                element_type="process",
                zone_context=host.zone,
                category="Denial of Service",
                description=d_desc,
                trust_boundary_crossed=tb_str,
                severity=_process_severity(host, "Denial of Service"),
                evidence=f"Listening services: {svc_names}",
            )
        else:
            pruned.append(
                {
                    "element": f"{el_label} [Denial of Service]",
                    "reason": f"Host {hid} has no network-listening services (port > 0) for remote DoS.",
                }
            )

        # E - Elevation of Privilege (strictly gated on CVEs, misconfigs, or inbound trust pivots)
        if cve_list or mc_list or in_trusts:
            mechanisms = []
            if cve_list:
                mechanisms.append(f"CVEs ({', '.join(cve_list)})")
            if mc_list:
                mechanisms.append(f"misconfigurations ({', '.join(mc_list)})")
            if in_trusts:
                mechanisms.append(
                    f"trust pivots ({', '.join(f'{t.id} from {t.from_host}->{t.grants}' for t in in_trusts)})"
                )
            e_desc = (
                f"An adversary exploits {' and '.join(mechanisms)} on {hid} ({host.name}) to gain "
                f"unauthorized code execution or escalate privileges to root/SYSTEM."
            )
            add_threat(
                element=el_label,
                element_id=hid,
                element_type="process",
                zone_context=host.zone,
                category="Elevation of Privilege",
                description=e_desc,
                trust_boundary_crossed=tb_str,
                severity=_process_severity(host, "Elevation of Privilege"),
                evidence="; ".join(mechanisms),
            )
        else:
            pruned.append(
                {
                    "element": f"{el_label} [Elevation of Privilege]",
                    "reason": (
                        f"Host {hid} ({host.os}) has 0 CVEs, 0 misconfigurations, and 0 inbound "
                        f"trust relations; software EoP is not feasible."
                    ),
                }
            )

    # ------------------------------------------------------------------
    # 3. DATA FLOWS (STRIDE-per-Element: Tampering, Info Disclosure, DoS)
    # ------------------------------------------------------------------
    for fl in dfd["flows"]:
        if fl["kind"] not in {"data_flow", "firewall_service_flow"}:
            continue

        fl_id = fl["id"]
        src, dst = fl["src"], fl["dst"]
        src_zone, dst_zone = fl["src_zone"], fl["dst_zone"]
        proto = fl["protocol"].upper()
        el_label = f"DataFlow {fl_id} ({src} -> {dst}: {fl['label']})"
        tb_str = _boundary_label(src_zone, dst_zone, model)
        zone_ctx = f"{src_zone} -> {dst_zone}"

        # Highlight the shadow firewall flow H01 -> H20 (3306)
        is_shadow_db_flow = src == "H01" and dst == "H20"
        is_cleartext = proto in CLEARTEXT_PROTOCOLS or any(
            p in fl["label"].lower() for p in ("http:", "ftp:", "mysql:", "postgres:", "smb:", "ldap:", "logstash:")
        )
        is_encrypted = proto in ENCRYPTED_PROTOCOLS and not is_cleartext

        if is_encrypted:
            pruned.append(
                {
                    "element": f"{el_label} [Tampering & Information Disclosure]",
                    "reason": (
                        f"Flow {fl_id} uses transport encryption ({proto}); passive on-the-wire "
                        f"sniffing or packet modification is mitigated unless an endpoint is compromised."
                    ),
                }
            )
        else:
            # T - Tampering on cleartext / unauthenticated flow
            t_sev = "Critical" if is_shadow_db_flow or fl["crosses_trust_boundary"] else "High"
            t_desc = (
                f"Direct DMZ-to-DB firewall allowance (H01 -> H20 on mysql:3306) permits unauthorized "
                f"SQL command injection and record modification across trust boundaries."
                if is_shadow_db_flow
                else f"Cleartext/unauthenticated network traffic on {fl_id} ({fl['label']}) can be "
                f"intercepted and modified in transit across {zone_ctx}."
            )
            add_threat(
                element=el_label,
                element_id=fl_id,
                element_type="data_flow",
                zone_context=zone_ctx,
                category="Tampering",
                description=t_desc,
                trust_boundary_crossed=tb_str,
                severity=t_sev,
                evidence=f"Protocol {fl['protocol']}, crosses_trust_boundary={fl['crosses_trust_boundary']}",
            )

            # I - Information Disclosure on cleartext / shadow flow
            i_sev = "Critical" if is_shadow_db_flow or dst in {"H20", "H21", "H13"} else "High"
            i_desc = (
                f"Direct DMZ-to-DB path (H01 -> H20 on mysql:3306) exposes customer-pii and "
                f"payment-tokens directly to a compromised DMZ web server."
                if is_shadow_db_flow
                else f"Sensitive payload ({fl.get('data', fl['label'])}) transmitted over {fl['protocol']} "
                f"without transport encryption can be sniffed on {zone_ctx}."
            )
            add_threat(
                element=el_label,
                element_id=fl_id,
                element_type="data_flow",
                zone_context=zone_ctx,
                category="Information Disclosure",
                description=i_desc,
                trust_boundary_crossed=tb_str,
                severity=i_sev,
                evidence=f"Cleartext/unsegmented flow {fl['label']}",
            )

        # D - Denial of Service (feasible for declared operational flows and perimeter links)
        if fl["kind"] == "data_flow" or src_zone == "dmz":
            add_threat(
                element=el_label,
                element_id=fl_id,
                element_type="data_flow",
                zone_context=zone_ctx,
                category="Denial of Service",
                description=(
                    f"Link saturation or connection flooding along {src} -> {dst} ({fl['label']}) "
                    f"disrupts dependent business traffic."
                ),
                trust_boundary_crossed=tb_str,
                severity="High" if src_zone == "internet" else "Medium",
                evidence=f"Operational flow {fl_id} ({fl['protocol']})",
            )

    # ------------------------------------------------------------------
    # 4. DATA STORES (STRIDE-per-Element: Tampering, Info Disclosure, DoS, conditional R)
    # ------------------------------------------------------------------
    for ds in dfd["data_stores"]:
        ds_id = ds["id"]
        hid = ds["host_id"]
        host = model.hosts[hid]
        assets_str = ", ".join(ds["assets"])
        el_label = f"DataStore {ds_id} ({hid}: {assets_str})"
        tb_str = (
            "Yes (reachable from untrusted zone)"
            if any(
                matrix[dmz_h][hid]["reachable"]
                for dmz_h in ("H01", "H02", "H03", "H04", "H05", "H06")
                if dmz_h != hid
            )
            else f"No (internal zone: {host.zone})"
        )

        # Gate: If host is completely unreachable (H09), skip direct store threats
        if hid not in all_reachable_hosts:
            pruned.append(
                {
                    "element": el_label,
                    "reason": f"Backing host {hid} is unreachable from all attacker entry points.",
                }
            )
            continue

        store_sev = "Critical" if host.criticality == 5 else ("High" if host.criticality >= 3 else "Medium")

        # T - Tampering (only if host has exploitable flaw or inbound write trust, i.e. exclude H22)
        if host.vulnerabilities or host.misconfigurations or inbound_trusts_by_dst.get(hid):
            add_threat(
                element=el_label,
                element_id=ds_id,
                element_type="data_store",
                zone_context=host.zone,
                category="Tampering",
                description=(
                    f"Unauthorized modification or corruption of stored assets ({assets_str}) on "
                    f"{hid} ({host.name}) after host or service compromise."
                ),
                trust_boundary_crossed=tb_str,
                severity=store_sev,
                evidence=f"Host criticality {host.criticality}, assets: {assets_str}",
            )
        else:
            pruned.append(
                {
                    "element": f"{el_label} [Tampering]",
                    "reason": f"Host {hid} ({host.name}) has no vulnerabilities, misconfigurations, or inbound trusts.",
                }
            )

        # I - Information Disclosure
        add_threat(
            element=el_label,
            element_id=ds_id,
            element_type="data_store",
            zone_context=host.zone,
            category="Information Disclosure",
            description=(
                f"Exfiltration or unauthorized read access to {assets_str} stored on {hid} ({host.name})"
                + (
                    " via backup agent compromise (F7/H18)."
                    if hid == "H22"
                    else f" via host exploitation or credential reuse."
                )
            ),
            trust_boundary_crossed=tb_str,
            severity="Low" if hid == "H22" else store_sev,
            evidence=f"Assets [{assets_str}] on {hid} (criticality {host.criticality})",
        )

        # D - Denial of Service (storage exhaustion on write-heavy stores)
        if any(
            a in ds["assets"]
            for a in ("orders-cache", "partner-files", "audit-logs", "db-backups", "mailboxes")
        ):
            add_threat(
                element=el_label,
                element_id=ds_id,
                element_type="data_store",
                zone_context=host.zone,
                category="Denial of Service",
                description=(
                    f"Unbounded writes or log/file flooding into {ds_id} ({assets_str}) exhausts "
                    f"disk capacity on {hid} ({host.name})."
                ),
                trust_boundary_crossed=tb_str,
                severity="Medium",
                evidence=f"Write-exposed store: {assets_str}",
            )

        # R - Repudiation (STRIDE-per-Element '?' — applied to audit-logs and financial/AD stores)
        if hid in {"H13", "H19", "H20", "H21"}:
            add_threat(
                element=el_label,
                element_id=ds_id,
                element_type="data_store",
                zone_context=host.zone,
                category="Repudiation",
                description=(
                    f"Deletion or alteration of records in {ds_id} ({assets_str}) on {hid} hides "
                    f"evidence of unauthorized data access or privilege changes."
                ),
                trust_boundary_crossed=tb_str,
                severity="High" if hid in {"H13", "H19"} else "Medium",
                evidence=f"Audit/integrity-sensitive store on {hid}",
            )

    return threats, pruned


def export_stride_outputs(
    threats: list[ThreatEntry],
    pruned: list[dict[str, str]],
    out_dir: Path,
) -> tuple[Path, Path]:
    """Write the threat table to CSV and full structured report to JSON."""
    out_dir.mkdir(parents=True, exist_ok=True)

    csv_path = out_dir / "stride_threats.csv"
    fieldnames = [
        "id",
        "element",
        "STRIDE category",
        "violated property",
        "description",
        "trust-boundary crossed",
        "severity",
        "evidence",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for t in threats:
            writer.writerow(
                {
                    "id": t.id,
                    "element": t.element,
                    "STRIDE category": t.stride_category,
                    "violated property": t.violated_property,
                    "description": t.description,
                    "trust-boundary crossed": t.trust_boundary_crossed,
                    "severity": t.severity,
                    "evidence": t.evidence,
                }
            )

    by_category: dict[str, int] = {}
    by_element_type: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    for t in threats:
        by_category[t.stride_category] = by_category.get(t.stride_category, 0) + 1
        by_element_type[t.element_type] = by_element_type.get(t.element_type, 0) + 1
        by_severity[t.severity] = by_severity.get(t.severity, 0) + 1

    json_path = out_dir / "stride_threats.json"
    payload = {
        "summary": {
            "total_feasible_threats": len(threats),
            "pruned_infeasible_cases": len(pruned),
            "by_stride_category": by_category,
            "by_element_type": by_element_type,
            "by_severity": by_severity,
        },
        "threats": [asdict(t) for t in threats],
        "pruned_infeasible": pruned,
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return csv_path, json_path


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python3 script/STRIDE.py <network.json> [out_dir]", file=sys.stderr)
        sys.exit(2)

    out_dir = Path(sys.argv[2]) if len(sys.argv) >= 3 else Path("output")
    model = load_and_validate(sys.argv[1])
    sys_graph = build_system_graph(model)
    dfd = extract_dfd_elements(model, sys_graph)
    rm = build_reachability_matrix(model, allow_intra_trusted_lan=True)

    threats, pruned = enumerate_stride_threats(model, dfd, rm)
    csv_path, json_path = export_stride_outputs(threats, pruned, out_dir)

    by_cat: dict[str, int] = {}
    for t in threats:
        by_cat[t.stride_category] = by_cat.get(t.stride_category, 0) + 1

    print(f"[OK] STRIDE threat table exported to: {csv_path} and {json_path}")
    print(f"     Total feasible threats: {len(threats)} | Pruned infeasible cases: {len(pruned)}")
    print(f"     Breakdown by STRIDE: {by_cat}")


if __name__ == "__main__":
    main()
