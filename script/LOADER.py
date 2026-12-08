#!/usr/bin/env python3
"""
LOADER: Parses and validates network.json for automated threat modeling.
Rejects malformed syntax, invalid types, and broken cross-references with clear errors.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")
VALID_PRIVILEGES = {"none", "guest", "user", "root"}
VALID_ACTIONS = {"allow", "deny"}
VALID_PROPERTIES = {"confidentiality", "integrity", "availability"}
VALID_MITIGATION_TYPES = {
    "patch",
    "block_flow",
    "remove_trust",
    "scale_time",
    "fix_misconfig",
    "detect_only",
}


class NetworkValidationError(ValueError):
    """Raised when network.json fails schema or referential-integrity validation."""


# --- Data Models for Downstream Tasks (Graph, DFD, Reachability, STRIDE, AG) ---


@dataclass(frozen=True)
class Zone:
    id: str
    trusted: bool


@dataclass(frozen=True)
class Service:
    name: str
    product: str
    version: str
    port: int


@dataclass(frozen=True)
class Vulnerability:
    cve: str
    service: str


@dataclass(frozen=True)
class Misconfiguration:
    id: str
    description: str
    service: str
    grants: str


@dataclass(frozen=True)
class Account:
    user: str
    privilege: str


@dataclass
class Host:
    id: str
    name: str
    zone: str
    os: str
    role: str
    criticality: int
    services: list[Service] = field(default_factory=list)
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    accounts: list[Account] = field(default_factory=list)
    data_assets: list[str] = field(default_factory=list)
    misconfigurations: list[Misconfiguration] = field(default_factory=list)


@dataclass(frozen=True)
class FirewallRule:
    src_zone: str
    src_host: str
    dst_zone: str
    dst_host: str
    ports: list[int]
    action: str


@dataclass(frozen=True)
class TrustRelation:
    id: str
    from_host: str
    to_host: str
    type: str
    grants: str
    requires: str | None = None


@dataclass(frozen=True)
class DataFlow:
    id: str
    src: str
    dst: str
    protocol: str
    data: str


@dataclass(frozen=True)
class AttackerScenario:
    id: str
    name: str
    initial_privilege: str
    entry_zone: str | None = None
    entry_host: str | None = None


@dataclass(frozen=True)
class Goal:
    id: str
    host: str
    privilege: str
    property: str
    description: str


@dataclass(frozen=True)
class Mitigation:
    id: str
    name: str
    cost: float
    type: str
    targets: list[Any] = field(default_factory=list)
    flows: list[list[Any]] = field(default_factory=list)
    trusts: list[str] = field(default_factory=list)
    factor: float | None = None
    scope: str | None = None


@dataclass
class NetworkModel:
    metadata: dict[str, Any]
    zones: dict[str, Zone]
    hosts: dict[str, Host]
    firewall_rules: list[FirewallRule]
    trust_relations: dict[str, TrustRelation]
    data_flows: dict[str, DataFlow]
    attacker_scenarios: dict[str, AttackerScenario]
    goals: dict[str, Goal]
    mitigations: dict[str, Mitigation]
    total_mitigation_cost: float


# --- Validation Helpers ---


def _require_dict(obj: Any, path: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise NetworkValidationError(f"{path}: expected an object, got {type(obj).__name__}")
    return obj


def _require_list(obj: Any, path: str, allow_empty: bool = True) -> list[Any]:
    if not isinstance(obj, list):
        raise NetworkValidationError(f"{path}: expected a list, got {type(obj).__name__}")
    if not allow_empty and len(obj) == 0:
        raise NetworkValidationError(f"{path}: list must not be empty")
    return obj


def _require_str(obj: dict[str, Any], key: str, path: str) -> str:
    if key not in obj:
        raise NetworkValidationError(f"{path}: missing required field '{key}'")
    val = obj[key]
    if not isinstance(val, str) or not val.strip():
        raise NetworkValidationError(f"{path}.{key}: expected a non-empty string")
    return val


def _require_int(
    obj: dict[str, Any], key: str, path: str, min_val: int | None = None, max_val: int | None = None
) -> int:
    if key not in obj:
        raise NetworkValidationError(f"{path}: missing required field '{key}'")
    val = obj[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise NetworkValidationError(f"{path}.{key}: expected an integer, got {type(val).__name__}")
    if min_val is not None and val < min_val:
        raise NetworkValidationError(f"{path}.{key}: value {val} is below minimum {min_val}")
    if max_val is not None and val > max_val:
        raise NetworkValidationError(f"{path}.{key}: value {val} exceeds maximum {max_val}")
    return val


def _require_bool(obj: dict[str, Any], key: str, path: str) -> bool:
    if key not in obj:
        raise NetworkValidationError(f"{path}: missing required field '{key}'")
    val = obj[key]
    if not isinstance(val, bool):
        raise NetworkValidationError(f"{path}.{key}: expected a boolean, got {type(val).__name__}")
    return val


# --- Main Loader & Validator ---


def load_and_validate(file_path: str | Path) -> NetworkModel:
    """Load a JSON file from disk, validate schema and semantics, and return a NetworkModel."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Input file not found: {path}")

    try:
        raw_text = path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except UnicodeDecodeError as exc:
        raise NetworkValidationError(f"File is not valid UTF-8: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise NetworkValidationError(
            f"Malformed JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc

    return validate_network_data(data)


def validate_network_data(data: Any) -> NetworkModel:
    """Validate parsed JSON dictionary and return a structured NetworkModel."""
    root = _require_dict(data, "root")
    required_top = {
        "metadata",
        "network",
        "attacker_scenarios",
        "goals",
        "mitigations",
        "total_mitigation_cost",
    }
    missing_top = required_top - root.keys()
    if missing_top:
        raise NetworkValidationError(f"root: missing required top-level keys: {sorted(missing_top)}")

    # 1. Metadata
    meta = _require_dict(root["metadata"], "metadata")
    _require_str(meta, "name", "metadata")
    _require_str(meta, "version", "metadata")
    _require_str(meta, "cvss_version", "metadata")
    declared_host_count = _require_int(meta, "hosts", "metadata", min_val=1)

    # 2. Network -> Zones
    net = _require_dict(root["network"], "network")
    raw_zones = _require_list(net.get("zones"), "network.zones", allow_empty=False)
    zones: dict[str, Zone] = {}
    for idx, z in enumerate(raw_zones):
        z_path = f"network.zones[{idx}]"
        z_dict = _require_dict(z, z_path)
        z_id = _require_str(z_dict, "id", z_path)
        if z_id in zones:
            raise NetworkValidationError(f"{z_path}.id: duplicate zone id '{z_id}'")
        trusted = _require_bool(z_dict, "trusted", z_path)
        zones[z_id] = Zone(id=z_id, trusted=trusted)

    # 3. Network -> Hosts
    raw_hosts = _require_list(net.get("hosts"), "network.hosts", allow_empty=False)
    if len(raw_hosts) != declared_host_count:
        raise NetworkValidationError(
            f"metadata.hosts declares {declared_host_count} hosts, but network.hosts contains {len(raw_hosts)}"
        )

    hosts: dict[str, Host] = {}
    host_cves: dict[str, set[str]] = {}
    all_misconfigs: dict[str, str] = {}  # mc_id -> host_id

    for idx, h in enumerate(raw_hosts):
        h_path = f"network.hosts[{idx}]"
        h_dict = _require_dict(h, h_path)
        h_id = _require_str(h_dict, "id", h_path)
        if h_id in hosts:
            raise NetworkValidationError(f"{h_path}.id: duplicate host id '{h_id}'")

        h_name = _require_str(h_dict, "name", h_path)
        h_zone = _require_str(h_dict, "zone", h_path)
        if h_zone not in zones:
            raise NetworkValidationError(f"{h_path}.zone: unknown zone '{h_zone}'")

        h_os = _require_str(h_dict, "os", h_path)
        h_role = _require_str(h_dict, "role", h_path)
        h_crit = _require_int(h_dict, "criticality", h_path, min_val=1, max_val=5)

        # Services
        raw_svcs = _require_list(h_dict.get("services"), f"{h_path}.services", allow_empty=True)
        services: list[Service] = []
        service_names: set[str] = set()
        for s_idx, s in enumerate(raw_svcs):
            s_path = f"{h_path}.services[{s_idx}]"
            s_dict = _require_dict(s, s_path)
            s_name = _require_str(s_dict, "name", s_path)
            if s_name in service_names:
                raise NetworkValidationError(
                    f"{s_path}.name: duplicate service '{s_name}' on host '{h_id}'"
                )
            s_prod = _require_str(s_dict, "product", s_path)
            s_ver = _require_str(s_dict, "version", s_path)
            s_port = _require_int(s_dict, "port", s_path, min_val=0, max_val=65535)
            service_names.add(s_name)
            services.append(Service(name=s_name, product=s_prod, version=s_ver, port=s_port))

        # Vulnerabilities
        raw_vulns = _require_list(
            h_dict.get("vulnerabilities"), f"{h_path}.vulnerabilities", allow_empty=True
        )
        vulns: list[Vulnerability] = []
        cves_on_host: set[str] = set()
        for v_idx, v in enumerate(raw_vulns):
            v_path = f"{h_path}.vulnerabilities[{v_idx}]"
            v_dict = _require_dict(v, v_path)
            cve = _require_str(v_dict, "cve", v_path)
            if not CVE_PATTERN.match(cve):
                raise NetworkValidationError(f"{v_path}.cve: invalid CVE format '{cve}'")
            if cve in cves_on_host:
                raise NetworkValidationError(f"{v_path}.cve: duplicate '{cve}' on host '{h_id}'")
            v_svc = _require_str(v_dict, "service", v_path)
            if v_svc not in service_names:
                raise NetworkValidationError(
                    f"{v_path}.service: '{cve}' references service '{v_svc}' not running on '{h_id}'"
                )
            cves_on_host.add(cve)
            vulns.append(Vulnerability(cve=cve, service=v_svc))

        # Accounts
        raw_accts = _require_list(h_dict.get("accounts"), f"{h_path}.accounts", allow_empty=False)
        accounts: list[Account] = []
        for a_idx, a in enumerate(raw_accts):
            a_path = f"{h_path}.accounts[{a_idx}]"
            a_dict = _require_dict(a, a_path)
            a_user = _require_str(a_dict, "user", a_path)
            a_priv = _require_str(a_dict, "privilege", a_path)
            if a_priv not in VALID_PRIVILEGES:
                raise NetworkValidationError(
                    f"{a_path}.privilege: invalid privilege '{a_priv}' (expected {sorted(VALID_PRIVILEGES)})"
                )
            accounts.append(Account(user=a_user, privilege=a_priv))

        # Data assets
        raw_assets = _require_list(
            h_dict.get("data_assets"), f"{h_path}.data_assets", allow_empty=True
        )
        data_assets: list[str] = []
        for da_idx, da in enumerate(raw_assets):
            if not isinstance(da, str) or not da.strip():
                raise NetworkValidationError(
                    f"{h_path}.data_assets[{da_idx}]: expected non-empty string"
                )
            data_assets.append(da)

        # Optional misconfigurations
        misconfigs: list[Misconfiguration] = []
        if "misconfigurations" in h_dict:
            raw_mcs = _require_list(
                h_dict["misconfigurations"], f"{h_path}.misconfigurations", allow_empty=True
            )
            for m_idx, mc in enumerate(raw_mcs):
                mc_path = f"{h_path}.misconfigurations[{m_idx}]"
                mc_dict = _require_dict(mc, mc_path)
                mc_id = _require_str(mc_dict, "id", mc_path)
                if mc_id in all_misconfigs:
                    raise NetworkValidationError(
                        f"{mc_path}.id: duplicate misconfiguration id '{mc_id}'"
                    )
                mc_desc = _require_str(mc_dict, "description", mc_path)
                mc_svc = _require_str(mc_dict, "service", mc_path)
                if mc_svc not in service_names:
                    raise NetworkValidationError(
                        f"{mc_path}.service: references unknown service '{mc_svc}' on '{h_id}'"
                    )
                mc_grants = _require_str(mc_dict, "grants", mc_path)
                if mc_grants not in VALID_PRIVILEGES:
                    raise NetworkValidationError(
                        f"{mc_path}.grants: invalid privilege '{mc_grants}'"
                    )
                all_misconfigs[mc_id] = h_id
                misconfigs.append(
                    Misconfiguration(id=mc_id, description=mc_desc, service=mc_svc, grants=mc_grants)
                )

        hosts[h_id] = Host(
            id=h_id,
            name=h_name,
            zone=h_zone,
            os=h_os,
            role=h_role,
            criticality=h_crit,
            services=services,
            vulnerabilities=vulns,
            accounts=accounts,
            data_assets=data_assets,
            misconfigurations=misconfigs,
        )
        host_cves[h_id] = cves_on_host

    # 4. Network -> Firewall Rules
    raw_rules = _require_list(net.get("firewall_rules"), "network.firewall_rules", allow_empty=True)
    firewall_rules: list[FirewallRule] = []
    for idx, r in enumerate(raw_rules):
        r_path = f"network.firewall_rules[{idx}]"
        r_dict = _require_dict(r, r_path)
        src_zone = _require_str(r_dict, "src_zone", r_path)
        src_host = _require_str(r_dict, "src_host", r_path)
        dst_zone = _require_str(r_dict, "dst_zone", r_path)
        dst_host = _require_str(r_dict, "dst_host", r_path)
        action = _require_str(r_dict, "action", r_path)

        if src_zone not in zones:
            raise NetworkValidationError(f"{r_path}.src_zone: unknown zone '{src_zone}'")
        if dst_zone not in zones:
            raise NetworkValidationError(f"{r_path}.dst_zone: unknown zone '{dst_zone}'")
        if src_host != "*":
            if src_host not in hosts:
                raise NetworkValidationError(f"{r_path}.src_host: unknown host '{src_host}'")
            if hosts[src_host].zone != src_zone:
                raise NetworkValidationError(
                    f"{r_path}: host '{src_host}' is in zone '{hosts[src_host].zone}', not '{src_zone}'"
                )
        if dst_host != "*":
            if dst_host not in hosts:
                raise NetworkValidationError(f"{r_path}.dst_host: unknown host '{dst_host}'")
            if hosts[dst_host].zone != dst_zone:
                raise NetworkValidationError(
                    f"{r_path}: host '{dst_host}' is in zone '{hosts[dst_host].zone}', not '{dst_zone}'"
                )
        if action not in VALID_ACTIONS:
            raise NetworkValidationError(
                f"{r_path}.action: invalid action '{action}' (expected 'allow' or 'deny')"
            )

        raw_ports = _require_list(r_dict.get("ports"), f"{r_path}.ports", allow_empty=False)
        ports: list[int] = []
        for p_idx, p in enumerate(raw_ports):
            if isinstance(p, bool) or not isinstance(p, int) or not (1 <= p <= 65535):
                raise NetworkValidationError(
                    f"{r_path}.ports[{p_idx}]: invalid TCP/UDP port '{p}' (must be 1..65535)"
                )
            ports.append(p)

        firewall_rules.append(
            FirewallRule(
                src_zone=src_zone,
                src_host=src_host,
                dst_zone=dst_zone,
                dst_host=dst_host,
                ports=ports,
                action=action,
            )
        )

    # 5. Network -> Trust Relations
    raw_trusts = _require_list(
        net.get("trust_relations"), "network.trust_relations", allow_empty=True
    )
    trust_relations: dict[str, TrustRelation] = {}
    for idx, t in enumerate(raw_trusts):
        t_path = f"network.trust_relations[{idx}]"
        t_dict = _require_dict(t, t_path)
        t_id = _require_str(t_dict, "id", t_path)
        if t_id in trust_relations:
            raise NetworkValidationError(f"{t_path}.id: duplicate trust id '{t_id}'")
        from_host = _require_str(t_dict, "from_host", t_path)
        to_host = _require_str(t_dict, "to_host", t_path)
        if from_host not in hosts:
            raise NetworkValidationError(f"{t_path}.from_host: unknown host '{from_host}'")
        if to_host not in hosts:
            raise NetworkValidationError(f"{t_path}.to_host: unknown host '{to_host}'")
        t_type = _require_str(t_dict, "type", t_path)
        grants = _require_str(t_dict, "grants", t_path)
        if grants not in VALID_PRIVILEGES:
            raise NetworkValidationError(f"{t_path}.grants: invalid privilege '{grants}'")
        requires = None
        if "requires" in t_dict:
            requires = _require_str(t_dict, "requires", t_path)

        trust_relations[t_id] = TrustRelation(
            id=t_id,
            from_host=from_host,
            to_host=to_host,
            type=t_type,
            grants=grants,
            requires=requires,
        )

    # 6. Network -> Data Flows
    raw_flows = _require_list(net.get("data_flows"), "network.data_flows", allow_empty=True)
    data_flows: dict[str, DataFlow] = {}
    for idx, f in enumerate(raw_flows):
        f_path = f"network.data_flows[{idx}]"
        f_dict = _require_dict(f, f_path)
        f_id = _require_str(f_dict, "id", f_path)
        if f_id in data_flows:
            raise NetworkValidationError(f"{f_path}.id: duplicate flow id '{f_id}'")
        src = _require_str(f_dict, "src", f_path)
        dst = _require_str(f_dict, "dst", f_path)
        for endpoint_name, endpoint_val in (("src", src), ("dst", dst)):
            if endpoint_val not in hosts and not endpoint_val.startswith("ext-"):
                raise NetworkValidationError(
                    f"{f_path}.{endpoint_name}: '{endpoint_val}' is neither a known host ID nor an external entity ('ext-*')"
                )
        protocol = _require_str(f_dict, "protocol", f_path)
        flow_data = _require_str(f_dict, "data", f_path)
        data_flows[f_id] = DataFlow(id=f_id, src=src, dst=dst, protocol=protocol, data=flow_data)

    # 7. Attacker Scenarios
    raw_scenarios = _require_list(
        root["attacker_scenarios"], "attacker_scenarios", allow_empty=False
    )
    scenarios: dict[str, AttackerScenario] = {}
    for idx, sc in enumerate(raw_scenarios):
        sc_path = f"attacker_scenarios[{idx}]"
        sc_dict = _require_dict(sc, sc_path)
        sc_id = _require_str(sc_dict, "id", sc_path)
        if sc_id in scenarios:
            raise NetworkValidationError(f"{sc_path}.id: duplicate scenario id '{sc_id}'")
        sc_name = _require_str(sc_dict, "name", sc_path)
        init_priv = _require_str(sc_dict, "initial_privilege", sc_path)
        if init_priv not in VALID_PRIVILEGES:
            raise NetworkValidationError(
                f"{sc_path}.initial_privilege: invalid privilege '{init_priv}'"
            )
        entry_zone = _require_str(sc_dict, "entry_zone", sc_path) if "entry_zone" in sc_dict else None
        entry_host = _require_str(sc_dict, "entry_host", sc_path) if "entry_host" in sc_dict else None
        if entry_zone is None and entry_host is None:
            raise NetworkValidationError(
                f"{sc_path}: must specify at least 'entry_zone' or 'entry_host'"
            )
        if entry_zone is not None and entry_zone not in zones:
            raise NetworkValidationError(f"{sc_path}.entry_zone: unknown zone '{entry_zone}'")
        if entry_host is not None and entry_host not in hosts:
            raise NetworkValidationError(f"{sc_path}.entry_host: unknown host '{entry_host}'")

        scenarios[sc_id] = AttackerScenario(
            id=sc_id,
            name=sc_name,
            initial_privilege=init_priv,
            entry_zone=entry_zone,
            entry_host=entry_host,
        )

    # 8. Goals
    raw_goals = _require_list(root["goals"], "goals", allow_empty=False)
    goals: dict[str, Goal] = {}
    for idx, g in enumerate(raw_goals):
        g_path = f"goals[{idx}]"
        g_dict = _require_dict(g, g_path)
        g_id = _require_str(g_dict, "id", g_path)
        if g_id in goals:
            raise NetworkValidationError(f"{g_path}.id: duplicate goal id '{g_id}'")
        g_host = _require_str(g_dict, "host", g_path)
        if g_host not in hosts:
            raise NetworkValidationError(f"{g_path}.host: unknown host '{g_host}'")
        g_priv = _require_str(g_dict, "privilege", g_path)
        if g_priv not in VALID_PRIVILEGES:
            raise NetworkValidationError(f"{g_path}.privilege: invalid privilege '{g_priv}'")
        g_prop = _require_str(g_dict, "property", g_path)
        if g_prop not in VALID_PROPERTIES:
            raise NetworkValidationError(f"{g_path}.property: invalid property '{g_prop}'")
        g_desc = _require_str(g_dict, "description", g_path)
        goals[g_id] = Goal(
            id=g_id, host=g_host, privilege=g_priv, property=g_prop, description=g_desc
        )

    # 9. Mitigations & Total Cost Check
    raw_mits = _require_list(root["mitigations"], "mitigations", allow_empty=False)
    mitigations: dict[str, Mitigation] = {}
    computed_cost = 0.0

    for idx, m in enumerate(raw_mits):
        m_path = f"mitigations[{idx}]"
        m_dict = _require_dict(m, m_path)
        m_id = _require_str(m_dict, "id", m_path)
        if m_id in mitigations:
            raise NetworkValidationError(f"{m_path}.id: duplicate mitigation id '{m_id}'")
        m_name = _require_str(m_dict, "name", m_path)
        cost = m_dict.get("cost")
        if isinstance(cost, bool) or not isinstance(cost, (int, float)) or cost < 0:
            raise NetworkValidationError(f"{m_path}.cost: expected non-negative number")
        computed_cost += float(cost)

        m_type = _require_str(m_dict, "type", m_path)
        if m_type not in VALID_MITIGATION_TYPES:
            raise NetworkValidationError(
                f"{m_path}.type: unsupported mitigation type '{m_type}'"
            )

        targets: list[Any] = []
        flows: list[list[Any]] = []
        trusts: list[str] = []
        factor: float | None = None
        scope: str | None = None

        if m_type == "patch":
            raw_targets = _require_list(m_dict.get("targets"), f"{m_path}.targets", allow_empty=False)
            for t_idx, pair in enumerate(raw_targets):
                if not isinstance(pair, list) or len(pair) != 2:
                    raise NetworkValidationError(
                        f"{m_path}.targets[{t_idx}]: expected [host_id, cve_id]"
                    )
                t_host, t_cve = pair
                if t_host not in hosts:
                    raise NetworkValidationError(
                        f"{m_path}.targets[{t_idx}]: unknown host '{t_host}'"
                    )
                if t_cve not in host_cves[t_host]:
                    raise NetworkValidationError(
                        f"{m_path}.targets[{t_idx}]: '{t_cve}' is not present on host '{t_host}'"
                    )
                targets.append([t_host, t_cve])

        elif m_type == "block_flow":
            raw_mflows = _require_list(m_dict.get("flows"), f"{m_path}.flows", allow_empty=False)
            valid_entities = set(hosts.keys()) | set(zones.keys())
            for mf_idx, triple in enumerate(raw_mflows):
                if not isinstance(triple, list) or len(triple) != 3:
                    raise NetworkValidationError(
                        f"{m_path}.flows[{mf_idx}]: expected [src, dst, port]"
                    )
                f_src, f_dst, f_port = triple
                if f_src not in valid_entities:
                    raise NetworkValidationError(
                        f"{m_path}.flows[{mf_idx}]: unknown src '{f_src}'"
                    )
                if f_dst not in valid_entities:
                    raise NetworkValidationError(
                        f"{m_path}.flows[{mf_idx}]: unknown dst '{f_dst}'"
                    )
                if isinstance(f_port, bool) or not isinstance(f_port, int) or not (1 <= f_port <= 65535):
                    raise NetworkValidationError(
                        f"{m_path}.flows[{mf_idx}]: invalid port '{f_port}'"
                    )
                flows.append([f_src, f_dst, f_port])

        elif m_type == "remove_trust":
            raw_mtrusts = _require_list(m_dict.get("trusts"), f"{m_path}.trusts", allow_empty=False)
            for tr_idx, tr_id in enumerate(raw_mtrusts):
                if tr_id not in trust_relations:
                    raise NetworkValidationError(
                        f"{m_path}.trusts[{tr_idx}]: unknown trust relation '{tr_id}'"
                    )
                trusts.append(tr_id)

        elif m_type == "scale_time":
            raw_factor = m_dict.get("factor")
            if isinstance(raw_factor, bool) or not isinstance(raw_factor, (int, float)) or raw_factor <= 0:
                raise NetworkValidationError(f"{m_path}.factor: expected positive number")
            factor = float(raw_factor)
            scope = _require_str(m_dict, "scope", m_path)

        elif m_type == "fix_misconfig":
            raw_targets = _require_list(m_dict.get("targets"), f"{m_path}.targets", allow_empty=False)
            for mc_idx, mc_id in enumerate(raw_targets):
                if mc_id not in all_misconfigs:
                    raise NetworkValidationError(
                        f"{m_path}.targets[{mc_idx}]: unknown misconfiguration '{mc_id}'"
                    )
                targets.append(mc_id)

        mitigations[m_id] = Mitigation(
            id=m_id,
            name=m_name,
            cost=float(cost),
            type=m_type,
            targets=targets,
            flows=flows,
            trusts=trusts,
            factor=factor,
            scope=scope,
        )

    declared_total = root["total_mitigation_cost"]
    if isinstance(declared_total, bool) or not isinstance(declared_total, (int, float)):
        raise NetworkValidationError("total_mitigation_cost: expected a number")
    if abs(float(declared_total) - computed_cost) > 1e-6:
        raise NetworkValidationError(
            f"total_mitigation_cost ({declared_total}) does not match sum of mitigation costs ({computed_cost:g})"
        )

    return NetworkModel(
        metadata=meta,
        zones=zones,
        hosts=hosts,
        firewall_rules=firewall_rules,
        trust_relations=trust_relations,
        data_flows=data_flows,
        attacker_scenarios=scenarios,
        goals=goals,
        mitigations=mitigations,
        total_mitigation_cost=float(declared_total),
    )


def main() -> None:
    if len(sys.argv) != 2:
        print("Usage: python script/loader.py <path_to_network.json>", file=sys.stderr)
        sys.exit(2)

    try:
        model = load_and_validate(sys.argv[1])
    except (FileNotFoundError, NetworkValidationError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)

    total_cves = sum(len(h.vulnerabilities) for h in model.hosts.values())
    total_mcs = sum(len(h.misconfigurations) for h in model.hosts.values())
    print(f"[OK] Loaded '{model.metadata['name']}' (v{model.metadata['version']})")
    print(
        f"     Zones: {len(model.zones)} | Hosts: {len(model.hosts)} | "
        f"CVEs: {total_cves} | Misconfigs: {total_mcs}"
    )
    print(
        f"     Firewall rules: {len(model.firewall_rules)} | "
        f"Trust relations: {len(model.trust_relations)} | Data flows: {len(model.data_flows)}"
    )
    print(
        f"     Scenarios: {len(model.attacker_scenarios)} | Goals: {len(model.goals)} | "
        f"Mitigations: {len(model.mitigations)} (Total cost: €{model.total_mitigation_cost:,.0f})"
    )


if __name__ == "__main__":
    main()
