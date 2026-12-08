#!/usr/bin/env python3
"""
Sanity-check unit and integration tests for Task 1:
  - LOADER (schema validation, referential integrity, error rejection)
  - SYSTEM_MODEL (typed MultiDiGraph nodes, edges, and shadow firewall detection)
  - DFD_LEVEL1 (DFD syntax rules, trust boundaries, and PNG/JSON artifact generation)
  - REACHABILITY (28x28 matrix, attack surface, shadow DB path, and distractor isolation)
"""

from __future__ import annotations

import copy
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_DIR = REPO_ROOT / "script"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from dfd_level1 import extract_dfd_elements, render_level1_dfd  # noqa: E402
from LOADER import NetworkValidationError, load_and_validate, validate_network_data  # noqa: E402
from reachability import build_reachability_matrix, export_reachability  # noqa: E402
from system_model import build_system_graph, summarize_graph  # noqa: E402

NETWORK_JSON = REPO_ROOT / "network.json"


class TestTask1Pipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.raw_data = json.loads(NETWORK_JSON.read_text(encoding="utf-8"))
        cls.model = load_and_validate(NETWORK_JSON)
        cls.sys_graph = build_system_graph(cls.model)
        cls.dfd = extract_dfd_elements(cls.model, cls.sys_graph)
        cls.rm = build_reachability_matrix(cls.model, allow_intra_trusted_lan=True)

    # --- 1. LOADER Tests ---

    def test_loader_counts_match_specification(self) -> None:
        self.assertEqual(len(self.model.zones), 7)
        self.assertEqual(len(self.model.hosts), 27)
        total_cve_instances = sum(len(h.vulnerabilities) for h in self.model.hosts.values())
        unique_cves = {v.cve for h in self.model.hosts.values() for v in h.vulnerabilities}
        total_misconfigs = sum(len(h.misconfigurations) for h in self.model.hosts.values())

        self.assertEqual(total_cve_instances, 24)
        self.assertEqual(len(unique_cves), 22)
        self.assertEqual(total_misconfigs, 2)
        self.assertEqual(len(self.model.firewall_rules), 28)
        self.assertEqual(len(self.model.trust_relations), 9)
        self.assertEqual(len(self.model.data_flows), 10)
        self.assertEqual(len(self.model.attacker_scenarios), 2)
        self.assertEqual(len(self.model.goals), 3)
        self.assertEqual(len(self.model.mitigations), 18)
        self.assertEqual(self.model.total_mitigation_cost, 246700.0)

    def test_loader_rejects_malformed_json_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_file = Path(tmpdir) / "broken.json"
            bad_file.write_text('{"metadata": "unclosed', encoding="utf-8")
            with self.assertRaises(NetworkValidationError) as ctx:
                load_and_validate(bad_file)
            self.assertIn("Malformed JSON", str(ctx.exception))

    def test_loader_rejects_unknown_zone_on_host(self) -> None:
        broken = copy.deepcopy(self.raw_data)
        broken["network"]["hosts"][0]["zone"] = "nonexistent-zone"
        with self.assertRaises(NetworkValidationError) as ctx:
            validate_network_data(broken)
        self.assertIn("unknown zone", str(ctx.exception))

    def test_loader_rejects_cve_referencing_missing_service(self) -> None:
        broken = copy.deepcopy(self.raw_data)
        broken["network"]["hosts"][0]["vulnerabilities"][0]["service"] = "telnet"
        with self.assertRaises(NetworkValidationError) as ctx:
            validate_network_data(broken)
        self.assertIn("not running on", str(ctx.exception))

    def test_loader_rejects_firewall_zone_host_mismatch(self) -> None:
        broken = copy.deepcopy(self.raw_data)
        # H01 is in dmz, not corp-lan
        broken["network"]["firewall_rules"][0]["dst_zone"] = "corp-lan"
        with self.assertRaises(NetworkValidationError) as ctx:
            validate_network_data(broken)
        self.assertIn("is in zone 'dmz', not 'corp-lan'", str(ctx.exception))

    def test_loader_rejects_mismatched_mitigation_total_cost(self) -> None:
        broken = copy.deepcopy(self.raw_data)
        broken["total_mitigation_cost"] = 999999
        with self.assertRaises(NetworkValidationError) as ctx:
            validate_network_data(broken)
        self.assertIn("does not match sum of mitigation costs", str(ctx.exception))

    # --- 2. SYSTEM_MODEL Graph Tests ---

    def test_system_graph_structure(self) -> None:
        summary = summarize_graph(self.sys_graph)
        self.assertEqual(summary["total_nodes"], 74)
        self.assertEqual(
            summary["nodes_by_type"],
            {"zone": 7, "host": 27, "service": 37, "external": 3},
        )
        self.assertEqual(summary["edges_by_type"]["CONTAINS"], 67)
        self.assertEqual(summary["edges_by_type"]["DATA_FLOW"], 10)
        self.assertEqual(summary["edges_by_type"]["TRUST"], 9)
        self.assertGreater(summary["host_firewall_pairs_without_data_flow"], 0)

    # --- 3. Level-1 DFD Syntax & Export Tests ---

    def test_level1_dfd_obeys_dfd_grammar_rules(self) -> None:
        flows = self.dfd["flows"]
        process_ids = {p["id"] for p in self.dfd["processes"]}
        in_degree = {pid: 0 for pid in process_ids}
        out_degree = {pid: 0 for pid in process_ids}

        for fl in flows:
            s_type, d_type = fl["src_type"], fl["dst_type"]
            # Anti-pattern checks from lecture slides
            self.assertFalse(
                s_type == "external_entity" and d_type == "external_entity",
                f"Forbidden External -> External flow: {fl['id']}",
            )
            self.assertFalse(
                (s_type == "external_entity" and d_type == "data_store")
                or (s_type == "data_store" and d_type == "external_entity"),
                f"Forbidden External <-> Data Store flow: {fl['id']}",
            )
            self.assertFalse(
                s_type == "data_store" and d_type == "data_store",
                f"Forbidden Data Store -> Data Store flow: {fl['id']}",
            )

            if s_type == "process":
                out_degree[fl["src"]] += 1
            if d_type == "process":
                in_degree[fl["dst"]] += 1

        # Rule 4: Every process must have >= 1 input and >= 1 output
        for pid in process_ids:
            self.assertGreaterEqual(in_degree[pid], 1, f"Process {pid} has no incoming flows")
            self.assertGreaterEqual(out_degree[pid], 1, f"Process {pid} has no outgoing flows")

    def test_level1_dfd_renders_png_artifact(self) -> None:
        if shutil.which("dot") is None:
            self.skipTest("Graphviz 'dot' binary not installed on PATH")

        with tempfile.TemporaryDirectory() as tmpdir:
            out_png = Path(tmpdir) / "dfd_level1.png"
            rendered = render_level1_dfd(self.model, self.dfd, out_png, include_fw_flows=True)
            self.assertTrue(rendered.is_file())
            self.assertGreater(rendered.stat().st_size, 10_000)

    # --- 4. Reachability Matrix Tests ---

    def test_reachability_matrix_properties(self) -> None:
        entities = self.rm["entities"]
        matrix = self.rm["matrix"]

        self.assertEqual(len(entities), 28)  # 'internet' + H01..H27

        # External attack surface must be strictly DMZ hosts H01..H06
        internet_reachable = sorted(
            dst for dst in entities if matrix["internet"][dst]["reachable"]
        )
        self.assertEqual(internet_reachable, ["H01", "H02", "H03", "H04", "H05", "H06"])

        # Shadow firewall rule: H01 (dmz) can directly reach H20 (db-customers) on 3306
        self.assertTrue(matrix["H01"]["H20"]["reachable"])
        self.assertIn("mysql:3306", matrix["H01"]["H20"]["reachable_services"])

        #Distractor H22 (db-hr) is reachable only from backup (H18 via F7), db-zone peers, and mgmt
        h22_sources = sorted(src for src in entities if matrix[src]["H22"]["reachable"])
        self.assertEqual(h22_sources, ["H18", "H20", "H21", "H26", "H27"])
        self.assertEqual(matrix["H18"]["H22"]["reachable_services"], ["ssh:22 (flow-implied)"])
        self.assertEqual(self.model.hosts["H22"].vulnerabilities, [])

    def test_reachability_exports_csv_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path, json_path = export_reachability(self.rm, Path(tmpdir))
            self.assertTrue(csv_path.is_file())
            self.assertTrue(json_path.is_file())
            lines = csv_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 29)  # 1 header + 28 rows


if __name__ == "__main__":
    unittest.main()
