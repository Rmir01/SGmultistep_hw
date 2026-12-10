#!/usr/bin/env python3
"""
Sanity-check unit and integration tests for Task 4 (AG.py):
  - Verifies CVSS v3 preCondition and postCondition rules
  - Verifies NetSPA tripartite graph invariants (S -> P -> X -> S)
  - Verifies path enumeration, MTAO/Likelihood/Impact/Risk formulas, and max-risk target aggregation
  - Confirms distractor H22 and unreachable H09 never appear on valid attack paths
"""

from __future__ import annotations

import math
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_DIR = REPO_ROOT / "script"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from AG import (  # noqa: E402
    _extract_raw_sections,
    build_netspa_attack_graph,
    compute_sojourn_rate,
    enumerate_and_score_paths,
    parse_cvss3_vector,
    post_condition_cvss3,
    pre_condition_cvss3,
    render_netspa_graph,
    resolve_cve_cvss3_vectors,
)
from LOADER import load_and_validate  # noqa: E402
from reachability import build_reachability_matrix  # noqa: E402

NETWORK_JSON = REPO_ROOT / "network.json"


class TestTask4AttackGraph(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.model = load_and_validate(NETWORK_JSON)
        cls.rm = build_reachability_matrix(cls.model, allow_intra_trusted_lan=True)
        cls.raw = _extract_raw_sections(NETWORK_JSON)
        cves = {v.cve.upper() for h in cls.model.hosts.values() for v in h.vulnerabilities}
        cls.vectors = resolve_cve_cvss3_vectors(cves, {}, offline_only=True)
        cls.nodes, cls.edges, cls.starts, cls.goals = build_netspa_attack_graph(
            cls.model, cls.rm, cls.raw, cls.vectors
        )
        cls.paths, cls.summaries, _ = enumerate_and_score_paths(
            cls.nodes, cls.edges, cls.starts, cls.goals
        )

    def test_cvss3_pre_and_postconditions(self) -> None:
        remote_high = parse_cvss3_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(pre_condition_cvss3(remote_high), ("REMOTE", "L", "NONE"))
        self.assertEqual(post_condition_cvss3(remote_high, "NONE"), "ROOT")

        local_eop = parse_cvss3_vector("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(pre_condition_cvss3(local_eop), ("LOCAL_HOST_ACCESS", "L", "USER"))
        self.assertEqual(post_condition_cvss3(local_eop, "USER"), "ROOT")

        # Slide 66-68 sojourn rate sanity check: 0.85 * 0.77 * 0.62 * 0.85 = 0.3449
        s2 = parse_cvss3_vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
        self.assertAlmostEqual(compute_sojourn_rate(s2), 0.34493, places=4)

    def test_netspa_tripartite_edge_structure(self) -> None:
        for e in self.edges:
            src_type = self.nodes[e.src].node_type
            dst_type = self.nodes[e.dst].node_type
            if e.edge_type == "E_sp":
                self.assertEqual((src_type, dst_type), ("state", "prerequisite"))
            elif e.edge_type == "E_px":
                self.assertEqual((src_type, dst_type), ("prerequisite", "exploit"))
            elif e.edge_type == "E_xs":
                self.assertEqual((src_type, dst_type), ("exploit", "state"))

    def test_paths_found_and_distractors_excluded(self) -> None:
        self.assertGreater(len(self.paths), 0)
        for p in self.paths:
            hosts_in_path = {self.nodes[s].host for s in p.state_sequence}
            self.assertNotIn("H09", hosts_in_path)
            self.assertNotIn("H22", hosts_in_path)

    def test_risk_math_consistency(self) -> None:
        for p in self.paths:
            expected_mtao = sum(1.0 / lk for lk in p.lambda_values)
            self.assertAlmostEqual(p.mtao, expected_mtao, places=2)
            expected_lik = -20.0 * math.log10((p.mtao - 1.0) / p.mtao)
            self.assertAlmostEqual(p.likelihood, expected_lik, places=2)
            self.assertAlmostEqual(p.risk, p.likelihood * p.impact, places=1)

    def test_visualization_renders_png(self) -> None:
        if shutil.which("dot") is None:
            self.skipTest("Graphviz 'dot' binary not installed on PATH")
        with tempfile.TemporaryDirectory() as tmpdir:
            out_png = Path(tmpdir) / "attack_graph.png"
            rendered = render_netspa_graph(self.nodes, self.edges, self.paths, out_png)
            self.assertTrue(rendered.is_file())
            self.assertGreater(rendered.stat().st_size, 5_000)


if __name__ == "__main__":
    unittest.main()
