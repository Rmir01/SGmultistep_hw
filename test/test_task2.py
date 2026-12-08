#!/usr/bin/env python3
"""
Sanity-check tests for Task 2 (STRIDE.py):
  - Verifies required threat table columns and STRIDE -> violated property mapping
  - Confirms STRIDE-per-Element constraints (e.g. Data Flows never get Spoofing/EoP)
  - Confirms infeasible threats (e.g. unreachable H09, encrypted F1 wire-tampering) are excluded
"""

from __future__ import annotations

import csv
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_DIR = REPO_ROOT / "script"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from dfd_level1 import extract_dfd_elements  # noqa: E402
from LOADER import load_and_validate  # noqa: E402
from reachability import build_reachability_matrix  # noqa: E402
from STRIDE import VIOLATED_PROPERTY, enumerate_stride_threats, export_stride_outputs  # noqa: E402
from system_model import build_system_graph  # noqa: E402

NETWORK_JSON = REPO_ROOT / "network.json"


class TestTask2Stride(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.model = load_and_validate(NETWORK_JSON)
        cls.sys_graph = build_system_graph(cls.model)
        cls.dfd = extract_dfd_elements(cls.model, cls.sys_graph)
        cls.rm = build_reachability_matrix(cls.model, allow_intra_trusted_lan=True)
        cls.threats, cls.pruned = enumerate_stride_threats(cls.model, cls.dfd, cls.rm)

    def test_all_six_stride_categories_present(self) -> None:
        categories = {t.stride_category for t in self.threats}
        self.assertEqual(categories, set(VIOLATED_PROPERTY.keys()))

    def test_violated_properties_match_lecture_slides(self) -> None:
        for t in self.threats:
            self.assertEqual(t.violated_property, VIOLATED_PROPERTY[t.stride_category])

    def test_stride_per_element_rules_respected(self) -> None:
        for t in self.threats:
            if t.element_type == "external_entity":
                self.assertIn(t.stride_category, {"Spoofing", "Repudiation"})
            elif t.element_type == "data_flow":
                self.assertIn(
                    t.stride_category,
                    {"Tampering", "Information Disclosure", "Denial of Service"},
                )
            elif t.element_type == "data_store":
                self.assertIn(
                    t.stride_category,
                    {"Tampering", "Repudiation", "Information Disclosure", "Denial of Service"},
                )

    def test_infeasible_threats_are_excluded(self) -> None:
        # Unreachable H09 must not appear as a threatened process or data store
        h09_threats = [t for t in self.threats if t.element_id in {"H09", "D_H09"}]
        self.assertEqual(h09_threats, [])

        # Fully patched H22 must not get Elevation of Privilege
        h22_eop = [
            t for t in self.threats if t.element_id == "H22" and t.stride_category == "Elevation of Privilege"
        ]
        self.assertEqual(h22_eop, [])

        # Encrypted HTTPS flow F1 must not get wire Tampering or Information Disclosure
        f1_wire = [
            t
            for t in self.threats
            if t.element_id == "F1" and t.stride_category in {"Tampering", "Information Disclosure"}
        ]
        self.assertEqual(f1_wire, [])

    def test_csv_export_has_required_columns(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path, json_path = export_stride_outputs(self.threats, self.pruned, Path(tmpdir))
            self.assertTrue(csv_path.is_file())
            self.assertTrue(json_path.is_file())
            with csv_path.open("r", encoding="utf-8") as fh:
                reader = csv.DictReader(fh)
                expected = {
                    "id",
                    "element",
                    "STRIDE category",
                    "violated property",
                    "description",
                    "trust-boundary crossed",
                }
                self.assertTrue(expected.issubset(set(reader.fieldnames or [])))


if __name__ == "__main__":
    unittest.main()
