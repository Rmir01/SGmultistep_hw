#!/usr/bin/env python3
"""
Sanity-check integration tests for Task 5 (script/MITIGATE.py):
  - Verifies arbitrary subset application via --apply and exact risk recomputation
  - Verifies 30% and 60% budget caps are strictly respected
  - Verifies Exact Branch-and-Bound achieves <= Greedy total target risk at both budgets
  - Verifies critical element ranking and Task 2 STRIDE residual risk accounting
"""

from __future__ import annotations

import csv
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "script" / "MITIGATE.py"
OUTPUT_DIR = REPO_ROOT / "output"


class TestTask5Mitigate(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        cls.stdout = proc.stdout
        cls.results = json.loads((OUTPUT_DIR / "mitigation_results.json").read_text(encoding="utf-8"))

    def test_budgets_respected_and_exact_beats_or_ties_greedy(self) -> None:
        st = self.results["strategies"]
        b30 = self.results["budget_30"]
        b60 = self.results["budget_60"]

        self.assertLessEqual(st["30% Budget — Greedy"]["budget_spent"], b30 + 1e-6)
        self.assertLessEqual(st["30% Budget — Exact Optimal"]["budget_spent"], b30 + 1e-6)
        self.assertLessEqual(st["60% Budget — Greedy"]["budget_spent"], b60 + 1e-6)
        self.assertLessEqual(st["60% Budget — Exact Optimal"]["budget_spent"], b60 + 1e-6)

        # Exact solver must achieve equal or lower total target risk than Greedy
        self.assertLessEqual(
            st["30% Budget — Exact Optimal"]["total_target_risk"],
            st["30% Budget — Greedy"]["total_target_risk"] + 1e-6,
        )
        self.assertLessEqual(
            st["60% Budget — Exact Optimal"]["total_target_risk"],
            st["60% Budget — Greedy"]["total_target_risk"] + 1e-6,
        )

        # 60% optimal risk must be <= 30% optimal risk <= baseline risk
        self.assertLessEqual(
            st["60% Budget — Exact Optimal"]["total_target_risk"],
            st["30% Budget — Exact Optimal"]["total_target_risk"] + 1e-6,
        )
        self.assertLess(
            st["30% Budget — Exact Optimal"]["total_target_risk"],
            st["Baseline (0%)"]["total_target_risk"],
        )

    def test_custom_apply_cli(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--apply", "M07"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("CUSTOM MITIGATION SUBSET APPLIED: ['M07']", proc.stdout)
        self.assertIn("[S2 -> G2 (ROOT@H13)]: Paths = 0 | Risk = 0.0000", proc.stdout)

    def test_critical_elements_and_residual_stride_outputs(self) -> None:
        crit = self.results["critical_elements"]
        self.assertGreater(len(crit), 0)
        self.assertGreater(int(crit[0]["Paths Broken"]), 0)

        res_csv = OUTPUT_DIR / "residual_stride_risk.csv"
        self.assertTrue(res_csv.is_file())
        with res_csv.open("r", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        total_tracked = sum(int(r["Total Task 2 Threats"]) for r in rows)
        self.assertEqual(total_tracked, 459)


if __name__ == "__main__":
    unittest.main()
