#!/usr/bin/env python3
"""
Sanity-check integration tests for Task 3 (script/MAPPER.py):
  - Executes MAPPER.py against the cached NVD/CAPEC/ATT&CK datasets
  - Verifies zero-row-loss invariant (all 459 STRIDE rows retained)
  - Verifies exact CVE (22 total: 6 mapped, 16 unmapped) and technique (18 unique) counts
  - Verifies STRIDE tag annotation on every mapped technique
  - Verifies 14-tactic canonical heatmap CSV and rendered PNG artifact
"""

from __future__ import annotations

import csv
import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "script" / "MAPPER.py"
OUTPUT_DIR = REPO_ROOT / "output"

CANONICAL_TACTICS = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]


def _read_csv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        headers = list(reader.fieldnames or [])
        rows = list(reader)
    return headers, rows


def _find_col(headers: list[str], *keywords: str) -> str:
    for kw in keywords:
        for h in headers:
            if kw in h.lower():
                return h
    raise AssertionError(f"Could not find column matching {keywords} in headers {headers}")


class TestTask3Mapper(unittest.TestCase):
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

    def test_cli_summary_counts(self) -> None:
        self.assertIn("Total STRIDE rows processed (all retained): 459", self.stdout)
        self.assertIn("MAPPED: 24 (5.2%)", self.stdout)
        self.assertIn("Unique CVEs in evidence: 22 | Mapped: 6 (27.3%) | Unmapped: 16 (72.7%)", self.stdout)
        self.assertIn("Unique ATT&CK techniques mapped: 18", self.stdout)

    def test_all_stride_rows_retained(self) -> None:
        _, stride_rows = _read_csv(OUTPUT_DIR / "stride_threats.csv")
        map_headers, map_rows = _read_csv(OUTPUT_DIR / "stride_attack_capec_mapping.csv")

        self.assertEqual(len(stride_rows), 459)
        self.assertEqual(len(map_rows), len(stride_rows))

        status_col = _find_col(map_headers, "mapping status", "status")
        mapped_count = sum(
            1 for r in map_rows if r[status_col].strip().lower().startswith("mapped")
        )
        self.assertEqual(mapped_count, 24)

    def test_mapped_techniques_and_stride_tags(self) -> None:
        headers, rows = _read_csv(OUTPUT_DIR / "mapped_techniques.csv")
        self.assertEqual(len(rows), 18)

        tech_col = _find_col(headers, "technique id", "attack id", "technique")
        stride_col = _find_col(headers, "stride")
        tactic_col = _find_col(headers, "tactic")

        seen_ids: set[str] = set()
        for r in rows:
            tid = r[tech_col].strip()
            self.assertRegex(tid, r"^T\d{4}(\.\d{3})?$")
            seen_ids.add(tid)
            self.assertTrue(r[stride_col].strip(), f"Missing STRIDE tag on {tid}")
            self.assertTrue(r[tactic_col].strip(), f"Missing tactic on {tid}")

        self.assertEqual(len(seen_ids), 18)

    def test_cve_mapping_report_accounting(self) -> None:
        headers, rows = _read_csv(OUTPUT_DIR / "cve_mapping_report.csv")
        self.assertEqual(len(rows), 22)

        status_col = _find_col(headers, "status", "mapping")
        mapped = sum(1 for r in rows if r[status_col].strip().lower().startswith("mapped"))
        unmapped = sum(1 for r in rows if r[status_col].strip().lower().startswith("unmapped"))
        self.assertEqual((mapped, unmapped), (6, 16))

    def test_tactic_heatmap_csv_and_png(self) -> None:
        heatmap_csv = OUTPUT_DIR / "attack_tactic_heatmap.csv"
        heatmap_png = OUTPUT_DIR / "attack_tactic_heatmap.png"

        self.assertTrue(heatmap_csv.is_file())
        normalized_csv = re.sub(r"[-_]+", " ", heatmap_csv.read_text(encoding="utf-8")).lower()

        # Confirm all 14 canonical ATT&CK Enterprise tactics appear in kill-chain order
        positions = [normalized_csv.find(tactic.lower()) for tactic in CANONICAL_TACTICS]
        for tactic, pos in zip(CANONICAL_TACTICS, positions):
            self.assertNotEqual(pos, -1, f"Tactic '{tactic}' missing from attack_tactic_heatmap.csv")
        self.assertEqual(positions, sorted(positions), "Tactics in heatmap are not in canonical order")

        self.assertTrue(heatmap_png.is_file())
        self.assertGreater(heatmap_png.stat().st_size, 5_000)

if __name__ == "__main__":
    unittest.main()
