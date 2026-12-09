#!/usr/bin/env python3
"""
Task 3: Multi-Hop Threat Mapper & ATT&CK Tactic Analyzer (MAPPER.py)

Pipeline:
  - Hop 1: Evidence CVE -> CWE via NIST NVD 2.0 REST API (cached in data/nvd_cve_cache.json)
  - Hop 2: CWE -> CAPEC via CAPEC's own CWE cross-references (data/stix-capec.json)
  - Hop 3: CAPEC -> ATT&CK Enterprise Techniques via CAPEC's own ATT&CK cross-references
  - Hop 4: ATT&CK Techniques -> Tactics & Course-of-Action Mitigations (data/enterprise-attack.json)

Outputs:
  1. output/stride_attack_capec_mapping.{csv,md} : Full row-by-row mapping (unmapped rows kept explicitly)
  2. output/mapped_techniques.{csv,md}            : Deduplicated ATT&CK techniques with STRIDE tags & rule
  3. output/cve_mapping_report.{csv,md}           : CVE mapping counts, percentages, and unmapped explanations
  4. output/attack_tactic_heatmap.{png,csv,md}    : ATT&CK tactic heatmap (Reconnaissance -> Impact)
"""

from __future__ import annotations

import csv
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ATTACK_ENTERPRISE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
CAPEC_STIX_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/capec/2.1/stix-capec.json"
)
NVD_CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

DATA_DIR = Path("data")
ATTACK_CACHE = DATA_DIR / "enterprise-attack.json"
CAPEC_CACHE = DATA_DIR / "stix-capec.json"
NVD_CACHE = DATA_DIR / "nvd_cve_cache.json"

DEFAULT_INPUT = Path("output/stride_threats.csv")

CVE_REGEX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CWE_REGEX = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)

# Canonical MITRE ATT&CK Enterprise Tactic order (Reconnaissance through Impact)
ENTERPRISE_TACTICS_ORDER: list[str] = [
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
    "Command And Control",
    "Exfiltration",
    "Impact",
]

# Semantic fallback rule mapping ATT&CK tactics to STRIDE violated security properties
# Used alongside provenance inheritance to justify each technique's STRIDE tag.
TACTIC_TO_STRIDE_RULE: dict[str, tuple[str, str]] = {
    "Reconnaissance": ("I", "Information Disclosure (pre-attack enumeration of exposed system metadata)"),
    "Resource Development": ("S", "Spoofing (staging forged infrastructure/identities for impersonation)"),
    "Initial Access": ("S", "Spoofing / Exploitation at trust boundary (violates authentication/perimeter trust)"),
    "Execution": ("T", "Tampering (unauthorized code/command execution altering process state)"),
    "Persistence": ("T", "Tampering (persistent modification of system binaries, configs, or accounts)"),
    "Privilege Escalation": ("E", "Elevation of Privilege (gaining higher authorization/root/SYSTEM rights)"),
    "Defense Evasion": ("R", "Repudiation / Tampering (impairing logs/controls to hide attribution)"),
    "Credential Access": ("I", "Information Disclosure (stealing credentials enabling subsequent Spoofing)"),
    "Discovery": ("I", "Information Disclosure (enumerating internal hosts, shares, and services)"),
    "Lateral Movement": ("E", "Elevation of Privilege / Spoofing (pivoting across internal trust boundaries)"),
    "Collection": ("I", "Information Disclosure (gathering sensitive files/data from data stores)"),
    "Command And Control": ("T", "Tampering (unauthorized remote control channel manipulating host behavior)"),
    "Exfiltration": ("I", "Information Disclosure (unauthorized transfer of confidential data out of network)"),
    "Impact": ("D", "Denial of Service / Tampering (degrading availability or destroying/corrupting data)"),
}

STRIDE_LABELS: dict[str, str] = {
    "S": "Spoofing",
    "T": "Tampering",
    "R": "Repudiation",
    "I": "Information Disclosure",
    "D": "Denial of Service",
    "E": "Elevation of Privilege",
}


def download_if_missing(url: str, dest: Path, force_refresh: bool = False) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and not force_refresh and dest.stat().st_size > 0:
        return dest
    print(f"Downloading {url} -> {dest} ...")
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (ThreatModelMapper)"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        dest.write_bytes(resp.read())
    return dest


# ---------------------------------------------------------------------------
# HOP 1: NVD 2.0 REST API (CVE -> CWE)
# ---------------------------------------------------------------------------
def load_nvd_cache(path: Path) -> dict[str, dict[str, Any]]:
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}

    normalized: dict[str, dict[str, Any]] = {}
    for cve_id, val in raw.items():
        if isinstance(val, list):
            # Backwards-compatible upgrade from list[str] cache format
            normalized[cve_id.upper()] = {
                "cwes": val,
                "raw_weaknesses": val if val else ["NVD-CWE-noinfo (cached)"],
                "status": "ok",
            }
        elif isinstance(val, dict):
            normalized[cve_id.upper()] = val
    return normalized


def save_nvd_cache(path: Path, cache: dict[str, dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cache, indent=2, sort_keys=True), encoding="utf-8")


def resolve_cves_to_cwes(
    cve_ids: set[str], cache_path: Path, force_refresh: bool = False
) -> dict[str, dict[str, Any]]:
    cache = {} if force_refresh else load_nvd_cache(cache_path)
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    delay = 0.65 if api_key else 6.2

    missing = sorted(c.upper() for c in cve_ids if c.upper() not in cache)
    if missing:
        print(f"Querying NVD 2.0 API for {len(missing)} uncached CVE(s)...")

    for idx, cve_id in enumerate(missing):
        if idx > 0:
            time.sleep(delay)
        url = f"{NVD_CVE_API_URL}?cveId={urllib.parse.quote(cve_id)}"
        headers = {"User-Agent": "Mozilla/5.0 (ThreatModelMapper)"}
        if api_key:
            headers["apiKey"] = api_key

        cwes: list[str] = []
        raw_weaknesses: list[str] = []
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=30) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            vulns = payload.get("vulnerabilities", [])
            if not vulns:
                cache[cve_id] = {"cwes": [], "raw_weaknesses": [], "status": "not_found"}
                print(f"  {cve_id} -> Not found in NVD")
                continue

            for vuln in vulns:
                for weakness in vuln.get("cve", {}).get("weaknesses", []):
                    for desc in weakness.get("description", []):
                        val = desc.get("value", "").strip()
                        if val and val not in raw_weaknesses:
                            raw_weaknesses.append(val)
                        if CWE_REGEX.fullmatch(val) and val.upper() not in cwes:
                            cwes.append(val.upper())

            cache[cve_id] = {
                "cwes": cwes,
                "raw_weaknesses": raw_weaknesses,
                "status": "ok",
            }
            print(f"  {cve_id} -> {cwes or raw_weaknesses or ['No weakness field in NVD']}")
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            print(f"  [WARN] NVD lookup failed for {cve_id}: {exc}")
            cache[cve_id] = {"cwes": [], "raw_weaknesses": [], "status": f"error: {exc}"}

    if missing:
        save_nvd_cache(cache_path, cache)
    return cache


# ---------------------------------------------------------------------------
# HOPS 2 & 3: CAPEC Catalogue (CWE -> CAPEC and CAPEC -> ATT&CK cross-refs)
# ---------------------------------------------------------------------------
def load_capec_catalogue(
    path: Path,
) -> tuple[dict[str, dict[str, Any]], dict[str, list[str]]]:
    bundle = json.loads(path.read_text(encoding="utf-8"))
    patterns: dict[str, dict[str, Any]] = {}
    cwe_to_capec: dict[str, list[str]] = defaultdict(list)

    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        capec_id = ""
        related_cwes: list[str] = []
        attack_refs: list[str] = []

        for ref in obj.get("external_references", []):
            src = ref.get("source_name", "").lower()
            ext_id = ref.get("external_id", "").strip()
            if not ext_id:
                continue
            if src == "capec":
                capec_id = (
                    ext_id.upper() if ext_id.upper().startswith("CAPEC-") else f"CAPEC-{ext_id}"
                )
            elif src == "cwe":
                cwe_norm = ext_id.upper() if ext_id.upper().startswith("CWE-") else f"CWE-{ext_id}"
                if cwe_norm not in related_cwes:
                    related_cwes.append(cwe_norm)
            elif src in {"attack", "mitre-attack"}:
                tid = ext_id.upper() if ext_id.upper().startswith("T") else f"T{ext_id}"
                if tid not in attack_refs:
                    attack_refs.append(tid)

        if not capec_id:
            continue

        patterns[capec_id] = {
            "id": capec_id,
            "name": obj.get("name", ""),
            "cwes": related_cwes,
            "attack_refs": attack_refs,
        }
        for cwe_id in related_cwes:
            cwe_to_capec[cwe_id].append(capec_id)

    for cwe_id in cwe_to_capec:
        cwe_to_capec[cwe_id].sort(key=lambda cid: int(cid.split("-")[1]))

    return patterns, dict(cwe_to_capec)


# ---------------------------------------------------------------------------
# HOP 4: ATT&CK Enterprise Bundle (Technique -> Tactics & Mitigations)
# ---------------------------------------------------------------------------
def normalize_tactic_name(phase_name: str) -> str:
    return phase_name.replace("-", " ").strip().title()


def load_attack_bundle(path: Path) -> dict[str, dict[str, Any]]:
    bundle = json.loads(path.read_text(encoding="utf-8"))
    objects = bundle.get("objects", [])

    coa_by_stix_id: dict[str, str] = {}
    mitigations_for_stix: dict[str, list[str]] = defaultdict(list)

    for obj in objects:
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        if obj.get("type") == "course-of-action":
            ext_id = next(
                (
                    r.get("external_id", "")
                    for r in obj.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"
                ),
                "",
            )
            coa_by_stix_id[obj["id"]] = f"{ext_id}: {obj.get('name', '')}".strip(": ")

    for obj in objects:
        if obj.get("type") == "relationship" and obj.get("relationship_type") == "mitigates":
            src = obj.get("source_ref", "")
            tgt = obj.get("target_ref", "")
            if src in coa_by_stix_id:
                mitigations_for_stix[tgt].append(coa_by_stix_id[src])

    techniques: dict[str, dict[str, Any]] = {}
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        tech_id = next(
            (
                r.get("external_id", "").upper()
                for r in obj.get("external_references", [])
                if r.get("source_name") == "mitre-attack" and r.get("external_id")
            ),
            "",
        )
        if not tech_id:
            continue

        tactics = [
            normalize_tactic_name(p.get("phase_name", ""))
            for p in obj.get("kill_chain_phases", [])
            if p.get("kill_chain_name") == "mitre-attack"
        ]
        techniques[tech_id] = {
            "id": tech_id,
            "name": obj.get("name", ""),
            "tactics": tactics,
            "mitigations": sorted(set(mitigations_for_stix.get(obj["id"], []))),
        }
    return techniques


# ---------------------------------------------------------------------------
# Input Helpers
# ---------------------------------------------------------------------------
def normalize_key(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.strip().lower()).strip("_")


def normalize_stride(raw: str) -> tuple[str, str]:
    clean = raw.strip()
    upper = clean.upper()
    if upper in STRIDE_LABELS:
        return upper, STRIDE_LABELS[upper]
    for initial, full_name in STRIDE_LABELS.items():
        if full_name.lower() in clean.lower() or upper.startswith(initial):
            return initial, full_name
    return "S", clean or "Spoofing"


def pick_field(row: dict[str, Any], candidates: list[str], default: str = "") -> str:
    norm_row = {normalize_key(k): ("" if v is None else str(v).strip()) for k, v in row.items()}
    for cand in candidates:
        if cand in norm_row and norm_row[cand]:
            return norm_row[cand]
    return default


def discover_input(explicit_path: str | None) -> Path:
    if explicit_path:
        p = Path(explicit_path)
        if not p.exists():
            raise FileNotFoundError(f"Input file not found: {p}")
        return p
    if DEFAULT_INPUT.exists():
        return DEFAULT_INPUT
    raise FileNotFoundError(
        "output/stride_threats.csv not found. Pass path explicitly: python script/MAPPER.py <path>"
    )


def extract_cves_from_evidence(row: dict[str, Any]) -> tuple[str, list[str]]:
    evidence = pick_field(
        row, ["evidence", "cve", "cves", "cve_id", "cve_ids", "vulnerabilities"], ""
    )
    found: list[str] = []
    for match in CVE_REGEX.findall(evidence):
        norm = match.upper()
        if norm not in found:
            found.append(norm)
    return evidence, found


# ---------------------------------------------------------------------------
# Per-CVE Resolution & Per-Row Multi-Hop Execution
# ---------------------------------------------------------------------------
def evaluate_single_cve(
    cve_id: str,
    nvd_entry: dict[str, Any],
    capec_patterns: dict[str, dict[str, Any]],
    cwe_to_capec: dict[str, list[str]],
    attack_db: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    cwes: list[str] = nvd_entry.get("cwes", [])
    raw_weaknesses: list[str] = nvd_entry.get("raw_weaknesses", [])
    status: str = nvd_entry.get("status", "ok")

    if status != "ok":
        return {
            "cve": cve_id,
            "mapped": False,
            "failure_stage": "Hop 1 (NVD Lookup)",
            "explanation": f"NVD API query status '{status}'; no CWE data retrieved.",
            "cwes": [],
            "capecs": [],
            "techniques": [],
        }

    if not cwes:
        raw_note = ", ".join(raw_weaknesses) if raw_weaknesses else "none"
        return {
            "cve": cve_id,
            "mapped": False,
            "failure_stage": "Hop 1 (NVD -> CWE)",
            "explanation": f"NVD assigns no concrete CWE ID (raw NVD weakness: {raw_note}).",
            "cwes": [],
            "capecs": [],
            "techniques": [],
        }

    capecs: list[str] = []
    for cwe in cwes:
        for cid in cwe_to_capec.get(cwe, []):
            if cid not in capecs:
                capecs.append(cid)

    if not capecs:
        return {
            "cve": cve_id,
            "mapped": False,
            "failure_stage": "Hop 2 (CWE -> CAPEC)",
            "explanation": f"CAPEC catalogue contains 0 attack patterns cross-referencing {', '.join(cwes)}.",
            "cwes": cwes,
            "capecs": [],
            "techniques": [],
        }

    techniques: list[str] = []
    for cid in capecs:
        for tid in capec_patterns[cid]["attack_refs"]:
            if tid in attack_db and tid not in techniques:
                techniques.append(tid)

    if not techniques:
        return {
            "cve": cve_id,
            "mapped": False,
            "failure_stage": "Hop 3 (CAPEC -> ATT&CK)",
            "explanation": (
                f"Matched {', '.join(capecs[:5])} via {', '.join(cwes)}, "
                "but none of those CAPEC patterns include ATT&CK Enterprise cross-references."
            ),
            "cwes": cwes,
            "capecs": capecs,
            "techniques": [],
        }

    return {
        "cve": cve_id,
        "mapped": True,
        "failure_stage": "None (Mapped)",
        "explanation": f"Mapped via {', '.join(cwes)} -> {', '.join(capecs[:3])} -> {len(techniques)} ATT&CK technique(s).",
        "cwes": cwes,
        "capecs": capecs,
        "techniques": techniques,
    }


def determine_technique_stride_tags(
    inherited_counts: Counter[str], tactics: list[str]
) -> tuple[str, str, str]:
    """
    Assigns STRIDE tags to a mapped ATT&CK technique using a two-tier rule:
      1. Provenance Rule: Inherit the STRIDE category/categories from the DFD STRIDE
         threat rows whose CVE -> CWE -> CAPEC chain resolved to this technique.
      2. Tactic Alignment Justification: Cross-check against the technique's primary
         ATT&CK kill-chain tactic -> STRIDE security property rule.
    """
    ordered_inherited = [s for s, _ in inherited_counts.most_common()]
    inherited_str = ", ".join(f"{s} ({STRIDE_LABELS[s]})" for s in ordered_inherited)
    primary_stride = ordered_inherited[0]

    primary_tactic = tactics[0] if tactics else "Unknown"
    tactic_stride, tactic_rationale = TACTIC_TO_STRIDE_RULE.get(
        primary_tactic, (primary_stride, "Derived from originating STRIDE threat category")
    )

    if primary_stride == tactic_stride:
        alignment = f"Consistent with primary tactic '{primary_tactic}' -> {tactic_rationale}"
    else:
        alignment = (
            f"Inherited from DFD threat property '{STRIDE_LABELS[primary_stride]}' "
            f"(primary tactic '{primary_tactic}' typically aligns with {tactic_rationale})"
        )

    rule_text = (
        f"Rule: Provenance inheritance from originating STRIDE threat(s) ({dict(inherited_counts)}). "
        f"{alignment}."
    )
    return inherited_str, f"{primary_stride} ({STRIDE_LABELS[primary_stride]})", rule_text


# ---------------------------------------------------------------------------
# Output Writers & Heatmap Visualization
# ---------------------------------------------------------------------------
def write_csv(rows: list[dict[str, str]], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        return
    with out_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def write_markdown_table(title: str, intro: str, rows: list[dict[str, str]], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"# {title}", ""]
    if intro:
        lines.extend([intro, ""])
    if not rows:
        lines.append("_No rows generated._")
        out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return

    headers = list(rows[0].keys())
    lines.append("| " + " | ".join(headers) + " |")
    lines.append("| " + " | ".join("---" for _ in headers) + " |")
    for r in rows:
        escaped = [str(r[h]).replace("|", "\\|").replace("\n", " ") for h in headers]
        lines.append("| " + " | ".join(escaped) + " |")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def generate_tactic_heatmap(
    tactic_unique_techs: dict[str, set[str]],
    tactic_stride_counts: dict[str, Counter[str]],
    out_dir: Path,
) -> None:
    stride_cols = ["S", "T", "R", "I", "D", "E"]
    summary_rows: list[dict[str, str]] = []
    max_unique = max((len(tactic_unique_techs[t]) for t in ENTERPRISE_TACTICS_ORDER), default=1) or 1

    matrix_data: list[list[int]] = []
    for idx, tactic in enumerate(ENTERPRISE_TACTICS_ORDER, start=1):
        unique_set = sorted(tactic_unique_techs[tactic])
        unique_cnt = len(unique_set)
        s_counts = [tactic_stride_counts[tactic][s] for s in stride_cols]
        matrix_data.append([unique_cnt] + s_counts)

        bar_len = round((unique_cnt / max_unique) * 16) if unique_cnt > 0 else 0
        heat_bar = ("█" * bar_len) if bar_len > 0 else "·"

        row_dict: dict[str, str] = {
            "Kill-Chain Order": f"{idx:02d}",
            "ATT&CK Tactic": tactic,
            "Unique Techniques": str(unique_cnt),
            "Heatmap Bar": heat_bar,
        }
        for s_key, s_val in zip(stride_cols, s_counts):
            row_dict[f"STRIDE-{s_key}"] = str(s_val)
        row_dict["Technique IDs"] = ", ".join(unique_set) if unique_set else "None (0)"
        summary_rows.append(row_dict)

    write_csv(summary_rows, out_dir / "attack_tactic_heatmap.csv")
    write_markdown_table(
        "MITRE ATT&CK Enterprise Tactic Heatmap (Reconnaissance through Impact)",
        "Technique counts across all 14 Enterprise tactics in canonical kill-chain order, "
        "broken down by unique mapped techniques and STRIDE threat categories.",
        summary_rows,
        out_dir / "attack_tactic_heatmap.md",
    )

    try:
        import matplotlib.pyplot as plt  # type: ignore
    except ImportError:
        print(
            "[INFO] matplotlib not installed; saved CSV/Markdown tactic heatmap. "
            "Install matplotlib (`pip install matplotlib`) to also render attack_tactic_heatmap.png."
        )
        return

    col_labels = ["Unique\nTechs", "S\n(Spoof)", "T\n(Tamper)", "R\n(Repud)", "I\n(InfoDisc)", "D\n(DoS)", "E\n(ElevPriv)"]
    fig, ax = plt.subplots(figsize=(10.5, 6.8))
    im = ax.imshow(matrix_data, cmap="YlOrRd", aspect="auto")

    ax.set_xticks(range(len(col_labels)))
    ax.set_xticklabels(col_labels, fontsize=9, fontweight="bold")
    ax.set_yticks(range(len(ENTERPRISE_TACTICS_ORDER)))
    ax.set_yticklabels(
        [f"{i:02d}. {t}" for i, t in enumerate(ENTERPRISE_TACTICS_ORDER, start=1)],
        fontsize=9,
    )

    max_val = max(max(row) for row in matrix_data) if matrix_data else 1
    for i in range(len(ENTERPRISE_TACTICS_ORDER)):
        for j in range(len(col_labels)):
            val = matrix_data[i][j]
            text_color = "white" if max_val > 0 and val > (max_val * 0.55) else "black"
            ax.text(j, i, str(val), ha="center", va="center", color=text_color, fontsize=9, fontweight="bold")

    ax.set_title(
        "MITRE ATT&CK Enterprise Tactic Heatmap (Reconnaissance through Impact)",
        fontsize=12,
        fontweight="bold",
        pad=12,
    )
    cbar = fig.colorbar(im, ax=ax, fraction=0.03, pad=0.03)
    cbar.set_label("Technique / Threat Occurrence Count", fontsize=9)
    plt.tight_layout()
    png_path = out_dir / "attack_tactic_heatmap.png"
    fig.savefig(png_path, dpi=200)
    plt.close(fig)
    print(f"Saved heatmap PNG: {png_path}")


# ---------------------------------------------------------------------------
# Main Orchestration
# ---------------------------------------------------------------------------
def main() -> None:
    refresh = "--refresh" in sys.argv
    args = [a for a in sys.argv[1:] if a != "--refresh"]

    attack_path = download_if_missing(ATTACK_ENTERPRISE_URL, ATTACK_CACHE, force_refresh=refresh)
    capec_path = download_if_missing(CAPEC_STIX_URL, CAPEC_CACHE, force_refresh=refresh)

    attack_db = load_attack_bundle(attack_path)
    capec_patterns, cwe_to_capec = load_capec_catalogue(capec_path)
    print(
        f"Loaded {len(attack_db)} ATT&CK techniques, {len(capec_patterns)} CAPEC patterns, "
        f"and {len(cwe_to_capec)} CWE->CAPEC cross-reference keys."
    )

    src = discover_input(args[0] if args else None)
    with src.open("r", encoding="utf-8-sig", newline="") as f:
        raw_rows = list(csv.DictReader(f))

    # Extract CVEs from 'evidence' and track which Threat IDs reference each CVE
    all_cves: set[str] = set()
    cve_to_threat_ids: dict[str, list[str]] = defaultdict(list)
    cve_to_elements: dict[str, list[str]] = defaultdict(list)

    for idx, row in enumerate(raw_rows, start=1):
        tid = pick_field(row, ["threat_id", "id", "entry_id"], f"T-{idx:03d}")
        el_name = pick_field(row, ["element_name", "element", "component", "node", "name"], "Unknown")
        _, row_cves = extract_cves_from_evidence(row)
        for cve in row_cves:
            all_cves.add(cve)
            if tid not in cve_to_threat_ids[cve]:
                cve_to_threat_ids[cve].append(tid)
            if el_name not in cve_to_elements[cve]:
                cve_to_elements[cve].append(el_name)

    nvd_cache = resolve_cves_to_cwes(all_cves, NVD_CACHE, force_refresh=refresh)

    # Evaluate every unique CVE end-to-end
    cve_evals: dict[str, dict[str, Any]] = {
        cve: evaluate_single_cve(cve, nvd_cache.get(cve, {}), capec_patterns, cwe_to_capec, attack_db)
        for cve in sorted(all_cves)
    }

    # Process every row in stride_threats.csv (never dropping unmapped entries)
    mapped_rows: list[dict[str, str]] = []
    tech_registry: dict[str, dict[str, Any]] = {}
    tactic_unique_techs: dict[str, set[str]] = {t: set() for t in ENTERPRISE_TACTICS_ORDER}
    tactic_stride_counts: dict[str, Counter[str]] = {t: Counter() for t in ENTERPRISE_TACTICS_ORDER}

    status_counts: Counter[str] = Counter()

    for idx, row in enumerate(raw_rows, start=1):
        threat_id = pick_field(row, ["threat_id", "id", "entry_id"], f"T-{idx:03d}")
        element_id = pick_field(row, ["element_id", "dfd_id", "node_id", "process_id"], "-")
        raw_type = pick_field(row, ["element_type", "type", "dfd_type", "kind"], "Process")
        element_name = pick_field(
            row, ["element_name", "element", "component", "node", "flow", "name"], "Unknown"
        )
        boundary = pick_field(row, ["trust_boundary", "boundary", "zone"], "Unspecified")
        raw_stride = pick_field(
            row, ["stride_category", "stride", "category", "threat_category"], "Spoofing"
        )
        threat_desc = pick_field(
            row, ["threat_description", "threat", "description", "scenario"], ""
        )
        s_initial, s_full = normalize_stride(raw_stride)
        evidence_raw, row_cves = extract_cves_from_evidence(row)

        cwes: list[str] = []
        capecs: list[str] = []
        techs: list[str] = []
        unmapped_reasons: list[str] = []

        if not row_cves:
            mapping_status = "UNMAPPED (No CVE in evidence)"
            unmapped_reasons.append(
                "Architectural/design STRIDE entry has no CVE in 'evidence'; retained explicitly without dropping."
            )
        else:
            for cve in row_cves:
                ev = cve_evals[cve]
                for c in ev["cwes"]:
                    if c not in cwes:
                        cwes.append(c)
                for cid in ev["capecs"]:
                    if cid not in capecs:
                        capecs.append(cid)
                for tid in ev["techniques"]:
                    if tid not in techs:
                        techs.append(tid)
                if not ev["mapped"]:
                    unmapped_reasons.append(f"{cve}: {ev['explanation']}")

            if techs:
                mapping_status = "MAPPED"
            elif capecs:
                mapping_status = "UNMAPPED (Stopped at Hop 3: CAPEC -> ATT&CK)"
            elif cwes:
                mapping_status = "UNMAPPED (Stopped at Hop 2: CWE -> CAPEC)"
            else:
                mapping_status = "UNMAPPED (Stopped at Hop 1: NVD -> CWE)"

        status_counts[mapping_status] += 1

        # Update deduplicated ATT&CK technique registry + tactic heatmap counters
        for tid in techs:
            tech_obj = attack_db[tid]
            entry = tech_registry.setdefault(
                tid,
                {
                    "id": tid,
                    "name": tech_obj["name"],
                    "tactics": tech_obj["tactics"],
                    "mitigations": tech_obj["mitigations"],
                    "stride_counts": Counter(),
                    "threat_ids": [],
                    "cves": set(),
                    "cwes": set(),
                    "capecs": set(),
                    "elements": set(),
                },
            )
            entry["stride_counts"][s_initial] += 1
            if threat_id not in entry["threat_ids"]:
                entry["threat_ids"].append(threat_id)
            entry["cves"].update(row_cves)
            entry["cwes"].update(cwes)
            entry["capecs"].update(capecs)
            entry["elements"].add(f"{element_id} {element_name}".strip())

            for tac in tech_obj["tactics"]:
                if tac in tactic_unique_techs:
                    tactic_unique_techs[tac].add(tid)
                    tactic_stride_counts[tac][s_initial] += 1

        capec_labels = [f"{cid} ({capec_patterns[cid]['name']})" for cid in capecs]
        tech_labels = [f"{tid} ({attack_db[tid]['name']}) [STRIDE:{s_initial}]" for tid in techs]
        tactics_set: list[str] = []
        mitigations_set: list[str] = []
        for tid in techs:
            for tac in attack_db[tid]["tactics"]:
                if tac not in tactics_set:
                    tactics_set.append(tac)
            for mit in attack_db[tid]["mitigations"][:2]:
                if mit not in mitigations_set:
                    mitigations_set.append(mit)

        mapped_rows.append(
            {
                "Threat ID": threat_id,
                "Element ID": element_id,
                "Element Type": raw_type,
                "Element Name": element_name,
                "Trust Boundary": boundary,
                "STRIDE": f"{s_initial} ({s_full})",
                "Threat Description": threat_desc,
                "Evidence": evidence_raw or "None",
                "Evidence CVEs": "; ".join(row_cves) if row_cves else "None",
                "Mapping Status": mapping_status,
                "Hop 1: NVD CWEs": "; ".join(cwes) if cwes else "None",
                "Hop 2: CAPEC Patterns": "; ".join(capec_labels) if capec_labels else "None",
                "Hop 3: ATT&CK Techniques (STRIDE-Tagged)": "; ".join(tech_labels) if tech_labels else "None",
                "ATT&CK Tactics": "; ".join(tactics_set) if tactics_set else "None",
                "Hop 4: ATT&CK Mitigations": "; ".join(mitigations_set[:4]) if mitigations_set else "None",
                "Explicit Handling / Unmapped Notes": "; ".join(unmapped_reasons) if unmapped_reasons else "All CVEs resolved end-to-end.",
            }
        )

    out_dir = Path("output")
    write_csv(mapped_rows, out_dir / "stride_attack_capec_mapping.csv")
    write_markdown_table(
        "STRIDE Multi-Hop Mapping Table (All Entries Retained Explicitly)",
        f"Total input STRIDE rows: {len(mapped_rows)}. Status breakdown: {dict(status_counts)}.",
        mapped_rows,
        out_dir / "stride_attack_capec_mapping.md",
    )

    # Deduplicated mapped techniques table with STRIDE tag + justification
    tech_rows: list[dict[str, str]] = []
    for tid in sorted(tech_registry.keys()):
        t_info = tech_registry[tid]
        inherited_str, primary_str, rule_text = determine_technique_stride_tags(
            t_info["stride_counts"], t_info["tactics"]
        )
        tech_rows.append(
            {
                "ATT&CK Technique ID": tid,
                "Technique Name": t_info["name"],
                "ATT&CK Tactics": "; ".join(t_info["tactics"]) or "N/A",
                "Primary STRIDE Tag": primary_str,
                "All Inherited STRIDE Tags": inherited_str,
                "STRIDE Tagging Rule & Justification": rule_text,
                "Linked Threat Count": str(len(t_info["threat_ids"])),
                "Linked Threat IDs": ", ".join(t_info["threat_ids"]),
                "Source CVEs": ", ".join(sorted(t_info["cves"])),
                "Source CWEs": ", ".join(sorted(t_info["cwes"])),
                "Source CAPECs": ", ".join(sorted(t_info["capecs"])),
                "Affected DFD Elements": "; ".join(sorted(t_info["elements"])),
                "ATT&CK Mitigations": "; ".join(t_info["mitigations"][:4]) or "None",
            }
        )

    write_csv(tech_rows, out_dir / "mapped_techniques.csv")
    write_markdown_table(
        "Mapped MITRE ATT&CK Enterprise Techniques with STRIDE Tags",
        "Each unique ATT&CK technique mapped from the network's CVEs is tagged using "
        "provenance inheritance from its originating STRIDE threat(s) and cross-checked "
        "against kill-chain tactic security properties.",
        tech_rows,
        out_dir / "mapped_techniques.md",
    )

    # CVE Mapping Statistics & Unmapped Explanation Report
    total_cves = len(cve_evals)
    mapped_cves = [ev for ev in cve_evals.values() if ev["mapped"]]
    unmapped_cves = [ev for ev in cve_evals.values() if not ev["mapped"]]
    mapped_pct = (len(mapped_cves) / total_cves * 100.0) if total_cves else 0.0
    unmapped_pct = (len(unmapped_cves) / total_cves * 100.0) if total_cves else 0.0

    cve_report_rows: list[dict[str, str]] = []
    for cve_id, ev in cve_evals.items():
        cve_report_rows.append(
            {
                "CVE ID": cve_id,
                "Status": "MAPPED" if ev["mapped"] else "UNMAPPED",
                "Failure Stage": ev["failure_stage"],
                "NVD CWEs": ", ".join(ev["cwes"]) if ev["cwes"] else "None",
                "CAPEC Cross-Refs": ", ".join(ev["capecs"][:6]) if ev["capecs"] else "None",
                "ATT&CK Techniques": ", ".join(ev["techniques"][:6]) if ev["techniques"] else "None",
                "Referenced in Threat IDs": ", ".join(cve_to_threat_ids[cve_id]),
                "Affected Hosts/Elements": "; ".join(cve_to_elements[cve_id]),
                "Explanation": ev["explanation"],
            }
        )

    cve_summary_intro = (
        f"- **Total Unique CVEs in `evidence`:** {total_cves}\n"
        f"- **Successfully Mapped CVEs:** {len(mapped_cves)} ({mapped_pct:.1f}%)\n"
        f"- **Unmapped CVEs:** {len(unmapped_cves)} ({unmapped_pct:.1f}%)"
    )
    write_csv(cve_report_rows, out_dir / "cve_mapping_report.csv")
    write_markdown_table(
        "CVE-to-ATT&CK Mapping Coverage & Unmapped CVE Explanations",
        cve_summary_intro,
        cve_report_rows,
        out_dir / "cve_mapping_report.md",
    )

    # Generate ATT&CK Tactic Heatmap (Reconnaissance -> Impact)
    generate_tactic_heatmap(tactic_unique_techs, tactic_stride_counts, out_dir)

    # Console Summary
    print("\n=== TASK 3 SUMMARY ===")
    print(f"Total STRIDE rows processed (all retained): {len(mapped_rows)}")
    for st, cnt in status_counts.items():
        print(f"  - {st}: {cnt} ({cnt / len(mapped_rows) * 100:.1f}%)")
    print(f"Unique CVEs in evidence: {total_cves} | Mapped: {len(mapped_cves)} ({mapped_pct:.1f}%) | Unmapped: {len(unmapped_cves)} ({unmapped_pct:.1f}%)")
    if unmapped_cves:
        print("Unmapped CVEs breakdown:")
        for ev in unmapped_cves:
            print(f"  * {ev['cve']} [{ev['failure_stage']}]: {ev['explanation']}")
    print(f"Unique ATT&CK techniques mapped: {len(tech_rows)}")


if __name__ == "__main__":
    main()
