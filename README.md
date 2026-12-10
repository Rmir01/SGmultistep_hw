# Multi-Step HW

Automated security governance and threat modeling pipeline built for **Security Governance (A.Y. 2026–2027) — Homework 3**. Given a machine-readable enterprise network specification (`network.json`), the pipeline validates the architecture, builds Data Flow Diagrams (DFDs) and a service-aware reachability matrix, elicits STRIDE threats, maps vulnerabilities to MITRE CWE/CAPEC/ATT&CK knowledge bases, generates a multi-step NetSPA attack graph with path-risk scoring, and computes budget-constrained optimal mitigation portfolios with residual STRIDE risk analysis.

## Repository Structure

```
.
├── network.json                  # Input enterprise topology, vulnerabilities, trusts & mitigations
├── README.md                     # Project documentation and execution guide
├── script/                       # Core pipeline scripts (Tasks 1–5)
│   ├── LOADER.py                 # Task 1: Schema/semantic validation & multi-relational system graph
│   ├── dfd_level1.py             # Task 1: Automated Level-1 DFD generator (Graphviz DOT & PNG)
│   ├── reachability.py           # Task 1: Service-aware 28x28 firewall & LAN reachability matrix
│   ├── STRIDE.py                 # Task 2: Automated per-element STRIDE threat elicitation
│   ├── MAPPER.py                 # Task 3: CVE -> CWE -> CAPEC -> MITRE ATT&CK & STRIDE mapper
│   ├── AG.py                     # Task 4: NetSPA multi-step attack graph generator & path risk scorer
│   └── MITIGATE.py               # Task 5: Budget-constrained mitigation optimizer & residual risk analyzer
├── test/                         # Automated sanity-check and regression test suite
│   ├── test_task1.py
│   ├── test_task2.py
│   ├── test_task3.py
│   ├── test_task4.py
│   └── test_task5.py
└── output/                       # Generated tables, diagrams, JSON models & markdown reports

```

## Prerequisites & Setup

### 1. System Requirements

* **Python 3.10+**

* **Graphviz** system binary (`dot`) installed and available on `PATH` (required to render `.png` diagrams for Level-1 DFDs and Attack Graphs):

  * **Ubuntu / Debian:** `sudo apt-get update && sudo apt-get install -y graphviz`

  * **macOS (Homebrew):** `brew install graphviz`

  * **Windows (Chocolatey):** `choco install graphviz`

### 2. Python Dependencies

Install the required Python packages (standard library modules cover JSON, CSV, XML, math, and Graphviz subprocess invocation; `pytest` is used for the test suite):

```
pip install pytest

```

## Running the Pipeline (End-to-End)

Execute the scripts sequentially from the **repository root**:

### Task 1

Validates `network.json`, builds the typed system graph, exports the $28 \times 28$ service-aware reachability matrix, and renders the automated Level-1 DFD:

```
python3 script/LOADER.py network.json output
python3 script/reachability.py network.json output
python3 script/dfd_level1.py network.json output

```

* **Key Outputs:** `output/system_graph.json`, `output/reachability_matrix.{csv,json}`, `output/dfd_level1.{dot,png}` (plus manual `output/dfd_level0.png`).

### Task 2

Enumerates context-valid STRIDE threats across DFD processes, data stores, external entities, and trust-boundary-crossing flows:

```
python3 script/STRIDE.py network.json output

```

* **Key Outputs:** `output/stride_threats.{csv,json,md}`.

### Task 3

Maps all the 22 unique network CVEs (plus non-CVE weaknesses) across NVD/CWE, CAPEC, and MITRE ATT&CK Enterprise, tags each technique with STRIDE, and builds a tactic heatmap:

```
python3 script/MAPPER.py network.json output

```

* **Key Outputs:** `output/cve_attack_mapping.{csv,json,md}`, `output/attack_tactic_heatmap.{csv,md}`.

### Task 4

Derives CVSS v3.1 pre/postconditions, builds the NetSPA multiple-prerequisite attack graph, enumerates all multi-step paths for Scenarios `S1` and `S2` toward Goals `G1`–`G3`, computes MTAO, Likelihood, Impact, and Risk, and renders the attack graph highlighting the top-3 highest-risk paths:

```
python3 script/AG.py network.json output

```

* **Key Outputs:** `output/attack_graph.{json,dot,png}`, `output/attack_paths.{csv,json}`.

### Task 5

Evaluates the 18 candidate mitigations (`M01`–`M18`, total cost `EUR 246,700`), compares **Greedy** vs. **Exact Branch-and-Bound** optimization at **30% (`EUR 74,010`)** and **60% (`EUR 148,020`)** budget caps, ranks critical bottlenecks by paths broken, and maps residual Task 2 STRIDE threats to governance treatments:

```
python3 script/MITIGATE.py network.json output

```

## Running the Test Suite

Run all automated unit and integration checks across Tasks 1–5 from the repository root:

```
pytest -v

```

## Pinned Knowledge Base Versions

* **NVD / CVSS:** v3.1 Vector Base & Temporal/Environmental Scoring

* **MITRE CWE:** v4.15

* **MITRE CAPEC:** v3.9

* **MITRE ATT&CK Enterprise:** v16.1 (STIX 2.1)