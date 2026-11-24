# ReconForge v5.0 Professional

**Intelligent Attack-Surface Intelligence & Authorized Security Assessment Framework**

[![Version](https://img.shields.io/badge/version-v5.0.0-blue.svg)](https://github.com/moulitharan02/WebRecon-)
[![Python](https://img.shields.io/badge/python-3.10+-brightgreen.svg)](https://www.python.org/)
[![Bash](https://img.shields.io/badge/bash-5.0+-orange.svg)](https://www.gnu.org/software/bash/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

---

## 🎯 Overview

**ReconForge v5.0** is an enterprise-grade, intelligence-driven attack-surface management and reconnaissance framework designed for authorized penetration testing, bug bounty within program scope, and external vulnerability assessment.

Unlike traditional wrappers that simply execute external tools in sequence, ReconForge implements an intelligent data pipeline:

$$\text{COLLECT} \longrightarrow \text{NORMALIZE} \longrightarrow \text{VALIDATE} \longrightarrow \text{CORRELATE} \longrightarrow \text{CLASSIFY} \longrightarrow \text{PRIORITIZE} \longrightarrow \text{PERSIST} \longrightarrow \text{REPORT}$$

---

## 🚀 Key Features

* **Strict Scope Intelligence:** Domain boundary matching (prevents naive substring leaks), wildcard rules, CIDR/IP evaluation, path exclusions, and automated third-party CDN filtering.
* **Persistent History & SQLite Storage:** All assessments, assets, services, and observations persist in an audit-ready SQLite database.
* **Historical Scan Comparison (Diff Engine):** Compare previous and current scans to detect newly exposed subdomains, opened/closed ports, and resolved or new findings.
* **Multi-Factor Correlation Engine:** Correlates disparate observations (ports, technologies, page titles) to synthesize contextual investigation leads (e.g. exposed Jenkins or Grafana interfaces).
* **Asset Classification:** Automatically categorizes assets (Production, Administration, CI/CD, Monitoring, API, Staging, Cloud) with confidence scores and rationale.
* **Explainable Prioritization (0–100):** Transparent internal prioritization score based on severity, asset exposure, and confidence (kept distinct from official CVSS scores).
* **Manual Investigation Queue:** Tracks security observations into actionable analyst tasks with lifecycle states (`New`, `Investigating`, `Confirmed`, `False Positive`, `Resolved`).
* **Multi-Format Reporting:** Generates machine-readable **JSON**, executive **TXT**, and a self-contained, responsive **HTML dashboard** (no external CDN dependencies).
* **Optional Local AI (Ollama):** Local, evidence-grounded summarization and verification guidance with zero external data transmission.

---

## 📦 Installation & Setup

### Prerequisites
* **Operating System:** Linux (Ubuntu 20.04+, Debian 10+, Kali Linux, Arch)
* **Python:** 3.10 or higher
* **Tools (Optional / Auto-detected):** `subfinder`, `assetfinder`, `findomain`, `naabu`, `httpx`, `nuclei`, `katana`, `dnsx`, `tlsx`

### One-Command Setup

```bash
git clone https://github.com/moulitharan02/WebRecon-.git
cd WebRecon-
bash install.sh
```

---

## 🛠️ Usage

### Interactive TUI Mode

Launch the full interactive terminal interface:

```bash
./reconforge.sh
```

### CLI Automation & Scripting Mode

ReconForge v5.0 provides native command-line options for automated pipelines and scripting:

```bash
# Standard assessment of a single target
./reconforge.sh --target example.com --profile standard

# Deep surface inventory with explicit scope specification
./reconforge.sh --target example.com --profile deep --scope config/scope.example.yaml

# Targeted vulnerability assessment against pre-collected hosts
./reconforge.sh --targets-file targets.txt --profile vulnerability

# Compare two historical scans
./reconforge.sh --compare SCAN_A_ID SCAN_B_ID

# List recent assessments
./reconforge.sh --list-scans

# Inspect analyst investigation queue
./reconforge.sh --list-tasks

# Check system and tool dependencies
./reconforge.sh --health
```

---

## 🎯 Scan Profiles

| Profile | Active Scanning | Focus / Modules |
| :--- | :---: | :--- |
| **passive** | ❌ | Passive OSINT (Subfinder, Assetfinder, crt.sh, GAU, Wayback) with zero target traffic. |
| **standard** | ✅ | Balanced surface mapping: discovery, DNS validation, TLS, and HTTP probing. |
| **deep** | ✅ | Standard assessment plus crawling (Katana) and controlled port discovery (Naabu). |
| **vulnerability** | ✅ | Scoped HTTP probing and Nuclei vulnerability scanning with safe templates. |
| **full** | ✅ | Complete audit across all stages, intelligence correlation, history diff, and dashboard. |

---

## 🛡️ Scope Configuration (`config/scope.yaml`)

Define strict authorization boundaries to protect out-of-scope assets:

```yaml
scope:
  name: "Target Assessment Scope"
  strict_mode: true

  in_scope:
    domains:
      - "example.com"
      - "*.example.com"
    ips:
      - "192.0.2.10"
    cidrs:
      - "192.0.2.0/24"

  out_of_scope:
    domains:
      - "payments.thirdparty.com"
      - "*.corp.internal"
    ips:
      - "192.0.2.254"

  exclusions:
    hosts:
      - "excluded.example.com"
    paths:
      - "/logout"
      - "/api/v1/delete"

  third_party_protection:
    exclude_known_cdns: true
```

---

## 🧪 Testing

Run the automated test suite (mocked tool outputs, zero external network traffic):

```bash
pytest -v tests/
```

---

## 🔒 Responsible Disclosure

⚠️ **ReconForge is built strictly for authorized security assessments and defensive vulnerability management.**
Always obtain explicit, documented authorization from the asset owner prior to scanning. Unauthorized scanning is illegal.

---

## 📜 License

MIT License — Educational and authorized security testing purposes only.
