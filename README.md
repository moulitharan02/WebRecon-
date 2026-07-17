<div align="center">

<img src="Pictures/logo.png" alt="ReconForge Logo" width="600">

<br><br>

**Professional Penetration Testing Framework v4.0**

[![Version](https://img.shields.io/badge/version-v4.0-blue.svg)](https://github.com/moulitharan02/WebRecon-)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Bash](https://img.shields.io/badge/bash-5.0+-orange.svg)](https://www.gnu.org/software/bash/)
[![Platform](https://img.shields.io/badge/platform-Linux-lightgrey.svg)](https://www.linux.org/)

</div>

---

## 🎯 Overview

**ReconForge** is a comprehensive, professional-grade penetration testing framework designed for security researchers, bug bounty hunters, and penetration testers. Built with Bash, it orchestrates multiple industry-standard security tools into a streamlined, automated workflow.

### Core Features

- 🚀 **Automated Pipeline** - Seamlessly integrates Reconnaissance, Port Scanning, Web Probing, and Vulnerability Scanning.
- ⚡ **High Performance** - Utilizes parallel scanning (up to 10 concurrent jobs) and rate-limiting for optimized speed and stealth.
- 🔍 **Deep Vulnerability Scanning** - Powered by Nuclei with 9000+ templates spanning all severity levels.
- 📊 **Professional Reporting** - Generates clean, human-readable TXT reports and structured JSON output.
- 🔄 **Resume Capability** - Built-in checkpoint system to automatically resume interrupted scans.
- 🔔 **Notifications** - Real-time alerts via Telegram, Discord, and Slack.

---

## 📦 Installation

### Prerequisites
- **OS:** Linux (Ubuntu 20.04+, Debian 10+, Kali Linux)
- **Dependencies:** `git`, `curl`, `jq`, `python3`, `perl`, `unzip`, `pv`, `gcc`, `make`, `libpcap-dev`, `go` (1.22.0+)

### Quick Install

```bash
git clone https://github.com/moulitharan02/WebRecon-.git
cd WebRecon-
sudo bash reconforge.sh
```
*(Dependencies and integrated tools will auto-install on the first run)*

---

## 🚀 Usage

Start the interactive interface:

```bash
sudo bash reconforge.sh
```

### Scan Modes

1. **Single Domain Scan** - Comprehensive scan of a single domain.
2. **Multiple Domains** - Scan multiple targets from a provided list.
3. **Subdomain List** - Skip reconnaissance and scan directly from pre-collected subdomains.
4. **All Target Scanning** - Comprehensive attack surface mapping combining web, DNS, and network services.

---

## 🔄 Pipeline Architecture

1. **Reconnaissance** (`subfinder`, `assetfinder`, `findomain`, `waybackurls`, `gau`, `crt.sh`, `anubis`)
2. **Port Scanning** (`naabu`)
3. **Web Probing** (`httpx`)
4. **Vulnerability Scanning** (`nuclei`)
5. **Report Generation** (Saved in `ReconForge_Results/`)

---

## ⚙️ Configuration

ReconForge uses a configuration file located at `~/.reconforge/config.json` to manage API keys, notification webhooks, and scan settings. 

Configure API keys (Shodan, VirusTotal, SecurityTrails, Censys) and notifications directly from the main menu (`Option 4` and `Option 5`).

---

## 🔒 Responsible Disclosure

⚠️ **This tool is for authorized security testing only!**
Ensure you have explicit permission before scanning any targets. Illegal or unauthorized use is strictly prohibited.

---

## 📜 License

MIT License - Educational and authorized testing purposes only.

<div align="center">
<b>Made with ❤️ by moulitharan02</b><br>
<a href="https://github.com/moulitharan02/WebRecon-/issues">Report Bug</a> · <a href="https://github.com/moulitharan02/WebRecon-/issues">Request Feature</a>
</div>
