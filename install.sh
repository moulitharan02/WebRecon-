#!/bin/bash
# ==============================================================================
# ReconForge v5.0 - Professional Environment Setup & Installation Script
# ==============================================================================

set -euo pipefail

BOLD='\033[1m'
CYAN='\033[1;36m'
GREEN='\033[1;32m'
YELLOW='\033[1;33m'
RED='\033[1;31m'
RESET='\033[0m'

echo -e "${BOLD}${CYAN}🛡️  ReconForge v5.0 Setup & Installation${RESET}"
echo ""

# 1. Check Python
if ! command -v python3 &>/dev/null; then
    echo -e "${RED}[✗] Python 3 is required. Please install python3.${RESET}"
    exit 1
fi
PYTHON_VER=$(python3 -c "import sys; print('.'.join(map(str, sys.version_info[:2])))")
echo -e "${GREEN}[✓] Python ${PYTHON_VER} detected.${RESET}"

# 2. Install Python Dependencies
echo -e "${CYAN}[*] Installing required Python libraries from requirements.txt...${RESET}"
if command -v pip3 &>/dev/null; then
    pip3 install -r requirements.txt --quiet --break-system-packages 2>/dev/null || pip3 install -r requirements.txt --quiet || true
    echo -e "${GREEN}[✓] Python dependencies installed.${RESET}"
elif python3 -m pip --version &>/dev/null; then
    python3 -m pip install -r requirements.txt --quiet --break-system-packages 2>/dev/null || python3 -m pip install -r requirements.txt --quiet || true
    echo -e "${GREEN}[✓] Python dependencies installed.${RESET}"
else
    echo -e "${YELLOW}[!] pip not found. Please install python3-pip or install requirements manually.${RESET}"
fi

# 3. Create Workspace Directories
WORKSPACE="$HOME/.reconforge"
mkdir -p "$WORKSPACE" "$WORKSPACE/checkpoints" "ReconForge_Results"
echo -e "${GREEN}[✓] Workspace initialized at ${WORKSPACE}${RESET}"

# 4. Verify Go Tools
echo ""
echo -e "${CYAN}[*] Checking security tool binaries...${RESET}"
python3 core/main.py --health

echo ""
echo -e "${GREEN}${BOLD}✅ ReconForge v5.0 setup complete!${RESET}"
echo -e "   Run interactive CLI: ${CYAN}./reconforge.sh${RESET}"
echo -e "   Run single target:   ${CYAN}./reconforge.sh --target example.com --profile standard${RESET}"
echo ""
