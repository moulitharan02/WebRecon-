#!/bin/bash

# ==============================================================================
# PROJECT: ReconForge Professional Edition
# VERSION: v5.0
# ARCHITECTURE: Hybrid Bash Launcher + Python Core Intelligence Framework
# ==============================================================================

set -uo pipefail

# --- CLI DELEGATION ---
# If command-line arguments are provided, delegate directly to the Python v5.0 core engine
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ $# -gt 0 ]]; then
    export PYTHONPATH="$SCRIPT_DIR:${PYTHONPATH:-}"
    exec python3 "$SCRIPT_DIR/core/main.py" "$@"
fi

# --- CONFIGURATION ---
readonly VERSION="v5.0 Professional"
readonly WORKSPACE="$HOME/.reconforge"
readonly RESULTS_DIR="$SCRIPT_DIR/ReconForge_Results"
readonly CONFIG_FILE="$WORKSPACE/config.json"
readonly LOG_FILE="$WORKSPACE/reconforge.log"
readonly CHECKPOINT_DIR="$WORKSPACE/checkpoints"

# Colors
readonly RED='\033[1;31m'
readonly GREEN='\033[1;32m'
readonly BLUE='\033[1;34m'
readonly CYAN='\033[1;36m'
readonly YELLOW='\033[1;33m'
readonly PURPLE='\033[1;35m'
readonly WHITE='\033[1;37m'
readonly BOLD='\033[1m'
readonly RESET='\033[0m'

# --- LOGGING & UTILITIES ---
log() {
    local level=$1
    shift
    mkdir -p "$WORKSPACE"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [$level] $*" >> "$LOG_FILE"
}

status() {
    echo -e "${BLUE}[INFO]${RESET} $1"
    log "INFO" "$1"
}

success() {
    echo -e "${GREEN}[✓]${RESET} $1"
    log "SUCCESS" "$1"
}

warning() {
    echo -e "${YELLOW}[⚠]${RESET} $1"
    log "WARN" "$1"
}

error() {
    echo -e "${RED}[✗]${RESET} $1"
    log "ERROR" "$1"
}

# --- SYSTEM & ENVIRONMENT ---
setup_environment() {
    mkdir -p "$WORKSPACE" "$RESULTS_DIR" "$CHECKPOINT_DIR"

    # Configure Go environment if available
    if [[ -d "/usr/local/go/bin" ]]; then
        export GOROOT=/usr/local/go
        export PATH=$PATH:/usr/local/go/bin
    fi
    if [[ -d "$HOME/go/bin" ]]; then
        export GOPATH="$HOME/go"
        export PATH=$PATH:$HOME/go/bin
    fi
    if [[ -d "/root/go/bin" && $EUID -eq 0 ]]; then
        export PATH=$PATH:/root/go/bin
    fi

    export PYTHONPATH="$SCRIPT_DIR:${PYTHONPATH:-}"
}

check_dependencies() {
    if ! command -v python3 &>/dev/null; then
        error "Python 3 is required for ReconForge v5.0. Please install python3."
        exit 1
    fi
}

# --- BANNER ---
banner() {
    clear
    echo ""
    echo -e "${CYAN}${BOLD}"
    echo "    ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗███████╗ ██████╗ ██████╗  ██████╗ ███████╗"
    echo "    ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║██╔════╝██╔═══██╗██╔══██╗██╔════╝ ██╔════╝"
    echo "    ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║█████╗  ██║   ██║██████╔╝██║  ███╗█████╗  "
    echo "    ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║██╔══╝  ██║   ██║██╔══██╗██║   ██║██╔══╝  "
    echo "    ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██║     ╚██████╔╝██║  ██║╚██████╔╝███████╗"
    echo "    ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝      ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝"
    echo -e "${RESET}"
    echo -e "         ${BOLD}${WHITE}Attack Surface Intelligence & Security Assessment Framework ${GREEN}${VERSION}${RESET}"
    echo ""
}

# --- TOOL MANAGEMENT ---
update_nuclei_templates() {
    echo ""
    status "Updating Nuclei templates..."
    if command -v nuclei &>/dev/null; then
        nuclei -update-templates 2>&1 | tee -a "$LOG_FILE"
        success "Nuclei templates updated successfully!"
    else
        error "Nuclei binary not found in PATH."
    fi
    sleep 2
}

update_all_tools() {
    clear
    echo ""
    echo -e "${BOLD}${CYAN}🔄 UPDATING SECURITY TOOLS & TEMPLATES${RESET}"
    echo ""
    if command -v nuclei &>/dev/null; then
        status "Updating Nuclei templates..."
        nuclei -update-templates -silent || true
    fi
    if command -v subfinder &>/dev/null; then
        status "Checking Subfinder..."
        subfinder -version 2>&1 | head -1 || true
    fi
    success "Tool verification complete."
    sleep 2
}

# --- INTERACTIVE CLI MENUS ---

run_single_assessment() {
    echo ""
    echo -ne "${CYAN}🎯 Enter target domain or IP: ${RESET}"
    read -r domain
    domain=$(echo "$domain" | xargs)
    if [[ -z "$domain" ]]; then
        error "Target cannot be empty!"
        sleep 1
        return
    fi

    echo ""
    echo -e "${BOLD}${PURPLE}Select Scan Profile:${RESET}"
    echo -e "  ${BOLD}[1]${RESET} Standard Assessment (Discovery + DNS + Ports + Web Probing)"
    echo -e "  ${BOLD}[2]${RESET} Passive Inventory (OSINT only - Zero Active Traffic)"
    echo -e "  ${BOLD}[3]${RESET} Deep Surface Inventory (Standard + Crawling + Katana)"
    echo -e "  ${BOLD}[4]${RESET} Vulnerability Assessment (Targeted Nuclei Scan)"
    echo -e "  ${BOLD}[5]${RESET} Complete Authorized Assessment (All Modules & Intelligence)"
    echo ""
    echo -ne "  ${CYAN}Profile [1-5]: ${RESET}"
    read -r p_choice
    p_choice=$(echo "$p_choice" | xargs)

    local profile="standard"
    case $p_choice in
        1) profile="standard" ;;
        2) profile="passive" ;;
        3) profile="deep" ;;
        4) profile="vulnerability" ;;
        5) profile="full" ;;
        *) profile="standard" ;;
    esac

    echo ""
    python3 "$SCRIPT_DIR/core/main.py" --target "$domain" --profile "$profile"
    echo ""
    read -p "Press Enter to return to main menu..."
}

run_file_assessment() {
    echo ""
    echo -ne "${CYAN}📁 Enter target file path: ${RESET}"
    read -r filepath
    filepath=$(echo "$filepath" | xargs)
    if [[ -z "$filepath" || ! -f "$filepath" ]]; then
        error "File not found!"
        sleep 1
        return
    fi

    echo ""
    python3 "$SCRIPT_DIR/core/main.py" --targets-file "$filepath" --profile "standard"
    echo ""
    read -p "Press Enter to return to main menu..."
}

show_investigation_queue() {
    echo ""
    python3 "$SCRIPT_DIR/core/main.py" --list-tasks ALL
    echo ""
    echo -e "${CYAN}Options:${RESET}"
    echo -e "  Enter Task ID to update status, or press Enter to return: "
    read -r task_id
    task_id=$(echo "$task_id" | xargs)
    if [[ -n "$task_id" ]]; then
        echo -e "Select Status: [1] Confirmed  [2] False Positive  [3] Resolved  [4] Investigating"
        read -r st_choice
        local new_status="Investigating"
        case $st_choice in
            1) new_status="Confirmed" ;;
            2) new_status="False Positive" ;;
            3) new_status="Resolved" ;;
            *) new_status="Investigating" ;;
        esac
        echo -ne "Analyst verification notes: "
        read -r notes
        python3 "$SCRIPT_DIR/core/main.py" --update-task "$task_id" --task-status "$new_status" --task-notes "$notes"
        sleep 2
    fi
}

show_historical_compare() {
    echo ""
    status "Recent assessments:"
    python3 "$SCRIPT_DIR/core/main.py" --list-scans
    echo ""
    echo -ne "${CYAN}Enter Baseline Scan ID: ${RESET}"
    read -r scan_a
    echo -ne "${CYAN}Enter Current Scan ID:  ${RESET}"
    read -r scan_b

    scan_a=$(echo "$scan_a" | xargs)
    scan_b=$(echo "$scan_b" | xargs)

    if [[ -n "$scan_a" && -n "$scan_b" ]]; then
        python3 "$SCRIPT_DIR/core/main.py" --compare "$scan_a" "$scan_b"
    fi
    echo ""
    read -p "Press Enter to return to main menu..."
}

# --- MAIN MENU ---
main_menu() {
    while true; do
        banner
        echo -e "${BOLD}${CYAN}    MAIN MENU${RESET}"
        echo ""
        echo -e "    ${GREEN}[1]${RESET}  🎯 Single Target Assessment (Interactive)"
        echo -e "    ${GREEN}[2]${RESET}  📁 Multiple Targets Assessment (from file)"
        echo -e "    ${GREEN}[3]${RESET}  ⚡ Subdomain List Scan (Skip Recon)"
        echo -e "    ${GREEN}[R]${RESET}  🔄 Resume Interrupted Assessment (Checkpoint)"
        echo -e "    ${GREEN}[4]${RESET}  📊 View Assessment History (SQLite Database)"
        echo -e "    ${GREEN}[5]${RESET}  🔄 Compare Two Historical Scans (Diff Engine)"
        echo -e "    ${GREEN}[6]${RESET}  🛡️  Analyst Investigation Queue"
        echo -e "    ${GREEN}[7]${RESET}  🔑 Configure API Keys & Settings"
        echo -e "    ${GREEN}[8]${RESET}  🔔 Setup Notifications (Telegram / Discord)"
        echo ""
        echo -e "    ${CYAN}[S]${RESET}  🔧 System & Dependency Health Check"
        echo -e "    ${CYAN}[T]${RESET}  📦 Update Nuclei Templates"
        echo -e "    ${CYAN}[U]${RESET}  🔄 Update Security Tools"
        echo ""
        echo -e "    ${YELLOW}[H]${RESET}  📖 Help & Architecture Guide"
        echo -e "    ${YELLOW}[L]${RESET}  📋 View Logs"
        echo ""
        echo -e "    ${RED}[99]${RESET} 🧹 Clean & Reset Workspace"
        echo -e "    ${RED}[0]${RESET}  👋 Exit"
        echo ""
        echo -ne "    ${CYAN}>${RESET} "
        read -r choice
        choice=$(echo "$choice" | xargs)

        case ${choice,,} in
            1) run_single_assessment ;;
            2) run_file_assessment ;;
            3)
                echo ""
                echo -ne "${CYAN}Target domain name: ${RESET}"
                read -r tname
                echo -ne "${CYAN}Subdomains file path: ${RESET}"
                read -r sfile
                tname=$(echo "$tname" | xargs)
                sfile=$(echo "$sfile" | xargs)
                if [[ -f "$sfile" ]]; then
                    python3 "$SCRIPT_DIR/core/main.py" ${tname:+--target "$tname"} --subdomains-file "$sfile" --profile "standard"
                    read -p "Press Enter to continue..."
                else
                    error "File not found!"
                    sleep 1
                fi
                ;;
            r)
                echo ""
                status "Checking for interrupted checkpoints..."
                python3 "$SCRIPT_DIR/core/main.py" --resume LATEST
                read -p "Press Enter to continue..."
                ;;
            4)
                python3 "$SCRIPT_DIR/core/main.py" --list-scans
                read -p "Press Enter to continue..."
                ;;
            5) show_historical_compare ;;
            6) show_investigation_queue ;;
            7)
                ${EDITOR:-nano} "$SCRIPT_DIR/config/settings.yaml"
                ;;
            8)
                ${EDITOR:-nano} "$SCRIPT_DIR/config/settings.yaml"
                ;;
            s)
                python3 "$SCRIPT_DIR/core/main.py" --health
                read -p "Press Enter to return to main menu..."
                ;;
            t) update_nuclei_templates ;;
            u) update_all_tools ;;
            h)
                clear
                echo -e "${BOLD}${CYAN}📖 ReconForge v5.0 Professional Guide${RESET}\n"
                echo -e "CLI Examples:"
                echo -e "  ./reconforge.sh --target example.com --profile standard"
                echo -e "  ./reconforge.sh --target example.com --profile deep --scope config/scope.yaml"
                echo -e "  ./reconforge.sh --compare SCAN_1 SCAN_2"
                echo -e "  ./reconforge.sh --list-scans"
                echo -e "  ./reconforge.sh --list-tasks"
                echo -e "  ./reconforge.sh --health\n"
                read -p "Press Enter to return to main menu..."
                ;;
            l)
                echo ""
                tail -n 40 "$LOG_FILE" 2>/dev/null || echo "No logs found."
                echo ""
                read -p "Press Enter to continue..."
                ;;
            99)
                echo ""
                echo -e "${BOLD}${RED}🧹 CLEAN & RESET WORKSPACE${RESET}"
                echo -e "${YELLOW}⚠️  This will remove database, logs, and checkpoints under $WORKSPACE.${RESET}"
                echo -ne "${RED}Are you sure? (y/N): ${RESET}"
                read -r confirm
                confirm=$(echo "$confirm" | xargs)
                if [[ "${confirm,,}" == "y" ]]; then
                    rm -rf "$WORKSPACE"
                    mkdir -p "$WORKSPACE" "$WORKSPACE/checkpoints"
                    success "Workspace cleaned and reset."
                else
                    echo -e "${CYAN}Cancelled. No changes made.${RESET}"
                fi
                sleep 1
                ;;
            0)
                echo -e "\n${GREEN}👋 Thanks for using ReconForge v5.0! Stay safe.${RESET}\n"
                exit 0
                ;;
            *)
                error "Invalid selection!"
                sleep 1
                ;;
        esac
    done
}

# --- ENTRYPOINT ---
main() {
    setup_environment
    check_dependencies
    log "INFO" "ReconForge $VERSION initialized"
    main_menu
}

main "$@"
