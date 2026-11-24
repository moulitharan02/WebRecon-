"""ReconForge v5.0 - Main CLI Entrypoint.

Supports direct command-line arguments for automated scripting, CI/CD, and pipeline execution.
"""

import argparse
import json
import os
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.config_loader import ConfigManager
from core.execution_manager import ExecutionManager
from core.logger import setup_logger, get_logger
from core.orchestrator import AssessmentOrchestrator
from database.storage import StorageManager
from intelligence.attack_graph import AttackSurfaceGraph
from intelligence.historical_diff import HistoricalDiffEngine
from intelligence.investigation_queue import InvestigationQueueManager


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reconforge",
        description="ReconForge v5.0: Authorized Security Assessment & Attack Surface Intelligence Framework"
    )

    parser.add_argument("--target", "-t", type=str, help="Single target domain or IP to assess")
    parser.add_argument("--targets-file", "-f", type=str, help="Path to file containing list of targets")
    parser.add_argument("--subdomains-file", type=str, help="Path to pre-collected subdomain list (skips recon phase)")
    parser.add_argument("--resume", nargs="?", const="LATEST", metavar="SCAN_ID", help="Resume an interrupted scan from checkpoint")
    parser.add_argument(
        "--profile", "-p",
        type=str,
        default="standard",
        choices=["passive", "standard", "deep", "vulnerability", "full"],
        help="Scan profile (default: standard)"
    )
    parser.add_argument("--scope", "-s", type=str, help="Path to scope.yaml specification")
    parser.add_argument("--compare", nargs=2, metavar=("SCAN_A", "SCAN_B"), help="Compare two historical scan IDs")
    parser.add_argument("--list-scans", action="store_true", help="List recent assessment scans from SQLite database")
    parser.add_argument("--show-scan", type=str, metavar="SCAN_ID", help="Show summary details for a specific scan ID")
    parser.add_argument("--list-tasks", nargs="?", const="ALL", metavar="SCAN_ID", help="List analyst investigation tasks")
    parser.add_argument("--update-task", type=str, metavar="TASK_ID", help="Update analyst investigation task status")
    parser.add_argument("--task-status", type=str, choices=["New", "Investigating", "Confirmed", "False Positive", "Resolved"], help="New status for task")
    parser.add_argument("--task-notes", type=str, help="Analyst notes for task")
    parser.add_argument("--health", action="store_true", help="Perform system, Go binaries, and dependency health check")

    return parser


def check_health(config: ConfigManager) -> None:
    print("\n🔍 ReconForge v5.0 Dependency & Tool Health Check\n")
    tools = [
        "subfinder", "assetfinder", "findomain", "dnsx", "tlsx",
        "naabu", "httpx", "katana", "nuclei", "gau", "waybackurls"
    ]
    installed_count = 0
    for t in tools:
        installed = ExecutionManager.is_tool_installed(t)
        path = ExecutionManager.resolve_binary(t) if installed else "Not found"
        status_icon = "✅" if installed else "⚠️ "
        print(f"  {status_icon} {t:<15} : {path}")
        if installed:
            installed_count += 1

    print(f"\n  Installed Tools: {installed_count}/{len(tools)}")
    db_file = Path(config.get_setting("paths.database_file", "~/.reconforge/reconforge.db")).expanduser()
    db_status = "✅ Accessible" if db_file.exists() or db_file.parent.exists() else "❌ Unreachable"
    print(f"  Database Path   : {db_file} ({db_status})")
    print(f"  Python Version  : {sys.version.split()[0]}")
    print()


def main():
    parser = build_parser()
    args = parser.parse_args()

    config = ConfigManager()
    setup_logger(
        level=config.get_setting("logging.level", "INFO"),
        log_file=config.get_setting("paths.log_file")
    )
    logger = get_logger()
    storage = StorageManager(config.get_setting("paths.database_file"))

    if args.health:
        check_health(config)
        return

    if args.list_scans:
        scans = storage.list_scans(limit=25)
        print(f"\n{'Scan ID':<35} {'Target':<25} {'Profile':<15} {'Assets':<8} {'Findings':<10} {'Status':<10}")
        print("-" * 110)
        for s in scans:
            print(f"{s['scan_id']:<35} {s['target']:<25} {s['profile']:<15} {s['total_assets']:<8} {s['total_findings']:<10} {s['status']:<10}")
        print()
        return

    if args.show_scan:
        data = storage.get_scan_data(args.show_scan)
        if not data:
            logger.error(f"Scan ID '{args.show_scan}' not found.")
            return
        s = data["scan"]
        print(f"\n--- Scan Summary: {s['scan_id']} ---")
        print(f"Target:       {s['target']}")
        print(f"Profile:      {s['profile']}")
        print(f"Start Time:   {s['start_time']}")
        print(f"Status:       {s['status']}")
        print(f"Assets:       {len(data['assets'])}")
        print(f"Endpoints:    {len(data['web_endpoints'])}")
        print(f"Services:     {len(data['services'])}")
        print(f"Findings:     {len(data['findings'])}")
        print(f"Analyst Tasks:{len(data['investigation_tasks'])}\n")
        return

    if args.compare:
        diff_engine = HistoricalDiffEngine(storage)
        scan_a, scan_b = args.compare
        diff = diff_engine.compare_scans(scan_a, scan_b)
        print(f"\n--- Historical Assessment Comparison ---")
        print(f"Baseline Scan: {scan_a}")
        print(f"Current Scan:  {scan_b}\n")
        print(f"  • Newly Discovered Assets:  {len(diff.new_assets)} ({', '.join(diff.new_assets[:5]) if diff.new_assets else 'None'})")
        print(f"  • Decommissioned Assets:    {len(diff.removed_assets)} ({', '.join(diff.removed_assets[:5]) if diff.removed_assets else 'None'})")
        print(f"  • Newly Open Ports:         {len(diff.new_open_ports)}")
        print(f"  • Closed Ports:             {len(diff.closed_ports)}")
        print(f"  • New Findings:             {len(diff.new_findings)}")
        print(f"  • Resolved Findings:        {len(diff.resolved_findings)}\n")
        return

    if args.list_tasks:
        queue_mgr = InvestigationQueueManager(storage)
        with storage._get_connection() as conn:
            cur = conn.cursor()
            if args.list_tasks == "ALL":
                cur.execute("SELECT * FROM investigation_tasks ORDER BY created_at DESC LIMIT 50")
            else:
                cur.execute("SELECT * FROM investigation_tasks WHERE scan_id = ? ORDER BY created_at DESC", (args.list_tasks,))
            tasks = [dict(r) for r in cur.fetchall()]

        print(f"\n{'Task ID':<20} {'Priority':<10} {'Affected Asset':<30} {'Status':<15} {'Title':<35}")
        print("-" * 115)
        for t in tasks:
            print(f"{t['task_id']:<20} {t['priority']:<10} {t['affected_asset']:<30} {t['status']:<15} {t['title']:<35}")
        print()
        return

    if args.update_task:
        if not args.task_status:
            logger.error("--task-status is required when updating a task.")
            return
        queue_mgr = InvestigationQueueManager(storage)
        try:
            queue_mgr.update_task(args.update_task, args.task_status, args.task_notes)
            logger.info(f"Task '{args.update_task}' updated to '{args.task_status}'.")
        except ValueError as e:
            logger.error(str(e))
        return

    if args.resume:
        orchestrator = AssessmentOrchestrator(config_manager=config, storage_manager=storage)
        resume_id = args.resume
        target_name = args.target or ""
        if resume_id == "LATEST":
            with storage._get_connection() as conn:
                cur = conn.cursor()
                cur.execute("SELECT scan_id, target FROM checkpoints ORDER BY updated_at DESC LIMIT 1")
                row = cur.fetchone()
                if not row:
                    logger.error("No active checkpoints found to resume.")
                    return
                resume_id = row[0]
                target_name = row[1]
        else:
            ckpt = storage.get_checkpoint(resume_id)
            if ckpt:
                target_name = ckpt["target"]
            elif not target_name:
                target_name = resume_id

        result = orchestrator.run_assessment(
            target=target_name,
            profile_name=args.profile,
            scope_path=args.scope,
            resume_scan_id=resume_id
        )
        print("\n✅ Resumed Assessment Run Summary:")
        print(f"   Scan ID:    {result['scan_id']}")
        print(f"   Target:     {result['target']}")
        print(f"   Results:    {result['results_dir']}")
        print(f"   HTML Dashboard: {result['reports']['html']}\n")
        return

    if args.subdomains_file and not args.target:
        target_name = Path(args.subdomains_file).stem
        orchestrator = AssessmentOrchestrator(config_manager=config, storage_manager=storage)
        result = orchestrator.run_assessment(
            target=target_name,
            profile_name=args.profile,
            scope_path=args.scope,
            subdomains_file=args.subdomains_file
        )
        print("\n✅ Subdomain Assessment Run Summary:")
        print(f"   Scan ID:    {result['scan_id']}")
        print(f"   Target:     {result['target']}")
        print(f"   Results:    {result['results_dir']}")
        print(f"   HTML Dashboard: {result['reports']['html']}\n")
        return

    if args.target:
        orchestrator = AssessmentOrchestrator(config_manager=config, storage_manager=storage)
        result = orchestrator.run_assessment(
            target=args.target,
            profile_name=args.profile,
            scope_path=args.scope,
            subdomains_file=args.subdomains_file
        )
        print("\n✅ Assessment Run Summary:")
        print(f"   Scan ID:    {result['scan_id']}")
        print(f"   Target:     {result['target']}")
        print(f"   Results:    {result['results_dir']}")
        print(f"   HTML Dashboard: {result['reports']['html']}\n")
        return

    if args.targets_file:
        targets_file = Path(args.targets_file).resolve()
        if not targets_file.exists():
            logger.error(f"Targets file not found: {targets_file}")
            return
        with open(targets_file, "r", encoding="utf-8") as f:
            targets = [line.strip() for line in f if line.strip() and not line.startswith("#")]

        orchestrator = AssessmentOrchestrator(config_manager=config, storage_manager=storage)
        for t in targets:
            orchestrator.run_assessment(target=t, profile_name=args.profile, scope_path=args.scope)
        return

    # If no flags passed, print help
    parser.print_help()


if __name__ == "__main__":
    main()
