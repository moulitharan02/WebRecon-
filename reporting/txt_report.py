"""ReconForge v5.0 - Professional Text Reporting Engine.

Produces clean, human-readable terminal and file TXT reports with executive summaries,
asset breakdowns, priority findings, and analyst investigation tasks.
"""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict


class TxtReporter:
    """Generates clean, human-readable TXT assessment reports."""

    @classmethod
    def generate(cls, assessment_data: Dict[str, Any], output_path: str) -> str:
        scan = assessment_data.get("scan", {})
        target = scan.get("target", "Unknown")
        profile = scan.get("profile", "Standard")
        start_time = scan.get("start_time", "Unknown")
        end_time = scan.get("end_time", "In Progress")

        assets = assessment_data.get("assets", [])
        services = assessment_data.get("services", [])
        endpoints = assessment_data.get("web_endpoints", [])
        findings = assessment_data.get("findings", [])
        tasks = assessment_data.get("investigation_tasks", [])
        leads = assessment_data.get("correlated_leads", [])

        # Count findings by severity (case-insensitive)
        crit_count = sum(1 for f in findings if (f.get("severity") or "").upper() == "CRITICAL")
        high_count = sum(1 for f in findings if (f.get("severity") or "").upper() == "HIGH")
        med_count = sum(1 for f in findings if (f.get("severity") or "").upper() == "MEDIUM")
        low_count = sum(1 for f in findings if (f.get("severity") or "").upper() == "LOW")
        info_count = sum(1 for f in findings if (f.get("severity") or "").upper() == "INFO")

        lines = [
            "================================================================================",
            "                   RECONFORGE v5.0 - ASSESSMENT REPORT                          ",
            "         Authorized Attack-Surface Intelligence & Asset Inventory               ",
            "================================================================================",
            f" Target:            {target}",
            f" Assessment Profile: {profile}",
            f" Start Time:        {start_time}",
            f" Completion Time:   {end_time}",
            f" Report Generated:  {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
            "--------------------------------------------------------------------------------",
            " 1. EXECUTIVE SUMMARY",
            "--------------------------------------------------------------------------------",
            f" Total Discovered Assets:  {len(assets)}",
            f" Open Network Services:   {len(services)}",
            f" Active Web Endpoints:    {len(endpoints)}",
            f" Correlated Leads:        {len(leads)}",
            f" Total Findings:          {len(findings)}",
            f"   - [CRITICAL]           {crit_count}",
            f"   - [HIGH]               {high_count}",
            f"   - [MEDIUM]             {med_count}",
            f"   - [LOW]                {low_count}",
            f"   - [INFORMATIONAL]      {info_count}",
            "",
            "--------------------------------------------------------------------------------",
            " 2. ASSET INVENTORY & CLASSIFICATIONS",
            "--------------------------------------------------------------------------------",
        ]

        if not assets:
            lines.append(" No assets discovered.")
        else:
            for a in assets[:30]:
                cls_str = f"[{a.get('classification', 'Unknown')}]"
                scope_str = "IN-SCOPE" if a.get("in_scope") else "OUT-OF-SCOPE"
                lines.append(f" • {a.get('host'):<35} {cls_str:<18} {scope_str}")
            if len(assets) > 30:
                lines.append(f" ... and {len(assets) - 30} more assets")

        lines.extend([
            "",
            "--------------------------------------------------------------------------------",
            " 3. EXPOSED NETWORK SERVICES",
            "--------------------------------------------------------------------------------",
        ])

        if not services:
            lines.append(" No open network services identified.")
        else:
            for s in services[:25]:
                lines.append(f" • {s.get('host')}:{s.get('port')} ({s.get('service_name', 'tcp')}) - {s.get('state', 'open')}")

        lines.extend([
            "",
            "--------------------------------------------------------------------------------",
            " 4. CORRELATED INVESTIGATION LEADS",
            "--------------------------------------------------------------------------------",
        ])

        if not leads:
            lines.append(" No multi-factor correlation leads identified.")
        else:
            for lead in leads:
                lines.append(f" [{lead.get('category', 'LEAD')}] {lead.get('title')} ({lead.get('affected_asset')})")
                lines.append(f"   Potential Impact: {lead.get('potential_impact')}")
                lines.append(f"   Verification:     {lead.get('recommended_verification')}")
                lines.append("")

        lines.extend([
            "--------------------------------------------------------------------------------",
            " 5. VULNERABILITY OBSERVATIONS & FINDINGS",
            "--------------------------------------------------------------------------------",
        ])

        if not findings:
            lines.append(" No vulnerability findings or exposures detected.")
        else:
            for f in findings:
                lines.append(f" [{f.get('severity', 'INFO')}] {f.get('title')}")
                lines.append(f"   Target:       {f.get('matched_at', f.get('host'))}")
                lines.append(f"   Risk Score:   {f.get('risk_score', 0.0)}/100 (Internal Priority)")
                lines.append(f"   Status:       {f.get('validation_status', 'Unvalidated Observation')}")
                if f.get("description"):
                    lines.append(f"   Description:  {f.get('description')}")
                lines.append("")

        lines.extend([
            "--------------------------------------------------------------------------------",
            " 6. ANALYST MANUAL INVESTIGATION QUEUE",
            "--------------------------------------------------------------------------------",
        ])

        if not tasks:
            lines.append(" No pending analyst tasks.")
        else:
            for t in tasks:
                lines.append(f" • [{t.get('priority')}] {t.get('title')} ({t.get('affected_asset')})")
                lines.append(f"   Status: {t.get('status')} | Task ID: {t.get('task_id')}")
                lines.append("")

        lines.extend([
            "================================================================================",
            " DISCLAIMER: This assessment report is for authorized testing purposes only.    ",
            " Scanner findings must be manually verified prior to remediation.               ",
            "================================================================================",
        ])

        out = Path(output_path).expanduser().resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

        return str(out)
