"""ReconForge v5.0 - Manual Investigation Queue.

Converts correlated exposures and unverified scanner findings into actionable analyst tasks.
Enforces analyst-in-the-loop validation: no finding is marked confirmed without manual verification.
"""

from typing import Any, Dict, List, Optional
from database.storage import StorageManager
from modules.models import VulnerabilityFinding
from .correlation_engine import CorrelatedLead


class InvestigationQueueManager:
    """Manages creation, prioritization, and lifecycle of analyst tasks."""

    VALID_STATUSES = ["New", "Investigating", "Confirmed", "False Positive", "Resolved"]

    def __init__(self, storage_manager: StorageManager):
        self.storage = storage_manager

    def generate_tasks_from_leads(
        self,
        scan_id: str,
        leads: List[CorrelatedLead]
    ) -> List[Dict[str, Any]]:
        """Converts correlated leads into persistent analyst investigation tasks."""
        tasks = []
        for lead in leads:
            task = {
                "task_id": f"TASK-{lead.lead_id}",
                "affected_asset": lead.affected_asset,
                "title": lead.title,
                "category": lead.category,
                "priority": "HIGH" if lead.category == "Sensitive Interface" else "MEDIUM",
                "evidence": "\n".join(lead.supporting_observations),
                "verification_steps": (
                    f"Recommended verification: {lead.recommended_verification}\n"
                    f"Potential Impact: {lead.potential_impact}"
                ),
                "analyst_notes": "",
                "status": "New"
            }
            tasks.append(task)

        if tasks:
            self.storage.save_investigation_tasks(scan_id, tasks)
        return tasks

    def generate_tasks_from_findings(
        self,
        scan_id: str,
        findings: List[VulnerabilityFinding]
    ) -> List[Dict[str, Any]]:
        """Converts high and critical scanner observations into manual verification tasks."""
        tasks = []
        for f in findings:
            if f.severity.upper() in ("CRITICAL", "HIGH", "MEDIUM"):
                task = {
                    "task_id": f"TASK-VULN-{f.finding_id}",
                    "affected_asset": f.host,
                    "title": f"Verify Finding: {f.title} ({f.severity})",
                    "category": "Vulnerability Verification",
                    "priority": f.severity.upper(),
                    "evidence": (
                        f"Matched at: {f.matched_at}\n"
                        f"Template: {f.template_id}\n"
                        f"Description: {f.description}"
                    ),
                    "verification_steps": (
                        f"Reproduce with curl or browser:\n{f.curl_command or f.matched_at}\n"
                        "Verify whether finding represents a true positive exposure."
                    ),
                    "analyst_notes": "",
                    "status": "New"
                }
                tasks.append(task)

        if tasks:
            self.storage.save_investigation_tasks(scan_id, tasks)
        return tasks

    def update_task(self, task_id: str, status: str, notes: Optional[str] = None) -> bool:
        """Updates task status with strict validation."""
        if status not in self.VALID_STATUSES:
            raise ValueError(f"Invalid status '{status}'. Must be one of {self.VALID_STATUSES}")
        return self.storage.update_task_status(task_id, status, notes)
