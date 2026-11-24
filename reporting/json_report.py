"""ReconForge v5.0 - JSON Reporting Engine.

Generates normalized, machine-readable JSON reports suitable for SIEM,
ticketing systems, and automated pipeline integration.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict


class JsonReporter:
    """Exports assessment data to structured JSON."""

    SCHEMA_VERSION = "5.0.0"

    @classmethod
    def generate(cls, assessment_data: Dict[str, Any], output_path: str) -> str:
        """Generates JSON report and writes to output_path."""
        payload = {
            "schema_version": cls.SCHEMA_VERSION,
            "report_generated_at": datetime.now(timezone.utc).isoformat(),
            "assessment": assessment_data.get("scan", {}),
            "summary": {
                "total_assets": len(assessment_data.get("assets", [])),
                "total_dns_records": len(assessment_data.get("dns_records", [])),
                "total_services": len(assessment_data.get("services", [])),
                "total_web_endpoints": len(assessment_data.get("web_endpoints", [])),
                "total_findings": len(assessment_data.get("findings", [])),
                "total_investigation_tasks": len(assessment_data.get("investigation_tasks", [])),
            },
            "assets": assessment_data.get("assets", []),
            "dns_records": assessment_data.get("dns_records", []),
            "services": assessment_data.get("services", []),
            "web_endpoints": assessment_data.get("web_endpoints", []),
            "correlated_leads": assessment_data.get("correlated_leads", []),
            "findings": assessment_data.get("findings", []),
            "investigation_tasks": assessment_data.get("investigation_tasks", []),
            "attack_graph": assessment_data.get("attack_graph", {}),
            "historical_diff": assessment_data.get("historical_diff", {})
        }

        out = Path(output_path).expanduser().resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)

        return str(out)
