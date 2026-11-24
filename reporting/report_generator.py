"""ReconForge v5.0 - Unified Report Generator.

Coordinates generating JSON, TXT, and HTML reports simultaneously into the scan results folder.
"""

from datetime import datetime, timezone
import os
from pathlib import Path
from typing import Any, Dict
from .html_report import HtmlReporter
from .json_report import JsonReporter
from .txt_report import TxtReporter


class ReportGenerator:
    """Generates all report formats for an assessment."""

    @classmethod
    def generate_all(
        cls,
        assessment_data: Dict[str, Any],
        output_dir: str
    ) -> Dict[str, str]:
        """Generates JSON, TXT, and HTML reports in the target results directory."""
        out_dir = Path(output_dir).expanduser().resolve()
        out_dir.mkdir(parents=True, exist_ok=True)

        json_file = out_dir / "report.json"
        txt_file = out_dir / "report.txt"
        html_file = out_dir / "report.html"

        JsonReporter.generate(assessment_data, str(json_file))
        TxtReporter.generate(assessment_data, str(txt_file))
        HtmlReporter.generate(assessment_data, str(html_file))

        return {
            "json": str(json_file),
            "txt": str(txt_file),
            "html": str(html_file)
        }
