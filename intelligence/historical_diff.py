"""ReconForge v5.0 - Historical Scan Comparison & Diff Engine.

Compares two assessments to identify newly discovered subdomains, decommissioned hosts,
new/closed ports, newly observed technologies, and finding lifecycle changes.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Set
from database.storage import StorageManager


@dataclass
class ScanDiff:
    """Represents differential intelligence between two assessment scans."""
    base_scan_id: str
    current_scan_id: str
    new_assets: List[str] = field(default_factory=list)
    removed_assets: List[str] = field(default_factory=list)
    new_open_ports: List[Dict[str, Any]] = field(default_factory=list)
    closed_ports: List[Dict[str, Any]] = field(default_factory=list)
    new_endpoints: List[str] = field(default_factory=list)
    removed_endpoints: List[str] = field(default_factory=list)
    new_findings: List[Dict[str, Any]] = field(default_factory=list)
    resolved_findings: List[Dict[str, Any]] = field(default_factory=list)
    new_technologies: List[str] = field(default_factory=list)

    @property
    def has_changes(self) -> bool:
        return any([
            self.new_assets,
            self.removed_assets,
            self.new_open_ports,
            self.closed_ports,
            self.new_endpoints,
            self.removed_endpoints,
            self.new_findings,
            self.resolved_findings,
            self.new_technologies,
        ])


class HistoricalDiffEngine:
    """Computes differences and deltas between assessments stored in SQLite."""

    def __init__(self, storage_manager: StorageManager):
        self.storage = storage_manager

    def compare_scans(self, base_scan_id: str, current_scan_id: str) -> ScanDiff:
        base_data = self.storage.get_scan_data(base_scan_id)
        current_data = self.storage.get_scan_data(current_scan_id)

        if not base_data or not current_data:
            return ScanDiff(base_scan_id=base_scan_id, current_scan_id=current_scan_id)

        # 1. Assets Delta
        base_assets = {a["host"] for a in base_data.get("assets", [])}
        curr_assets = {a["host"] for a in current_data.get("assets", [])}

        new_assets = sorted(list(curr_assets - base_assets))
        removed_assets = sorted(list(base_assets - curr_assets))

        # 2. Port Delta (host:port)
        base_ports = {f"{p['host']}:{p['port']}": p for p in base_data.get("services", [])}
        curr_ports = {f"{p['host']}:{p['port']}": p for p in current_data.get("services", [])}

        new_ports_keys = set(curr_ports.keys()) - set(base_ports.keys())
        closed_ports_keys = set(base_ports.keys()) - set(curr_ports.keys())

        new_ports = [curr_ports[k] for k in new_ports_keys]
        closed_ports = [base_ports[k] for k in closed_ports_keys]

        # 3. Endpoints Delta
        base_urls = {ep["url"] for ep in base_data.get("web_endpoints", [])}
        curr_urls = {ep["url"] for ep in current_data.get("web_endpoints", [])}

        new_urls = sorted(list(curr_urls - base_urls))
        removed_urls = sorted(list(base_urls - curr_urls))

        # 4. Technologies Delta
        base_techs = set()
        for ep in base_data.get("web_endpoints", []):
            base_techs.update(ep.get("technologies", []))

        curr_techs = set()
        for ep in current_data.get("web_endpoints", []):
            curr_techs.update(ep.get("technologies", []))

        new_techs = sorted(list(curr_techs - base_techs))

        # 5. Findings Delta (template_id + host)
        base_findings = {f"{f['template_id']}:{f['host']}": f for f in base_data.get("findings", [])}
        curr_findings = {f"{f['template_id']}:{f['host']}": f for f in current_data.get("findings", [])}

        new_f_keys = set(curr_findings.keys()) - set(base_findings.keys())
        resolved_f_keys = set(base_findings.keys()) - set(curr_findings.keys())

        new_findings = [curr_findings[k] for k in new_f_keys]
        resolved_findings = [base_findings[k] for k in resolved_f_keys]

        return ScanDiff(
            base_scan_id=base_scan_id,
            current_scan_id=current_scan_id,
            new_assets=new_assets,
            removed_assets=removed_assets,
            new_open_ports=new_ports,
            closed_ports=closed_ports,
            new_endpoints=new_urls,
            removed_endpoints=removed_urls,
            new_findings=new_findings,
            resolved_findings=resolved_findings,
            new_technologies=new_techs
        )
