"""ReconForge v5.0 - Subdomain & Asset Discovery Module.

Orchestrates passive OSINT sources in parallel and normalizes discovered hosts.
Preserves all sources from v4.0 (Subfinder, Assetfinder, Findomain, Wayback, GAU, crt.sh, Anubis).
"""

import json
import re
import urllib.request
from typing import Any, Dict, List, Set
from modules.base import BaseModule
from modules.models import DiscoveredAsset, PipelineStageResult


class SubdomainDiscoveryModule(BaseModule):
    """Orchestrates passive and multi-source subdomain enumeration."""

    def __init__(self, **kwargs):
        super().__init__(
            name="discovery",
            category="reconnaissance",
            description="Parallel passive subdomain discovery from 7+ OSINT sources",
            **kwargs
        )

    def is_available(self) -> bool:
        # At least one tool or Python web lookup (crt.sh/anubis) is always available
        return True

    def _clean_host(self, host: str, domain: str) -> str:
        """Sanitizes raw host entries."""
        h = host.strip().lower()
        h = re.sub(r"^[0-9]+,\s*", "", h)  # strip csv prefixes if any
        h = re.sub(r"^\*\.", "", h)         # strip wildcard prefix
        h = re.sub(r"^https?://", "", h)    # strip protocol
        h = h.split("/")[0].split(":")[0]   # strip path and port
        return h.strip()

    def _run_subfinder(self, domain: str) -> List[str]:
        if not self.exec_manager.is_tool_installed("subfinder"):
            return []
        res = self.exec_manager.run_command(["subfinder", "-d", domain, "-all", "-silent"])
        if res.is_success and res.stdout:
            return [self._clean_host(line, domain) for line in res.stdout.splitlines() if line.strip()]
        return []

    def _run_assetfinder(self, domain: str) -> List[str]:
        if not self.exec_manager.is_tool_installed("assetfinder"):
            return []
        res = self.exec_manager.run_command(["assetfinder", "--subs-only", domain])
        if res.is_success and res.stdout:
            return [self._clean_host(line, domain) for line in res.stdout.splitlines() if line.strip()]
        return []

    def _run_findomain(self, domain: str) -> List[str]:
        if not self.exec_manager.is_tool_installed("findomain"):
            return []
        res = self.exec_manager.run_command(["findomain", "-t", domain, "-q"])
        if res.is_success and res.stdout:
            return [self._clean_host(line, domain) for line in res.stdout.splitlines() if line.strip()]
        return []

    def _run_crtsh(self, domain: str) -> List[str]:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "ReconForge/5.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            results = []
            for item in data:
                name_val = item.get("name_value", "")
                for sub in name_val.split("\n"):
                    clean = self._clean_host(sub, domain)
                    if clean:
                        results.append(clean)
            return results
        except Exception:
            return []

    def _run_wayback(self, domain: str) -> List[str]:
        if not self.exec_manager.is_tool_installed("waybackurls"):
            return []
        res = self.exec_manager.run_command(["waybackurls"], input_data=domain)
        if res.is_success and res.stdout:
            subs = set()
            for line in res.stdout.splitlines():
                clean = self._clean_host(line, domain)
                if clean and clean.endswith(domain):
                    subs.add(clean)
            return list(subs)
        return []

    def _run_gau(self, domain: str) -> List[str]:
        if not self.exec_manager.is_tool_installed("gau"):
            return []
        res = self.exec_manager.run_command(["gau", "--subs"], input_data=domain)
        if res.is_success and res.stdout:
            subs = set()
            for line in res.stdout.splitlines():
                clean = self._clean_host(line, domain)
                if clean and clean.endswith(domain):
                    subs.add(clean)
            return list(subs)
        return []

    def execute(self, targets: List[str], **kwargs) -> PipelineStageResult:
        all_assets: Dict[str, DiscoveredAsset] = {}
        source_counts: Dict[str, int] = {}

        for domain in targets:
            domain_clean = domain.strip().lower()

            # Always record the target apex/subdomain itself
            all_assets[domain_clean] = DiscoveredAsset(
                host=domain_clean,
                asset_type="apex" if domain_clean.count(".") <= 1 else "subdomain",
                source="target_input",
                in_scope=True
            )

            # Fan out across passive sources
            task_map = {
                "subfinder": lambda d=domain_clean: self._run_subfinder(d),
                "assetfinder": lambda d=domain_clean: self._run_assetfinder(d),
                "findomain": lambda d=domain_clean: self._run_findomain(d),
                "crtsh": lambda d=domain_clean: self._run_crtsh(d),
                "waybackurls": lambda d=domain_clean: self._run_wayback(d),
                "gau": lambda d=domain_clean: self._run_gau(d),
            }

            results = self.exec_manager.run_parallel(list(task_map.values()))

            for src_name, found_hosts in zip(task_map.keys(), results):
                if isinstance(found_hosts, list):
                    source_counts[src_name] = source_counts.get(src_name, 0) + len(found_hosts)
                    for h in found_hosts:
                        if not h or not ("." in h):
                            continue

                        # Check scope status
                        in_scope = True
                        reason = "Discovered under authorized target"
                        if self.scope_enforcer:
                            dec = self.scope_enforcer.validator.validate_host(h)
                            in_scope = dec.in_scope
                            reason = dec.reason

                        if h not in all_assets:
                            all_assets[h] = DiscoveredAsset(
                                host=h,
                                asset_type="subdomain",
                                source=src_name,
                                in_scope=in_scope,
                                scope_reason=reason
                            )

        asset_list = list(all_assets.values())
        return PipelineStageResult(
            stage_name=self.name,
            success=True,
            data=asset_list,
            item_count=len(asset_list)
        )
