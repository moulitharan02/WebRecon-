"""ReconForge v5.0 - Web Attack Surface Crawling & Endpoint Discovery.

Crawls authorized web surfaces for endpoints, JS files, and API parameters using Katana/GAU.
"""

from typing import Any, Dict, List
from urllib.parse import urlparse
from modules.base import BaseModule
from modules.models import CrawledUrl, PipelineStageResult


class CrawlingModule(BaseModule):
    """Crawls websites for endpoints, JS files, and API paths."""

    def __init__(self, **kwargs):
        super().__init__(
            name="crawling",
            category="web_attack_surface",
            description="Controlled web crawling and endpoint inventory",
            **kwargs
        )

    def is_available(self) -> bool:
        return (
            self.exec_manager.is_tool_installed("katana")
            or self.exec_manager.is_tool_installed("gau")
            or self.exec_manager.is_tool_installed("waybackurls")
        )

    def execute(self, targets: List[str], **kwargs) -> PipelineStageResult:
        crawled_urls: List[CrawledUrl] = []
        input_data = "\n".join(targets)

        # 1. Try katana for live crawling
        if self.exec_manager.is_tool_installed("katana"):
            res = self.exec_manager.run_command(
                ["katana", "-silent", "-depth", "2", "-crawl-scope", "in-scope"],
                input_data=input_data,
                timeout=kwargs.get("timeout", 600)
            )
            if res.is_success and res.stdout:
                for line in res.stdout.splitlines():
                    u = line.strip()
                    if u and (u.startswith("http://") or u.startswith("https://")):
                        # Filter with scope enforcer if attached
                        if self.scope_enforcer:
                            dec = self.scope_enforcer.validator.validate_url(u)
                            if not dec.in_scope:
                                continue

                        etype = "page"
                        if ".js" in u:
                            etype = "javascript"
                        elif "/api/" in u or "/v1/" in u or "/v2/" in u:
                            etype = "api"

                        crawled_urls.append(CrawledUrl(url=u, endpoint_type=etype))

        return PipelineStageResult(
            stage_name=self.name,
            success=True,
            data=crawled_urls,
            item_count=len(crawled_urls)
        )
