"""ReconForge v5.0 - HTTP & Web Intelligence Module.

Wraps httpx to collect HTTP status, titles, technologies, TLS info, and response headers.
"""

import json
from typing import Any, Dict, List
from modules.base import BaseModule
from modules.models import PipelineStageResult, TlsInfo, WebEndpoint


class HttpProberModule(BaseModule):
    """Probes live HTTP services and identifies tech stacks."""

    def __init__(self, **kwargs):
        super().__init__(
            name="http",
            category="web_intelligence",
            description="HTTP service probing, title extraction, and technology fingerprinting",
            **kwargs
        )

    def is_available(self) -> bool:
        return self.exec_manager.is_tool_installed("httpx")

    def execute(self, targets: List[str], **kwargs) -> PipelineStageResult:
        input_data = "\n".join(targets)
        res = self.exec_manager.run_command(
            [
                "httpx",
                "-silent",
                "-follow-redirects",
                "-status-code",
                "-title",
                "-tech-detect",
                "-json"
            ],
            input_data=input_data,
            timeout=kwargs.get("timeout", 600)
        )

        endpoints: List[WebEndpoint] = []
        if res.stdout:
            for line in res.stdout.splitlines():
                line_str = line.strip()
                if not line_str:
                    continue
                try:
                    data = json.loads(line_str)
                    url = data.get("url", "")
                    # Revalidate final URL against scope (prevent scanning out-of-scope redirect destinations)
                    if self.scope_enforcer and url:
                        if not self.scope_enforcer.is_target_allowed(url):
                            self.logger.warning(
                                f"Redirect target '{url}' is outside authorized scope. Excluding from active inventory."
                            )
                            continue

                    host = data.get("input", data.get("host", ""))
                    port = int(data.get("port", 443 if url.startswith("https") else 80))
                    status_code = int(data.get("status_code", 0))
                    title = data.get("title", "")
                    techs = data.get("tech", [])
                    content_length = int(data.get("content_length", 0))

                    # Parse TLS details if present
                    tls_data = data.get("tls", {})
                    tls_info = None
                    if tls_data:
                        tls_info = TlsInfo(
                            host=host,
                            port=port,
                            subject_cn=tls_data.get("subject_cn", ""),
                            issuer=tls_data.get("issuer_cn", ""),
                            subject_alt_names=tls_data.get("subject_an", []),
                            tls_version=tls_data.get("version", "")
                        )

                    endpoints.append(WebEndpoint(
                        url=url,
                        host=host,
                        port=port,
                        scheme="https" if url.startswith("https") else "http",
                        status_code=status_code,
                        title=title,
                        technologies=techs,
                        content_length=content_length,
                        tls=tls_info
                    ))
                except Exception:
                    continue

        return PipelineStageResult(
            stage_name=self.name,
            success=res.is_success or bool(endpoints),
            data=endpoints,
            item_count=len(endpoints),
            error=res.error_message if not res.is_success and not endpoints else None
        )
