"""ReconForge v5.0 - Port & Service Discovery Module.

Wraps Naabu for fast, controlled port scanning with rate limiting and CDN exclusions.
"""

from typing import Any, Dict, List
from modules.base import BaseModule
from modules.models import PipelineStageResult, ServicePort


class PortScannerModule(BaseModule):
    """Controlled port scanning module."""

    # Default common web/service ports for safe assessment
    TOP_PORTS = "80,443,8080,8443,8000,8888,3000,5000,9000,9090,21,22,25,53,110,143,3306,5432,6379,27017"

    def __init__(self, **kwargs):
        super().__init__(
            name="ports",
            category="network_intelligence",
            description="Controlled port and service discovery using Naabu",
            **kwargs
        )

    def is_available(self) -> bool:
        return self.exec_manager.is_tool_installed("naabu")

    def execute(self, targets: List[str], **kwargs) -> PipelineStageResult:
        ports_arg = kwargs.get("ports", self.TOP_PORTS)
        rate_limit = kwargs.get("rate_limit", 300)

        input_data = "\n".join(targets)
        res = self.exec_manager.run_command(
            [
                "naabu",
                "-exclude-cdn",
                "-p", str(ports_arg),
                "-rate", str(rate_limit),
                "-silent"
            ],
            input_data=input_data,
            timeout=kwargs.get("timeout", 600)
        )

        service_ports: List[ServicePort] = []
        if res.stdout:
            for line in res.stdout.splitlines():
                entry = line.strip()
                if not entry or ":" not in entry:
                    continue
                parts = entry.split(":")
                host = parts[0]
                try:
                    port = int(parts[1])
                    service_ports.append(ServicePort(
                        host=host,
                        port=port,
                        protocol="tcp",
                        state="open"
                    ))
                except ValueError:
                    continue

        return PipelineStageResult(
            stage_name=self.name,
            success=res.is_success or bool(service_ports),
            data=service_ports,
            item_count=len(service_ports),
            error=res.error_message if not res.is_success and not service_ports else None
        )
