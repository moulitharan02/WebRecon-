"""ReconForge v5.0 - DNS Intelligence Module.

Collects A, AAAA, CNAME, MX, and TXT records.
Re-validates resolved IPs against scope boundaries and detects third-party CDN presence.
"""

import json
import socket
from typing import Any, Dict, List, Optional
from modules.base import BaseModule
from modules.models import DnsRecord, PipelineStageResult


class DnsIntelligenceModule(BaseModule):
    """Collects and normalizes DNS records with CDN and IP scope checks."""

    def __init__(self, **kwargs):
        super().__init__(
            name="dns",
            category="dns_intelligence",
            description="DNS record enumeration, CNAME chain resolution, and IP boundary checks",
            **kwargs
        )

    def is_available(self) -> bool:
        return True  # Socket resolver always available; dnsx is optional enhancement

    def _resolve_with_dnsx(self, hosts: List[str]) -> List[DnsRecord]:
        """Uses dnsx binary when available for high-throughput DNS probing."""
        records: List[DnsRecord] = []
        input_data = "\n".join(hosts)
        res = self.exec_manager.run_command(
            ["dnsx", "-silent", "-a", "-aaaa", "-cname", "-mx", "-txt", "-json"],
            input_data=input_data,
            timeout=300
        )

        if not res.is_success or not res.stdout:
            return records

        for line in res.stdout.splitlines():
            line_str = line.strip()
            if not line_str:
                continue
            try:
                data = json.loads(line_str)
                host = data.get("host", "")

                for a_ip in data.get("a", []):
                    records.append(DnsRecord(host=host, record_type="A", record_value=a_ip))
                for aaaa_ip in data.get("aaaa", []):
                    records.append(DnsRecord(host=host, record_type="AAAA", record_value=aaaa_ip))
                for cname in data.get("cname", []):
                    records.append(DnsRecord(host=host, record_type="CNAME", record_value=cname))
                for mx in data.get("mx", []):
                    records.append(DnsRecord(host=host, record_type="MX", record_value=mx))
                for txt in data.get("txt", []):
                    records.append(DnsRecord(host=host, record_type="TXT", record_value=txt))
            except Exception:
                continue

        return records

    def _resolve_fallback(self, hosts: List[str]) -> List[DnsRecord]:
        """Pure-Python standard resolver fallback."""
        records: List[DnsRecord] = []
        for host in hosts:
            try:
                addr_info = socket.getaddrinfo(host, None)
                seen_ips = set()
                for item in addr_info:
                    ip = item[4][0]
                    if ip not in seen_ips:
                        seen_ips.add(ip)
                        rtype = "AAAA" if ":" in ip else "A"
                        records.append(DnsRecord(host=host, record_type=rtype, record_value=ip))
            except Exception:
                # Host did not resolve
                continue
        return records

    def execute(self, targets: List[str], **kwargs) -> PipelineStageResult:
        if self.exec_manager.is_tool_installed("dnsx"):
            records = self._resolve_with_dnsx(targets)
        else:
            records = self._resolve_fallback(targets)

        # Annotate records with scope status and CDN detection
        for r in records:
            if r.record_type in ("A", "AAAA") and self.scope_enforcer:
                dec = self.scope_enforcer.validator.validate_ip(r.record_value)
                if not dec.in_scope and "CDN" in dec.reason:
                    r.is_cdn = True

        return PipelineStageResult(
            stage_name=self.name,
            success=True,
            data=records,
            item_count=len(records)
        )
