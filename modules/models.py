"""ReconForge v5.0 - Standardized Assessment Data Models."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional


@dataclass
class DiscoveredAsset:
    """Represents a discovered domain, subdomain, or IP."""
    host: str
    asset_type: str = "subdomain"  # apex, subdomain, ip
    source: str = "unknown"
    discovered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    in_scope: bool = True
    scope_reason: str = "Authorized"
    ip_addresses: List[str] = field(default_factory=list)
    cnames: List[str] = field(default_factory=list)


@dataclass
class DnsRecord:
    """Represents a resolved DNS record."""
    host: str
    record_type: str  # A, AAAA, CNAME, MX, TXT, NS
    record_value: str
    ttl: Optional[int] = None
    is_cdn: bool = False


@dataclass
class TlsInfo:
    """Represents TLS certificate metadata."""
    host: str
    port: int = 443
    issuer: str = ""
    subject_cn: str = ""
    subject_alt_names: List[str] = field(default_factory=list)
    valid_from: Optional[str] = None
    valid_to: Optional[str] = None
    is_expired: bool = False
    tls_version: str = ""


@dataclass
class ServicePort:
    """Represents an open port and associated network service."""
    host: str
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service_name: str = "unknown"
    banner: str = ""
    ip_address: Optional[str] = None


@dataclass
class WebEndpoint:
    """Represents a discovered web service or HTTP endpoint."""
    url: str
    host: str
    port: int
    scheme: str = "https"
    status_code: int = 0
    title: str = ""
    technologies: List[str] = field(default_factory=list)
    response_headers: Dict[str, str] = field(default_factory=dict)
    content_length: int = 0
    content_type: str = ""
    tls: Optional[TlsInfo] = None
    screenshot_path: Optional[str] = None


@dataclass
class CrawledUrl:
    """Represents an endpoint, API path, or JS reference discovered during crawling."""
    url: str
    source_url: str = ""
    endpoint_type: str = "page"  # page, api, javascript, parameter, sensitive_path
    method: str = "GET"
    parameters: List[str] = field(default_factory=list)


@dataclass
class VulnerabilityFinding:
    """Represents a scanner observation or potential vulnerability finding."""
    finding_id: str
    template_id: str
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    host: str
    matched_at: str
    finding_type: str = "vulnerability"
    description: str = ""
    evidence: str = ""
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    remediation: Optional[str] = None
    confidence: str = "SUSPECTED"  # SUSPECTED, INFERRED, CONFIRMED
    validation_status: str = "Unvalidated Observation"
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    curl_command: Optional[str] = None


@dataclass
class PipelineStageResult:
    """Wraps the output of an execution stage."""
    stage_name: str
    success: bool
    data: Any
    item_count: int = 0
    duration_seconds: float = 0.0
    error: Optional[str] = None
    warnings: List[str] = field(default_factory=list)
