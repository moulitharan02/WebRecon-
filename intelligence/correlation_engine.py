"""ReconForge v5.0 - Exposure Correlation Engine.

Correlates independent observations (ports, technologies, HTTP responses, exposed endpoints)
to synthesize meaningful investigation leads with verified evidence vs inferred impact.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from modules.models import DiscoveredAsset, ServicePort, VulnerabilityFinding, WebEndpoint
from .asset_classifier import ClassificationResult


@dataclass
class CorrelatedLead:
    """Represents a correlated security observation requiring analyst investigation."""
    lead_id: str
    title: str
    affected_asset: str
    category: str  # Exposure, Sensitive Interface, Misconfiguration, Outdated Component
    confidence: str  # INFERRED, OBSERVED, CONFIRMED
    supporting_observations: List[str]
    potential_impact: str
    recommended_verification: str
    investigation_status: str = "New"


class CorrelationEngine:
    """Synthesizes observations across tools to identify high-value security leads."""

    def __init__(self):
        self.lead_counter = 0

    def _next_id(self) -> str:
        self.lead_counter += 1
        return f"LEAD-{self.lead_counter:04d}"

    def correlate(
        self,
        assets: List[DiscoveredAsset],
        classifications: Dict[str, ClassificationResult],
        endpoints: List[WebEndpoint],
        ports: List[ServicePort],
        findings: Optional[List[VulnerabilityFinding]] = None
    ) -> List[CorrelatedLead]:
        leads: List[CorrelatedLead] = []
        endpoints_by_host: Dict[str, List[WebEndpoint]] = {}
        ports_by_host: Dict[str, List[ServicePort]] = {}

        for ep in endpoints:
            endpoints_by_host.setdefault(ep.host, []).append(ep)

        for p in ports:
            ports_by_host.setdefault(p.host, []).append(p)

        # 1. Sensitive Management Platform Exposure (e.g. Jenkins, Grafana, Admin on non-standard port)
        for host, eps in endpoints_by_host.items():
            host_ports = [p.port for p in ports_by_host.get(host, [])]
            classification = classifications.get(host)

            for ep in eps:
                # Check Jenkins / CI/CD
                if any("jenkins" in t.lower() for t in ep.technologies) or "jenkins" in ep.title.lower():
                    leads.append(CorrelatedLead(
                        lead_id=self._next_id(),
                        title="Publicly Accessible CI/CD Platform (Jenkins)",
                        affected_asset=host,
                        category="Sensitive Interface",
                        confidence="OBSERVED",
                        supporting_observations=[
                            f"Jenkins technology or title observed at {ep.url}",
                            f"HTTP Status: {ep.status_code}",
                            f"Accessible ports: {host_ports or [ep.port]}"
                        ],
                        potential_impact="Exposure of build pipelines, secrets, or remote code execution if authentication is bypassed.",
                        recommended_verification="Verify whether authentication is required. Check if signup or guest view is enabled."
                    ))

                # Check Grafana / Monitoring
                if any("grafana" in t.lower() for t in ep.technologies) or "grafana" in ep.title.lower():
                    leads.append(CorrelatedLead(
                        lead_id=self._next_id(),
                        title="Publicly Accessible Monitoring Dashboard (Grafana)",
                        affected_asset=host,
                        category="Sensitive Interface",
                        confidence="OBSERVED",
                        supporting_observations=[
                            f"Grafana service observed at {ep.url}",
                            f"HTTP Status: {ep.status_code}"
                        ],
                        potential_impact="Information disclosure regarding internal topology, infrastructure metrics, and data sources.",
                        recommended_verification="Check for default credentials (admin:admin) or public dashboard accessibility."
                    ))

                # Check Exposed Swagger / OpenAPI Documentation
                if any("swagger" in t.lower() for t in ep.technologies) or "swagger" in ep.title.lower() or "/swagger" in ep.url.lower():
                    leads.append(CorrelatedLead(
                        lead_id=self._next_id(),
                        title="Exposed Interactive API Documentation (Swagger/OpenAPI)",
                        affected_asset=host,
                        category="Exposure",
                        confidence="OBSERVED",
                        supporting_observations=[
                            f"Interactive API documentation accessible at {ep.url}",
                            f"HTTP Status: {ep.status_code}"
                        ],
                        potential_impact="Complete mapping of internal API routes, parameter formats, and testing interfaces.",
                        recommended_verification="Review documented endpoints for unauthorized access or unauthenticated POST/DELETE actions."
                    ))

                # Check Admin / Management Console
                admin_keywords = ["admin", "dashboard", "control panel", "management console", "backoffice"]
                if any(k in ep.title.lower() for k in admin_keywords) or (classification and classification.classification == "Administration"):
                    leads.append(CorrelatedLead(
                        lead_id=self._next_id(),
                        title="Publicly Accessible Administration Interface",
                        affected_asset=host,
                        category="Sensitive Interface",
                        confidence="OBSERVED",
                        supporting_observations=[
                            f"Administrative title or classification observed at {ep.url} ('{ep.title}')",
                            f"HTTP Status: {ep.status_code}",
                            f"Accessible ports: {host_ports or [ep.port]}"
                        ],
                        potential_impact="Exposure of management console or administrative controls if authentication is weak or bypassed.",
                        recommended_verification="Verify whether authentication/MFA is required. Check for default credentials."
                    ))

        # 2. Non-Production Host in Public DNS with Live Web Services
        for host, cls_result in classifications.items():
            if cls_result.classification in ("Staging", "Development"):
                eps = endpoints_by_host.get(host, [])
                if any(e.status_code == 200 for e in eps):
                    leads.append(CorrelatedLead(
                        lead_id=self._next_id(),
                        title=f"Publicly Accessible {cls_result.classification} Environment",
                        affected_asset=host,
                        category="Misconfiguration",
                        confidence="INFERRED",
                        supporting_observations=[
                            f"Asset classified as {cls_result.classification} ({cls_result.rationale})",
                            f"HTTP 200 OK returned on {[e.url for e in eps if e.status_code == 200]}"
                        ],
                        potential_impact="Pre-production environments often run with relaxed security controls, debug mode, or test data.",
                        recommended_verification="Examine if debug flags (Django/Flask debug, stack traces) or test accounts are present."
                    ))

        # 3. Direct Database or Cache Port Exposure
        db_ports = {3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch"}
        for host, p_list in ports_by_host.items():
            for p in p_list:
                if p.port in db_ports:
                    db_name = db_ports[p.port]
                    leads.append(CorrelatedLead(
                        lead_id=self._next_id(),
                        title=f"Exposed Database / Cache Service ({db_name}:{p.port})",
                        affected_asset=host,
                        category="Exposure",
                        confidence="OBSERVED",
                        supporting_observations=[
                            f"Port {p.port} ({db_name}) state is open",
                            f"Protocol: {p.protocol}"
                        ],
                        potential_impact="Direct unauthorized database access or denial-of-service if authentication is absent.",
                        recommended_verification=f"Attempt connection with {db_name} client to check if firewall or authentication blocks access."
                    ))

        return leads
