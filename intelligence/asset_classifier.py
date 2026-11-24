"""ReconForge v5.0 - Asset Intelligence & Classification Engine.

Classifies assets into functional categories (Production, Staging, API, Admin, etc.)
using multi-source evidence: hostname patterns, titles, technologies, and ports.
Every classification provides confidence, rationale, and supporting evidence.
"""

from dataclasses import dataclass, field
import re
from typing import Any, Dict, List, Optional
from modules.models import DiscoveredAsset, ServicePort, WebEndpoint


@dataclass
class ClassificationResult:
    """Represents an evidence-backed asset classification."""
    host: str
    classification: str  # Production, Development, Staging, API, Authentication, Admin, Monitoring, CI/CD, Cloud, Documentation, Unknown
    confidence: float    # 0.0 to 1.0
    rationale: str
    evidence: List[str] = field(default_factory=list)


class AssetClassifier:
    """Classifies discovered hosts based on heuristics and observed metadata."""

    CATEGORIES = [
        "Administration",
        "Authentication",
        "CI/CD",
        "Monitoring",
        "API",
        "Development",
        "Staging",
        "Cloud",
        "Documentation",
        "Production",
        "Unknown"
    ]

    # Keyword and regex patterns for each category
    PATTERNS: Dict[str, Dict[str, Any]] = {
        "Administration": {
            "host_regex": r"(admin|manage|control|portal|dashboard|cpanel|whm|root|ops|backoffice)",
            "title_regex": r"(admin|dashboard|management|control panel|login - admin)",
            "tech_keywords": ["phpMyAdmin", "cPanel", "Webmin"],
            "ports": [8080, 8443, 9090]
        },
        "Authentication": {
            "host_regex": r"(auth|login|sso|identity|oauth|saml|keycloak|idp|cas|token)",
            "title_regex": r"(sign in|login|single sign-on|authenticate|keycloak)",
            "tech_keywords": ["Keycloak", "Okta", "Auth0", "PingIdentity"],
            "ports": []
        },
        "CI/CD": {
            "host_regex": r"(jenkins|gitlab|github|ci|cd|bamboo|teamcity|drone|argocd|harness)",
            "title_regex": r"(jenkins|gitlab|teamcity|bamboo|argocd)",
            "tech_keywords": ["Jenkins", "GitLab", "TeamCity", "Argo CD"],
            "ports": [8080, 50000]
        },
        "Monitoring": {
            "host_regex": r"(grafana|kibana|prometheus|zabbix|nagios|datadog|elastic|graylog|status)",
            "title_regex": r"(grafana|kibana|prometheus|zabbix|status page|monitoring)",
            "tech_keywords": ["Grafana", "Kibana", "Prometheus", "Zabbix", "Elasticsearch"],
            "ports": [3000, 5601, 9090, 9200]
        },
        "API": {
            "host_regex": r"(api|gateway|graphql|rest|v1|v2|v3|backend|microservice)",
            "title_regex": r"(swagger|openapi|api documentation|graphql)",
            "tech_keywords": ["Swagger", "OpenAPI", "GraphQL", "Kong"],
            "ports": []
        },
        "Staging": {
            "host_regex": r"(stage|staging|uat|preprod|qa|test|demo)",
            "title_regex": r"(staging|uat|test environment|pre-production)",
            "tech_keywords": [],
            "ports": []
        },
        "Development": {
            "host_regex": r"(dev|development|sandbox|local|internal|corp|poc)",
            "title_regex": r"(development|sandbox|debug)",
            "tech_keywords": [],
            "ports": []
        },
        "Documentation": {
            "host_regex": r"(docs|wiki|confluence|knowledge|notion|gitbook)",
            "title_regex": r"(documentation|user guide|knowledge base|confluence)",
            "tech_keywords": ["Confluence", "GitBook", "ReadMe"],
            "ports": []
        },
        "Cloud": {
            "host_regex": r"(s3|aws|azure|gcp|storage|blob|cloudfront|cdn)",
            "title_regex": r"(amazon s3|blob storage)",
            "tech_keywords": ["Amazon S3", "Cloudflare", "Fastly", "Akamai"],
            "ports": []
        }
    }

    def classify(
        self,
        host: str,
        endpoints: Optional[List[WebEndpoint]] = None,
        ports: Optional[List[ServicePort]] = None
    ) -> ClassificationResult:
        """Evaluates a host and associated metadata, returning an evidence-backed classification."""
        host_lower = host.lower()
        endpoints = endpoints or []
        ports = ports or []

        scores: Dict[str, float] = {cat: 0.0 for cat in self.CATEGORIES}
        evidence_map: Dict[str, List[str]] = {cat: [] for cat in self.CATEGORIES}

        # 1. Evaluate Hostname Patterns
        for cat, rule in self.PATTERNS.items():
            regex = rule.get("host_regex")
            if regex and re.search(regex, host_lower):
                scores[cat] += 0.45
                evidence_map[cat].append(f"Hostname matches '{regex}'")

        # 2. Evaluate Web Endpoints (Titles and Technologies)
        for ep in endpoints:
            title_lower = ep.title.lower() if ep.title else ""
            for cat, rule in self.PATTERNS.items():
                title_regex = rule.get("title_regex")
                if title_regex and re.search(title_regex, title_lower):
                    scores[cat] += 0.35
                    evidence_map[cat].append(f"Page title contains '{ep.title}'")

                for tech in ep.technologies:
                    for k in rule.get("tech_keywords", []):
                        if k.lower() in tech.lower():
                            scores[cat] += 0.40
                            evidence_map[cat].append(f"Detected technology fingerprint '{tech}'")

        # 3. Evaluate Open Ports
        for p in ports:
            for cat, rule in self.PATTERNS.items():
                if p.port in rule.get("ports", []):
                    scores[cat] += 0.15
                    evidence_map[cat].append(f"Exposed service port {p.port}")

        # Determine winner
        best_cat = "Unknown"
        best_score = 0.0

        for cat, score in scores.items():
            if score > best_score:
                best_score = score
                best_cat = cat

        # Default to Production if host appears clean with no dev/staging/admin indicators
        if best_score < 0.30:
            if host_lower.count(".") <= 2 and not any(k in host_lower for k in ["dev", "stage", "test", "demo"]):
                return ClassificationResult(
                    host=host,
                    classification="Production",
                    confidence=0.50,
                    rationale="Standard domain structure with no non-production indicators",
                    evidence=["Apex or standard public subdomain format"]
                )
            return ClassificationResult(
                host=host,
                classification="Unknown",
                confidence=0.20,
                rationale="Insufficient evidence to categorize asset",
                evidence=[]
            )

        # Normalize confidence to maximum 0.95 (heuristics are never 100% facts)
        confidence = min(round(best_score, 2), 0.95)
        evidence = evidence_map[best_cat]

        return ClassificationResult(
            host=host,
            classification=best_cat,
            confidence=confidence,
            rationale=f"Classified as {best_cat} based on {len(evidence)} matching signals",
            evidence=evidence
        )
