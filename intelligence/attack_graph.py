"""ReconForge v5.0 - Attack Surface Relationship Graph.

Builds a hierarchical relationship graph from root domain down to open ports,
technologies, and findings.
Provides structured JSON export and clean ASCII CLI visualization.
"""

from dataclasses import dataclass, field
import json
from typing import Any, Dict, List, Optional
from modules.models import DiscoveredAsset, DnsRecord, ServicePort, VulnerabilityFinding, WebEndpoint
from .asset_classifier import ClassificationResult


@dataclass
class GraphNode:
    """Represents a node in the attack surface graph."""
    id: str
    label: str
    node_type: str  # domain, subdomain, ip, service, endpoint, finding
    relationship: str = "Observed"  # Observed, Confirmed, Inferred
    metadata: Dict[str, Any] = field(default_factory=dict)
    children: List["GraphNode"] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "node_type": self.node_type,
            "relationship": self.relationship,
            "metadata": self.metadata,
            "children": [c.to_dict() for c in self.children]
        }


class AttackSurfaceGraph:
    """Constructs and exports the attack surface relationship graph."""

    def __init__(self, target_root: str):
        self.target_root = target_root
        self.root = GraphNode(
            id=target_root,
            label=target_root,
            node_type="domain",
            relationship="Confirmed",
            metadata={"role": "target_root"}
        )

    def build_graph(
        self,
        assets: List[DiscoveredAsset],
        classifications: Dict[str, ClassificationResult],
        dns_records: List[DnsRecord],
        ports: List[ServicePort],
        endpoints: List[WebEndpoint],
        findings: Optional[List[VulnerabilityFinding]] = None
    ) -> GraphNode:
        dns_by_host: Dict[str, List[DnsRecord]] = {}
        ports_by_host: Dict[str, List[ServicePort]] = {}
        endpoints_by_host: Dict[str, List[WebEndpoint]] = {}
        findings_by_host: Dict[str, List[VulnerabilityFinding]] = {}

        for d in dns_records:
            dns_by_host.setdefault(d.host, []).append(d)
        for p in ports:
            ports_by_host.setdefault(p.host, []).append(p)
        for ep in endpoints:
            endpoints_by_host.setdefault(ep.host, []).append(ep)
        for f in (findings or []):
            findings_by_host.setdefault(f.host, []).append(f)

        for asset in assets:
            if asset.host == self.target_root:
                sub_node = self.root
            else:
                cls_info = classifications.get(asset.host)
                cls_label = f" [{cls_info.classification}]" if cls_info else ""
                sub_node = GraphNode(
                    id=asset.host,
                    label=f"{asset.host}{cls_label}",
                    node_type="subdomain",
                    relationship="Observed",
                    metadata={"classification": cls_info.classification if cls_info else "Unknown"}
                )
                self.root.children.append(sub_node)

            # Add DNS IPs
            for d in dns_by_host.get(asset.host, []):
                if d.record_type in ("A", "AAAA"):
                    ip_node = GraphNode(
                        id=f"{asset.host}:{d.record_value}",
                        label=f"IP: {d.record_value}" + (" (CDN)" if d.is_cdn else ""),
                        node_type="ip",
                        relationship="Observed"
                    )
                    sub_node.children.append(ip_node)

            # Add Services / Ports
            for p in ports_by_host.get(asset.host, []):
                port_node = GraphNode(
                    id=f"{asset.host}:{p.port}",
                    label=f"Port {p.port}/{p.protocol} ({p.service_name})",
                    node_type="service",
                    relationship="Observed"
                )
                sub_node.children.append(port_node)

            # Add Web Endpoints
            for ep in endpoints_by_host.get(asset.host, []):
                tech_str = f" [{', '.join(ep.technologies[:3])}]" if ep.technologies else ""
                title_str = f" - '{ep.title}'" if ep.title else ""
                ep_node = GraphNode(
                    id=ep.url,
                    label=f"HTTP {ep.status_code}: {ep.url}{title_str}{tech_str}",
                    node_type="endpoint",
                    relationship="Observed",
                    metadata={"status_code": ep.status_code, "technologies": ep.technologies}
                )
                sub_node.children.append(ep_node)

            # Add Findings
            for f in findings_by_host.get(asset.host, []):
                f_node = GraphNode(
                    id=f.finding_id,
                    label=f"Finding: [{f.severity}] {f.title}",
                    node_type="finding",
                    relationship="Inferred" if f.confidence == "INFERRED" else "Observed",
                    metadata={"severity": f.severity, "validation": f.validation_status}
                )
                sub_node.children.append(f_node)

        return self.root

    def render_cli(self, node: Optional[GraphNode] = None, prefix: str = "", is_last: bool = True) -> str:
        """Renders the graph into a clean tree string for the terminal."""
        if node is None:
            node = self.root

        connector = "└── " if is_last else "├── "
        lines = []

        if prefix == "":
            lines.append(f"🎯 {node.label}")
        else:
            # Emoji based on node type
            icon = {
                "subdomain": "🌐",
                "ip": "📡",
                "service": "🔌",
                "endpoint": "🔗",
                "finding": "🛡️",
            }.get(node.node_type, "•")
            lines.append(f"{prefix}{connector}{icon} {node.label}")

        new_prefix = prefix + ("    " if is_last else "│   ")
        child_count = len(node.children)
        for i, child in enumerate(node.children):
            lines.append(self.render_cli(child, new_prefix, i == (child_count - 1)))

        return "\n".join(lines)

    def export_json(self) -> str:
        """Exports graph in structured JSON."""
        return json.dumps(self.root.to_dict(), indent=2)
