"""Unit tests for ReconForge Intelligence and Correlation Engine."""

import json
import unittest
from intelligence.asset_classifier import AssetClassifier
from intelligence.attack_graph import AttackSurfaceGraph
from intelligence.correlation_engine import CorrelationEngine
from intelligence.risk_engine import RiskEngine
from modules.models import DiscoveredAsset, DnsRecord, ServicePort, VulnerabilityFinding, WebEndpoint


class TestIntelligence(unittest.TestCase):

    def setUp(self):
        self.classifier = AssetClassifier()
        self.correlator = CorrelationEngine()
        self.risk_engine = RiskEngine()

    def test_asset_classification(self):
        # Admin classification
        res_admin = self.classifier.classify("admin.example.com")
        self.assertEqual(res_admin.classification, "Administration")
        self.assertGreater(res_admin.confidence, 0.4)
        self.assertTrue(len(res_admin.evidence) > 0)

        # CI/CD classification via tech stack
        ep_jenkins = WebEndpoint(
            url="http://ci.example.com:8080",
            host="ci.example.com",
            port=8080,
            technologies=["Jenkins 2.440", "Java"],
            title="Dashboard [Jenkins]"
        )
        res_ci = self.classifier.classify("ci.example.com", endpoints=[ep_jenkins])
        self.assertEqual(res_ci.classification, "CI/CD")
        self.assertGreater(res_ci.confidence, 0.6)

        # Staging classification
        res_stage = self.classifier.classify("staging-app.example.com")
        self.assertEqual(res_stage.classification, "Staging")

        # Standard production domain
        res_prod = self.classifier.classify("example.com")
        self.assertEqual(res_prod.classification, "Production")

    def test_correlation_engine(self):
        assets = [
            DiscoveredAsset(host="jenkins.example.com"),
            DiscoveredAsset(host="staging.example.com")
        ]
        classes = {
            "jenkins.example.com": self.classifier.classify("jenkins.example.com"),
            "staging.example.com": self.classifier.classify("staging.example.com")
        }
        endpoints = [
            WebEndpoint(
                url="https://jenkins.example.com:8080",
                host="jenkins.example.com",
                port=8080,
                status_code=200,
                title="Jenkins",
                technologies=["Jenkins"]
            ),
            WebEndpoint(
                url="https://staging.example.com",
                host="staging.example.com",
                port=443,
                status_code=200,
                title="Staging Storefront"
            )
        ]
        ports = [
            ServicePort(host="jenkins.example.com", port=8080),
            ServicePort(host="staging.example.com", port=443)
        ]

        leads = self.correlator.correlate(assets, classes, endpoints, ports)
        self.assertGreaterEqual(len(leads), 2)

        titles = [l.title for l in leads]
        self.assertTrue(any("Jenkins" in t for t in titles))
        self.assertTrue(any("Staging" in t for t in titles))

    def test_risk_prioritization_engine(self):
        finding = VulnerabilityFinding(
            finding_id="cve-2024-1234",
            template_id="cve-2024-1234",
            title="Remote Code Execution",
            severity="CRITICAL",
            host="admin.example.com",
            matched_at="https://admin.example.com/upload",
            confidence="CONFIRMED"
        )
        cls_admin = self.classifier.classify("admin.example.com")
        score = self.risk_engine.score_finding(finding, cls_admin)

        self.assertGreaterEqual(score.score, 75.0)
        self.assertIn(score.tier, ["CRITICAL", "HIGH"])
        self.assertGreaterEqual(len(score.contributing_factors), 3)

    def test_attack_surface_graph(self):
        graph = AttackSurfaceGraph("example.com")
        assets = [
            DiscoveredAsset(host="example.com"),
            DiscoveredAsset(host="api.example.com")
        ]
        classes = {
            "example.com": self.classifier.classify("example.com"),
            "api.example.com": self.classifier.classify("api.example.com")
        }
        dns_records = [
            DnsRecord(host="example.com", record_type="A", record_value="93.184.216.34"),
            DnsRecord(host="api.example.com", record_type="A", record_value="93.184.216.35")
        ]
        ports = [
            ServicePort(host="api.example.com", port=443, service_name="https")
        ]
        endpoints = [
            WebEndpoint(url="https://api.example.com/v1", host="api.example.com", port=443, status_code=200, title="API Gateway")
        ]

        root = graph.build_graph(assets, classes, dns_records, ports, endpoints)
        self.assertEqual(root.id, "example.com")
        self.assertEqual(len(root.children), 2)  # IP node + subdomain node

        cli_render = graph.render_cli()
        self.assertIn("api.example.com", cli_render)
        self.assertIn("Port 443", cli_render)

        json_export = graph.export_json()
        data = json.loads(json_export)
        self.assertEqual(data["id"], "example.com")


if __name__ == "__main__":
    unittest.main()
