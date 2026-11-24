"""Unit tests for ReconForge Database Storage, Historical Diff, and Investigation Queue."""

import tempfile
import unittest
from database.storage import StorageManager
from intelligence.historical_diff import HistoricalDiffEngine
from intelligence.investigation_queue import InvestigationQueueManager
from modules.models import DiscoveredAsset, DnsRecord, ServicePort, VulnerabilityFinding, WebEndpoint


class TestDatabaseAndHistory(unittest.TestCase):

    def setUp(self):
        self.temp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.storage = StorageManager(self.temp_db.name)
        self.diff_engine = HistoricalDiffEngine(self.storage)
        self.queue_mgr = InvestigationQueueManager(self.storage)

    def tearDown(self):
        try:
            self.temp_db.close()
        except Exception:
            pass

    def test_scan_lifecycle_and_persistence(self):
        scan_id = "SCAN-001"
        self.storage.create_scan(scan_id, "example.com", "standard")

        assets = [
            DiscoveredAsset(host="example.com", in_scope=True),
            DiscoveredAsset(host="api.example.com", in_scope=True)
        ]
        self.storage.save_assets(scan_id, assets)

        dns = [DnsRecord(host="example.com", record_type="A", record_value="93.184.216.34")]
        self.storage.save_dns_records(scan_id, dns)

        services = [ServicePort(host="api.example.com", port=443, service_name="https")]
        self.storage.save_services(scan_id, services)

        endpoints = [
            WebEndpoint(
                url="https://api.example.com",
                host="api.example.com",
                port=443,
                status_code=200,
                title="API",
                technologies=["FastAPI"]
            )
        ]
        self.storage.save_web_endpoints(scan_id, endpoints)

        findings = [
            VulnerabilityFinding(
                finding_id="f-1",
                template_id="cve-2023-100",
                title="Test Vuln",
                severity="HIGH",
                host="api.example.com",
                matched_at="https://api.example.com"
            )
        ]
        self.storage.save_findings(scan_id, findings)
        self.storage.complete_scan(scan_id)

        data = self.storage.get_scan_data(scan_id)
        self.assertEqual(data["scan"]["total_assets"], 2)
        self.assertEqual(data["scan"]["total_findings"], 1)
        self.assertEqual(len(data["web_endpoints"]), 1)
        self.assertIn("FastAPI", data["web_endpoints"][0]["technologies"])

    def test_historical_diff(self):
        # Scan A (Baseline)
        self.storage.create_scan("SCAN-A", "example.com", "standard")
        self.storage.save_assets("SCAN-A", [
            DiscoveredAsset(host="example.com"),
            DiscoveredAsset(host="old-sub.example.com")
        ])
        self.storage.save_services("SCAN-A", [
            ServicePort(host="example.com", port=80)
        ])
        self.storage.complete_scan("SCAN-A")

        # Scan B (Delta scan: old-sub gone, new-sub added, port 443 opened)
        self.storage.create_scan("SCAN-B", "example.com", "standard")
        self.storage.save_assets("SCAN-B", [
            DiscoveredAsset(host="example.com"),
            DiscoveredAsset(host="new-sub.example.com")
        ])
        self.storage.save_services("SCAN-B", [
            ServicePort(host="example.com", port=80),
            ServicePort(host="example.com", port=443)
        ])
        self.storage.complete_scan("SCAN-B")

        diff = self.diff_engine.compare_scans("SCAN-A", "SCAN-B")
        self.assertTrue(diff.has_changes)
        self.assertEqual(diff.new_assets, ["new-sub.example.com"])
        self.assertEqual(diff.removed_assets, ["old-sub.example.com"])
        self.assertEqual(len(diff.new_open_ports), 1)
        self.assertEqual(diff.new_open_ports[0]["port"], 443)

    def test_investigation_queue_workflow(self):
        scan_id = "SCAN-QUEUE"
        self.storage.create_scan(scan_id, "example.com", "standard")

        findings = [
            VulnerabilityFinding(
                finding_id="vuln-99",
                template_id="xss-test",
                title="Potential Reflected XSS",
                severity="HIGH",
                host="example.com",
                matched_at="https://example.com/search?q=test"
            )
        ]
        tasks = self.queue_mgr.generate_tasks_from_findings(scan_id, findings)
        self.assertEqual(len(tasks), 1)
        task_id = tasks[0]["task_id"]

        # Analyst reviews and confirms
        self.queue_mgr.update_task(task_id, "Confirmed", "Verified payload execution in browser")

        data = self.storage.get_scan_data(scan_id)
        saved_task = data["investigation_tasks"][0]
        self.assertEqual(saved_task["status"], "Confirmed")
        self.assertIn("Verified payload", saved_task["analyst_notes"])

        # Test invalid status rejection
        with self.assertRaises(ValueError):
            self.queue_mgr.update_task(task_id, "InvalidStatusName")


if __name__ == "__main__":
    unittest.main()
