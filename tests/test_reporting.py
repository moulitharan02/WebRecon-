"""Unit tests for ReconForge Multi-Format Reporting Engine."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from reporting.html_report import HtmlReporter
from reporting.json_report import JsonReporter
from reporting.report_generator import ReportGenerator
from reporting.txt_report import TxtReporter


class TestReporting(unittest.TestCase):

    def setUp(self):
        self.sample_data = {
            "scan": {
                "scan_id": "SCAN-REPORT-001",
                "target": "target.example.com",
                "profile": "Standard Assessment",
                "start_time": "2026-01-09T10:00:00Z",
                "end_time": "2026-01-09T10:15:00Z",
                "status": "completed"
            },
            "assets": [
                {"host": "target.example.com", "asset_type": "apex", "classification": "Production", "confidence": 0.8, "in_scope": True},
                {"host": "admin.target.example.com", "asset_type": "subdomain", "classification": "Administration", "confidence": 0.9, "in_scope": True}
            ],
            "dns_records": [
                {"host": "target.example.com", "record_type": "A", "record_value": "93.184.216.34", "is_cdn": False}
            ],
            "services": [
                {"host": "target.example.com", "port": 443, "protocol": "tcp", "service_name": "https", "state": "open"}
            ],
            "web_endpoints": [
                {"host": "target.example.com", "url": "https://target.example.com", "status_code": 200, "title": "Corporate Portal", "technologies": ["Nginx", "React"]}
            ],
            "correlated_leads": [
                {
                    "lead_id": "LEAD-001",
                    "title": "Publicly Accessible Admin Interface",
                    "affected_asset": "admin.target.example.com",
                    "category": "Sensitive Interface",
                    "confidence": "OBSERVED",
                    "supporting_observations": ["Port 443 accessible", "Title matches Admin"],
                    "potential_impact": "Unauthorized access to administration console",
                    "recommended_verification": "Check if authentication is enforced"
                }
            ],
            "findings": [
                {
                    "finding_id": "f-101",
                    "template_id": "cve-2023-4567",
                    "title": "Authentication Bypass Vulnerability",
                    "severity": "CRITICAL",
                    "host": "admin.target.example.com",
                    "matched_at": "https://admin.target.example.com/login",
                    "confidence": "SUSPECTED",
                    "risk_score": 85.0,
                    "validation_status": "Unvalidated Observation"
                }
            ],
            "investigation_tasks": [
                {
                    "task_id": "TASK-001",
                    "affected_asset": "admin.target.example.com",
                    "title": "Verify Admin Interface",
                    "priority": "HIGH",
                    "verification_steps": "Test access controls",
                    "status": "New"
                }
            ]
        }
        self.temp_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_json_reporting(self):
        json_path = os.path.join(self.temp_dir.name, "report.json")
        out = JsonReporter.generate(self.sample_data, json_path)
        self.assertTrue(os.path.exists(out))

        with open(out, "r", encoding="utf-8") as f:
            data = json.load(f)

        self.assertEqual(data["schema_version"], "5.0.0")
        self.assertEqual(data["assessment"]["target"], "target.example.com")
        self.assertEqual(data["summary"]["total_assets"], 2)
        self.assertEqual(len(data["findings"]), 1)

    def test_txt_reporting(self):
        txt_path = os.path.join(self.temp_dir.name, "report.txt")
        out = TxtReporter.generate(self.sample_data, txt_path)
        self.assertTrue(os.path.exists(out))

        with open(out, "r", encoding="utf-8") as f:
            content = f.read()

        self.assertIn("RECONFORGE v5.0 - ASSESSMENT REPORT", content)
        self.assertIn("target.example.com", content)
        self.assertIn("[CRITICAL]           1", content)
        self.assertIn("admin.target.example.com", content)

    def test_html_reporting(self):
        html_path = os.path.join(self.temp_dir.name, "report.html")
        out = HtmlReporter.generate(self.sample_data, html_path)
        self.assertTrue(os.path.exists(out))

        with open(out, "r", encoding="utf-8") as f:
            html = f.read()

        self.assertIn("ReconForge v5.0 Assessment: target.example.com", html)
        self.assertIn("badge-CRITICAL", html)
        self.assertIn("Authentication Bypass Vulnerability", html)
        self.assertIn("Corporate Portal", html)

    def test_report_generator_all(self):
        results = ReportGenerator.generate_all(self.sample_data, self.temp_dir.name)
        self.assertIn("json", results)
        self.assertIn("txt", results)
        self.assertIn("html", results)
        self.assertTrue(os.path.exists(results["json"]))
        self.assertTrue(os.path.exists(results["txt"]))
        self.assertTrue(os.path.exists(results["html"]))


if __name__ == "__main__":
    unittest.main()
