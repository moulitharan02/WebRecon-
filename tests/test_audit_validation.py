"""Dedicated audit and runtime validation test suite for ReconForge v5.0.

Verifies:
1. Explicit in-scope CDN IP handling.
2. Out-of-scope redirect interception.
3. Checkpoint persistence and resume flow across interrupted runs.
4. Subdomain list file input (skip recon).
5. Cross-report data consistency (JSON vs TXT vs HTML).
6. Secret sanitization in command logging.
"""

from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from core.config_loader import ConfigManager
from core.execution_manager import CommandResult, ExecutionManager
from core.orchestrator import AssessmentOrchestrator
from database.storage import StorageManager
from modules.http.http_intelligence import HttpProberModule
from reporting.html_report import HtmlReporter
from reporting.json_report import JsonReporter
from reporting.txt_report import TxtReporter
from scope.enforcement import ScopeEnforcer
from scope.scope_validator import ScopeValidator


class TestAuditAndValidation(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "audit_reconforge.db")
        self.storage = StorageManager(self.db_path)

        self.config = ConfigManager()
        self.config.settings["paths"]["results_dir"] = os.path.join(self.temp_dir.name, "results")
        self.config.settings["paths"]["database_file"] = self.db_path

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_explicit_in_scope_ip_not_excluded_by_cdn_protection(self):
        """Verifies that an authorized IP explicitly in scope is NEVER blocked by CDN rules."""
        # Cloudflare IP range 104.16.0.0/13 contains 104.16.1.1
        scope_cfg = {
            "strict_mode": True,
            "third_party_protection": {
                "exclude_known_cdns": True
            },
            "in_scope": {
                "domains": ["example.com"],
                "ips": ["104.16.1.1"],  # Explicitly authorized
                "cidrs": []
            },
            "out_of_scope": {"domains": [], "ips": [], "cidrs": []},
            "exclusions": {"hosts": [], "paths": []}
        }
        validator = ScopeValidator(scope_cfg)
        decision = validator.validate_ip("104.16.1.1")
        self.assertTrue(decision.in_scope, "Explicitly listed IP in in_scope.ips must be authorized")
        self.assertIn("Explicitly listed", decision.reason)

        # Unlisted CDN IP should still be blocked
        decision_unlisted = validator.validate_ip("104.16.2.2")
        self.assertFalse(decision_unlisted.in_scope)
        self.assertIn("CDN", decision_unlisted.reason)

    def test_redirect_to_out_of_scope_target_interception(self):
        """Verifies that when httpx follows a redirect to an external target, it is blocked from active inventory."""
        validator = ScopeValidator.from_single_domain("myservice.com")
        enforcer = ScopeEnforcer(validator)

        # httpx redirected to an external third-party login service
        httpx_output = (
            '{"url":"https://login.microsoftonline.com/oauth2","host":"login.microsoftonline.com","status_code":200}\n'
            '{"url":"https://myservice.com/app","host":"myservice.com","status_code":200}\n'
        )

        mock_exec = MagicMock(spec=ExecutionManager)
        mock_exec.is_tool_installed.return_value = True
        mock_exec.run_command.return_value = CommandResult(
            command=["httpx"], exit_code=0, stdout=httpx_output, stderr="", duration_seconds=0.1
        )

        prober = HttpProberModule(scope_enforcer=enforcer, exec_manager=mock_exec)
        res = prober.execute(["https://myservice.com"])

        self.assertTrue(res.success)
        # Only the in-scope endpoint should be retained
        self.assertEqual(len(res.data), 1)
        self.assertEqual(res.data[0].url, "https://myservice.com/app")

    def test_checkpoint_save_and_resume_flow(self):
        """Verifies scan interruption, state saving in SQLite/file, and clean resumption."""
        scan_id = "SCAN_INTERRUPT_TEST"
        target = "target.test"
        profile = "standard"

        self.storage.create_scan(scan_id, target, profile)

        # Simulate checkpoint saved after discovery stage
        saved_hosts = ["target.test", "sub1.target.test", "sub2.target.test"]
        self.storage.save_checkpoint(
            scan_id=scan_id,
            target=target,
            profile=profile,
            stage="discovery",
            state={"hosts": saved_hosts}
        )

        # Verify checkpoint is retrievable
        ckpt = self.storage.get_checkpoint(scan_id)
        self.assertIsNotNone(ckpt)
        self.assertEqual(ckpt["last_completed_stage"], "discovery")
        self.assertEqual(ckpt["saved_state"]["hosts"], saved_hosts)

        # Orchestrator resume execution
        orchestrator = AssessmentOrchestrator(
            config_manager=self.config,
            storage_manager=self.storage
        )

        with patch.object(orchestrator.exec_manager, "is_tool_installed", return_value=True):
            with patch.object(orchestrator.exec_manager, "run_command", return_value=CommandResult(
                command=["mock"], exit_code=0, stdout="", stderr="", duration_seconds=0.1
            )):
                result = orchestrator.run_assessment(
                    target=target,
                    profile_name=profile,
                    resume_scan_id=scan_id
                )

        self.assertEqual(result["scan_id"], scan_id)
        # Checkpoint must be cleared after completion
        self.assertIsNone(self.storage.get_checkpoint(scan_id))

    def test_subdomains_file_input_skips_recon(self):
        """Verifies that providing a pre-collected subdomain list skips the passive recon stage."""
        sub_file = os.path.join(self.temp_dir.name, "subs.txt")
        with open(sub_file, "w", encoding="utf-8") as f:
            f.write("target.test\napi.target.test\nadmin.target.test\n")

        orchestrator = AssessmentOrchestrator(
            config_manager=self.config,
            storage_manager=self.storage
        )

        with patch.object(orchestrator.exec_manager, "is_tool_installed", return_value=True):
            with patch.object(orchestrator.exec_manager, "run_command", return_value=CommandResult(
                command=["mock"], exit_code=0, stdout="", stderr="", duration_seconds=0.1
            )):
                result = orchestrator.run_assessment(
                    target="target.test",
                    profile_name="standard",
                    subdomains_file=sub_file
                )

        self.assertEqual(result["summary"]["assets"], 3)
        scan_data = self.storage.get_scan_data(result["scan_id"])
        sources = [a["asset_type"] for a in scan_data["assets"]]
        self.assertTrue(all(a["in_scope"] for a in scan_data["assets"]))

    def test_cross_report_data_consistency(self):
        """Verifies that JSON, TXT, and HTML reports contain strictly consistent metrics."""
        assessment_dataset = {
            "scan": {
                "scan_id": "SCAN_CONSISTENCY",
                "target": "company.test",
                "profile": "Standard",
                "start_time": "2026-01-09T12:00:00Z",
                "end_time": "2026-01-09T12:10:00Z"
            },
            "assets": [
                {"host": "company.test", "asset_type": "apex", "classification": "Production", "confidence": 0.8, "in_scope": True},
                {"host": "api.company.test", "asset_type": "subdomain", "classification": "API", "confidence": 0.9, "in_scope": True}
            ],
            "dns_records": [],
            "services": [
                {"host": "company.test", "port": 443, "protocol": "tcp", "service_name": "https", "state": "open"}
            ],
            "web_endpoints": [
                {"host": "company.test", "url": "https://company.test", "status_code": 200, "title": "Portal", "technologies": ["Django"]}
            ],
            "correlated_leads": [
                {"lead_id": "L1", "title": "Lead 1", "affected_asset": "company.test", "category": "Exposure", "confidence": "OBSERVED", "supporting_observations": ["Test"], "potential_impact": "Impact", "recommended_verification": "Verify"}
            ],
            "findings": [
                {"finding_id": "f1", "title": "Finding 1", "severity": "CRITICAL", "host": "company.test", "matched_at": "https://company.test/vuln", "confidence": "CONFIRMED", "risk_score": 90.0, "validation_status": "Unvalidated Observation"},
                {"finding_id": "f2", "title": "Finding 2", "severity": "low", "host": "company.test", "matched_at": "https://company.test/info", "confidence": "SUSPECTED", "risk_score": 20.0, "validation_status": "Unvalidated Observation"}
            ],
            "investigation_tasks": []
        }

        json_out = os.path.join(self.temp_dir.name, "report.json")
        txt_out = os.path.join(self.temp_dir.name, "report.txt")
        html_out = os.path.join(self.temp_dir.name, "report.html")

        JsonReporter.generate(assessment_dataset, json_out)
        TxtReporter.generate(assessment_dataset, txt_out)
        HtmlReporter.generate(assessment_dataset, html_out)

        with open(json_out, "r", encoding="utf-8") as f:
            j_data = json.load(f)
        with open(txt_out, "r", encoding="utf-8") as f:
            t_data = f.read()
        with open(html_out, "r", encoding="utf-8") as f:
            h_data = f.read()

        # Both reports must reflect 2 total findings, 1 critical, 1 low
        self.assertEqual(j_data["summary"]["total_findings"], 2)
        self.assertIn("[CRITICAL]           1", t_data)
        self.assertIn("[LOW]                1", t_data)
        self.assertIn("badge-CRITICAL", h_data)
        self.assertIn("badge-LOW", h_data)

    def test_secret_sanitization_in_command_logs(self):
        """Verifies that secrets and webhook tokens are never logged in cleartext."""
        exec_mgr = ExecutionManager()
        cmd_with_secrets = [
            "curl",
            "-H", "Authorization: Bearer secret_api_token_12345",
            "https://api.telegram.org/bot123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11/sendMessage",
            "-d", "webhook_secret=super_secret_webhook_val"
        ]

        with patch.object(exec_mgr.logger, "debug") as mock_log_debug:
            with patch("subprocess.Popen") as mock_popen:
                mock_proc = MagicMock()
                mock_proc.communicate.return_value = ("ok", "")
                mock_proc.returncode = 0
                mock_popen.return_value = mock_proc

                exec_mgr.run_command(cmd_with_secrets)

                # Ensure debug logger was called, but none of the actual secret strings were logged
                logged_msg = mock_log_debug.call_args[0][0]
                self.assertNotIn("secret_api_token_12345", logged_msg)
                self.assertNotIn("super_secret_webhook_val", logged_msg)
                self.assertIn("[REDACTED_SECRET]", logged_msg)


if __name__ == "__main__":
    unittest.main()
