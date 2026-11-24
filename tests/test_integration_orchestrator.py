"""End-to-end integration test for ReconForge Assessment Orchestrator."""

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
from scope.enforcement import ScopeEnforcer
from scope.scope_validator import ScopeValidator


class TestOrchestratorE2E(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_reconforge.db")
        self.storage = StorageManager(self.db_path)

        self.config = ConfigManager()
        # Override results directory in settings for testing
        self.config.settings["paths"]["results_dir"] = os.path.join(self.temp_dir.name, "results")
        self.config.settings["paths"]["database_file"] = self.db_path

        self.orchestrator = AssessmentOrchestrator(
            config_manager=self.config,
            storage_manager=self.storage
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_run_assessment_end_to_end_mocked(self):
        """Simulates an entire assessment run verifying persistence, correlation, and reporting."""
        httpx_output = (
            '{"url":"https://app.target.com","host":"app.target.com","port":"443","status_code":200,'
            '"title":"Admin Management Console","tech":["Nginx","Vue.js"],"content_length":4500}\n'
        )
        nuclei_output = (
            '{"template-id":"exposed-admin-panel","info":{"name":"Admin Panel Exposed",'
            '"severity":"medium","description":"Sensitive portal accessible"},'
            '"host":"app.target.com","matched-at":"https://app.target.com/admin"}\n'
        )

        def mock_run_cmd(cmd, **kwargs):
            binary = cmd[0]
            if "subfinder" in binary or "assetfinder" in binary or "findomain" in binary:
                return CommandResult(command=cmd, exit_code=0, stdout="app.target.com\n", stderr="", duration_seconds=0.1)
            elif "naabu" in binary:
                return CommandResult(command=cmd, exit_code=0, stdout="app.target.com:443\n", stderr="", duration_seconds=0.1)
            elif "httpx" in binary:
                return CommandResult(command=cmd, exit_code=0, stdout=httpx_output, stderr="", duration_seconds=0.1)
            elif "nuclei" in binary:
                return CommandResult(command=cmd, exit_code=0, stdout=nuclei_output, stderr="", duration_seconds=0.1)
            return CommandResult(command=cmd, exit_code=0, stdout="", stderr="", duration_seconds=0.1)

        with patch.object(self.orchestrator.exec_manager, "is_tool_installed", return_value=True):
            with patch.object(self.orchestrator.exec_manager, "run_command", side_effect=mock_run_cmd):
                result = self.orchestrator.run_assessment(
                    target="target.com",
                    profile_name="full"
                )

        # 1. Verify result structure
        self.assertIn("scan_id", result)
        self.assertEqual(result["target"], "target.com")
        self.assertTrue(os.path.isdir(result["results_dir"]))

        # 2. Verify files generated
        reports = result["reports"]
        self.assertTrue(os.path.exists(reports["json"]))
        self.assertTrue(os.path.exists(reports["txt"]))
        self.assertTrue(os.path.exists(reports["html"]))

        # 3. Verify SQLite persistence
        scan_data = self.storage.get_scan_data(result["scan_id"])
        self.assertEqual(scan_data["scan"]["status"], "completed")
        self.assertGreaterEqual(len(scan_data["assets"]), 1)
        self.assertGreaterEqual(len(scan_data["web_endpoints"]), 1)

        # 4. Verify correlation and investigation queue creation
        self.assertGreaterEqual(len(scan_data["investigation_tasks"]), 1)
        first_task = scan_data["investigation_tasks"][0]
        self.assertEqual(first_task["status"], "New")

        # 5. Verify HTML report contains findings and target name
        with open(reports["html"], "r", encoding="utf-8") as f:
            html_content = f.read()
        self.assertIn("target.com", html_content)
        self.assertIn("Admin Management Console", html_content)


if __name__ == "__main__":
    unittest.main()
