"""Unit tests for ReconForge Assessment Modules."""

import unittest
from unittest.mock import MagicMock
from core.execution_manager import CommandResult, ExecutionManager
from modules.discovery.subdomain_recon import SubdomainDiscoveryModule
from modules.dns.dns_intelligence import DnsIntelligenceModule
from modules.ports.port_intelligence import PortScannerModule
from modules.http.http_intelligence import HttpProberModule
from modules.vulnerability.vulnerability_scanner import VulnerabilityAssessmentModule
from scope.enforcement import ScopeEnforcer
from scope.scope_validator import ScopeValidator


class TestModules(unittest.TestCase):

    def setUp(self):
        self.scope_validator = ScopeValidator.from_single_domain("example.com")
        self.scope_enforcer = ScopeEnforcer(self.scope_validator)
        self.mock_exec = MagicMock(spec=ExecutionManager)

    def test_scoped_execution_blocks_out_of_scope(self):
        """Ensures BaseModule.run_scoped blocks out-of-scope targets before calling execute."""
        module = PortScannerModule(
            scope_enforcer=self.scope_enforcer,
            exec_manager=self.mock_exec
        )
        module.is_available = MagicMock(return_value=True)

        targets = ["evil-attacker.com", "otherdomain.org"]
        result = module.run_scoped(targets)

        self.assertTrue(result.success)
        self.assertEqual(result.item_count, 0)
        self.assertEqual(len(result.data), 0)
        self.assertTrue(any("Blocked" in w for w in result.warnings))
        # Ensure execute was never called with out-of-scope targets
        self.mock_exec.run_command.assert_not_called()

    def test_port_scanner_parsing(self):
        self.mock_exec.is_tool_installed.return_value = True
        self.mock_exec.run_command.return_value = CommandResult(
            command=["naabu"],
            exit_code=0,
            stdout="app.example.com:443\napp.example.com:8080\n",
            stderr="",
            duration_seconds=0.5
        )

        module = PortScannerModule(exec_manager=self.mock_exec)
        result = module.execute(["app.example.com"])

        self.assertTrue(result.success)
        self.assertEqual(result.item_count, 2)
        self.assertEqual(result.data[0].port, 443)
        self.assertEqual(result.data[1].port, 8080)

    def test_http_prober_parsing(self):
        httpx_json = (
            '{"url":"https://app.example.com","host":"app.example.com","port":"443","status_code":200,'
            '"title":"Welcome Portal","tech":["React","Nginx"],"content_length":1240}\n'
        )
        self.mock_exec.is_tool_installed.return_value = True
        self.mock_exec.run_command.return_value = CommandResult(
            command=["httpx"],
            exit_code=0,
            stdout=httpx_json,
            stderr="",
            duration_seconds=0.8
        )

        module = HttpProberModule(exec_manager=self.mock_exec)
        result = module.execute(["https://app.example.com"])

        self.assertTrue(result.success)
        self.assertEqual(result.item_count, 1)
        endpoint = result.data[0]
        self.assertEqual(endpoint.title, "Welcome Portal")
        self.assertEqual(endpoint.status_code, 200)
        self.assertIn("React", endpoint.technologies)

    def test_nuclei_vulnerability_parsing_and_observation_labeling(self):
        nuclei_json = (
            '{"template-id":"git-config-disclosure","info":{"name":"Git Config Disclosure",'
            '"severity":"medium","description":"Exposed .git/config file"},'
            '"host":"app.example.com","matched-at":"https://app.example.com/.git/config"}\n'
        )
        self.mock_exec.is_tool_installed.return_value = True
        self.mock_exec.run_command.return_value = CommandResult(
            command=["nuclei"],
            exit_code=0,
            stdout=nuclei_json,
            stderr="",
            duration_seconds=1.2
        )

        module = VulnerabilityAssessmentModule(exec_manager=self.mock_exec)
        result = module.execute(["https://app.example.com"])

        self.assertTrue(result.success)
        self.assertEqual(result.item_count, 1)
        finding = result.data[0]
        self.assertEqual(finding.title, "Git Config Disclosure")
        self.assertEqual(finding.severity, "MEDIUM")
        # Critical verification requirement: scanner output is labeled as observation
        self.assertEqual(finding.validation_status, "Unvalidated Observation")
        self.assertEqual(finding.confidence, "SUSPECTED")


if __name__ == "__main__":
    unittest.main()
