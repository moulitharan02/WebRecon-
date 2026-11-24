"""Unit tests for ReconForge Configuration and Execution Managers."""

import os
import unittest
from core.config_loader import ConfigManager
from core.execution_manager import ExecutionManager


class TestConfigManager(unittest.TestCase):

    def setUp(self):
        self.cfg = ConfigManager()

    def test_load_settings(self):
        app_name = self.cfg.get_setting("app.name")
        self.assertEqual(app_name, "ReconForge")

        max_jobs = self.cfg.get_setting("execution.max_parallel_jobs")
        self.assertIsInstance(max_jobs, int)
        self.assertGreater(max_jobs, 0)

    def test_get_profiles(self):
        passive = self.cfg.get_profile("passive")
        self.assertIsNotNone(passive)
        self.assertFalse(passive.get("active_scanning"))

        full = self.cfg.get_profile("full")
        self.assertIsNotNone(full)
        self.assertTrue(full.get("active_scanning"))

    def test_get_tools(self):
        subfinder = self.cfg.get_tool("subfinder")
        self.assertIsNotNone(subfinder)
        self.assertEqual(subfinder.get("binary"), "subfinder")

        httpx = self.cfg.get_tool("httpx")
        self.assertIsNotNone(httpx)

    def test_setting_default_fallback(self):
        val = self.cfg.get_setting("non.existent.key", default="fallback_val")
        self.assertEqual(val, "fallback_val")


class TestExecutionManager(unittest.TestCase):

    def setUp(self):
        self.exec_mgr = ExecutionManager(default_timeout=5)

    def test_run_command_success(self):
        res = self.exec_mgr.run_command(["echo", "hello ReconForge"])
        self.assertTrue(res.is_success)
        self.assertEqual(res.exit_code, 0)
        self.assertIn("hello ReconForge", res.stdout)
        self.assertFalse(res.timed_out)

    def test_run_command_timeout(self):
        res = self.exec_mgr.run_command(["sleep", "2"], timeout=1)
        self.assertFalse(res.is_success)
        self.assertTrue(res.timed_out)
        self.assertEqual(res.exit_code, -1)

    def test_run_parallel(self):
        def task_a():
            return "A"

        def task_b():
            return "B"

        results = self.exec_mgr.run_parallel([task_a, task_b])
        self.assertEqual(sorted(results), ["A", "B"])


if __name__ == "__main__":
    unittest.main()
