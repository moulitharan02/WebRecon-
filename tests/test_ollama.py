"""Unit tests for ReconForge Ollama Integration."""

from io import BytesIO
import json
import unittest
from unittest.mock import MagicMock, patch
import urllib.error
from integrations.ollama.client import OllamaAssistant


class TestOllamaIntegration(unittest.TestCase):

    def setUp(self):
        self.assistant = OllamaAssistant(base_url="http://127.0.0.1:11434", model="test-model")

    def test_unreachable_ollama_graceful_handling(self):
        # Default mock: connection refused
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("Connection refused")):
            self.assertFalse(self.assistant.is_available())
            summary = self.assistant.summarize_assessment({"scan": {"target": "example.com"}})
            self.assertIn("not reachable", summary)

    def test_successful_ollama_query(self):
        mock_response_data = json.dumps({"response": "This is a factual test summary."}).encode("utf-8")
        mock_resp = BytesIO(mock_response_data)
        mock_resp.status = 200

        with patch("urllib.request.urlopen", return_value=mock_resp):
            res = self.assistant.query("Summarize this target")
            self.assertIsNotNone(res)
            self.assertIn("[AI-Generated Analysis - Model: test-model]", res)
            self.assertIn("This is a factual test summary.", res)


if __name__ == "__main__":
    unittest.main()
