"""ReconForge v5.0 - Optional Local Ollama Assistant.

Provides evidence-grounded summarization and analyst recommendations using local Ollama.
STRICT SAFETY BOUNDARIES:
1. Purely advisory / passive analysis — AI cannot initiate scans or execute tools.
2. Cannot modify scope boundaries.
3. Cannot label unverified observations as confirmed vulnerabilities.
4. Operates entirely locally (no external cloud APIs).
5. Fails gracefully if Ollama is not installed or unreachable.
"""

import json
from typing import Any, Dict, List, Optional
import urllib.error
import urllib.request


class OllamaAssistant:
    """Local, evidence-grounded AI analysis assistant."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:11434",
        model: str = "llama3",
        timeout: int = 30
    ):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout

    def is_available(self) -> bool:
        """Checks if local Ollama daemon is reachable."""
        try:
            req = urllib.request.Request(f"{self.base_url}/api/tags", headers={"User-Agent": "ReconForge/5.0"})
            with urllib.request.urlopen(req, timeout=3) as resp:
                return resp.status == 200
        except Exception:
            return False

    def query(self, prompt: str, system_prompt: Optional[str] = None) -> Optional[str]:
        """Queries local Ollama endpoint."""
        url = f"{self.base_url}/api/generate"
        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": False
        }
        if system_prompt:
            payload["system"] = system_prompt

        try:
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "ReconForge/5.0"}
            )
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                response_text = data.get("response", "").strip()
                return f"[AI-Generated Analysis - Model: {self.model}]\n{response_text}"
        except urllib.error.URLError:
            return None
        except Exception as e:
            return None

    def summarize_assessment(self, assessment_data: Dict[str, Any]) -> str:
        """Generates an executive summary based strictly on observed assessment data."""
        if not self.is_available():
            return "Ollama local service is not reachable (http://127.0.0.1:11434). AI summary skipped."

        assets = len(assessment_data.get("assets", []))
        services = len(assessment_data.get("services", []))
        findings = assessment_data.get("findings", [])
        leads = assessment_data.get("correlated_leads", [])

        prompt = (
            f"Please provide a concise, factual executive summary of this authorized security assessment:\n"
            f"- Target: {assessment_data.get('scan', {}).get('target')}\n"
            f"- Total Assets Discovered: {assets}\n"
            f"- Open Services Identified: {services}\n"
            f"- Correlated Security Leads: {len(leads)}\n"
            f"- Vulnerability Observations: {len(findings)}\n"
            f"Findings List: {[f.get('title') for f in findings[:5]]}\n\n"
            f"Ground your summary ONLY on these facts. Do not invent unverified findings."
        )

        res = self.query(
            prompt,
            system_prompt="You are a defensive application security analyst. Provide concise, professional summaries."
        )
        return res or "Ollama returned an empty response."

    def explain_lead(self, lead: Dict[str, Any]) -> str:
        """Explains potential risks and verification steps for a correlated lead."""
        if not self.is_available():
            return "Ollama local service is not reachable. AI explanation skipped."

        prompt = (
            f"Explain the practical security implications and verification steps for this observation:\n"
            f"Title: {lead.get('title')}\n"
            f"Affected Asset: {lead.get('affected_asset')}\n"
            f"Supporting Evidence: {lead.get('supporting_observations')}\n"
            f"Provide 2-3 specific manual verification checks for the security tester."
        )

        res = self.query(
            prompt,
            system_prompt="You are an authorized penetration tester. Provide factual verification instructions."
        )
        return res or "Ollama returned an empty response."
