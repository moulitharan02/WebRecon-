"""ReconForge v5.0 - Risk Prioritization Engine.

Computes a transparent, explainable 0–100 internal prioritization score.
Distinguishes internal prioritization from official CVSS scores.
Avoids double-counting while incorporating asset context, exposure, and confidence.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from modules.models import VulnerabilityFinding
from .asset_classifier import ClassificationResult
from .correlation_engine import CorrelatedLead


@dataclass
class PrioritizationScore:
    """Represents an internal explainable risk prioritization score."""
    score: float  # 0.0 to 100.0
    tier: str     # CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL
    rationale: str
    contributing_factors: List[str] = field(default_factory=list)


class RiskEngine:
    """Calculates explainable risk scores for findings and correlated leads."""

    SEVERITY_BASE = {
        "CRITICAL": 75.0,
        "HIGH": 55.0,
        "MEDIUM": 35.0,
        "LOW": 15.0,
        "INFO": 5.0,
    }

    CONFIDENCE_WEIGHT = {
        "CONFIRMED": 1.0,
        "OBSERVED": 0.85,
        "INFERRED": 0.65,
        "SUSPECTED": 0.50,
    }

    ASSET_IMPORTANCE_WEIGHT = {
        "Administration": 1.30,
        "Authentication": 1.30,
        "Production": 1.20,
        "CI/CD": 1.25,
        "Monitoring": 1.15,
        "API": 1.15,
        "Development": 1.00,
        "Staging": 1.00,
        "Documentation": 0.85,
        "Unknown": 1.00,
    }

    def score_finding(
        self,
        finding: VulnerabilityFinding,
        asset_classification: Optional[ClassificationResult] = None
    ) -> PrioritizationScore:
        """Scores a scanner finding taking into account asset classification."""
        factors: List[str] = []

        # 1. Base severity
        sev = finding.severity.upper()
        base = self.SEVERITY_BASE.get(sev, 10.0)
        factors.append(f"Base severity '{sev}' contributes {base:.1f} pts")

        # 2. Asset Context
        asset_weight = 1.0
        if asset_classification:
            asset_weight = self.ASSET_IMPORTANCE_WEIGHT.get(asset_classification.classification, 1.0)
            factors.append(
                f"Asset classified as '{asset_classification.classification}' (weight multiplier: {asset_weight:.2f}x)"
            )

        # 3. Confidence Factor
        conf_key = finding.confidence.upper()
        conf_weight = self.CONFIDENCE_WEIGHT.get(conf_key, 0.50)
        factors.append(f"Evidence confidence '{conf_key}' (weight multiplier: {conf_weight:.2f}x)")

        # Calculate final score
        raw_score = (base * asset_weight) * (0.6 + 0.4 * conf_weight)
        final_score = min(max(round(raw_score, 1), 0.0), 100.0)

        # Determine Tier
        if final_score >= 80.0:
            tier = "CRITICAL"
        elif final_score >= 60.0:
            tier = "HIGH"
        elif final_score >= 35.0:
            tier = "MEDIUM"
        elif final_score >= 15.0:
            tier = "LOW"
        else:
            tier = "INFORMATIONAL"

        rationale = (
            f"Prioritization score of {final_score}/100 ({tier}) derived from base severity {sev}, "
            f"asset type {asset_classification.classification if asset_classification else 'Unknown'}, "
            f"and evidence confidence {finding.confidence}."
        )

        return PrioritizationScore(
            score=final_score,
            tier=tier,
            rationale=rationale,
            contributing_factors=factors
        )

    def score_lead(
        self,
        lead: CorrelatedLead,
        asset_classification: Optional[ClassificationResult] = None
    ) -> PrioritizationScore:
        """Scores a correlated investigation lead."""
        factors: List[str] = []
        base = 45.0  # Correlated observation baseline

        if lead.category == "Sensitive Interface":
            base = 60.0
            factors.append("Sensitive management/CI interface exposure base: 60.0 pts")
        elif lead.category == "Exposure":
            base = 50.0
            factors.append("Direct service/database exposure base: 50.0 pts")
        else:
            factors.append(f"Correlated {lead.category} observation base: {base:.1f} pts")

        conf_weight = self.CONFIDENCE_WEIGHT.get(lead.confidence.upper(), 0.70)
        factors.append(f"Observation confidence '{lead.confidence}' ({conf_weight:.2f}x)")

        asset_weight = 1.0
        if asset_classification:
            asset_weight = self.ASSET_IMPORTANCE_WEIGHT.get(asset_classification.classification, 1.0)
            factors.append(f"Asset classification '{asset_classification.classification}' ({asset_weight:.2f}x)")

        raw_score = (base * asset_weight) * conf_weight
        final_score = min(max(round(raw_score, 1), 0.0), 100.0)

        if final_score >= 80.0:
            tier = "CRITICAL"
        elif final_score >= 60.0:
            tier = "HIGH"
        elif final_score >= 35.0:
            tier = "MEDIUM"
        elif final_score >= 15.0:
            tier = "LOW"
        else:
            tier = "INFORMATIONAL"

        return PrioritizationScore(
            score=final_score,
            tier=tier,
            rationale=f"Correlated investigation lead prioritization score of {final_score}/100 ({tier})",
            contributing_factors=factors
        )
