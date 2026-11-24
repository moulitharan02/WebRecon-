"""ReconForge v5.0 - Scope Enforcement Wrapper.

Filters lists of hosts, IPs, and URLs, recording structured audit logs for any blocked targets.
"""

from typing import Any, Dict, List, Optional, Tuple
from .scope_validator import ScopeValidator, ScopeDecision


class ScopeEnforcer:
    """Enforces scope boundaries and acts as a gateway before tool execution."""

    def __init__(self, validator: ScopeValidator):
        self.validator = validator
        self.rejected_log: List[ScopeDecision] = []

    @classmethod
    def from_config_file(cls, scope_yaml_path: str) -> "ScopeEnforcer":
        import yaml
        with open(scope_yaml_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        scope_data = data.get("scope", data)
        validator = ScopeValidator(scope_data)
        return cls(validator)

    @classmethod
    def from_domain(cls, domain: str, include_subdomains: bool = True) -> "ScopeEnforcer":
        validator = ScopeValidator.from_single_domain(domain, include_subdomains=include_subdomains)
        return cls(validator)

    def is_target_allowed(self, target: str) -> bool:
        """Quick boolean check if target (domain, IP, or URL) is allowed."""
        if target.startswith("http://") or target.startswith("https://"):
            decision = self.validator.validate_url(target)
        else:
            decision = self.validator.validate_host(target)

        if not decision.in_scope:
            self.rejected_log.append(decision)
        return decision.in_scope

    def filter_hosts(self, hosts: List[str]) -> Tuple[List[str], List[ScopeDecision]]:
        """Filters a list of hosts, separating approved from rejected with reasons."""
        allowed: List[str] = []
        rejected: List[ScopeDecision] = []

        for h in hosts:
            cleaned = h.strip()
            if not cleaned:
                continue
            decision = self.validator.validate_host(cleaned)
            if decision.in_scope:
                allowed.append(cleaned)
            else:
                rejected.append(decision)
                self.rejected_log.append(decision)

        return allowed, rejected

    def filter_targets(self, targets: List[str]) -> Tuple[List[str], List[ScopeDecision]]:
        """Filters a mixed list of targets (hostnames, IPs, or URLs) accurately."""
        allowed: List[str] = []
        rejected: List[ScopeDecision] = []

        for t in targets:
            cleaned = t.strip()
            if not cleaned:
                continue

            if cleaned.startswith("http://") or cleaned.startswith("https://"):
                decision = self.validator.validate_url(cleaned)
            else:
                decision = self.validator.validate_host(cleaned)

            if decision.in_scope:
                allowed.append(cleaned)
            else:
                rejected.append(decision)
                self.rejected_log.append(decision)

        return allowed, rejected

    def filter_urls(self, urls: List[str]) -> Tuple[List[str], List[ScopeDecision]]:
        """Filters a list of URLs against scope and excluded paths."""
        allowed: List[str] = []
        rejected: List[ScopeDecision] = []

        for u in urls:
            cleaned = u.strip()
            if not cleaned:
                continue
            decision = self.validator.validate_url(cleaned)
            if decision.in_scope:
                allowed.append(cleaned)
            else:
                rejected.append(decision)
                self.rejected_log.append(decision)

        return allowed, rejected

    def get_rejection_summary(self) -> Dict[str, Any]:
        """Provides statistics and breakdown of rejected targets."""
        reasons_count: Dict[str, int] = {}
        for d in self.rejected_log:
            reasons_count[d.reason] = reasons_count.get(d.reason, 0) + 1

        return {
            "total_rejected": len(self.rejected_log),
            "reasons": reasons_count,
            "samples": [
                {"target": d.target, "reason": d.reason, "rule": d.matched_rule}
                for d in self.rejected_log[:10]
            ]
        }
