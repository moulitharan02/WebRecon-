"""ReconForge v5.0 - Strict Scope Intelligence & Validation Engine.

Provides boundary-safe domain, IP, CIDR, and URL path matching.
Ensures zero unauthorized or out-of-scope active assessment operations.
"""

from dataclasses import dataclass, field
import ipaddress
import re
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse


@dataclass
class ScopeDecision:
    """Represents an audit-grade decision regarding target authorization."""
    target: str
    in_scope: bool
    reason: str
    matched_rule: Optional[str] = None
    target_type: str = "unknown"  # domain, ip, url, cidr


class ScopeValidator:
    """Validates targets against strict hierarchical authorization boundaries."""

    # Well-known CDN IPv4 prefixes for third-party protection
    CDN_NETWORKS = [
        # Cloudflare IPv4
        ipaddress.ip_network("173.245.48.0/20"),
        ipaddress.ip_network("103.21.244.0/22"),
        ipaddress.ip_network("103.22.200.0/22"),
        ipaddress.ip_network("103.31.4.0/22"),
        ipaddress.ip_network("141.101.64.0/18"),
        ipaddress.ip_network("108.162.192.0/18"),
        ipaddress.ip_network("190.93.240.0/20"),
        ipaddress.ip_network("188.114.96.0/20"),
        ipaddress.ip_network("197.234.240.0/22"),
        ipaddress.ip_network("198.41.128.0/17"),
        ipaddress.ip_network("162.158.0.0/15"),
        ipaddress.ip_network("104.16.0.0/13"),
        ipaddress.ip_network("104.24.0.0/14"),
        ipaddress.ip_network("172.64.0.0/13"),
        ipaddress.ip_network("131.0.72.0/22"),
    ]

    def __init__(self, scope_config: Optional[Dict[str, Any]] = None):
        self.scope_config = scope_config or {}
        self.strict_mode = self.scope_config.get("strict_mode", True)
        self.exclude_known_cdns = (
            self.scope_config.get("third_party_protection", {}).get("exclude_known_cdns", True)
        )

        # Internal collections
        self.in_scope_exact_domains: Set[str] = set()
        self.in_scope_wildcards: List[str] = []
        self.in_scope_ips: Set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
        self.in_scope_cidrs: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []

        self.out_scope_exact_domains: Set[str] = set()
        self.out_scope_wildcards: List[str] = []
        self.out_scope_ips: Set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
        self.out_scope_cidrs: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []

        self.excluded_hosts: Set[str] = set()
        self.excluded_paths: List[str] = []

        self._parse_config()

    def _parse_config(self) -> None:
        """Parses and normalizes the scope configuration dictionary."""
        in_scope = self.scope_config.get("in_scope", {})
        out_scope = self.scope_config.get("out_scope", self.scope_config.get("out_of_scope", {}))
        exclusions = self.scope_config.get("exclusions", {})

        # In-scope domains
        for d in in_scope.get("domains", []):
            d_norm = d.strip().lower().rstrip(".")
            if d_norm.startswith("*."):
                self.in_scope_wildcards.append(d_norm[2:])
            elif "*" in d_norm:
                # Handle generic wildcards
                self.in_scope_wildcards.append(d_norm.lstrip("*."))
            else:
                self.in_scope_exact_domains.add(d_norm)

        # In-scope IPs
        for ip_str in in_scope.get("ips", []):
            try:
                self.in_scope_ips.add(ipaddress.ip_address(ip_str.strip()))
            except ValueError:
                pass

        # In-scope CIDRs
        for cidr_str in in_scope.get("cidrs", []):
            try:
                self.in_scope_cidrs.append(ipaddress.ip_network(cidr_str.strip(), strict=False))
            except ValueError:
                pass

        # Out-of-scope domains
        for d in out_scope.get("domains", []):
            d_norm = d.strip().lower().rstrip(".")
            if d_norm.startswith("*."):
                self.out_scope_wildcards.append(d_norm[2:])
            elif "*" in d_norm:
                self.out_scope_wildcards.append(d_norm.lstrip("*."))
            else:
                self.out_scope_exact_domains.add(d_norm)

        # Out-of-scope IPs
        for ip_str in out_scope.get("ips", []):
            try:
                self.out_scope_ips.add(ipaddress.ip_address(ip_str.strip()))
            except ValueError:
                pass

        # Out-of-scope CIDRs
        for cidr_str in out_scope.get("cidrs", []):
            try:
                self.out_scope_cidrs.append(ipaddress.ip_network(cidr_str.strip(), strict=False))
            except ValueError:
                pass

        # Exclusions: hosts and paths
        for host in exclusions.get("hosts", []):
            self.excluded_hosts.add(host.strip().lower().rstrip("."))

        for path in exclusions.get("paths", []):
            self.excluded_paths.append(path.strip())

    @classmethod
    def from_single_domain(cls, domain: str, include_subdomains: bool = True) -> "ScopeValidator":
        """Factory method for single target assessments from CLI."""
        d_clean = domain.strip().lower().rstrip(".")
        in_domains = [d_clean]
        if include_subdomains:
            in_domains.append(f"*.{d_clean}")
        return cls({
            "name": f"Ad-hoc Scope for {domain}",
            "strict_mode": True,
            "in_scope": {
                "domains": in_domains,
                "ips": [],
                "cidrs": []
            },
            "out_of_scope": {
                "domains": [],
                "ips": [],
                "cidrs": []
            },
            "exclusions": {
                "hosts": [],
                "paths": ["/logout", "/signout"]
            }
        })

    def _is_ip(self, target: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        try:
            return ipaddress.ip_address(target.strip())
        except ValueError:
            return None

    def validate_host(self, host: str) -> ScopeDecision:
        """Validates whether a hostname or IP is within the authorized scope.
        
        Guarantees strict domain boundary checking without naive substring matching.
        """
        host_clean = host.strip().lower().rstrip(".")
        if not host_clean:
            return ScopeDecision(target=host, in_scope=False, reason="Empty target hostname", target_type="host")

        # 1. Check if host is an IP
        ip_obj = self._is_ip(host_clean)
        if ip_obj:
            return self.validate_ip(ip_obj)

        # 2. Check explicit host exclusions
        if host_clean in self.excluded_hosts:
            return ScopeDecision(
                target=host_clean,
                in_scope=False,
                reason="Explicitly listed in exclusions.hosts",
                matched_rule=host_clean,
                target_type="domain"
            )

        # 3. Check out-of-scope exact domains
        if host_clean in self.out_scope_exact_domains:
            return ScopeDecision(
                target=host_clean,
                in_scope=False,
                reason="Explicitly listed in out_of_scope.domains",
                matched_rule=host_clean,
                target_type="domain"
            )

        # 4. Check out-of-scope wildcards (Strict boundary matching)
        for base in self.out_scope_wildcards:
            # Must end with .base or equal base
            if host_clean == base or host_clean.endswith(f".{base}"):
                return ScopeDecision(
                    target=host_clean,
                    in_scope=False,
                    reason=f"Matches out-of-scope wildcard rule *.{base}",
                    matched_rule=f"*.{base}",
                    target_type="domain"
                )

        # 5. Check in-scope exact domains
        if host_clean in self.in_scope_exact_domains:
            return ScopeDecision(
                target=host_clean,
                in_scope=True,
                reason="Matches explicit in-scope domain",
                matched_rule=host_clean,
                target_type="domain"
            )

        # 6. Check in-scope wildcards (Strict boundary matching)
        for base in self.in_scope_wildcards:
            # Exact equality or strict dot-prefix check
            if host_clean == base or host_clean.endswith(f".{base}"):
                return ScopeDecision(
                    target=host_clean,
                    in_scope=True,
                    reason=f"Matches in-scope wildcard rule *.{base}",
                    matched_rule=f"*.{base}",
                    target_type="domain"
                )

        # 7. Unmatched
        return ScopeDecision(
            target=host_clean,
            in_scope=False,
            reason="Target is not in the authorized in-scope list",
            target_type="domain"
        )

    def validate_ip(self, ip_val: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> ScopeDecision:
        """Validates an IP address against scope and CDN rules."""
        if isinstance(ip_val, str):
            ip_obj = self._is_ip(ip_val)
            if not ip_obj:
                return ScopeDecision(target=str(ip_val), in_scope=False, reason="Invalid IP address syntax", target_type="ip")
        else:
            ip_obj = ip_val

        ip_str = str(ip_obj)

        # 1. Out-of-scope IP check
        if ip_obj in self.out_scope_ips:
            return ScopeDecision(
                target=ip_str,
                in_scope=False,
                reason="Explicitly listed in out_of_scope.ips",
                matched_rule=ip_str,
                target_type="ip"
            )

        # 2. Out-of-scope CIDR check
        for net in self.out_scope_cidrs:
            if ip_obj in net:
                return ScopeDecision(
                    target=ip_str,
                    in_scope=False,
                    reason=f"Belongs to out-of-scope CIDR {net}",
                    matched_rule=str(net),
                    target_type="ip"
                )

        # 3. In-scope IP check (Explicitly authorized IPs must take precedence over generic CDN exclusion)
        if ip_obj in self.in_scope_ips:
            return ScopeDecision(
                target=ip_str,
                in_scope=True,
                reason="Explicitly listed in in_scope.ips",
                matched_rule=ip_str,
                target_type="ip"
            )

        # 4. In-scope CIDR check (Explicitly authorized CIDR must take precedence)
        for net in self.in_scope_cidrs:
            if ip_obj in net:
                return ScopeDecision(
                    target=ip_str,
                    in_scope=True,
                    reason=f"Belongs to in-scope CIDR {net}",
                    matched_rule=str(net),
                    target_type="ip"
                )

        # 5. Third-party CDN check (Protection for unlisted/resolved shared infrastructure)
        if self.exclude_known_cdns and isinstance(ip_obj, ipaddress.IPv4Address):
            for cdn_net in self.CDN_NETWORKS:
                if ip_obj in cdn_net:
                    return ScopeDecision(
                        target=ip_str,
                        in_scope=False,
                        reason=f"Resolved to known third-party CDN address ({cdn_net})",
                        matched_rule=f"CDN:{cdn_net}",
                        target_type="ip"
                    )

        # If no explicit IP/CIDR rules exist, but domains exist, IP alone cannot be verified without host context
        if not self.in_scope_ips and not self.in_scope_cidrs:
            return ScopeDecision(
                target=ip_str,
                in_scope=False,
                reason="No explicit IP or CIDR range defined in scope (domain-only scope)",
                target_type="ip"
            )

        return ScopeDecision(
            target=ip_str,
            in_scope=False,
            reason="IP address is not in the authorized scope ranges",
            target_type="ip"
        )

    def validate_url(self, url: str) -> ScopeDecision:
        """Validates a complete URL including hostname and path exclusion rules."""
        parsed = urlparse(url.strip())
        host = parsed.hostname
        if not host:
            return ScopeDecision(target=url, in_scope=False, reason="Malformed URL: no hostname found", target_type="url")

        # First validate host
        host_decision = self.validate_host(host)
        if not host_decision.in_scope:
            return ScopeDecision(
                target=url,
                in_scope=False,
                reason=f"Host '{host}' is out of scope: {host_decision.reason}",
                matched_rule=host_decision.matched_rule,
                target_type="url"
            )

        # Validate path exclusions
        url_path = parsed.path or "/"
        for ex_path in self.excluded_paths:
            # Prefix match or exact match on path
            if url_path == ex_path or url_path.startswith(ex_path.rstrip("/") + "/"):
                return ScopeDecision(
                    target=url,
                    in_scope=False,
                    reason=f"URL path '{url_path}' matches excluded path rule '{ex_path}'",
                    matched_rule=ex_path,
                    target_type="url"
                )

        return ScopeDecision(
            target=url,
            in_scope=True,
            reason=f"URL host and path authorized ({host_decision.reason})",
            matched_rule=host_decision.matched_rule,
            target_type="url"
        )
