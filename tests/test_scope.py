"""Unit tests for ReconForge Scope Engine."""

import ipaddress
import unittest
from scope.scope_validator import ScopeValidator, ScopeDecision
from scope.enforcement import ScopeEnforcer


class TestScopeValidator(unittest.TestCase):

    def setUp(self):
        self.sample_config = {
            "name": "Unit Test Scope",
            "strict_mode": True,
            "third_party_protection": {
                "exclude_known_cdns": True
            },
            "in_scope": {
                "domains": ["example.com", "*.example.com", "target.org"],
                "ips": ["192.0.2.10"],
                "cidrs": ["192.0.2.0/24"]
            },
            "out_of_scope": {
                "domains": ["partners.example.com", "*.corp.internal"],
                "ips": ["192.0.2.254"],
                "cidrs": []
            },
            "exclusions": {
                "hosts": ["excluded.example.com"],
                "paths": ["/logout", "/signout", "/api/v1/delete"]
            }
        }
        self.validator = ScopeValidator(self.sample_config)

    def test_in_scope_exact_domain(self):
        decision = self.validator.validate_host("example.com")
        self.assertTrue(decision.in_scope)
        self.assertEqual(decision.matched_rule, "example.com")

        decision2 = self.validator.validate_host("target.org")
        self.assertTrue(decision2.in_scope)

    def test_in_scope_wildcard_subdomain(self):
        decision = self.validator.validate_host("sub.example.com")
        self.assertTrue(decision.in_scope)
        self.assertEqual(decision.matched_rule, "*.example.com")

        decision_deep = self.validator.validate_host("api.v2.sub.example.com")
        self.assertTrue(decision_deep.in_scope)

    def test_domain_boundary_safety_no_substring_leaks(self):
        """Crucial test: ensure malicious or adjacent domains are strictly rejected."""
        # attacker.com appending target
        self.assertFalse(self.validator.validate_host("evil-example.com").in_scope)
        self.assertFalse(self.validator.validate_host("example.com.attacker.com").in_scope)
        self.assertFalse(self.validator.validate_host("notexample.com").in_scope)
        self.assertFalse(self.validator.validate_host("myexample.com").in_scope)
        self.assertFalse(self.validator.validate_host("example.company").in_scope)

    def test_out_of_scope_precedence(self):
        """Out of scope rules must strictly override in-scope wildcards."""
        decision = self.validator.validate_host("partners.example.com")
        self.assertFalse(decision.in_scope)
        self.assertIn("out_of_scope", decision.reason)

        decision_corp = self.validator.validate_host("vpn.corp.internal")
        self.assertFalse(decision_corp.in_scope)

    def test_explicit_host_exclusions(self):
        decision = self.validator.validate_host("excluded.example.com")
        self.assertFalse(decision.in_scope)
        self.assertIn("exclusions.hosts", decision.reason)

    def test_ip_and_cidr_matching(self):
        # Explicit IP in scope
        self.assertTrue(self.validator.validate_ip("192.0.2.10").in_scope)

        # In CIDR range (192.0.2.0/24)
        self.assertTrue(self.validator.validate_ip("192.0.2.55").in_scope)

        # Explicit Out-of-scope IP override
        self.assertFalse(self.validator.validate_ip("192.0.2.254").in_scope)

        # Random external IP
        self.assertFalse(self.validator.validate_ip("8.8.8.8").in_scope)

    def test_cdn_protection(self):
        """Ensure well-known CDN IPs are not mistakenly port-scanned."""
        cloudflare_ip = "104.16.1.1"
        decision = self.validator.validate_ip(cloudflare_ip)
        self.assertFalse(decision.in_scope)
        self.assertIn("CDN", decision.reason)

    def test_url_path_exclusions(self):
        # Valid authorized URL
        valid_url = "https://example.com/api/v1/users"
        self.assertTrue(self.validator.validate_url(valid_url).in_scope)

        # URL with excluded path
        logout_url = "https://example.com/logout?token=123"
        decision_logout = self.validator.validate_url(logout_url)
        self.assertFalse(decision_logout.in_scope)
        self.assertIn("excluded path", decision_logout.reason)

        # Destructive action path
        delete_url = "https://sub.example.com/api/v1/delete"
        self.assertFalse(self.validator.validate_url(delete_url).in_scope)

        # Out-of-scope domain in URL
        external_url = "https://evil-example.com/test"
        self.assertFalse(self.validator.validate_url(external_url).in_scope)

    def test_from_single_domain_factory(self):
        ad_hoc = ScopeValidator.from_single_domain("mysite.io")
        self.assertTrue(ad_hoc.validate_host("mysite.io").in_scope)
        self.assertTrue(ad_hoc.validate_host("admin.mysite.io").in_scope)
        self.assertFalse(ad_hoc.validate_host("other.com").in_scope)
        self.assertFalse(ad_hoc.validate_host("notmysite.io").in_scope)


class TestScopeEnforcer(unittest.TestCase):

    def setUp(self):
        validator = ScopeValidator.from_single_domain("company.com")
        self.enforcer = ScopeEnforcer(validator)

    def test_filter_hosts(self):
        candidates = [
            "company.com",
            "api.company.com",
            "fake-company.com",
            "company.com.attacker.org",
            "vpn.company.com"
        ]
        allowed, rejected = self.enforcer.filter_hosts(candidates)
        self.assertEqual(len(allowed), 3)
        self.assertIn("company.com", allowed)
        self.assertIn("api.company.com", allowed)
        self.assertIn("vpn.company.com", allowed)

        self.assertEqual(len(rejected), 2)
        rejected_targets = [r.target for r in rejected]
        self.assertIn("fake-company.com", rejected_targets)
        self.assertIn("company.com.attacker.org", rejected_targets)

    def test_filter_urls(self):
        urls = [
            "https://company.com/home",
            "https://api.company.com/v1/data",
            "https://company.com/logout",
            "https://notcompany.com/page"
        ]
        allowed, rejected = self.enforcer.filter_urls(urls)
        self.assertEqual(len(allowed), 2)
        self.assertIn("https://company.com/home", allowed)
        self.assertIn("https://api.company.com/v1/data", allowed)
        self.assertEqual(len(rejected), 2)


if __name__ == "__main__":
    unittest.main()
