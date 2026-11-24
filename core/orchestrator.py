"""ReconForge v5.0 - Assessment Pipeline Orchestrator.

Executes the intelligent reconnaissance workflow:
COLLECT -> NORMALIZE -> VALIDATE -> CORRELATE -> CLASSIFY -> PRIORITIZE -> PERSIST -> REPORT
"""

from datetime import datetime, timezone
import os
from pathlib import Path
import time
from typing import Any, Dict, List, Optional
import urllib.request

from core.config_loader import ConfigManager
from core.execution_manager import ExecutionManager
from core.logger import get_logger
from database.storage import StorageManager
from intelligence.asset_classifier import AssetClassifier
from intelligence.attack_graph import AttackSurfaceGraph
from intelligence.correlation_engine import CorrelationEngine
from intelligence.historical_diff import HistoricalDiffEngine
from intelligence.investigation_queue import InvestigationQueueManager
from intelligence.risk_engine import RiskEngine
from modules.crawling.crawl_intelligence import CrawlingModule
from modules.discovery.subdomain_recon import SubdomainDiscoveryModule
from modules.dns.dns_intelligence import DnsIntelligenceModule
from modules.http.http_intelligence import HttpProberModule
from modules.models import DiscoveredAsset, DnsRecord, ServicePort, VulnerabilityFinding, WebEndpoint
from modules.ports.port_intelligence import PortScannerModule
from modules.vulnerability.vulnerability_scanner import VulnerabilityAssessmentModule
from reporting.report_generator import ReportGenerator
from scope.enforcement import ScopeEnforcer
from scope.scope_validator import ScopeValidator


class AssessmentOrchestrator:
    """Orchestrates an end-to-end authorized security assessment."""

    def __init__(
        self,
        config_manager: Optional[ConfigManager] = None,
        storage_manager: Optional[StorageManager] = None,
        scope_enforcer: Optional[ScopeEnforcer] = None
    ):
        self.config = config_manager or ConfigManager()
        self.storage = storage_manager or StorageManager(self.config.get_setting("paths.database_file"))
        self.scope_enforcer = scope_enforcer
        self.exec_manager = ExecutionManager(
            max_workers=self.config.get_setting("execution.max_parallel_jobs", 10),
            default_timeout=self.config.get_setting("execution.default_timeout_seconds", 300)
        )
        self.logger = get_logger()

        # Intelligence Engines
        self.classifier = AssetClassifier()
        self.correlator = CorrelationEngine()
        self.risk_engine = RiskEngine()
        self.diff_engine = HistoricalDiffEngine(self.storage)
        self.queue_mgr = InvestigationQueueManager(self.storage)

    def run_assessment(
        self,
        target: str,
        profile_name: str = "standard",
        scope_path: Optional[str] = None,
        subdomains_file: Optional[str] = None,
        resume_scan_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Runs the assessment pipeline according to the configured profile, with resume & checkpoint support."""
        profile = self.config.get_profile(profile_name) or self.config.get_profile("standard")
        
        # Check for resume
        ckpt = None
        if resume_scan_id:
            ckpt = self.storage.get_checkpoint(resume_scan_id)
            if ckpt:
                scan_id = ckpt["scan_id"]
                target = ckpt["target"]
                profile_name = ckpt["profile"]
                profile = self.config.get_profile(profile_name) or profile
                self.logger.info(f"Resuming assessment [{scan_id}] for target '{target}' from stage '{ckpt['last_completed_stage']}'")
            else:
                self.logger.warning(f"No checkpoint found for '{resume_scan_id}'. Starting fresh scan.")
                scan_id = f"SCAN_{target}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
        else:
            scan_id = f"SCAN_{target}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
            self.logger.info(f"Initiating assessment [{scan_id}] for target '{target}' using profile '{profile_name}'")

        last_stage = ckpt.get("last_completed_stage", "") if ckpt else ""
        saved_state = ckpt.get("saved_state", {}) if ckpt else {}

        # 1. Setup Scope
        if scope_path and os.path.exists(scope_path):
            self.scope_enforcer = ScopeEnforcer.from_config_file(scope_path)
            scope_snapshot = self.scope_enforcer.validator.scope_config
        elif not self.scope_enforcer:
            self.scope_enforcer = ScopeEnforcer.from_domain(target)
            scope_snapshot = self.scope_enforcer.validator.scope_config
        else:
            scope_snapshot = self.scope_enforcer.validator.scope_config

        # 2. Register Scan in Database if fresh
        if not ckpt:
            self.storage.create_scan(scan_id, target, profile_name, scope_snapshot)

        # 3. Stage 1: Asset Discovery (or Subdomain List Input / Resume)
        discovered_assets: List[DiscoveredAsset] = []
        if subdomains_file and os.path.exists(subdomains_file):
            self.logger.info(f"Loading pre-collected subdomains from file: {subdomains_file}")
            with open(subdomains_file, "r", encoding="utf-8") as f:
                subs = [line.strip().lower() for line in f if line.strip() and not line.startswith("#")]
            for s in set(subs):
                dec = self.scope_enforcer.validator.validate_host(s)
                discovered_assets.append(DiscoveredAsset(
                    host=s,
                    asset_type="subdomain" if s != target else "apex",
                    source="subdomain_file",
                    in_scope=dec.in_scope,
                    scope_reason=dec.reason
                ))
            self.logger.info(f"Loaded {len(discovered_assets)} subdomains from file. Skipping passive recon.")
            last_stage = "discovery"
            self.storage.save_checkpoint(scan_id, target, profile_name, "discovery", {"hosts": [a.host for a in discovered_assets]})
        elif last_stage in ("discovery", "dns", "ports", "http", "vulnerability"):
            # Restore from checkpoint or database
            cached_hosts = saved_state.get("hosts", [])
            if cached_hosts:
                for h in cached_hosts:
                    dec = self.scope_enforcer.validator.validate_host(h)
                    discovered_assets.append(DiscoveredAsset(host=h, in_scope=dec.in_scope, scope_reason=dec.reason))
            else:
                db_assets = self.storage.get_scan_data(scan_id).get("assets", [])
                for a in db_assets:
                    discovered_assets.append(DiscoveredAsset(host=a["host"], in_scope=bool(a["in_scope"])))
            self.logger.info(f"Restored {len(discovered_assets)} assets from checkpoint. Skipping discovery.")
        else:
            self.logger.info("[1/7] Running Asset & Subdomain Discovery...")
            discovery_mod = SubdomainDiscoveryModule(
                scope_enforcer=self.scope_enforcer,
                exec_manager=self.exec_manager
            )
            discovery_res = discovery_mod.run_scoped([target])
            discovered_assets = discovery_res.data or [DiscoveredAsset(host=target, in_scope=True)]
            self.storage.save_checkpoint(scan_id, target, profile_name, "discovery", {"hosts": [a.host for a in discovered_assets]})

        in_scope_hosts = [a.host for a in discovered_assets if a.in_scope]
        self.logger.info(f"Discovered {len(discovered_assets)} assets ({len(in_scope_hosts)} authorized in-scope).")

        # 4. Stage 2: DNS Resolution & IP Boundary Check
        dns_records: List[DnsRecord] = []
        if last_stage in ("dns", "ports", "http", "vulnerability"):
            db_dns = self.storage.get_scan_data(scan_id).get("dns_records", [])
            dns_records = [DnsRecord(host=d["host"], record_type=d["record_type"], record_value=d["record_value"], is_cdn=bool(d["is_cdn"])) for d in db_dns]
            self.logger.info(f"Restored {len(dns_records)} DNS records from checkpoint. Skipping DNS.")
        else:
            self.logger.info("[2/7] Running DNS Intelligence & Boundary Checks...")
            dns_mod = DnsIntelligenceModule(
                scope_enforcer=self.scope_enforcer,
                exec_manager=self.exec_manager
            )
            dns_res = dns_mod.run_scoped(in_scope_hosts)
            dns_records = dns_res.data or []
            self.storage.save_checkpoint(scan_id, target, profile_name, "dns", {"hosts": in_scope_hosts})
            self.logger.info(f"Resolved {len(dns_records)} DNS records.")

        # 5. Stage 3: Port & Network Services Probing
        services: List[ServicePort] = []
        if "ports" in profile.get("stages", []):
            if last_stage in ("ports", "http", "vulnerability"):
                db_services = self.storage.get_scan_data(scan_id).get("services", [])
                services = [ServicePort(host=s["host"], port=s["port"], protocol=s["protocol"], service_name=s["service_name"]) for s in db_services]
                self.logger.info(f"Restored {len(services)} services from checkpoint. Skipping port scan.")
            else:
                self.logger.info("[3/7] Running Port & Service Discovery...")
                port_mod = PortScannerModule(
                    scope_enforcer=self.scope_enforcer,
                    exec_manager=self.exec_manager
                )
                port_res = port_mod.run_scoped(in_scope_hosts)
                services = port_res.data or []
                self.storage.save_checkpoint(scan_id, target, profile_name, "ports", {"hosts": in_scope_hosts})
                self.logger.info(f"Identified {len(services)} open network services.")

        # 6. Stage 4: Web Probing & Tech Fingerprinting
        endpoints: List[WebEndpoint] = []
        if "http" in profile.get("stages", []):
            if last_stage in ("http", "vulnerability"):
                db_eps = self.storage.get_scan_data(scan_id).get("web_endpoints", [])
                endpoints = [WebEndpoint(url=e["url"], host=e["host"], port=443 if e["url"].startswith("https") else 80, status_code=e["status_code"], title=e["title"], technologies=e["technologies"]) for e in db_eps]
                self.logger.info(f"Restored {len(endpoints)} endpoints from checkpoint. Skipping HTTP probing.")
            else:
                self.logger.info("[4/7] Probing Web Services & Fingerprinting Technologies...")
                http_targets = [f"https://{h}" for h in in_scope_hosts] + [f"http://{h}" for h in in_scope_hosts]
                http_mod = HttpProberModule(
                    scope_enforcer=self.scope_enforcer,
                    exec_manager=self.exec_manager
                )
                http_res = http_mod.run_scoped(http_targets)
                endpoints = http_res.data or []
                self.storage.save_checkpoint(scan_id, target, profile_name, "http", {"hosts": in_scope_hosts})
                self.logger.info(f"Identified {len(endpoints)} active web endpoints.")

        # 7. Stage 5: Asset Classification & Correlation
        self.logger.info("[5/7] Executing Asset Classification & Correlation Engines...")
        classifications = {}
        for a in discovered_assets:
            host_endpoints = [ep for ep in endpoints if ep.host == a.host]
            host_ports = [sp for sp in services if sp.host == a.host]
            classifications[a.host] = self.classifier.classify(a.host, host_endpoints, host_ports)

        correlated_leads = self.correlator.correlate(
            discovered_assets,
            classifications,
            endpoints,
            services
        )
        self.logger.info(f"Generated {len(correlated_leads)} correlated security leads.")

        # 8. Stage 6: Controlled Vulnerability Scanning
        findings: List[VulnerabilityFinding] = []
        if "vulnerability" in profile.get("stages", []):
            self.logger.info("[6/7] Running Controlled Vulnerability Assessment...")
            vuln_targets = [ep.url for ep in endpoints] or in_scope_hosts
            vuln_mod = VulnerabilityAssessmentModule(
                scope_enforcer=self.scope_enforcer,
                exec_manager=self.exec_manager
            )
            vuln_res = vuln_mod.run_scoped(
                vuln_targets,
                severities=profile.get("nuclei_severities", ["critical", "high", "medium", "low", "info"]),
                tags=profile.get("nuclei_tags", [])
            )
            findings = vuln_res.data or []
            self.logger.info(f"Detected {len(findings)} scanner observations (pending validation).")

        # 9. Stage 7: Risk Prioritization & Graph Assembly
        self.logger.info("[7/7] Computing Risk Prioritization & Persisting Records...")
        finding_scores = {}
        for f in findings:
            finding_scores[f.finding_id] = self.risk_engine.score_finding(f, classifications.get(f.host))

        # Build Relationship Graph
        graph = AttackSurfaceGraph(target)
        graph.build_graph(discovered_assets, classifications, dns_records, services, endpoints, findings)

        # Generate Analyst Tasks
        tasks = []
        tasks.extend(self.queue_mgr.generate_tasks_from_leads(scan_id, correlated_leads))
        tasks.extend(self.queue_mgr.generate_tasks_from_findings(scan_id, findings))

        # Persist to SQLite
        self.storage.save_assets(scan_id, discovered_assets, classifications)
        self.storage.save_dns_records(scan_id, dns_records)
        self.storage.save_services(scan_id, services)
        self.storage.save_web_endpoints(scan_id, endpoints)
        self.storage.save_findings(scan_id, findings, finding_scores)
        self.storage.complete_scan(scan_id, "completed")
        self.storage.clear_checkpoint(scan_id, target)

        # Check for historical previous scan for target to compute diff
        historical_diff_data = {}
        scans = self.storage.list_scans()
        past_scans = [s["scan_id"] for s in scans if s["target"] == target and s["scan_id"] != scan_id]
        if past_scans:
            latest_past_id = past_scans[0]
            diff = self.diff_engine.compare_scans(latest_past_id, scan_id)
            if diff.has_changes:
                self.logger.info(f"Historical Delta detected compared to {latest_past_id}: {len(diff.new_assets)} new assets, {len(diff.new_open_ports)} new ports.")
                historical_diff_data = {
                    "baseline_scan": latest_past_id,
                    "new_assets": diff.new_assets,
                    "removed_assets": diff.removed_assets,
                    "new_open_ports": diff.new_open_ports,
                    "closed_ports": diff.closed_ports,
                    "new_findings": diff.new_findings
                }

        # Multi-Format Reporting
        results_dir = self.config.get_results_dir() / f"{target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        assessment_dataset = self.storage.get_scan_data(scan_id)
        assessment_dataset["correlated_leads"] = [
            {
                "lead_id": l.lead_id,
                "title": l.title,
                "affected_asset": l.affected_asset,
                "category": l.category,
                "confidence": l.confidence,
                "supporting_observations": l.supporting_observations,
                "potential_impact": l.potential_impact,
                "recommended_verification": l.recommended_verification
            }
            for l in correlated_leads
        ]
        assessment_dataset["attack_graph"] = graph.root.to_dict()
        assessment_dataset["historical_diff"] = historical_diff_data

        report_paths = ReportGenerator.generate_all(assessment_dataset, str(results_dir))

        self.logger.info(f"Assessment completed successfully! Reports saved to: {results_dir}")
        self._dispatch_notifications(target, scan_id, len(discovered_assets), len(findings))

        return {
            "scan_id": scan_id,
            "target": target,
            "results_dir": str(results_dir),
            "reports": report_paths,
            "summary": {
                "assets": len(discovered_assets),
                "services": len(services),
                "endpoints": len(endpoints),
                "leads": len(correlated_leads),
                "findings": len(findings)
            }
        }

    def _dispatch_notifications(self, target: str, scan_id: str, assets: int, findings: int) -> None:
        """Sends webhook notifications if enabled."""
        if not self.config.get_setting("notifications.enabled", False):
            return

        msg = f"🛡️ ReconForge v5.0 assessment completed for {target}. Found {assets} assets and {findings} observations. ID: {scan_id}"
        # Telegram
        tg_token = self.config.get_setting("notifications.telegram.bot_token")
        tg_chat = self.config.get_setting("notifications.telegram.chat_id")
        if tg_token and tg_chat:
            try:
                url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
                data = f"chat_id={tg_chat}&text={msg}".encode("utf-8")
                req = urllib.request.Request(url, data=data)
                urllib.request.urlopen(req, timeout=5)
            except Exception:
                pass

        # Discord
        discord_url = self.config.get_setting("notifications.discord.webhook_url")
        if discord_url:
            try:
                payload = json.dumps({"content": msg}).encode("utf-8")
                req = urllib.request.Request(discord_url, data=payload, headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=5)
            except Exception:
                pass
