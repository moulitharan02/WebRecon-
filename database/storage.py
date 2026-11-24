"""ReconForge v5.0 - Persistent Storage Engine (SQLite).

Handles multi-assessment persistence, querying, and audit trail records.
"""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional
from modules.models import DiscoveredAsset, DnsRecord, ServicePort, VulnerabilityFinding, WebEndpoint
from intelligence.asset_classifier import ClassificationResult
from intelligence.risk_engine import PrioritizationScore
from .schema import SCHEMA_SQL


class StorageManager:
    """Provides high-level database operations for ReconForge assessments."""

    def __init__(self, db_path: Optional[str] = None):
        if db_path:
            self.db_path = Path(db_path).expanduser().resolve()
        else:
            self.db_path = Path.home() / ".reconforge" / "reconforge.db"

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_db(self) -> None:
        """Initializes database tables and indexes."""
        with self._get_connection() as conn:
            conn.executescript(SCHEMA_SQL)
            conn.commit()

    def create_scan(
        self,
        scan_id: str,
        target: str,
        profile: str,
        scope_snapshot: Optional[Dict[str, Any]] = None
    ) -> None:
        """Registers a new assessment record."""
        now_str = datetime.now(timezone.utc).isoformat()
        scope_json = json.dumps(scope_snapshot or {})
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO scans (scan_id, target, profile, scope_snapshot, start_time, status)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (scan_id, target, profile, scope_json, now_str, "running")
            )
            conn.commit()

    def complete_scan(self, scan_id: str, status: str = "completed") -> None:
        """Marks an assessment as completed, recording end timestamp and counts."""
        now_str = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            # Calculate counts
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) FROM assets WHERE scan_id = ?", (scan_id,))
            asset_count = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM findings WHERE scan_id = ?", (scan_id,))
            finding_count = cur.fetchone()[0]

            conn.execute(
                """
                UPDATE scans
                SET end_time = ?, status = ?, total_assets = ?, total_findings = ?
                WHERE scan_id = ?
                """,
                (now_str, status, asset_count, finding_count, scan_id)
            )
            conn.commit()

    def save_assets(
        self,
        scan_id: str,
        assets: List[DiscoveredAsset],
        classifications: Optional[Dict[str, ClassificationResult]] = None
    ) -> None:
        classifications = classifications or {}
        rows = []
        for a in assets:
            cls_info = classifications.get(a.host)
            cls_name = cls_info.classification if cls_info else "Unknown"
            conf = cls_info.confidence if cls_info else 0.0
            rows.append((
                scan_id, a.host, a.asset_type, 1 if a.in_scope else 0,
                a.scope_reason, cls_name, conf, a.discovered_at
            ))

        with self._get_connection() as conn:
            conn.executemany(
                """
                INSERT INTO assets (scan_id, host, asset_type, in_scope, scope_reason, classification, confidence, discovered_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows
            )
            conn.commit()

    def save_dns_records(self, scan_id: str, records: List[DnsRecord]) -> None:
        rows = [
            (scan_id, r.host, r.record_type, r.record_value, 1 if r.is_cdn else 0)
            for r in records
        ]
        with self._get_connection() as conn:
            conn.executemany(
                """
                INSERT INTO dns_records (scan_id, host, record_type, record_value, is_cdn)
                VALUES (?, ?, ?, ?, ?)
                """,
                rows
            )
            conn.commit()

    def save_services(self, scan_id: str, services: List[ServicePort]) -> None:
        rows = [
            (scan_id, s.host, s.port, s.protocol, s.service_name, s.state, s.banner)
            for s in services
        ]
        with self._get_connection() as conn:
            conn.executemany(
                """
                INSERT INTO services (scan_id, host, port, protocol, service_name, state, banner)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                rows
            )
            conn.commit()

    def save_web_endpoints(self, scan_id: str, endpoints: List[WebEndpoint]) -> None:
        rows = [
            (scan_id, ep.host, ep.url, ep.status_code, ep.title, json.dumps(ep.technologies), ep.content_length)
            for ep in endpoints
        ]
        with self._get_connection() as conn:
            conn.executemany(
                """
                INSERT INTO web_endpoints (scan_id, host, url, status_code, title, technologies, content_length)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                rows
            )
            conn.commit()

    def save_findings(
        self,
        scan_id: str,
        findings: List[VulnerabilityFinding],
        scores: Optional[Dict[str, PrioritizationScore]] = None
    ) -> None:
        scores = scores or {}
        rows = []
        for f in findings:
            score_obj = scores.get(f.finding_id)
            score_val = score_obj.score if score_obj else 0.0
            rows.append((
                scan_id, f.finding_id, f.template_id, f.title, f.severity,
                f.host, f.matched_at, f.confidence, score_val,
                f.description, f.evidence, f.validation_status, "New"
            ))

        with self._get_connection() as conn:
            conn.executemany(
                """
                INSERT INTO findings (scan_id, finding_id, template_id, title, severity, host, matched_at, confidence, risk_score, description, evidence, validation_status, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows
            )
            conn.commit()

    def save_investigation_tasks(self, scan_id: str, tasks: List[Dict[str, Any]]) -> None:
        now_str = datetime.now(timezone.utc).isoformat()
        rows = [
            (
                t["task_id"], scan_id, t["affected_asset"], t["title"],
                t.get("category", "Investigation"), t["priority"],
                t.get("evidence", ""), t.get("verification_steps", ""),
                t.get("analyst_notes", ""), t.get("status", "New"),
                now_str, now_str
            )
            for t in tasks
        ]
        with self._get_connection() as conn:
            conn.executemany(
                """
                INSERT OR REPLACE INTO investigation_tasks
                (task_id, scan_id, affected_asset, title, category, priority, evidence, verification_steps, analyst_notes, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows
            )
            conn.commit()

    def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,))
            row = cur.fetchone()
            return dict(row) if row else None

    def list_scans(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM scans ORDER BY start_time DESC LIMIT ?", (limit,))
            return [dict(r) for r in cur.fetchall()]

    def get_scan_data(self, scan_id: str) -> Dict[str, Any]:
        """Retrieves complete normalized assessment dataset for reporting or comparison."""
        scan = self.get_scan(scan_id)
        if not scan:
            return {}

        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM assets WHERE scan_id = ?", (scan_id,))
            assets = [dict(r) for r in cur.fetchall()]

            cur.execute("SELECT * FROM dns_records WHERE scan_id = ?", (scan_id,))
            dns = [dict(r) for r in cur.fetchall()]

            cur.execute("SELECT * FROM services WHERE scan_id = ?", (scan_id,))
            services = [dict(r) for r in cur.fetchall()]

            cur.execute("SELECT * FROM web_endpoints WHERE scan_id = ?", (scan_id,))
            endpoints = []
            for r in cur.fetchall():
                d = dict(r)
                d["technologies"] = json.loads(d["technologies"]) if d.get("technologies") else []
                endpoints.append(d)

            cur.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,))
            findings = [dict(r) for r in cur.fetchall()]

            cur.execute("SELECT * FROM investigation_tasks WHERE scan_id = ?", (scan_id,))
            tasks = [dict(r) for r in cur.fetchall()]

        return {
            "scan": scan,
            "assets": assets,
            "dns_records": dns,
            "services": services,
            "web_endpoints": endpoints,
            "findings": findings,
            "investigation_tasks": tasks
        }

    def update_task_status(
        self,
        task_id: str,
        status: str,
        analyst_notes: Optional[str] = None
    ) -> bool:
        """Updates manual verification status and notes for an analyst task."""
        now_str = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            if analyst_notes:
                conn.execute(
                    """
                    UPDATE investigation_tasks
                    SET status = ?, analyst_notes = ?, updated_at = ?
                    WHERE task_id = ?
                    """,
                    (status, analyst_notes, now_str, task_id)
                )
            else:
                conn.execute(
                    """
                    UPDATE investigation_tasks
                    SET status = ?, updated_at = ?
                    WHERE task_id = ?
                    """,
                    (status, now_str, task_id)
                )
            conn.commit()
            return True

    def save_checkpoint(
        self,
        scan_id: str,
        target: str,
        profile: str,
        stage: str,
        state: Dict[str, Any]
    ) -> None:
        """Saves assessment checkpoint in SQLite and legacy checkpoint file."""
        now_str = datetime.now(timezone.utc).isoformat()
        state_json = json.dumps(state)

        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO checkpoints (scan_id, target, profile, last_completed_stage, saved_state, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (scan_id, target, profile, stage, state_json, now_str)
            )
            conn.commit()

        # Also write legacy compatible checkpoint file in ~/.reconforge/checkpoints
        try:
            ckpt_dir = self.db_path.parent / "checkpoints"
            ckpt_dir.mkdir(parents=True, exist_ok=True)
            ckpt_file = ckpt_dir / f"{target}.checkpoint"
            with open(ckpt_file, "w", encoding="utf-8") as f:
                f.write(f"{stage}\n{scan_id}\n")
        except Exception:
            pass

    def get_checkpoint(self, scan_id_or_target: str) -> Optional[Dict[str, Any]]:
        """Retrieves checkpoint by scan_id or target name."""
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT * FROM checkpoints
                WHERE scan_id = ? OR target = ?
                ORDER BY updated_at DESC LIMIT 1
                """,
                (scan_id_or_target, scan_id_or_target)
            )
            row = cur.fetchone()
            if not row:
                return None
            d = dict(row)
            d["saved_state"] = json.loads(d["saved_state"]) if d.get("saved_state") else {}
            return d

    def clear_checkpoint(self, scan_id: str, target: Optional[str] = None) -> None:
        """Clears checkpoint upon successful scan completion."""
        with self._get_connection() as conn:
            conn.execute("DELETE FROM checkpoints WHERE scan_id = ?", (scan_id,))
            if target:
                conn.execute("DELETE FROM checkpoints WHERE target = ?", (target,))
            conn.commit()

        # Remove legacy checkpoint file
        if target:
            try:
                ckpt_file = self.db_path.parent / "checkpoints" / f"{target}.checkpoint"
                if ckpt_file.exists():
                    ckpt_file.unlink()
            except Exception:
                pass

