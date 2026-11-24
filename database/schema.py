"""ReconForge v5.0 - SQLite Schema Definitions."""

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    profile TEXT NOT NULL,
    scope_snapshot TEXT,
    start_time TEXT NOT NULL,
    end_time TEXT,
    status TEXT NOT NULL,
    total_assets INTEGER DEFAULT 0,
    total_findings INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    host TEXT NOT NULL,
    asset_type TEXT,
    in_scope INTEGER NOT NULL,
    scope_reason TEXT,
    classification TEXT,
    confidence REAL,
    discovered_at TEXT,
    FOREIGN KEY(scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_assets_scan_host ON assets(scan_id, host);

CREATE TABLE IF NOT EXISTS dns_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    host TEXT NOT NULL,
    record_type TEXT NOT NULL,
    record_value TEXT NOT NULL,
    is_cdn INTEGER DEFAULT 0,
    FOREIGN KEY(scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dns_scan_host ON dns_records(scan_id, host);

CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    protocol TEXT DEFAULT 'tcp',
    service_name TEXT,
    state TEXT DEFAULT 'open',
    banner TEXT,
    FOREIGN KEY(scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_services_scan_host ON services(scan_id, host, port);

CREATE TABLE IF NOT EXISTS web_endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    host TEXT NOT NULL,
    url TEXT NOT NULL,
    status_code INTEGER,
    title TEXT,
    technologies TEXT, -- JSON array
    content_length INTEGER,
    FOREIGN KEY(scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_endpoints_scan ON web_endpoints(scan_id, url);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    template_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    host TEXT NOT NULL,
    matched_at TEXT NOT NULL,
    confidence TEXT NOT NULL,
    risk_score REAL DEFAULT 0.0,
    description TEXT,
    evidence TEXT,
    validation_status TEXT DEFAULT 'Unvalidated Observation',
    status TEXT DEFAULT 'New', -- New, Investigating, Confirmed, False Positive, Resolved
    FOREIGN KEY(scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_findings_scan_host ON findings(scan_id, host);

CREATE TABLE IF NOT EXISTS investigation_tasks (
    task_id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    affected_asset TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT,
    priority TEXT NOT NULL,
    evidence TEXT,
    verification_steps TEXT,
    analyst_notes TEXT,
    status TEXT DEFAULT 'New', -- New, Investigating, Confirmed, False Positive, Resolved
    created_at TEXT,
    updated_at TEXT,
    FOREIGN KEY(scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tasks_scan ON investigation_tasks(scan_id);

CREATE TABLE IF NOT EXISTS checkpoints (
    scan_id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    profile TEXT NOT NULL,
    last_completed_stage TEXT NOT NULL,
    saved_state TEXT,
    updated_at TEXT
);
"""
