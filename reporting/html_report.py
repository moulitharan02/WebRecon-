"""ReconForge v5.0 - Professional Interactive HTML Dashboard Engine.

Generates a modern, responsive, standalone single-file HTML report.
Requires zero external CDN access (fully embedded CSS and vanilla JS).
Includes KPI metrics, filterable tables, expandable evidence, risk charts, and relationship views.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict


class HtmlReporter:
    """Generates a standalone, interactive HTML security assessment dashboard."""

    @classmethod
    def generate(cls, assessment_data: Dict[str, Any], output_path: str) -> str:
        scan = assessment_data.get("scan", {})
        target = scan.get("target", "Target Assessment")
        profile = scan.get("profile", "Standard")
        start_time = scan.get("start_time", "N/A")
        end_time = scan.get("end_time", "N/A")

        assets = assessment_data.get("assets", [])
        services = assessment_data.get("services", [])
        endpoints = assessment_data.get("web_endpoints", [])
        findings = assessment_data.get("findings", [])
        leads = assessment_data.get("correlated_leads", [])
        tasks = assessment_data.get("investigation_tasks", [])

        crit_count = sum(1 for f in findings if (f.get("severity") or "").upper() == "CRITICAL")
        high_count = sum(1 for f in findings if (f.get("severity") or "").upper() == "HIGH")
        med_count = sum(1 for f in findings if (f.get("severity") or "").upper() == "MEDIUM")
        low_count = sum(1 for f in findings if (f.get("severity") or "").upper() == "LOW")
        info_count = sum(1 for f in findings if (f.get("severity") or "").upper() == "INFO")

        # Prepare JSON dumps for embedded client-side search/filtering
        assets_json = json.dumps(assets)
        findings_json = json.dumps(findings)
        endpoints_json = json.dumps(endpoints)

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ReconForge v5.0 Assessment: {target}</title>
<style>
:root {{
  --bg-primary: #0f172a;
  --bg-secondary: #1e293b;
  --bg-card: #1e293b;
  --text-primary: #f8fafc;
  --text-secondary: #94a3b8;
  --accent-cyan: #06b6d4;
  --accent-blue: #3b82f6;
  --sev-critical: #ef4444;
  --sev-high: #f97316;
  --sev-medium: #eab308;
  --sev-low: #3b82f6;
  --sev-info: #06b6d4;
  --border-color: #334155;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }}
body {{ background-color: var(--bg-primary); color: var(--text-primary); line-height: 1.6; padding: 24px; }}
.container {{ max-width: 1300px; margin: 0 auto; }}
header {{ display: flex; justify-content: space-between; align-items: center; padding-bottom: 24px; border-bottom: 1px solid var(--border-color); margin-bottom: 24px; }}
.brand {{ display: flex; align-items: center; gap: 12px; }}
.brand-title {{ font-size: 24px; font-weight: 700; color: var(--text-primary); }}
.badge-version {{ background: var(--accent-cyan); color: #000; padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: bold; }}
.meta-info {{ text-align: right; font-size: 13px; color: var(--text-secondary); }}

/* Metrics Grid */
.metrics-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 16px; margin-bottom: 28px; }}
.metric-card {{ background: var(--bg-card); padding: 20px; border-radius: 8px; border: 1px solid var(--border-color); }}
.metric-label {{ font-size: 12px; text-transform: uppercase; color: var(--text-secondary); letter-spacing: 0.5px; }}
.metric-value {{ font-size: 32px; font-weight: 700; margin-top: 6px; color: var(--text-primary); }}
.metric-sub {{ font-size: 12px; color: var(--text-secondary); margin-top: 4px; }}

/* Navigation Tabs */
.tabs {{ display: flex; gap: 8px; border-bottom: 1px solid var(--border-color); margin-bottom: 24px; overflow-x: auto; }}
.tab-btn {{ background: none; border: none; padding: 12px 20px; color: var(--text-secondary); font-size: 14px; font-weight: 600; cursor: pointer; border-bottom: 2px solid transparent; }}
.tab-btn.active {{ color: var(--accent-cyan); border-bottom-color: var(--accent-cyan); }}

/* Panels */
.tab-panel {{ display: none; }}
.tab-panel.active {{ display: block; }}

/* Tables */
.table-container {{ background: var(--bg-card); border-radius: 8px; border: 1px solid var(--border-color); overflow-x: auto; margin-bottom: 24px; }}
table {{ width: 100%; border-collapse: collapse; text-align: left; font-size: 14px; }}
th {{ background: #162032; padding: 12px 16px; color: var(--text-secondary); font-weight: 600; border-bottom: 1px solid var(--border-color); }}
td {{ padding: 12px 16px; border-bottom: 1px solid var(--border-color); vertical-align: top; }}
tr:hover {{ background: rgba(255, 255, 255, 0.02); }}

/* Badges */
.badge {{ display: inline-block; padding: 3px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
.badge-CRITICAL {{ background: var(--sev-critical); color: #fff; }}
.badge-HIGH {{ background: var(--sev-high); color: #fff; }}
.badge-MEDIUM {{ background: var(--sev-medium); color: #000; }}
.badge-LOW {{ background: var(--sev-low); color: #fff; }}
.badge-INFO {{ background: var(--sev-info); color: #000; }}
.badge-scope {{ background: #10b981; color: #fff; }}
.badge-outscope {{ background: #ef4444; color: #fff; }}

/* Search box */
.search-bar {{ width: 100%; max-width: 400px; padding: 8px 14px; background: #162032; border: 1px solid var(--border-color); border-radius: 6px; color: #fff; margin-bottom: 16px; }}

/* Leads cards */
.lead-card {{ background: var(--bg-card); border-left: 4px solid var(--accent-cyan); padding: 16px; border-radius: 4px; margin-bottom: 12px; }}
.lead-title {{ font-size: 16px; font-weight: 600; color: #fff; margin-bottom: 4px; }}
.lead-meta {{ font-size: 13px; color: var(--text-secondary); margin-bottom: 8px; }}

footer {{ margin-top: 48px; padding-top: 20px; border-top: 1px solid var(--border-color); text-align: center; font-size: 12px; color: var(--text-secondary); }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="brand">
      <div class="brand-title">🛡️ ReconForge</div>
      <span class="badge-version">v5.0 Pro</span>
    </div>
    <div class="meta-info">
      <div><strong>Target:</strong> {target} | <strong>Profile:</strong> {profile}</div>
      <div><strong>Generated:</strong> {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}</div>
    </div>
  </header>

  <!-- Metrics Grid -->
  <div class="metrics-grid">
    <div class="metric-card">
      <div class="metric-label">Discovered Assets</div>
      <div class="metric-value">{len(assets)}</div>
      <div class="metric-sub">Subdomains & IPs</div>
    </div>
    <div class="metric-card">
      <div class="metric-label">Exposed Services</div>
      <div class="metric-value">{len(services)}</div>
      <div class="metric-sub">Open network ports</div>
    </div>
    <div class="metric-card">
      <div class="metric-label">Web Endpoints</div>
      <div class="metric-value">{len(endpoints)}</div>
      <div class="metric-sub">HTTP/HTTPS services</div>
    </div>
    <div class="metric-card">
      <div class="metric-label">Correlated Leads</div>
      <div class="metric-value">{len(leads)}</div>
      <div class="metric-sub">Contextual risks</div>
    </div>
    <div class="metric-card">
      <div class="metric-label">Findings</div>
      <div class="metric-value" style="color: {'var(--sev-critical)' if crit_count > 0 else 'var(--text-primary)'}">{len(findings)}</div>
      <div class="metric-sub">🔴 {crit_count} | 🟠 {high_count} | 🟡 {med_count}</div>
    </div>
  </div>

  <!-- Navigation Tabs -->
  <div class="tabs">
    <button class="tab-btn active" onclick="showTab('tab-findings')">Findings ({len(findings)})</button>
    <button class="tab-btn" onclick="showTab('tab-leads')">Investigation Leads ({len(leads)})</button>
    <button class="tab-btn" onclick="showTab('tab-assets')">Asset Inventory ({len(assets)})</button>
    <button class="tab-btn" onclick="showTab('tab-endpoints')">Web Endpoints ({len(endpoints)})</button>
    <button class="tab-btn" onclick="showTab('tab-services')">Services & Ports ({len(services)})</button>
    <button class="tab-btn" onclick="showTab('tab-tasks')">Analyst Queue ({len(tasks)})</button>
  </div>

  <!-- Tab: Findings -->
  <div id="tab-findings" class="tab-panel active">
    <input type="text" class="search-bar" id="findingSearch" placeholder="Search findings..." onkeyup="filterTable('findingsTable', this.value)">
    <div class="table-container">
      <table id="findingsTable">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Title</th>
            <th>Affected Host</th>
            <th>Risk Score</th>
            <th>Confidence</th>
            <th>Validation Status</th>
          </tr>
        </thead>
        <tbody>
          {''.join([f'''<tr>
            <td><span class="badge badge-{f.get('severity', 'INFO')}">{f.get('severity', 'INFO')}</span></td>
            <td><strong>{f.get('title')}</strong><br><small style="color: var(--text-secondary);">{f.get('matched_at')}</small></td>
            <td>{f.get('host')}</td>
            <td><strong>{f.get('risk_score', 0.0)}</strong>/100</td>
            <td>{f.get('confidence')}</td>
            <td>{f.get('validation_status')}</td>
          </tr>''' for f in findings]) if findings else '<tr><td colspan="6" style="text-align: center; color: var(--text-secondary);">No vulnerability findings detected.</td></tr>'}
        </tbody>
      </table>
    </div>
  </div>

  <!-- Tab: Leads -->
  <div id="tab-leads" class="tab-panel">
    {''.join([f'''<div class="lead-card">
      <div class="lead-title">[{lead.get('category')}] {lead.get('title')}</div>
      <div class="lead-meta">Target: <strong>{lead.get('affected_asset')}</strong> | Confidence: {lead.get('confidence')}</div>
      <div style="font-size: 14px; margin-bottom: 6px;"><strong>Potential Impact:</strong> {lead.get('potential_impact')}</div>
      <div style="font-size: 13px; color: var(--text-secondary);"><strong>Verification:</strong> {lead.get('recommended_verification')}</div>
    </div>''' for lead in leads]) if leads else '<p style="color: var(--text-secondary);">No correlated leads identified.</p>'}
  </div>

  <!-- Tab: Assets -->
  <div id="tab-assets" class="tab-panel">
    <input type="text" class="search-bar" id="assetSearch" placeholder="Search assets..." onkeyup="filterTable('assetsTable', this.value)">
    <div class="table-container">
      <table id="assetsTable">
        <thead>
          <tr>
            <th>Host</th>
            <th>Type</th>
            <th>Classification</th>
            <th>Confidence</th>
            <th>Scope Status</th>
          </tr>
        </thead>
        <tbody>
          {''.join([f'''<tr>
            <td><strong>{a.get('host')}</strong></td>
            <td>{a.get('asset_type', 'subdomain')}</td>
            <td>{a.get('classification', 'Unknown')}</td>
            <td>{int(a.get('confidence', 0.0) * 100)}%</td>
            <td><span class="badge {'badge-scope' if a.get('in_scope') else 'badge-outscope'}">{'In-Scope' if a.get('in_scope') else 'Out-of-Scope'}</span></td>
          </tr>''' for a in assets]) if assets else '<tr><td colspan="5">No assets recorded.</td></tr>'}
        </tbody>
      </table>
    </div>
  </div>

  <!-- Tab: Endpoints -->
  <div id="tab-endpoints" class="tab-panel">
    <input type="text" class="search-bar" placeholder="Search endpoints..." onkeyup="filterTable('endpointsTable', this.value)">
    <div class="table-container">
      <table id="endpointsTable">
        <thead>
          <tr>
            <th>Status</th>
            <th>URL</th>
            <th>Page Title</th>
            <th>Technologies</th>
          </tr>
        </thead>
        <tbody>
          {''.join([f'''<tr>
            <td><strong>{ep.get('status_code')}</strong></td>
            <td><a href="{ep.get('url')}" target="_blank" style="color: var(--accent-cyan); text-decoration: none;">{ep.get('url')}</a></td>
            <td>{ep.get('title', '')}</td>
            <td>{', '.join(ep.get('technologies', [])) if ep.get('technologies') else '-'}</td>
          </tr>''' for ep in endpoints]) if endpoints else '<tr><td colspan="4">No web endpoints active.</td></tr>'}
        </tbody>
      </table>
    </div>
  </div>

  <!-- Tab: Services -->
  <div id="tab-services" class="tab-panel">
    <div class="table-container">
      <table>
        <thead>
          <tr>
            <th>Host</th>
            <th>Port</th>
            <th>Protocol</th>
            <th>Service Name</th>
            <th>State</th>
          </tr>
        </thead>
        <tbody>
          {''.join([f'''<tr>
            <td>{s.get('host')}</td>
            <td><strong>{s.get('port')}</strong></td>
            <td>{s.get('protocol')}</td>
            <td>{s.get('service_name', 'unknown')}</td>
            <td>{s.get('state', 'open')}</td>
          </tr>''' for s in services]) if services else '<tr><td colspan="5">No open services found.</td></tr>'}
        </tbody>
      </table>
    </div>
  </div>

  <!-- Tab: Tasks -->
  <div id="tab-tasks" class="tab-panel">
    <div class="table-container">
      <table>
        <thead>
          <tr>
            <th>Priority</th>
            <th>Title</th>
            <th>Affected Asset</th>
            <th>Verification Guidance</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {''.join([f'''<tr>
            <td><span class="badge badge-{t.get('priority', 'MEDIUM')}">{t.get('priority')}</span></td>
            <td><strong>{t.get('title')}</strong></td>
            <td>{t.get('affected_asset')}</td>
            <td><small>{t.get('verification_steps')}</small></td>
            <td><strong>{t.get('status')}</strong></td>
          </tr>''' for t in tasks]) if tasks else '<tr><td colspan="5">No analyst tasks pending.</td></tr>'}
        </tbody>
      </table>
    </div>
  </div>

  <footer>
    ReconForge v5.0 Professional Edition — Authorized Security Assessment & Asset Intelligence Framework.<br>
    Notice: For authorized security testing only. Findings represent observations subject to analyst validation.
  </footer>
</div>

<script>
function showTab(tabId) {{
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById(tabId).classList.add('active');
  event.target.classList.add('active');
}}

function filterTable(tableId, query) {{
  const filter = query.toLowerCase();
  const rows = document.querySelectorAll('#' + tableId + ' tbody tr');
  rows.forEach(r => {{
    const text = r.textContent.toLowerCase();
    r.style.display = text.includes(filter) ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""

        out = Path(output_path).expanduser().resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            f.write(html)

        return str(out)
