"""Exporters for JSON, SARIF 2.1.0, Markdown, standalone HTML, and AI remediation prompts."""

import html
import json

from .. import __version__
from ..models import Finding, ScanReport, Severity

SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _finding_to_dict(f: Finding) -> dict:
    return {
        "rule_id": f.rule_id,
        "title": f.title,
        "severity": f.severity.value,
        "category": f.category,
        "description": f.description,
        "evidence": f.evidence,
        "remediation": f.remediation,
        "location": f.location,
        "cwe": f.cwe,
        "cvss_score": f.cvss_score,
        "cvss_vector": f.cvss_vector,
        "fix_prompt": f.fix_prompt,
    }


def to_json(report: ScanReport) -> str:
    """Serialize report to indented JSON."""
    payload = {
        "tool": "vibehunt",
        "version": __version__,
        "target_url": report.target_url,
        "started_at": report.started_at,
        "duration_seconds": report.duration_seconds,
        "requests_made": report.requests_made,
        "bundles_analyzed": report.bundles_analyzed,
        "sourcemaps_analyzed": report.sourcemaps_analyzed,
        "risk_score": report.risk_score,
        "risk_grade": report.risk_grade,
        "stack": {
            "builders": sorted(report.stack.builders),
            "frameworks": sorted(report.stack.frameworks),
            "baas_providers": sorted(report.stack.baas_providers),
            "hosting": sorted(report.stack.hosting),
        },
        "module_errors": report.module_errors,
        "findings": [_finding_to_dict(f) for f in report.findings],
    }
    return json.dumps(payload, indent=2)


def to_sarif(report: ScanReport) -> str:
    """Serialize findings to SARIF 2.1.0 for GitHub Code Scanning."""
    rules_map: dict[str, dict] = {}
    results: list[dict] = []

    for f in report.findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.remediation},
                "properties": {
                    "category": f.category,
                    "security-severity": str(f.cvss_score),
                    "tags": [t for t in ("security", f.category, f.cwe) if t],
                },
            }

        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.title}: {f.evidence}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.location},
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity.value,
                    "cvss_score": f.cvss_score,
                    "cvss_vector": f.cvss_vector,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VibeHunt",
                        "version": __version__,
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def to_markdown(report: ScanReport) -> str:
    """Render a clean Markdown report."""
    lines = [
        f"# VibeHunt Audit Report: {report.target_url}",
        "",
        f"- Started: `{report.started_at}`",
        f"- Duration: `{report.duration_seconds}s` ({report.requests_made} requests, {report.bundles_analyzed} JS bundles, {report.sourcemaps_analyzed} source maps)",
        f"- Exposure: **Grade {report.risk_grade}** (score `{report.risk_score}/100`)",
        f"- Detected stack: builders={sorted(report.stack.builders)}, frameworks={sorted(report.stack.frameworks)}, baas={sorted(report.stack.baas_providers)}, hosting={sorted(report.stack.hosting)}",
        "",
        "## Findings",
        "",
    ]

    if not report.findings:
        lines.append("No findings reported.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| Rule | Severity | CVSS | Category | Title | Location |",
            "| :--- | :--- | ---: | :--- | :--- | :--- |",
        ]
    )
    for f in report.findings:
        lines.append(
            f"| `{f.rule_id}` | {f.severity.value} | {f.cvss_score:.1f} | {f.category} | {f.title} | `{f.location}` |"
        )

    lines.append("")
    lines.append("## Details and Remediation")
    lines.append("")
    for f in report.findings:
        lines.extend(
            [
                f"### [{f.rule_id}] {f.title} ({f.severity.value})",
                f"- **Location**: `{f.location}`",
                f"- **CWE / CVSS**: `{f.cwe or '-'}` / `{f.cvss_vector or '-'}`",
                f"- **Evidence**: `{f.evidence}`",
                f"- **Description**: {f.description}",
                f"- **Remediation**: {f.remediation}",
                "",
            ]
        )

    return "\n".join(lines)


def to_html(report: ScanReport) -> str:
    """Render a self-contained dark-mode HTML report with escaped untrusted fields."""
    badge_colors = {
        Severity.CRITICAL: "#ef4444",
        Severity.HIGH: "#f97316",
        Severity.MEDIUM: "#eab308",
        Severity.LOW: "#38bdf8",
        Severity.INFO: "#94a3b8",
    }

    rows = []
    for f in report.findings:
        color = badge_colors[f.severity]
        rows.append(
            f"<tr>"
            f"<td><code>{html.escape(f.rule_id)}</code></td>"
            f"<td><span class='badge' style='background:{color}'>{html.escape(f.severity.value)}</span></td>"
            f"<td>{f.cvss_score:.1f}</td>"
            f"<td>{html.escape(f.category)}</td>"
            f"<td><strong>{html.escape(f.title)}</strong><div class='desc'>{html.escape(f.description)}</div>"
            f"<div class='rem'>Fix: {html.escape(f.remediation)}</div></td>"
            f"<td><code>{html.escape(f.evidence[:180])}</code><div class='loc'>{html.escape(f.location)}</div></td>"
            f"</tr>"
        )

    rows_html = "\n".join(rows) if rows else "<tr><td colspan='6'>No findings reported.</td></tr>"
    target_escaped = html.escape(report.target_url)

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>VibeHunt Report - {target_escaped}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0b1020; color: #e2e8f0; margin: 0; padding: 32px; }}
  .wrap {{ max-width: 1200px; margin: 0 auto; }}
  h1 {{ margin: 0 0 8px; font-size: 24px; }}
  .meta {{ color: #94a3b8; margin-bottom: 24px; font-size: 14px; }}
  .cards {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }}
  .card {{ background: #131b31; border: 1px solid #1e293b; border-radius: 8px; padding: 16px; }}
  .card .k {{ color: #94a3b8; font-size: 12px; text-transform: uppercase; }}
  .card .v {{ font-size: 24px; font-weight: 700; margin-top: 6px; }}
  table {{ width: 100%; border-collapse: collapse; background: #131b31; border: 1px solid #1e293b; border-radius: 8px; overflow: hidden; }}
  th, td {{ padding: 12px; border-bottom: 1px solid #1e293b; text-align: left; vertical-align: top; font-size: 13px; }}
  th {{ background: #0f172a; color: #cbd5e1; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; color: #0b1020; font-weight: 700; font-size: 11px; }}
  .desc {{ color: #94a3b8; margin-top: 4px; }}
  .rem {{ color: #86efac; margin-top: 6px; }}
  .loc {{ color: #64748b; margin-top: 4px; word-break: break-all; font-size: 12px; }}
  code {{ font-family: ui-monospace, Consolas, monospace; font-size: 12px; word-break: break-all; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>VibeHunt Audit Report</h1>
  <div class="meta">Target: {target_escaped} | Started: {html.escape(report.started_at)} | Duration: {report.duration_seconds}s</div>
  <div class="cards">
    <div class="card"><div class="k">Grade</div><div class="v">{html.escape(report.risk_grade)}</div></div>
    <div class="card"><div class="k">Risk Score</div><div class="v">{report.risk_score}/100</div></div>
    <div class="card"><div class="k">Findings</div><div class="v">{len(report.findings)}</div></div>
    <div class="card"><div class="k">Bundles / Maps</div><div class="v">{report.bundles_analyzed} / {report.sourcemaps_analyzed}</div></div>
  </div>
  <table>
    <thead>
      <tr><th>Rule</th><th>Severity</th><th>CVSS</th><th>Category</th><th>Issue & Remediation</th><th>Evidence & Location</th></tr>
    </thead>
    <tbody>{rows_html}</tbody>
  </table>
</div>
</body>
</html>
"""


def to_fix_prompt(report: ScanReport) -> str:
    """Generate a prioritized remediation prompt for AI coding assistants."""
    actionable = [f for f in report.findings if f.severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)]
    if not actionable:
        return "No CRITICAL, HIGH, or MEDIUM findings require remediation."

    lines = [
        f"You are auditing the web application at {report.target_url}.",
        "Fix the security issues below in priority order without breaking existing functionality.",
        "After each fix, verify authorization server-side and ensure no secret keys remain in client bundles.",
        "",
    ]
    for idx, f in enumerate(actionable, start=1):
        instruction = f.fix_prompt or f.remediation
        lines.extend(
            [
                f"{idx}. [{f.severity.value}] {f.title} ({f.rule_id})",
                f"   Location: {f.location}",
                f"   Evidence: {f.evidence}",
                f"   Action:   {instruction}",
                "",
            ]
        )
    return "\n".join(lines)
