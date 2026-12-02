"""Rich terminal presentation for VibeHunt scan reports."""

from collections import Counter

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from ..models import ScanReport, Severity

SEVERITY_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

GRADE_STYLE: dict[str, str] = {
    "A": "bold green",
    "B": "green",
    "C": "yellow",
    "D": "red",
    "F": "bold red",
}


def render_report(report: ScanReport, console: Console, verbose: bool = False) -> None:
    """Print scan metadata, detected stack, severity summary, and findings table."""
    counts = Counter(f.severity for f in report.findings)
    grade_style = GRADE_STYLE.get(report.risk_grade, "white")

    stack_parts = []
    if report.stack.builders:
        stack_parts.append(f"Builders: {', '.join(sorted(report.stack.builders))}")
    if report.stack.frameworks:
        stack_parts.append(f"Frameworks: {', '.join(sorted(report.stack.frameworks))}")
    if report.stack.baas_providers:
        stack_parts.append(f"BaaS: {', '.join(sorted(report.stack.baas_providers))}")
    if report.stack.hosting:
        stack_parts.append(f"Hosting: {', '.join(sorted(report.stack.hosting))}")
    stack_line = " | ".join(stack_parts) if stack_parts else "No specific builder or BaaS markers detected"

    summary_text = (
        f"Target:     {report.target_url}\n"
        f"Stack:      {stack_line}\n"
        f"Coverage:   {report.bundles_analyzed} JS bundle(s), {report.sourcemaps_analyzed} source map(s), "
        f"{report.requests_made} HTTP request(s) in {report.duration_seconds}s\n"
        f"Exposure:   [{grade_style}]Grade {report.risk_grade} (score {report.risk_score}/100)[/{grade_style}]\n"
        f"Findings:   "
        f"[bold red]CRITICAL {counts[Severity.CRITICAL]}[/bold red]  "
        f"[red]HIGH {counts[Severity.HIGH]}[/red]  "
        f"[yellow]MEDIUM {counts[Severity.MEDIUM]}[/yellow]  "
        f"[cyan]LOW {counts[Severity.LOW]}[/cyan]  "
        f"[dim]INFO {counts[Severity.INFO]}[/dim]"
    )
    console.print(Panel(summary_text, title="VibeHunt Audit Summary", border_style="cyan"))

    if report.module_errors:
        for mod, err in report.module_errors.items():
            console.print(f"[yellow]Warning ({mod}): {err}[/yellow]")

    if not report.findings:
        console.print("[green]No security issues flagged by enabled modules.[/green]")
        return

    table = Table(title="Findings", show_lines=True, expand=True)
    table.add_column("Rule", min_width=11, no_wrap=True)
    table.add_column("Sev", min_width=8, no_wrap=True)
    table.add_column("CVSS", min_width=4, justify="right", no_wrap=True)
    table.add_column("Category", ratio=1)
    table.add_column("Title", ratio=2)
    table.add_column("Evidence", ratio=2)

    for finding in report.findings:
        style = SEVERITY_STYLE[finding.severity]
        cvss_text = f"{finding.cvss_score:.1f}" if finding.cvss_score > 0 else "-"
        table.add_row(
            finding.rule_id,
            f"[{style}]{finding.severity.value}[/{style}]",
            cvss_text,
            finding.category,
            finding.title,
            finding.evidence[:120],
        )

    console.print(table)

    if verbose:
        console.print("\n[bold]Remediation Details[/bold]")
        for finding in report.findings:
            if finding.severity == Severity.INFO:
                continue
            style = SEVERITY_STYLE[finding.severity]
            console.print(f"[{style}][{finding.rule_id}] {finding.title}[/{style}]")
            console.print(f"  Location:    {finding.location}")
            if finding.cwe or finding.cvss_vector:
                console.print(f"  Metrics:     {finding.cwe or '-'} | {finding.cvss_vector or '-'}")
            console.print(f"  Remediation: {finding.remediation}\n")
