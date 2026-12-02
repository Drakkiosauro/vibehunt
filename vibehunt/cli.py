"""Command-line interface for VibeHunt."""

import asyncio
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .engine import AVAILABLE_MODULES, run_audit
from .models import SEVERITY_ORDER, Severity
from .reporting import (
    render_report,
    to_fix_prompt,
    to_html,
    to_json,
    to_markdown,
    to_sarif,
)

app = typer.Typer(
    name="vibehunt",
    help="Black-box security auditor for AI-generated web applications.",
    add_completion=False,
)
console = Console()


def _parse_headers(raw_headers: Optional[list[str]]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    if not raw_headers:
        return parsed
    for entry in raw_headers:
        if ":" not in entry:
            raise typer.BadParameter(f"Invalid header '{entry}'. Expected 'Name: Value'.")
        key, value = entry.split(":", 1)
        parsed[key.strip()] = value.strip()
    return parsed


def _parse_module_list(raw: Optional[str]) -> Optional[list[str]]:
    if not raw:
        return None
    items = [part.strip() for part in raw.split(",") if part.strip()]
    return items or None


def _exceeds_threshold(findings: list, threshold_raw: str) -> bool:
    try:
        threshold = Severity(threshold_raw.upper())
    except ValueError as exc:
        raise typer.BadParameter("fail-on must be one of: critical, high, medium, low, info") from exc
    limit = SEVERITY_ORDER[threshold]
    return any(SEVERITY_ORDER[f.severity] <= limit for f in findings)


@app.command("modules")
def list_modules() -> None:
    """List all available audit modules."""
    table = Table(title=f"VibeHunt v{__version__} Modules", show_lines=True)
    table.add_column("Module", style="bold cyan", width=16)
    table.add_column("Scope")
    for spec in AVAILABLE_MODULES:
        table.add_row(spec.name, spec.description)
    console.print(table)


@app.command("scan")
def scan(
    url: str = typer.Argument(..., help="Target URL (e.g. https://myapp.example.com)"),
    modules: Optional[str] = typer.Option(None, "--modules", "-m", help="Comma-separated modules to run"),
    exclude: Optional[str] = typer.Option(None, "--exclude", "-e", help="Comma-separated modules to skip"),
    timeout: float = typer.Option(10.0, "--timeout", "-t", help="HTTP request timeout in seconds"),
    concurrency: int = typer.Option(10, "--concurrency", "-c", help="Max concurrent HTTP requests"),
    max_chunks: int = typer.Option(40, "--max-chunks", help="Maximum JS bundle chunks to fetch"),
    max_pages: int = typer.Option(8, "--max-pages", help="Maximum internal pages to crawl for chunks and cookies"),
    browser: bool = typer.Option(False, "--browser", help="Render page with Playwright Chromium to discover dynamic SPA chunks"),
    header: Optional[list[str]] = typer.Option(None, "--header", "-H", help="Primary HTTP header ('Key: Value')"),
    compare_header: Optional[list[str]] = typer.Option(None, "--compare-header", "-C", help="Secondary session header for differential access checks"),
    offline: bool = typer.Option(False, "--offline", help="Skip external OSV.dev advisory lookups"),
    insecure: bool = typer.Option(False, "--insecure", help="Disable TLS certificate verification"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Print detailed remediation notes in terminal"),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Write JSON report to path"),
    sarif_out: Optional[Path] = typer.Option(None, "--sarif", help="Write SARIF 2.1.0 report to path"),
    md_out: Optional[Path] = typer.Option(None, "--md", help="Write Markdown report to path"),
    html_out: Optional[Path] = typer.Option(None, "--html", help="Write HTML report to path"),
    fix_prompt_out: Optional[Path] = typer.Option(None, "--fix-prompt", help="Write AI remediation prompt to path"),
    fail_on: Optional[str] = typer.Option(None, "--fail-on", help="Exit with code 2 if findings reach severity (critical|high|medium|low)"),
) -> None:
    """Run a non-destructive black-box audit against an authorized target URL."""
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"

    extra_headers = _parse_headers(header)
    secondary_headers = _parse_headers(compare_header)
    only_list = _parse_module_list(modules)
    exclude_list = _parse_module_list(exclude)

    try:
        report = asyncio.run(
            run_audit(
                url,
                timeout=timeout,
                concurrency=concurrency,
                max_chunks=max_chunks,
                max_pages=max_pages,
                use_browser=browser,
                offline_osv=offline,
                verify_ssl=not insecure,
                extra_headers=extra_headers or None,
                compare_headers=secondary_headers or None,
                only_modules=only_list,
                exclude_modules=exclude_list,
            )
        )
    except ValueError as exc:
        console.print(f"[red]Configuration error: {exc}[/red]")
        raise typer.Exit(code=1) from exc

    render_report(report, console, verbose=verbose)

    outputs: list[tuple[Optional[Path], str, str]] = [
        (json_out, to_json(report) if json_out else "", "JSON"),
        (sarif_out, to_sarif(report) if sarif_out else "", "SARIF"),
        (md_out, to_markdown(report) if md_out else "", "Markdown"),
        (html_out, to_html(report) if html_out else "", "HTML"),
        (fix_prompt_out, to_fix_prompt(report) if fix_prompt_out else "", "Fix prompt"),
    ]
    for path, content, label in outputs:
        if path is not None:
            path.write_text(content, encoding="utf-8")
            console.print(f"Saved {label} report to [bold]{path}[/bold]")

    if fail_on and _exceeds_threshold(report.findings, fail_on):
        raise typer.Exit(code=2)


if __name__ == "__main__":
    app()
