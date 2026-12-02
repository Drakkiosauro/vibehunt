"""Passive inventory of server-side URL-fetching and file-upload API surfaces."""

from ..models import Finding, ScanContext, Severity

FETCH_ROUTE_HINTS = ("/proxy", "/fetch", "/scrape", "/crawl", "/preview", "/og", "/pdf", "/screenshot", "/import-url")
UPLOAD_ROUTE_HINTS = ("/upload", "/presign", "/signed-url", "/files", "/avatar", "/media")


def audit_fetch_and_upload_surfaces(ctx: ScanContext) -> list[Finding]:
    """Flag discovered proxy/URL-fetcher and upload routes for defensive hardening review."""
    findings: list[Finding] = []

    for route in sorted(ctx.api_routes):
        lowered = route.lower()

        if any(hint in lowered for hint in FETCH_ROUTE_HINTS):
            findings.append(
                Finding(
                    rule_id="VH-SURF-001",
                    title=f"Server-Side URL Fetch / Proxy Surface Detected: {route}",
                    severity=Severity.MEDIUM,
                    category="Outbound Fetch Hardening",
                    description="Client code calls an endpoint whose name indicates server-side URL fetching, scraping, or media rendering. Without strict URL validation, such routes risk unintended internal network requests.",
                    evidence=route,
                    remediation="Require authentication, enforce an HTTPS-only domain allowlist, and block loopback, link-local, and RFC1918 IP ranges after DNS resolution.",
                    location=f"{ctx.target_url}{route}",
                    cwe="CWE-918",
                    fix_prompt=f"Harden {route} with session authentication, strict HTTPS hostname allowlisting, and DNS-resolved private IP rejection.",
                )
            )

        if any(hint in lowered for hint in UPLOAD_ROUTE_HINTS):
            findings.append(
                Finding(
                    rule_id="VH-SURF-002",
                    title=f"File Upload / Presigned URL Route Detected: {route}",
                    severity=Severity.LOW,
                    category="Upload Hardening",
                    description="Client code interacts with a file upload or signed-URL route. AI-generated upload handlers frequently omit authentication, MIME allowlists, or SVG sanitization.",
                    evidence=route,
                    remediation="Require authentication, enforce strict file size and MIME/extension allowlists, disallow inline SVG/HTML serving on the app origin, and isolate uploaded files on a separate domain.",
                    location=f"{ctx.target_url}{route}",
                    cwe="CWE-434",
                )
            )

    return findings
