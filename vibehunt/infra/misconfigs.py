"""Passive HTTP security headers, CSP directive, and CORS posture auditor."""

import re

from ..models import Finding, ScanContext, Severity

MAX_AGE_RE = re.compile(r"max-age=(\d+)", re.IGNORECASE)
VERSIONED_SERVER_RE = re.compile(r"[a-zA-Z]+/\d+\.\d+")


def _audit_hsts(headers: dict[str, str], target_url: str) -> list[Finding]:
    if not target_url.startswith("https://"):
        return []
    hsts = headers.get("strict-transport-security", "")
    if not hsts:
        return [
            Finding(
                rule_id="VH-HDR-001",
                title="Missing Strict-Transport-Security (HSTS) Header",
                severity=Severity.MEDIUM,
                category="Security Headers",
                description="HTTPS response does not send Strict-Transport-Security, leaving first-visit connections exposed to downgrade risk.",
                evidence="Strict-Transport-Security header absent",
                remediation="Set Strict-Transport-Security: max-age=31536000; includeSubDomains; preload.",
                location=target_url,
                cwe="CWE-319",
                fix_prompt="Add the Strict-Transport-Security response header with max-age=31536000; includeSubDomains in your server or framework headers configuration.",
            )
        ]

    match = MAX_AGE_RE.search(hsts)
    max_age = int(match.group(1)) if match else 0
    if max_age < 31536000:
        return [
            Finding(
                rule_id="VH-HDR-002",
                title="Weak HSTS max-age Value",
                severity=Severity.LOW,
                category="Security Headers",
                description="Strict-Transport-Security max-age is shorter than one year (31536000 seconds).",
                evidence=f"Strict-Transport-Security: {hsts}",
                remediation="Increase HSTS max-age to at least 31536000 seconds and include includeSubDomains.",
                location=target_url,
                cwe="CWE-319",
            )
        ]
    return []


def _parse_csp(header_value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for raw_part in header_value.split(";"):
        tokens = raw_part.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        directives[name] = [tok.lower() for tok in tokens[1:]]
    return directives


def _audit_csp(headers: dict[str, str], target_url: str) -> list[Finding]:
    csp = headers.get("content-security-policy", "")
    report_only = headers.get("content-security-policy-report-only", "")

    if not csp:
        note = "Only Report-Only header is set (not enforcing)." if report_only else "Content-Security-Policy header absent."
        return [
            Finding(
                rule_id="VH-HDR-003",
                title="Missing Enforcing Content-Security-Policy (CSP)",
                severity=Severity.MEDIUM,
                category="Security Headers",
                description="No enforcing Content-Security-Policy header is present to constrain script execution and framing.",
                evidence=note,
                remediation="Configure a strict Content-Security-Policy with nonce-based script-src and frame-ancestors 'none' or 'self'.",
                location=target_url,
                cwe="CWE-693",
                fix_prompt="Configure an enforcing Content-Security-Policy header in Next.js/hosting config restricting script-src and frame-ancestors.",
            )
        ]

    directives = _parse_csp(csp)
    script_tokens = directives.get("script-src") or directives.get("default-src") or []
    has_nonce_or_hash = any(
        tok.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for tok in script_tokens
    )
    has_strict_dynamic = "'strict-dynamic'" in script_tokens

    issues: list[str] = []
    if "'unsafe-eval'" in script_tokens:
        issues.append("script-src 'unsafe-eval'")
    # CSP3 browsers ignore 'unsafe-inline' in script-src when a nonce or hash is present.
    if "'unsafe-inline'" in script_tokens and not has_nonce_or_hash:
        issues.append("script-src 'unsafe-inline'")
    if "*" in script_tokens and not has_strict_dynamic:
        issues.append("script-src *")
    if "data:" in script_tokens and not has_strict_dynamic:
        issues.append("script-src data:")

    if not issues:
        return []

    return [
        Finding(
            rule_id="VH-HDR-004",
            title=f"Permissive CSP Script Directives ({', '.join(issues)})",
            severity=Severity.MEDIUM if "'unsafe-eval'" in script_tokens or "*" in script_tokens else Severity.LOW,
            category="Security Headers",
            description="Content-Security-Policy script-src allows unsafe inline execution, eval, or wildcard origins, weakening XSS protection.",
            evidence="; ".join(f"{k} {' '.join(v)}" for k, v in directives.items() if k in ("default-src", "script-src"))[:160],
            remediation="Use per-request nonces with 'strict-dynamic' in script-src and remove 'unsafe-eval' and wildcard script sources.",
            location=target_url,
            cwe="CWE-693",
        )
    ]


def audit_security_headers(ctx: ScanContext) -> list[Finding]:
    """Audit browser security headers, CORS response configuration, and header disclosure."""
    headers = ctx.root_headers
    if not headers:
        return []

    findings: list[Finding] = []
    findings.extend(_audit_hsts(headers, ctx.target_url))
    findings.extend(_audit_csp(headers, ctx.target_url))

    csp_lower = headers.get("content-security-policy", "").lower()
    if "frame-ancestors" not in csp_lower and not headers.get("x-frame-options"):
        findings.append(
            Finding(
                rule_id="VH-HDR-005",
                title="Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                severity=Severity.LOW,
                category="Security Headers",
                description="Neither X-Frame-Options nor CSP frame-ancestors is configured, allowing the app to be embedded in third-party iframes.",
                evidence="X-Frame-Options and CSP frame-ancestors absent",
                remediation="Set X-Frame-Options: DENY and CSP frame-ancestors 'none' (or 'self').",
                location=ctx.target_url,
                cwe="CWE-1021",
            )
        )

    if headers.get("x-content-type-options", "").lower() != "nosniff":
        findings.append(
            Finding(
                rule_id="VH-HDR-006",
                title="Missing X-Content-Type-Options: nosniff",
                severity=Severity.LOW,
                category="Security Headers",
                description="Response omits X-Content-Type-Options: nosniff, permitting browser MIME sniffing.",
                evidence=f"x-content-type-options={headers.get('x-content-type-options', '<missing>')}",
                remediation="Add header X-Content-Type-Options: nosniff.",
                location=ctx.target_url,
                cwe="CWE-16",
            )
        )

    if not headers.get("referrer-policy"):
        findings.append(
            Finding(
                rule_id="VH-HDR-007",
                title="Missing Referrer-Policy Header",
                severity=Severity.INFO,
                category="Security Headers",
                description="Referrer-Policy is not explicitly configured.",
                evidence="Referrer-Policy header absent",
                remediation="Set Referrer-Policy: strict-origin-when-cross-origin.",
                location=ctx.target_url,
                cwe="CWE-200",
            )
        )

    if not headers.get("permissions-policy"):
        findings.append(
            Finding(
                rule_id="VH-HDR-008",
                title="Missing Permissions-Policy Header",
                severity=Severity.INFO,
                category="Security Headers",
                description="Permissions-Policy is not configured to restrict unused browser APIs (camera, microphone, geolocation).",
                evidence="Permissions-Policy header absent",
                remediation="Set Permissions-Policy: camera=(), microphone=(), geolocation=().",
                location=ctx.target_url,
                cwe="CWE-693",
            )
        )

    acao = headers.get("access-control-allow-origin", "").strip()
    acac = headers.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        findings.append(
            Finding(
                rule_id="VH-CORS-001",
                title="Permissive CORS Wildcard With Credentials Enabled",
                severity=Severity.HIGH,
                category="CORS Configuration",
                description="Response combines Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true.",
                evidence="ACAO=*, ACAC=true",
                remediation="Restrict Access-Control-Allow-Origin to explicit trusted origins rather than wildcards.",
                location=ctx.target_url,
                cwe="CWE-942",
            )
        )
    elif acao == "*":
        findings.append(
            Finding(
                rule_id="VH-CORS-002",
                title="Wildcard Access-Control-Allow-Origin Header",
                severity=Severity.INFO,
                category="CORS Configuration",
                description="Response sends Access-Control-Allow-Origin: *. Confirm no authenticated or private data is returned on wildcard CORS routes.",
                evidence="Access-Control-Allow-Origin: *",
                remediation="Limit CORS origins to trusted frontends for any authenticated endpoints.",
                location=ctx.target_url,
                cwe="CWE-942",
            )
        )

    powered_by = headers.get("x-powered-by", "")
    server_hdr = headers.get("server", "")
    if powered_by or VERSIONED_SERVER_RE.search(server_hdr):
        disclosed = ", ".join(
            part for part in (f"X-Powered-By: {powered_by}" if powered_by else "", f"Server: {server_hdr}" if VERSIONED_SERVER_RE.search(server_hdr) else "") if part
        )
        findings.append(
            Finding(
                rule_id="VH-HDR-009",
                title="Technology Stack Disclosed via Response Headers",
                severity=Severity.INFO,
                category="Information Disclosure",
                description="HTTP headers expose backend framework or server version metadata.",
                evidence=disclosed,
                remediation="Disable X-Powered-By (poweredByHeader: false in Next.js) and suppress server version banners.",
                location=ctx.target_url,
                cwe="CWE-200",
            )
        )

    return findings
