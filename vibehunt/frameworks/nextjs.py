"""Next.js Server Actions, REST /api/* routes, Mass Assignment, IDOR, and stack-trace auditor."""

import asyncio
import re

from ..http_client import AuditClient
from ..models import Finding, ScanContext, Severity

SENSITIVE_DEFAULT_APIS = (
    "/api/users",
    "/api/admin",
    "/api/debug",
    "/api/config",
    "/api/env",
    "/api/export",
    "/api/settings",
)

SENSITIVE_JSON_KEYS = {
    "email",
    "password",
    "passwordhash",
    "token",
    "secret",
    "apikey",
    "role",
    "isadmin",
    "users",
    "phone",
    "ssn",
    "cpf",
}

STACK_TRACE_RE = re.compile(
    r"(?:PrismaClient\w*Error|PostgresError|SQLITE_ERROR|at\s+\S+\s+\(/[^\n]+node_modules/|Traceback \(most recent call last\):)",
    re.IGNORECASE,
)

PRIVILEGE_FIELD_PAYLOAD_RE = re.compile(
    r"""(?:fetch|axios\.(?:post|put|patch))\([^)]*["'](/api/[^"']+)["'][^;]{0,350}?(?:isAdmin|is_admin|role|subscription_tier|credits|is_pro|plan)\s*:""",
    re.IGNORECASE | re.DOTALL,
)

CLIENT_ID_QUERY_RE = re.compile(
    r"""["'](/api/(?:user|users|profile|invoice|invoices|order|orders|account|document|documents|project|projects)[^"']*(?:\?[^"']*id=|/\$\{[^}]*id[^}]*\}))["']""",
    re.IGNORECASE,
)


def _find_sensitive_keys(payload: object) -> list[str]:
    found: set[str] = set()
    if isinstance(payload, dict):
        for k, v in payload.items():
            if str(k).lower() in SENSITIVE_JSON_KEYS:
                found.add(str(k))
            if isinstance(v, (dict, list)):
                found.update(_find_sensitive_keys(v))
    elif isinstance(payload, list) and payload:
        found.update(_find_sensitive_keys(payload[0]))
    return sorted(found)


def _analyze_client_patterns(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    for artifact in ctx.artifacts:
        if artifact.kind == "html":
            continue
        loc = f"{artifact.url} -> {artifact.original_path}" if artifact.original_path else artifact.url

        for match in PRIVILEGE_FIELD_PAYLOAD_RE.finditer(artifact.content):
            route = match.group(1)
            findings.append(
                Finding(
                    rule_id="VH-API-003",
                    title=f"Client Sends Privilege/Billing Fields to {route}",
                    severity=Severity.MEDIUM,
                    category="Mass Assignment Risk",
                    description="Client code includes sensitive attributes (role, isAdmin, plan, or credits) directly inside API request payloads. AI-generated handlers often pass req.json() straight to database updates.",
                    evidence=match.group(0)[:140].replace("\n", " "),
                    remediation="Whitelist allowed mutable fields on the server (e.g. Zod .pick()) and never trust role/plan/credit fields from client payloads.",
                    location=loc,
                    cwe="CWE-915",
                    fix_prompt=f"Audit {route} on the server to validate request bodies with an explicit Zod schema that strips privilege fields (role, isAdmin, plan, credits).",
                )
            )

        for match in CLIENT_ID_QUERY_RE.finditer(artifact.content):
            route_pattern = match.group(1)
            findings.append(
                Finding(
                    rule_id="VH-API-004",
                    title=f"Direct Object Identifier Parameter in {route_pattern}",
                    severity=Severity.LOW,
                    category="IDOR Surface",
                    description="Client fetches a user-scoped resource via a client-supplied ID parameter. Confirm server-side ownership enforcement.",
                    evidence=route_pattern,
                    remediation="Verify that the authenticated session user owns the requested resource ID before returning or modifying it.",
                    location=loc,
                    cwe="CWE-639",
                )
            )
    return findings


async def _probe_api_route(client: AuditClient, base_url: str, route: str) -> list[Finding]:
    url = f"{base_url}{route}"
    resp = await client.get(url)
    if not resp:
        return []

    findings: list[Finding] = []
    content_type = resp.headers.get("content-type", "").lower()

    if resp.status_code >= 500 and STACK_TRACE_RE.search(resp.text):
        match = STACK_TRACE_RE.search(resp.text)
        findings.append(
            Finding(
                rule_id="VH-API-002",
                title=f"Verbose Server Error / Stack Trace Exposed at {route}",
                severity=Severity.MEDIUM,
                category="Information Disclosure",
                description="API route returned internal stack trace or database error details in production.",
                evidence=match.group(0)[:120] if match else f"HTTP {resp.status_code}",
                remediation="Return generic error messages in production and log stack traces server-side only.",
                location=url,
                cwe="CWE-209",
            )
        )

    if resp.status_code == 200 and "application/json" in content_type:
        try:
            body = resp.json()
        except ValueError:
            return findings
        if body in (None, {}, []):
            return findings

        sensitive_keys = _find_sensitive_keys(body)
        if sensitive_keys:
            findings.append(
                Finding(
                    rule_id="VH-API-001",
                    title=f"Unauthenticated API Route Returns Sensitive Fields: {route}",
                    severity=Severity.HIGH,
                    category="Broken Access Control",
                    description=f"GET {route} succeeded without authentication and returned JSON containing sensitive keys.",
                    evidence=f"HTTP 200 | keys=[{', '.join(sensitive_keys[:10])}]",
                    remediation="Require verified authentication and role/ownership checks before returning data from this endpoint.",
                    location=url,
                    cwe="CWE-306",
                    cvss_score=8.2,
                    cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
                    fix_prompt=f"Add server-side session authentication and field filtering to {route} so unauthenticated callers receive HTTP 401.",
                )
            )
    return findings


async def audit_nextjs_and_apis(client: AuditClient, ctx: ScanContext) -> list[Finding]:
    """Audit discovered REST /api/* routes, Next.js Server Actions, and client Mass Assignment / IDOR hints."""
    findings = _analyze_client_patterns(ctx)

    candidates = sorted((set(ctx.api_routes) | set(SENSITIVE_DEFAULT_APIS)) - set(ctx.trpc_procedures))
    results = await asyncio.gather(*(_probe_api_route(client, ctx.target_url, route) for route in candidates[:35]))
    for group in results:
        findings.extend(group)

    if ctx.server_action_ids:
        sample = ", ".join(sorted(ctx.server_action_ids)[:5])
        findings.append(
            Finding(
                rule_id="VH-NEXT-001",
                title=f"Next.js Server Actions Exposed ({len(ctx.server_action_ids)} Action IDs)",
                severity=Severity.INFO,
                category="Next.js Server Actions",
                description="Next.js Server Actions are publicly callable POST endpoints via the Next-Action header. Every 'use server' function must independently verify authentication and validate inputs.",
                evidence=f"sample_ids=[{sample}]",
                remediation="Verify session/authorization and validate arguments with Zod at the top of every Server Action rather than relying on page-level middleware.",
                location=ctx.target_url,
                cwe="CWE-862",
            )
        )

    return findings
