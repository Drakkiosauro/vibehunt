"""Non-destructive Supabase auditor: PostgREST schema, RLS read checks, Auth, Storage, Edge Functions."""

import asyncio
import re

from ..http_client import AuditClient
from ..models import Finding, ScanContext, Severity

SENSITIVE_COLUMNS = {
    "email",
    "phone",
    "phone_number",
    "password",
    "password_hash",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "secret",
    "cpf",
    "ssn",
    "address",
    "stripe_customer_id",
    "stripe_id",
    "payment_method",
    "role",
    "is_admin",
    "credits",
    "balance",
}

EDGE_FN_RE = re.compile(
    r"""functions\.invoke\(\s*["']([a-zA-Z0-9_-]+)["']|/functions/v1/([a-zA-Z0-9_-]+)"""
)


def _extract_edge_functions(ctx: ScanContext) -> set[str]:
    names: set[str] = set()
    for artifact in ctx.artifacts:
        for fn_a, fn_b in EDGE_FN_RE.findall(artifact.content):
            name = fn_a or fn_b
            if name:
                names.add(name)
    return names


def _parse_total_count(content_range: str) -> str:
    if "/" not in content_range:
        return "unknown"
    return content_range.rsplit("/", 1)[-1]


async def _audit_table_rls(
    client: AuditClient,
    base_url: str,
    headers: dict[str, str],
    table: str,
) -> Finding | None:
    req_headers = {**headers, "Prefer": "count=exact"}
    url = f"{base_url}/rest/v1/{table}?select=*&limit=1"
    resp = await client.get(url, headers=req_headers)
    if not resp or resp.status_code != 200:
        return None

    try:
        rows = resp.json()
    except ValueError:
        return None

    if not isinstance(rows, list) or not rows:
        return None

    columns = list(rows[0].keys()) if isinstance(rows[0], dict) else []
    sensitive_hits = [col for col in columns if col.lower() in SENSITIVE_COLUMNS]
    total_rows = _parse_total_count(resp.headers.get("content-range", ""))

    severity = Severity.CRITICAL if sensitive_hits else Severity.HIGH
    cvss = 9.1 if sensitive_hits else 7.5
    vector = (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
        if sensitive_hits
        else "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
    )

    col_summary = ", ".join(columns[:10])
    sens_note = f" | sensitive columns: {', '.join(sensitive_hits)}" if sensitive_hits else ""
    return Finding(
        rule_id="VH-SUPA-002",
        title=f"Anonymous Read Allowed on Supabase Table '{table}'",
        severity=severity,
        category="Supabase RLS",
        description=(
            f"Table '{table}' returns data to unauthenticated callers using the public anon key "
            "(Row Level Security disabled or overly permissive policy such as USING (true))."
        ),
        evidence=f"rows={total_rows} | columns=[{col_summary}]{sens_note}",
        remediation=(
            f"Run ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY; and replace public SELECT "
            "policies with owner-scoped rules using auth.uid()."
        ),
        location=f"{base_url}/rest/v1/{table}",
        cwe="CWE-862",
        cvss_score=cvss,
        cvss_vector=vector,
        fix_prompt=(
            f"Enable Row Level Security on Supabase table '{table}' and restrict SELECT/INSERT/UPDATE/DELETE "
            "policies so users can only access rows where auth.uid() matches the record owner."
        ),
    )


async def _audit_auth_settings(
    client: AuditClient, base_url: str, headers: dict[str, str]
) -> list[Finding]:
    findings: list[Finding] = []
    url = f"{base_url}/auth/v1/settings"
    resp = await client.get(url, headers=headers)
    if not resp or resp.status_code != 200:
        return findings

    try:
        settings = resp.json()
    except ValueError:
        return findings

    if not isinstance(settings, dict):
        return findings

    signup_open = not bool(settings.get("disable_signup", False))
    autoconfirm = bool(settings.get("mailer_autoconfirm", False))
    if signup_open and autoconfirm:
        findings.append(
            Finding(
                rule_id="VH-SUPA-003",
                title="Supabase Auth Auto-Confirms Signups Without Email Verification",
                severity=Severity.MEDIUM,
                category="Supabase Auth",
                description="Public signup is enabled with mailer_autoconfirm=true, allowing unverified accounts to immediately obtain valid JWT sessions.",
                evidence="disable_signup=false, mailer_autoconfirm=true",
                remediation="Enable email confirmation in Supabase Authentication -> Providers -> Email.",
                location=url,
                cwe="CWE-287",
                fix_prompt="Enable email confirmation in Supabase Auth settings (disable mailer_autoconfirm) to prevent unverified account creation.",
            )
        )
    return findings


async def _audit_storage(
    client: AuditClient, base_url: str, headers: dict[str, str]
) -> list[Finding]:
    findings: list[Finding] = []
    url = f"{base_url}/storage/v1/bucket"
    resp = await client.get(url, headers=headers)
    if not resp or resp.status_code != 200:
        return findings

    try:
        buckets = resp.json()
    except ValueError:
        return findings

    if not isinstance(buckets, list) or not buckets:
        return findings

    public_names = [b.get("name", "unknown") for b in buckets if isinstance(b, dict) and b.get("public")]
    all_names = [b.get("name", "unknown") for b in buckets if isinstance(b, dict)]
    findings.append(
        Finding(
            rule_id="VH-SUPA-004",
            title="Supabase Storage Buckets Enumerable Anonymously",
            severity=Severity.MEDIUM if public_names else Severity.LOW,
            category="Supabase Storage",
            description="Storage bucket metadata is readable with the public anon key.",
            evidence=f"buckets=[{', '.join(all_names[:10])}] | public=[{', '.join(public_names[:10])}]",
            remediation="Set sensitive buckets to private and enforce RLS policies on storage.objects.",
            location=url,
            cwe="CWE-200",
        )
    )
    return findings


async def audit_supabase(client: AuditClient, ctx: ScanContext) -> list[Finding]:
    """Run read-only security checks against a Supabase backend extracted from client bundles."""
    findings: list[Finding] = []
    if not ctx.supabase_url or not ctx.supabase_anon_key:
        return findings

    base_url = ctx.supabase_url.rstrip("/")
    headers = {
        "apikey": ctx.supabase_anon_key,
        "Authorization": f"Bearer {ctx.supabase_anon_key}",
    }

    rest_root = f"{base_url}/rest/v1/"
    schema_resp = await client.get(rest_root, headers=headers)
    tables: list[str] = []
    rpcs: list[str] = []

    if schema_resp and schema_resp.status_code == 200:
        try:
            spec = schema_resp.json()
        except ValueError:
            spec = {}
        paths = list(spec.get("paths", {}).keys()) if isinstance(spec, dict) else []
        tables = [p.lstrip("/") for p in paths if p != "/" and not p.startswith("/rpc/")]
        rpcs = [p.removeprefix("/rpc/") for p in paths if p.startswith("/rpc/")]

        if tables or rpcs:
            findings.append(
                Finding(
                    rule_id="VH-SUPA-001",
                    title="Supabase PostgREST OpenAPI Schema Exposed",
                    severity=Severity.INFO,
                    category="Supabase Schema",
                    description=f"PostgREST root exposed {len(tables)} table(s) and {len(rpcs)} RPC function(s).",
                    evidence=f"tables=[{', '.join(tables[:12])}] rpcs=[{', '.join(rpcs[:8])}]",
                    remediation="Ensure every exposed table and SECURITY DEFINER RPC enforces strict RLS and auth.uid() checks.",
                    location=rest_root,
                    cwe="CWE-200",
                )
            )

    table_checks = [_audit_table_rls(client, base_url, headers, t) for t in tables[:30]]
    auth_task = _audit_auth_settings(client, base_url, headers)
    storage_task = _audit_storage(client, base_url, headers)

    table_results, auth_findings, storage_findings = await asyncio.gather(
        asyncio.gather(*table_checks),
        auth_task,
        storage_task,
    )
    findings.extend(f for f in table_results if f is not None)
    findings.extend(auth_findings)
    findings.extend(storage_findings)

    edge_fns = _extract_edge_functions(ctx)
    if edge_fns:
        findings.append(
            Finding(
                rule_id="VH-SUPA-005",
                title=f"Supabase Edge Functions Referenced in Client ({len(edge_fns)})",
                severity=Severity.INFO,
                category="Supabase Edge Functions",
                description="Client code invokes Supabase Edge Functions. Confirm each function validates the Authorization JWT and does not deploy with --no-verify-jwt unless intentionally public.",
                evidence=f"functions=[{', '.join(sorted(edge_fns)[:10])}]",
                remediation="Verify JWT validation and ownership checks inside every Edge Function handler.",
                location=f"{base_url}/functions/v1/",
            )
        )

    return findings
