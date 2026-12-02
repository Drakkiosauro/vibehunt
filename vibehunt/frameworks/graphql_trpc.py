"""GraphQL (introspection, IDE exposure, batching) and tRPC endpoint auditor."""

import asyncio

from ..http_client import AuditClient
from ..models import Finding, ScanContext, Severity

COMMON_GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/v1/graphql", "/gql")
GRAPHQL_IDE_PATHS = ("/graphiql", "/graphql/playground", "/playground")

INTROSPECTION_QUERY = (
    "{ __schema { queryType { name } mutationType { name } "
    "types { name kind } } }"
)


async def _audit_graphql_endpoint(client: AuditClient, url: str) -> list[Finding]:
    findings: list[Finding] = []
    probe = await client.post(url, json_body={"query": "{__typename}"})
    if not probe or probe.status_code != 200:
        return findings

    try:
        probe_json = probe.json()
    except ValueError:
        return findings

    if not isinstance(probe_json, dict) or ("data" not in probe_json and "errors" not in probe_json):
        return findings

    typename = (probe_json.get("data") or {}).get("__typename", "unknown")

    intro_resp = await client.post(url, json_body={"query": INTROSPECTION_QUERY})
    if intro_resp and intro_resp.status_code == 200:
        try:
            intro_data = intro_resp.json()
        except ValueError:
            intro_data = {}
        schema = (intro_data.get("data") or {}).get("__schema") if isinstance(intro_data, dict) else None
        if isinstance(schema, dict):
            user_types = [
                t.get("name", "")
                for t in (schema.get("types") or [])
                if isinstance(t, dict) and not str(t.get("name", "")).startswith("__")
            ]
            has_mutations = bool((schema.get("mutationType") or {}).get("name"))
            findings.append(
                Finding(
                    rule_id="VH-GQL-001",
                    title="GraphQL Schema Introspection Enabled in Production",
                    severity=Severity.MEDIUM,
                    category="GraphQL",
                    description="Unauthenticated GraphQL introspection exposes the full API schema, types, and mutation surface.",
                    evidence=f"root={typename} | types={len(user_types)} ({', '.join(user_types[:8])}) | mutations={has_mutations}",
                    remediation="Disable introspection in production GraphQL server configuration and enforce field-level authorization.",
                    location=url,
                    cwe="CWE-200",
                    fix_prompt="Disable GraphQL introspection in production (introspection: false) and add authentication checks to resolvers.",
                )
            )

    batch_resp = await client.post(
        url,
        json_body=[{"query": "{__typename}"}, {"query": "{__typename}"}],
    )
    if batch_resp and batch_resp.status_code == 200:
        try:
            batch_data = batch_resp.json()
        except ValueError:
            batch_data = None
        if isinstance(batch_data, list) and len(batch_data) == 2:
            findings.append(
                Finding(
                    rule_id="VH-GQL-002",
                    title="GraphQL Query Batching Enabled",
                    severity=Severity.MEDIUM,
                    category="GraphQL",
                    description="GraphQL endpoint executes batched query arrays in a single HTTP request, which can bypass per-request rate limits or amplify resolver cost.",
                    evidence="POST array of 2 queries returned 2 results",
                    remediation="Disable query batching or enforce per-operation rate limiting and complexity caps.",
                    location=url,
                    cwe="CWE-770",
                )
            )

    return findings


async def _check_graphql_ide(client: AuditClient, base_url: str, path: str) -> Finding | None:
    url = f"{base_url}{path}"
    resp = await client.get(url)
    if not resp or resp.status_code != 200:
        return None
    body = resp.text.lower()
    if any(marker in body for marker in ("graphiql", "graphql playground", "apollo sandbox")):
        return Finding(
            rule_id="VH-GQL-003",
            title=f"Public GraphQL IDE Exposed at {path}",
            severity=Severity.LOW,
            category="GraphQL",
            description="Interactive GraphQL developer IDE is publicly accessible in production.",
            evidence=f"GET {path} -> HTTP 200",
            remediation="Disable GraphiQL/Playground routes outside local development environments.",
            location=url,
            cwe="CWE-489",
        )
    return None


async def _audit_trpc(client: AuditClient, base_url: str, procedure_path: str) -> Finding | None:
    url = f"{base_url}{procedure_path}"
    resp = await client.get(url)
    if not resp or resp.status_code != 200:
        return None
    if "application/json" not in resp.headers.get("content-type", "").lower():
        return None
    if '"result"' in resp.text:
        return Finding(
            rule_id="VH-TRPC-001",
            title=f"Unauthenticated tRPC Procedure Accessible: {procedure_path}",
            severity=Severity.MEDIUM,
            category="tRPC",
            description="A tRPC endpoint returned a successful JSON result without session cookies or auth headers.",
            evidence=f"GET {procedure_path} -> HTTP 200",
            remediation="Use protectedProcedure middleware instead of publicProcedure for non-public endpoints.",
            location=url,
            cwe="CWE-306",
        )
    return None


async def audit_graphql_trpc(client: AuditClient, ctx: ScanContext) -> list[Finding]:
    """Check GraphQL introspection, batching, exposed IDEs, and unauthenticated tRPC procedures."""
    findings: list[Finding] = []
    gql_paths = sorted(set(COMMON_GRAPHQL_PATHS) | set(ctx.graphql_endpoints))

    gql_results, ide_results, trpc_results = await asyncio.gather(
        asyncio.gather(*(_audit_graphql_endpoint(client, f"{ctx.target_url}{p}") for p in gql_paths)),
        asyncio.gather(*(_check_graphql_ide(client, ctx.target_url, p) for p in GRAPHQL_IDE_PATHS)),
        asyncio.gather(*(_audit_trpc(client, ctx.target_url, p) for p in sorted(ctx.trpc_procedures)[:15])),
    )

    for group in gql_results:
        findings.extend(group)
    findings.extend(f for f in ide_results if f is not None)
    findings.extend(f for f in trpc_results if f is not None)
    return findings
