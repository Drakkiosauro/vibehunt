"""Audit orchestration engine wiring discovery and concurrent security modules."""

import asyncio
import time
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional

from .ai import audit_ai_endpoints
from .analyzers import audit_supply_chain, scan_secrets
from .auth import audit_access_diff, audit_auth_and_session
from .baas import audit_other_baas, audit_supabase
from .discovery import analyze_sourcemaps, crawl_target, crawl_with_browser, fingerprint_stack
from .endpoints import audit_fetch_and_upload_surfaces
from .frameworks import audit_graphql_trpc, audit_nextjs_and_apis
from .http_client import AuditClient
from .infra import audit_security_headers
from .logic import audit_payment_logic
from .models import Finding, ScanContext, ScanReport
from .scoring import calculate_risk_score, deduplicate_and_sort


@dataclass(frozen=True)
class ModuleSpec:
    name: str
    description: str


AVAILABLE_MODULES: list[ModuleSpec] = [
    ModuleSpec("sourcemaps", "Discover exposed .js.map files, reconstruct sources, mine risky TODO comments"),
    ModuleSpec("secrets", "Scan JS bundles and source maps for leaked credentials, service_role JWTs, high-entropy literals"),
    ModuleSpec("supply_chain", "Inspect third-party CDN scripts, missing SRI hashes, and OSV.dev npm advisories"),
    ModuleSpec("supabase", "Read-only PostgREST schema, RLS SELECT checks, Auth settings, Storage buckets, Edge Function refs"),
    ModuleSpec("other_baas", "Read-only posture checks for Firebase RTDB/Firestore, PocketBase, Convex, and Appwrite"),
    ModuleSpec("nextjs", "REST /api/* access checks, verbose stack traces, Mass Assignment / IDOR hints, Server Actions"),
    ModuleSpec("graphql_trpc", "GraphQL introspection, batching, exposed GraphiQL/Playground IDEs, and tRPC routes"),
    ModuleSpec("auth", "Cookie security attributes, Web Storage token persistence, client-side admin gates, redirects"),
    ModuleSpec("access_diff", "Compare read-only GET JSON responses across primary vs secondary/anonymous sessions"),
    ModuleSpec("payments", "Client-supplied checkout price/credit parameters and payment webhook inventory"),
    ModuleSpec("surfaces", "Inventory of server-side URL fetch/proxy routes and file upload endpoints"),
    ModuleSpec("ai", "Browser-side LLM SDK flags (dangerouslyAllowBrowser), direct provider URLs, AI route inventory"),
    ModuleSpec("headers", "HSTS, CSP directives, clickjacking headers, nosniff, Referrer/Permissions Policy, CORS, stack banners"),
]

ALL_MODULE_NAMES = {m.name for m in AVAILABLE_MODULES}


def resolve_enabled_modules(
    only: Optional[list[str]] = None,
    exclude: Optional[list[str]] = None,
) -> set[str]:
    """Validate and resolve the final set of module names to run."""
    selected = set(only) if only else set(ALL_MODULE_NAMES)
    unknown = selected - ALL_MODULE_NAMES
    if unknown:
        raise ValueError(f"Unknown module(s): {', '.join(sorted(unknown))}")
    if exclude:
        unknown_excl = set(exclude) - ALL_MODULE_NAMES
        if unknown_excl:
            raise ValueError(f"Unknown excluded module(s): {', '.join(sorted(unknown_excl))}")
        selected -= set(exclude)
    return selected


async def _run_guarded(
    name: str,
    coro: Awaitable[list[Finding]],
    ctx: ScanContext,
) -> list[Finding]:
    try:
        return await coro
    except Exception as exc:  # Isolate single-module failures so the rest of the audit completes.
        ctx.module_errors[name] = str(exc)
        return []


async def _to_async(fn: Callable[[], list[Finding]]) -> list[Finding]:
    return fn()


async def run_audit(
    target_url: str,
    *,
    timeout: float = 10.0,
    concurrency: int = 10,
    max_chunks: int = 40,
    max_pages: int = 8,
    use_browser: bool = False,
    offline_osv: bool = False,
    verify_ssl: bool = True,
    extra_headers: Optional[dict[str, str]] = None,
    compare_headers: Optional[dict[str, str]] = None,
    only_modules: Optional[list[str]] = None,
    exclude_modules: Optional[list[str]] = None,
    transport=None,
) -> ScanReport:
    """Execute discovery and all selected audit modules against target_url."""
    enabled = resolve_enabled_modules(only_modules, exclude_modules)
    started_at = ScanReport.now_iso()
    t0 = time.perf_counter()

    async with AuditClient(
        timeout=timeout,
        concurrency=concurrency,
        extra_headers=extra_headers,
        verify_ssl=verify_ssl,
        transport=transport,
    ) as client:
        ctx = await crawl_target(client, target_url, max_chunks=max_chunks, max_pages=max_pages)

        collected: list[Finding] = []
        if use_browser:
            collected.extend(
                await _run_guarded(
                    "browser",
                    crawl_with_browser(
                        ctx,
                        timeout_ms=int(timeout * 1000),
                        extra_headers=extra_headers,
                    ),
                    ctx,
                )
            )

        fingerprint_stack(ctx)

        # Run sourcemaps before static analyzers so reconstructed TypeScript/React files are scanned too.
        if "sourcemaps" in enabled:
            collected.extend(await _run_guarded("sourcemaps", analyze_sourcemaps(client, ctx), ctx))

        tasks: list[Awaitable[list[Finding]]] = []
        if "secrets" in enabled:
            tasks.append(_run_guarded("secrets", _to_async(lambda: scan_secrets(ctx)), ctx))
        if "supply_chain" in enabled:
            tasks.append(
                _run_guarded(
                    "supply_chain",
                    audit_supply_chain(client, ctx, enable_osv=not offline_osv),
                    ctx,
                )
            )
        if "supabase" in enabled:
            tasks.append(_run_guarded("supabase", audit_supabase(client, ctx), ctx))
        if "other_baas" in enabled:
            tasks.append(_run_guarded("other_baas", audit_other_baas(client, ctx), ctx))
        if "nextjs" in enabled:
            tasks.append(_run_guarded("nextjs", audit_nextjs_and_apis(client, ctx), ctx))
        if "graphql_trpc" in enabled:
            tasks.append(_run_guarded("graphql_trpc", audit_graphql_trpc(client, ctx), ctx))
        if "auth" in enabled:
            tasks.append(_run_guarded("auth", _to_async(lambda: audit_auth_and_session(ctx)), ctx))
        if "payments" in enabled:
            tasks.append(_run_guarded("payments", _to_async(lambda: audit_payment_logic(ctx)), ctx))
        if "surfaces" in enabled:
            tasks.append(_run_guarded("surfaces", _to_async(lambda: audit_fetch_and_upload_surfaces(ctx)), ctx))
        if "ai" in enabled:
            tasks.append(_run_guarded("ai", _to_async(lambda: audit_ai_endpoints(ctx)), ctx))
        if "headers" in enabled:
            tasks.append(_run_guarded("headers", _to_async(lambda: audit_security_headers(ctx)), ctx))

        for group in await asyncio.gather(*tasks):
            collected.extend(group)

        extra_requests = 0
        # Use a clean headerless client for differential checks so session headers never bleed across requests.
        if "access_diff" in enabled and extra_headers:
            async with AuditClient(
                timeout=timeout,
                concurrency=concurrency,
                verify_ssl=verify_ssl,
                transport=transport,
            ) as diff_client:
                collected.extend(
                    await _run_guarded(
                        "access_diff",
                        audit_access_diff(
                            diff_client,
                            ctx,
                            primary_headers=extra_headers,
                            secondary_headers=compare_headers,
                        ),
                        ctx,
                    )
                )
                extra_requests = diff_client.requests_made

        findings = deduplicate_and_sort(collected)
        risk_score, risk_grade = calculate_risk_score(findings)
        duration = round(time.perf_counter() - t0, 2)

        return ScanReport(
            target_url=ctx.target_url,
            started_at=started_at,
            duration_seconds=duration,
            requests_made=client.requests_made + extra_requests,
            bundles_analyzed=len(ctx.js_urls),
            sourcemaps_analyzed=len(ctx.sourcemap_urls),
            stack=ctx.stack,
            risk_score=risk_score,
            risk_grade=risk_grade,
            findings=findings,
            module_errors=ctx.module_errors,
        )
