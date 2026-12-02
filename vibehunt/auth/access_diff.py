"""Read-only differential access-control checker comparing responses across sessions."""

import asyncio
import hashlib
from typing import Optional

from ..http_client import AuditClient
from ..models import Finding, ScanContext, Severity

PUBLIC_ROUTE_HINTS = ("health", "status", "ping", "version", "public", "config", "manifest")
USER_SCOPED_HINTS = ("user", "profile", "account", "me", "order", "invoice", "billing", "admin", "project", "dashboard", "settings")


def _body_digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()[:16]


def _is_likely_public(route: str) -> bool:
    lowered = route.lower()
    return any(hint in lowered for hint in PUBLIC_ROUTE_HINTS)


def _is_user_scoped(route: str) -> bool:
    lowered = route.lower()
    return any(hint in lowered for hint in USER_SCOPED_HINTS)


async def audit_access_diff(
    client: AuditClient,
    ctx: ScanContext,
    *,
    primary_headers: Optional[dict[str, str]] = None,
    secondary_headers: Optional[dict[str, str]] = None,
) -> list[Finding]:
    """Compare read-only GET JSON responses across primary vs secondary/anonymous headers.

    When primary_headers are provided (e.g., an authorized test account), each discovered
    user-scoped /api/* route is requested with primary_headers and compared against
    secondary_headers (or anonymous headers when secondary_headers is omitted).
    """
    if not primary_headers:
        return []

    candidate_routes = sorted(
        r for r in ctx.api_routes if not _is_likely_public(r) and _is_user_scoped(r)
    )[:20]
    if not candidate_routes:
        return []

    baseline_label = "secondary session" if secondary_headers else "unauthenticated request"
    compare_hdrs = secondary_headers or {}

    async def check_route(route: str) -> Finding | None:
        url = f"{ctx.target_url}{route}"
        primary_resp, compare_resp = await asyncio.gather(
            client.get(url, headers=primary_headers),
            client.get(url, headers=compare_hdrs),
        )
        if not primary_resp or not compare_resp:
            return None
        if primary_resp.status_code != 200 or compare_resp.status_code != 200:
            return None
        if "application/json" not in primary_resp.headers.get("content-type", "").lower():
            return None
        if len(primary_resp.content) < 20:
            return None

        primary_hash = _body_digest(primary_resp.content)
        compare_hash = _body_digest(compare_resp.content)
        if primary_hash != compare_hash:
            return None

        severity = Severity.HIGH if not secondary_headers else Severity.MEDIUM
        return Finding(
            rule_id="VH-DIFF-001",
            title=f"Identical JSON Response Across Sessions on {route}",
            severity=severity,
            category="Access Control Diff",
            description=(
                f"GET {route} returned byte-identical JSON for the primary authenticated session and "
                f"a {baseline_label}, indicating missing authentication or broken tenant/user isolation."
            ),
            evidence=f"HTTP 200 | sha256={primary_hash} ({len(primary_resp.content)} bytes) matched {baseline_label}",
            remediation="Enforce server-side session verification and scope queries strictly to the authenticated user ID.",
            location=url,
            cwe="CWE-639" if secondary_headers else "CWE-306",
            fix_prompt=f"Add strict session and ownership verification to {route} so unauthenticated or cross-user requests cannot retrieve identical user-scoped records.",
        )

    results = await asyncio.gather(*(check_route(r) for r in candidate_routes))
    return [f for f in results if f is not None]
