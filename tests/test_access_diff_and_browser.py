"""Tests for differential access-control checks and optional Playwright fallback."""

import httpx

from vibehunt.engine import run_audit
from vibehunt.models import Severity


async def test_access_diff_flags_missing_auth_and_cross_user_leak_without_false_positives() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        auth = request.headers.get("authorization", "")

        if url == "https://saas.test":
            return httpx.Response(
                200,
                text='<script src="/assets/app.js"></script>',
                headers={"Content-Type": "text/html"},
            )
        if url == "https://saas.test/assets/app.js":
            return httpx.Response(
                200,
                text=(
                    'fetch("/api/account/leaked");\n'
                    'fetch("/api/profile/isolated");\n'
                    'fetch("/api/health");\n'
                ),
            )
        if url == "https://saas.test/api/account/leaked":
            return httpx.Response(
                200,
                json={"id": "u1", "email": "alice@saas.test", "plan": "pro"},
            )
        if url == "https://saas.test/api/profile/isolated":
            if auth == "Bearer token-user-a":
                return httpx.Response(200, json={"id": "u1", "email": "alice@saas.test"})
            if auth == "Bearer token-user-b":
                return httpx.Response(200, json={"id": "u2", "email": "bob@saas.test"})
            return httpx.Response(401, json={"error": "unauthorized"})
        if url == "https://saas.test/api/health":
            return httpx.Response(200, json={"ok": True, "service": "saas-api"})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)

    # Compare User A vs unauthenticated
    report_unauth = await run_audit(
        "https://saas.test",
        only_modules=["access_diff"],
        extra_headers={"Authorization": "Bearer token-user-a"},
        transport=transport,
    )
    assert len(report_unauth.findings) == 1
    assert report_unauth.findings[0].rule_id == "VH-DIFF-001"
    assert report_unauth.findings[0].severity == Severity.HIGH
    assert "/api/account/leaked" in report_unauth.findings[0].location

    # Compare User A vs User B (isolated profile differs, leaked route matches)
    report_dual = await run_audit(
        "https://saas.test",
        only_modules=["access_diff"],
        extra_headers={"Authorization": "Bearer token-user-a"},
        compare_headers={"Authorization": "Bearer token-user-b"},
        transport=transport,
    )
    assert len(report_dual.findings) == 1
    assert report_dual.findings[0].rule_id == "VH-DIFF-001"
    assert report_dual.findings[0].severity == Severity.MEDIUM
    assert "/api/account/leaked" in report_dual.findings[0].location


async def test_browser_flag_degrades_gracefully_when_playwright_absent() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://spa.test":
            return httpx.Response(200, text="<html><body>SPA</body></html>", headers={"Content-Type": "text/html"})
        return httpx.Response(404)

    report = await run_audit(
        "https://spa.test",
        only_modules=["headers"],
        use_browser=True,
        transport=httpx.MockTransport(handler),
    )
    assert report.target_url == "https://spa.test"
    # Either Playwright ran cleanly or recorded an actionable install hint in module_errors
    assert "browser" not in report.module_errors or "Playwright" in report.module_errors["browser"]
