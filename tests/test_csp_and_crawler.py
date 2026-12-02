"""Tests for directive-aware CSP parsing and internal subpage chunk crawling."""

import httpx

from vibehunt.discovery.crawler import crawl_target
from vibehunt.http_client import AuditClient
from vibehunt.infra.misconfigs import audit_security_headers
from vibehunt.models import ScanContext


def test_csp_nonce_with_style_unsafe_inline_does_not_false_positive() -> None:
    ctx = ScanContext(
        target_url="https://hardened.test",
        root_headers={
            "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
            "content-security-policy": (
                "default-src 'self'; "
                "script-src 'self' 'nonce-abc123' 'strict-dynamic'; "
                "style-src 'self' 'unsafe-inline'; "
                "frame-ancestors 'none'"
            ),
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "camera=(), microphone=()",
        },
    )
    findings = audit_security_headers(ctx)
    assert findings == []


def test_csp_flags_unsafe_inline_in_script_src_without_nonce() -> None:
    ctx = ScanContext(
        target_url="https://weak.test",
        root_headers={
            "strict-transport-security": "max-age=63072000; includeSubDomains",
            "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
            "permissions-policy": "geolocation=()",
        },
    )
    findings = audit_security_headers(ctx)
    assert [f.rule_id for f in findings] == ["VH-HDR-004"]


async def test_crawler_discovers_subpage_js_chunks_and_cookies() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://app.test":
            return httpx.Response(
                200,
                text='<a href="/login">Login</a><script src="/assets/home.js"></script>',
                headers={"Content-Type": "text/html"},
            )
        if url == "https://app.test/login":
            return httpx.Response(
                200,
                text='<script src="/assets/login.js"></script>',
                headers={"Content-Type": "text/html", "Set-Cookie": "auth_sid=xyz; Path=/"},
            )
        if url == "https://app.test/assets/home.js":
            return httpx.Response(200, text="console.log('home');")
        if url == "https://app.test/assets/login.js":
            return httpx.Response(200, text="fetch('/api/login');")
        return httpx.Response(404)

    async with AuditClient(transport=httpx.MockTransport(handler)) as client:
        ctx = await crawl_target(client, "https://app.test", max_pages=5)

    assert "https://app.test/assets/login.js" in ctx.js_urls
    assert "/api/login" in ctx.api_routes
    assert any("auth_sid=xyz" in c for c in ctx.root_cookies)
