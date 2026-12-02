"""Optional Playwright headless browser discovery for JS-heavy SPAs."""

from typing import Optional
from urllib.parse import urlparse

from ..models import Finding, ScanContext, Severity, SourceArtifact
from .crawler import _extract_bundle_signals, _is_same_origin


async def crawl_with_browser(
    ctx: ScanContext,
    *,
    timeout_ms: int = 15000,
    extra_headers: Optional[dict[str, str]] = None,
    max_network_chunks: int = 30,
) -> list[Finding]:
    """Render target_url in headless Chromium to capture dynamic JS chunks, API calls, and Web Storage keys."""
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        ctx.module_errors["browser"] = (
            "Playwright is not installed. Run: pip install 'vibehunt[browser]' && playwright install chromium"
        )
        return []

    findings: list[Finding] = []
    seen_urls = set(ctx.js_urls)
    captured_chunks: list[tuple[str, str]] = []

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True)
        context = await browser.new_context(extra_http_headers=extra_headers or {})
        page = await context.new_page()

        async def on_response(response) -> None:
            url = response.url
            parsed = urlparse(url)
            if _is_same_origin(ctx.target_url, url) and parsed.path.startswith("/api/"):
                ctx.api_routes.add(parsed.path.rstrip("/"))
            if (
                len(captured_chunks) < max_network_chunks
                and url not in seen_urls
                and _is_same_origin(ctx.target_url, url)
                and parsed.path.endswith((".js", ".mjs"))
                and response.status == 200
            ):
                seen_urls.add(url)
                try:
                    body = await response.text()
                except Exception:
                    return
                if body and len(body) <= 2_000_000:
                    captured_chunks.append((url, body))

        page.on("response", on_response)
        await page.goto(ctx.target_url, wait_until="networkidle", timeout=timeout_ms)

        rendered_html = await page.content()
        storage_keys: dict[str, list[str]] = await page.evaluate(
            """() => ({
                local: Object.keys(window.localStorage || {}),
                session: Object.keys(window.sessionStorage || {})
            })"""
        )
        browser_cookies = await context.cookies()
        await browser.close()

    if rendered_html:
        ctx.artifacts.append(SourceArtifact(url=f"{ctx.target_url}#rendered", content=rendered_html, kind="html"))
        _extract_bundle_signals(ctx, rendered_html, ctx.target_url)

    for js_url, code in captured_chunks:
        ctx.js_urls.append(js_url)
        ctx.artifacts.append(SourceArtifact(url=js_url, content=code, kind="bundle"))
        _extract_bundle_signals(ctx, code, js_url)

    token_hints = ("token", "jwt", "auth", "session", "secret", "sb-")
    runtime_token_keys = [
        f"{store}:{key}"
        for store, keys in storage_keys.items()
        for key in keys
        if any(h in key.lower() for h in token_hints)
    ]
    if runtime_token_keys:
        findings.append(
            Finding(
                rule_id="VH-SPA-001",
                title="Runtime Auth Keys Detected in Browser Web Storage",
                severity=Severity.MEDIUM,
                category="SPA Runtime",
                description="Headless browser execution observed authentication or session keys stored in localStorage or sessionStorage at runtime.",
                evidence=f"keys=[{', '.join(runtime_token_keys[:8])}]",
                remediation="Prefer HttpOnly, Secure, SameSite cookies over Web Storage for session credentials.",
                location=ctx.target_url,
                cwe="CWE-922",
            )
        )

    for cookie in browser_cookies:
        name = str(cookie.get("name", ""))
        if not name:
            continue
        parts = [f"{name}=<redacted>"]
        if cookie.get("secure"):
            parts.append("Secure")
        if cookie.get("httpOnly"):
            parts.append("HttpOnly")
        if cookie.get("sameSite"):
            parts.append(f"SameSite={cookie['sameSite']}")
        serialized = "; ".join(parts)
        if serialized not in ctx.root_cookies:
            ctx.root_cookies.append(serialized)

    return findings
