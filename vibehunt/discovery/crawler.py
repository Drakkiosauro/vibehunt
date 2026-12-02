"""Entrypoint crawling, JS chunk discovery, and client-side config extraction."""

import asyncio
import base64
import json
import re
from urllib.parse import urljoin, urlparse

from ..http_client import AuditClient
from ..models import FirebaseConfig, ScanContext, SourceArtifact

SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)
LINK_PRELOAD_JS_RE = re.compile(
    r'<link[^>]+href=["\']([^"\']+\.m?js(?:\?[^"\']*)?)["\']', re.IGNORECASE
)
ANCHOR_HREF_RE = re.compile(r'<a[^>]+href=["\']([^"\'#]+)["\']', re.IGNORECASE)
INLINE_CHUNK_RE = re.compile(
    r'["\']((?:/_next/static/|/assets/|/_nuxt/|/static/js/)[^"\'\\]+\.m?js)["\']'
)
STATIC_ASSET_EXTS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif",
    ".css", ".js", ".mjs", ".map", ".woff", ".woff2", ".ttf", ".eot",
    ".pdf", ".zip", ".xml", ".json", ".txt", ".mp4", ".mp3",
)
NEXT_BUILD_MANIFEST_RE = re.compile(r'["\'](/[^"\']*_buildManifest\.js)["\']')
SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
ROBOTS_PATH_RE = re.compile(r"^(?:Disallow|Allow):\s*(/\S+)", re.IGNORECASE | re.MULTILINE)

SUPABASE_URL_RE = re.compile(r"https://[a-z0-9]{15,28}\.supabase\.co")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
CONVEX_URL_RE = re.compile(r"https://[a-z0-9-]+\.convex\.(?:cloud|site)")
POCKETBASE_RE = re.compile(r'["\'](https?://[^"\']+/api/collections)["\']')
APPWRITE_RE = re.compile(r'["\'](https?://[^"\']+/v1)["\']')

FIREBASE_BLOCK_RE = re.compile(
    r'apiKey["\'\s:]+["\'](AIza[0-9A-Za-z_-]{35})["\']'
)
FIREBASE_PROJECT_RE = re.compile(r'projectId["\'\s:]+["\']([a-z0-9-]+)["\']')
FIREBASE_DB_RE = re.compile(
    r'databaseURL["\'\s:]+["\'](https://[^"\']+firebaseio\.com[^"\']*|https://[^"\']+firebasedatabase\.app[^"\']*)["\']'
)
FIREBASE_BUCKET_RE = re.compile(r'storageBucket["\'\s:]+["\']([a-z0-9._-]+\.(?:appspot\.com|firebasestorage\.app))["\']')
FIREBASE_AUTH_RE = re.compile(r'authDomain["\'\s:]+["\']([a-z0-9.-]+\.firebaseapp\.com)["\']')

API_ROUTE_RE = re.compile(r'["\'](/api/[a-zA-Z0-9_./:-]+)["\']')
TRPC_ROUTE_RE = re.compile(r'["\'](/api/trpc/[a-zA-Z0-9_.,-]+)["\']')
GRAPHQL_ROUTE_RE = re.compile(r'["\'](/(?:api/)?(?:v\d+/)?graphql)["\']', re.IGNORECASE)
NEXT_ACTION_RE = re.compile(r'createServerReference\(["\']([a-f0-9]{40,42})["\']|["\']([a-f0-9]{40})["\']')


def _is_same_origin(base_url: str, candidate: str) -> bool:
    base = urlparse(base_url)
    target = urlparse(candidate)
    return (target.scheme, target.netloc) == (base.scheme, base.netloc)


def _decode_jwt_role(token: str) -> str:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return ""
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(payload))
        return str(decoded.get("role", ""))
    except (ValueError, KeyError, json.JSONDecodeError):
        return ""


def _extract_bundle_signals(ctx: ScanContext, code: str, source_url: str) -> None:
    if not ctx.supabase_url:
        sb_match = SUPABASE_URL_RE.search(code)
        if sb_match:
            ctx.supabase_url = sb_match.group(0)

    if ctx.supabase_url and not ctx.supabase_anon_key:
        for jwt in JWT_RE.findall(code):
            role = _decode_jwt_role(jwt)
            if role == "anon":
                ctx.supabase_anon_key = jwt
                break
        if not ctx.supabase_anon_key:
            match = JWT_RE.search(code)
            if match:
                ctx.supabase_anon_key = match.group(0)

    for convex_url in CONVEX_URL_RE.findall(code):
        ctx.convex_urls.add(convex_url.rstrip("/"))

    for pb_url in POCKETBASE_RE.findall(code):
        ctx.pocketbase_urls.add(pb_url.rstrip("/"))

    if "appwrite" in code.lower():
        for aw_url in APPWRITE_RE.findall(code):
            ctx.appwrite_endpoints.add(aw_url.rstrip("/"))

    for key_match in FIREBASE_BLOCK_RE.finditer(code):
        start = max(0, key_match.start() - 400)
        end = min(len(code), key_match.end() + 600)
        window = code[start:end]
        proj = FIREBASE_PROJECT_RE.search(window)
        db = FIREBASE_DB_RE.search(window)
        bucket = FIREBASE_BUCKET_RE.search(window)
        auth = FIREBASE_AUTH_RE.search(window)
        cfg = FirebaseConfig(
            api_key=key_match.group(1),
            project_id=proj.group(1) if proj else None,
            database_url=db.group(1).rstrip("/") if db else None,
            storage_bucket=bucket.group(1) if bucket else None,
            auth_domain=auth.group(1) if auth else None,
            source_url=source_url,
        )
        if not any(existing.project_id == cfg.project_id and existing.api_key == cfg.api_key for existing in ctx.firebase_configs):
            ctx.firebase_configs.append(cfg)

    for route in API_ROUTE_RE.findall(code):
        cleaned = route.split("?")[0].rstrip("/")
        if len(cleaned) <= 120 and ".." not in cleaned:
            ctx.api_routes.add(cleaned)

    for trpc_route in TRPC_ROUTE_RE.findall(code):
        ctx.trpc_procedures.add(trpc_route)

    for gql_route in GRAPHQL_ROUTE_RE.findall(code):
        ctx.graphql_endpoints.add(gql_route)

    for match in NEXT_ACTION_RE.finditer(code):
        action_id = match.group(1) or match.group(2)
        if action_id and ("_next" in source_url or "action" in code[max(0, match.start() - 60):match.end() + 60].lower()):
            ctx.server_action_ids.add(action_id)


def _extract_js_links(base_url: str, text: str) -> list[str]:
    candidates: list[str] = []
    for pattern in (SCRIPT_SRC_RE, LINK_PRELOAD_JS_RE, INLINE_CHUNK_RE, NEXT_BUILD_MANIFEST_RE):
        for raw in pattern.findall(text):
            resolved = urljoin(base_url + "/", raw)
            parsed = urlparse(resolved)
            if parsed.scheme in ("http", "https") and parsed.path.endswith((".js", ".mjs")):
                candidates.append(resolved)
    return candidates


def _extract_internal_pages(base_url: str, html: str) -> list[str]:
    pages: list[str] = []
    seen: set[str] = set()
    for raw in ANCHOR_HREF_RE.findall(html):
        href = raw.strip()
        if not href or href.startswith(("mailto:", "tel:", "javascript:")):
            continue
        resolved = urljoin(base_url + "/", href)
        if not _is_same_origin(base_url, resolved):
            continue
        path = urlparse(resolved).path.rstrip("/") or "/"
        if path == "/" or path.startswith("/api/"):
            continue
        if path.lower().endswith(STATIC_ASSET_EXTS):
            continue
        if path not in seen:
            seen.add(path)
            pages.append(path)
    return pages


async def _fetch_auxiliary_maps(client: AuditClient, ctx: ScanContext) -> None:
    robots_resp, sitemap_resp = await asyncio.gather(
        client.get(f"{ctx.target_url}/robots.txt"),
        client.get(f"{ctx.target_url}/sitemap.xml"),
    )
    if robots_resp and robots_resp.status_code == 200 and "html" not in robots_resp.headers.get("content-type", ""):
        for path in ROBOTS_PATH_RE.findall(robots_resp.text):
            if "*" not in path:
                ctx.discovered_pages.add(path)
                if path.startswith("/api/"):
                    ctx.api_routes.add(path.rstrip("/"))

    if sitemap_resp and sitemap_resp.status_code == 200 and "<urlset" in sitemap_resp.text.lower():
        for loc in SITEMAP_LOC_RE.findall(sitemap_resp.text):
            if _is_same_origin(ctx.target_url, loc):
                path = urlparse(loc).path or "/"
                ctx.discovered_pages.add(path)


async def crawl_target(
    client: AuditClient,
    target_url: str,
    max_chunks: int = 40,
    max_pages: int = 8,
) -> ScanContext:
    """Fetch root page, crawl key internal pages, discover JS chunks, and populate ScanContext."""
    normalized = target_url.rstrip("/")
    ctx = ScanContext(target_url=normalized)

    root_resp = await client.get(normalized, follow_redirects=True)
    if root_resp is None:
        ctx.module_errors["discovery"] = f"Could not reach {normalized}"
        return ctx

    ctx.root_status = root_resp.status_code
    ctx.root_headers = {k.lower(): v for k, v in root_resp.headers.items()}
    ctx.root_cookies = root_resp.headers.get_list("set-cookie")
    ctx.root_html = root_resp.text
    ctx.artifacts.append(SourceArtifact(url=normalized, content=ctx.root_html, kind="html"))
    _extract_bundle_signals(ctx, ctx.root_html, normalized)

    for page_path in _extract_internal_pages(normalized, ctx.root_html):
        ctx.discovered_pages.add(page_path)

    await _fetch_auxiliary_maps(client, ctx)

    seen_js: set[str] = set()
    queue: list[str] = []

    def enqueue_js(text: str) -> None:
        for url in _extract_js_links(normalized, text):
            if url not in seen_js and _is_same_origin(normalized, url):
                seen_js.add(url)
                queue.append(url)

    enqueue_js(ctx.root_html)

    subpage_paths = [
        p for p in sorted(ctx.discovered_pages)
        if p != "/" and not p.startswith("/api/") and not p.lower().endswith(STATIC_ASSET_EXTS)
    ][:max_pages]

    if subpage_paths:
        async def fetch_subpage(path: str) -> tuple[str, str, list[str]]:
            page_url = f"{normalized}{path}"
            resp = await client.get(page_url, follow_redirects=True)
            if not resp or resp.status_code != 200:
                return page_url, "", []
            if "text/html" not in resp.headers.get("content-type", "").lower():
                return page_url, "", []
            return page_url, resp.text, resp.headers.get_list("set-cookie")

        subpage_results = await asyncio.gather(*(fetch_subpage(p) for p in subpage_paths))
        for page_url, page_html, cookies in subpage_results:
            if not page_html:
                continue
            ctx.artifacts.append(SourceArtifact(url=page_url, content=page_html, kind="html"))
            _extract_bundle_signals(ctx, page_html, page_url)
            enqueue_js(page_html)
            for cookie in cookies:
                if cookie not in ctx.root_cookies:
                    ctx.root_cookies.append(cookie)

    async def fetch_chunk(js_url: str) -> tuple[str, str]:
        resp = await client.get(js_url, follow_redirects=True)
        if resp and resp.status_code == 200 and resp.text:
            return js_url, resp.text
        return js_url, ""

    first_batch = queue[:max_chunks]
    first_results = await asyncio.gather(*(fetch_chunk(u) for u in first_batch))

    secondary_urls: list[str] = []
    for js_url, code in first_results:
        if not code:
            continue
        ctx.js_urls.append(js_url)
        ctx.artifacts.append(SourceArtifact(url=js_url, content=code, kind="bundle"))
        _extract_bundle_signals(ctx, code, js_url)

        for nested in _extract_js_links(normalized, code):
            if nested not in seen_js and _is_same_origin(normalized, nested):
                seen_js.add(nested)
                secondary_urls.append(nested)

    remaining = max(0, max_chunks - len(ctx.js_urls))
    if remaining and secondary_urls:
        second_results = await asyncio.gather(*(fetch_chunk(u) for u in secondary_urls[:remaining]))
        for js_url, code in second_results:
            if not code:
                continue
            ctx.js_urls.append(js_url)
            ctx.artifacts.append(SourceArtifact(url=js_url, content=code, kind="bundle"))
            _extract_bundle_signals(ctx, code, js_url)

    return ctx
