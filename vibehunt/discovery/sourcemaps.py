"""Source map discovery, original source reconstruction, and risky AI comment mining."""

import asyncio
import json
import re
from urllib.parse import urljoin

from ..http_client import AuditClient
from ..models import Finding, ScanContext, Severity, SourceArtifact

SOURCE_MAP_DIRECTIVE_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"`]+)")

RISKY_COMMENT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "Unimplemented auth TODO",
        re.compile(r"//.*(?:TODO|FIXME|HACK).*(?:auth|login|rls|permission|protect|secure|check\s+user)", re.IGNORECASE),
    ),
    (
        "Temporary security bypass",
        re.compile(r"//.*(?:temp(?:orary)?|quick\s+fix).*(?:bypass|disable|skip).*(?:auth|rls|cors|verify|check)", re.IGNORECASE),
    ),
    (
        "Disabled verification comment",
        re.compile(r"//.*(?:skip(?:ping)?|disabl(?:ed|ing))\s+(?:signature|token|auth|jwt|csrf|webhook)", re.IGNORECASE),
    ),
]


def _resolve_map_url(bundle_url: str, content: str) -> str:
    match = SOURCE_MAP_DIRECTIVE_RE.search(content[-400:])
    if match:
        directive = match.group(1).strip()
        if not directive.startswith("data:"):
            return urljoin(bundle_url, directive)
    return f"{bundle_url}.map"


def _mine_risky_comments(source_path: str, source_code: str, map_url: str) -> list[Finding]:
    findings: list[Finding] = []
    for label, pattern in RISKY_COMMENT_PATTERNS:
        match = pattern.search(source_code)
        if not match:
            continue
        snippet = match.group(0).strip()[:140]
        findings.append(
            Finding(
                rule_id="VH-MAP-002",
                title=f"Risky Security Comment in Exposed Source ({label})",
                severity=Severity.MEDIUM,
                category="Source Maps",
                description=f"Original source file '{source_path}' contains a developer or AI note indicating unfinished security controls.",
                evidence=snippet,
                remediation="Review the referenced control, implement proper server-side checks, and disable public source maps in production.",
                location=f"{map_url} -> {source_path}",
                cwe="CWE-540",
                fix_prompt=f"Disable public production source maps and resolve the incomplete security control in {source_path}: {snippet}",
            )
        )
    return findings


async def analyze_sourcemaps(client: AuditClient, ctx: ScanContext, max_maps: int = 15) -> list[Finding]:
    """Probe bundles for exposed .js.map files and reconstruct original sources for downstream analyzers."""
    findings: list[Finding] = []
    bundle_artifacts = [a for a in ctx.artifacts if a.kind == "bundle"][:max_maps]
    if not bundle_artifacts:
        return findings

    async def probe_map(artifact: SourceArtifact) -> tuple[str, dict | None]:
        map_url = _resolve_map_url(artifact.url, artifact.content)
        resp = await client.get(map_url)
        if not resp or resp.status_code != 200:
            return map_url, None
        try:
            parsed = json.loads(resp.text)
        except json.JSONDecodeError:
            return map_url, None
        if isinstance(parsed, dict) and "sources" in parsed and "mappings" in parsed:
            return map_url, parsed
        return map_url, None

    results = await asyncio.gather(*(probe_map(a) for a in bundle_artifacts))

    for map_url, parsed in results:
        if not parsed:
            continue
        ctx.sourcemap_urls.append(map_url)
        sources = parsed.get("sources") or []
        contents = parsed.get("sourcesContent") or []
        app_sources = [s for s in sources if isinstance(s, str) and "node_modules" not in s]

        findings.append(
            Finding(
                rule_id="VH-MAP-001",
                title="Production JavaScript Source Map Exposed",
                severity=Severity.MEDIUM,
                category="Source Maps",
                description="A public .js.map file exposes original TypeScript/React source structure and comments.",
                evidence=f"{len(app_sources)} app source file(s), sample: {', '.join(app_sources[:4])}",
                remediation="Disable public source map generation (productionBrowserSourceMaps: false in Next.js or build.sourcemap: false in Vite) or restrict .map access to error-tracking uploaders.",
                location=map_url,
                cwe="CWE-540",
                cvss_score=5.3,
                cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
                fix_prompt="Disable public production source maps in build config (Next.js productionBrowserSourceMaps: false / Vite build.sourcemap: false).",
            )
        )

        reconstructed_count = 0
        for idx, src_path in enumerate(sources):
            if not isinstance(src_path, str) or "node_modules" in src_path:
                continue
            if idx >= len(contents) or not isinstance(contents[idx], str):
                continue
            src_code = contents[idx]
            if reconstructed_count < 30:
                ctx.artifacts.append(
                    SourceArtifact(
                        url=map_url,
                        content=src_code,
                        kind="sourcemap_source",
                        original_path=src_path,
                    )
                )
                reconstructed_count += 1
            findings.extend(_mine_risky_comments(src_path, src_code, map_url))

    return findings
