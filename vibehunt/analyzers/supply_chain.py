"""Client-side supply chain analyzer: third-party CDN scripts, SRI, and OSV.dev CVE checks."""

import re

from ..http_client import AuditClient
from ..models import Finding, ScanContext, Severity

EXTERNAL_SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*\bsrc=[\"'](https?://[^\"']+)[\"'][^>]*)>", re.IGNORECASE)
CDN_PKG_RE = re.compile(
    r"https?://(?:cdn\.jsdelivr\.net/npm|unpkg\.com|esm\.sh)/(@?[a-z0-9._-]+(?:/[a-z0-9._-]+)?)@(\d+\.\d+\.\d+[a-z0-9.-]*)",
    re.IGNORECASE,
)
UNPINNED_CDN_RE = re.compile(
    r"https?://(?:cdn\.jsdelivr\.net/npm|unpkg\.com|esm\.sh)/(@?[a-z0-9._-]+(?:/[a-z0-9._-]+)?)(?:@latest)?(?:/|\"|'|$)",
    re.IGNORECASE,
)
SOURCEMAP_NPM_RE = re.compile(r"node_modules/(@[a-z0-9._-]+/[a-z0-9._-]+|[a-z0-9._-]+)/", re.IGNORECASE)
PKG_JSON_VERSION_RE = re.compile(r'"name"\s*:\s*"(@?[a-z0-9._-]+(?:/[a-z0-9._-]+)?)"[^}]{0,200}"version"\s*:\s*"(\d+\.\d+\.\d+)"')

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"


def _extract_versioned_packages(ctx: ScanContext) -> dict[tuple[str, str], str]:
    packages: dict[tuple[str, str], str] = {}
    for artifact in ctx.artifacts:
        for pkg, version in CDN_PKG_RE.findall(artifact.content):
            packages.setdefault((pkg, version), artifact.url)
        for pkg, version in PKG_JSON_VERSION_RE.findall(artifact.content):
            packages.setdefault((pkg, version), artifact.url)
    return packages


def _check_missing_sri(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    target_host = ctx.target_url.split("//", 1)[-1].split("/", 1)[0].lower()

    for attrs, src in EXTERNAL_SCRIPT_TAG_RE.findall(ctx.root_html):
        script_host = src.split("//", 1)[-1].split("/", 1)[0].lower()
        if script_host == target_host:
            continue
        has_integrity = "integrity=" in attrs.lower()
        if not has_integrity:
            findings.append(
                Finding(
                    rule_id="VH-SUP-001",
                    title="Third-Party Script Loaded Without Subresource Integrity (SRI)",
                    severity=Severity.LOW,
                    category="Supply Chain",
                    description="An external JavaScript file is loaded without an integrity hash, allowing silent tampering if the CDN or upstream package is compromised.",
                    evidence=src,
                    remediation="Pin an exact version and add integrity='sha384-...' and crossorigin='anonymous' attributes to external script tags.",
                    location=ctx.target_url,
                    cwe="CWE-353",
                )
            )

        if UNPINNED_CDN_RE.search(src) and not CDN_PKG_RE.search(src):
            findings.append(
                Finding(
                    rule_id="VH-SUP-002",
                    title="Unpinned CDN Dependency Loaded at Runtime",
                    severity=Severity.MEDIUM,
                    category="Supply Chain",
                    description="A browser script loads an unpinned npm package version (or @latest) directly from a public CDN.",
                    evidence=src,
                    remediation="Pin the dependency to a specific version or bundle it locally via lockfile-verified npm dependencies.",
                    location=ctx.target_url,
                    cwe="CWE-829",
                )
            )
    return findings


async def audit_supply_chain(
    client: AuditClient,
    ctx: ScanContext,
    enable_osv: bool = True,
) -> list[Finding]:
    """Audit third-party CDN scripts, missing SRI hashes, and known CVEs via OSV.dev."""
    findings = _check_missing_sri(ctx)
    packages = _extract_versioned_packages(ctx)

    if not enable_osv or not packages:
        return findings

    pkg_list = list(packages.items())[:50]
    queries = [
        {"package": {"name": name, "ecosystem": "npm"}, "version": version}
        for (name, version), _ in pkg_list
    ]

    resp = await client.post(OSV_BATCH_URL, json_body={"queries": queries})
    if not resp or resp.status_code != 200:
        return findings

    try:
        payload = resp.json()
    except ValueError:
        return findings

    results = payload.get("results", [])
    for ((pkg_name, version), loc), entry in zip(pkg_list, results):
        vulns = entry.get("vulns") or []
        if not vulns:
            continue
        ids = [str(v.get("id", "")) for v in vulns[:5] if isinstance(v, dict)]
        findings.append(
            Finding(
                rule_id="VH-SUP-003",
                title=f"Vulnerable Client Dependency: {pkg_name}@{version}",
                severity=Severity.HIGH,
                category="Supply Chain",
                description=f"OSV.dev reports {len(vulns)} known vulnerability advisory(ies) affecting npm package {pkg_name}@{version}.",
                evidence=f"Advisories: {', '.join(ids)}",
                remediation=f"Upgrade {pkg_name} to a patched release and regenerate lockfiles.",
                location=loc,
                cwe="CWE-1395",
                fix_prompt=f"Update npm dependency {pkg_name} from {version} to the latest patched version to address {', '.join(ids)}.",
            )
        )

    return findings
