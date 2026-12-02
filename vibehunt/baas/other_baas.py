"""Read-only auditors for Firebase (RTDB/Firestore), Convex, PocketBase, and Appwrite."""

import asyncio

from ..http_client import AuditClient
from ..models import Finding, FirebaseConfig, ScanContext, Severity

COMMON_FIRESTORE_COLLECTIONS = ("users", "profiles", "orders", "messages", "settings", "payments")


async def _audit_firebase_config(client: AuditClient, cfg: FirebaseConfig) -> list[Finding]:
    findings: list[Finding] = []
    db_url = cfg.database_url
    if not db_url and cfg.project_id:
        db_url = f"https://{cfg.project_id}-default-rtdb.firebaseio.com"

    if db_url:
        rtdb_probe = f"{db_url.rstrip('/')}/.json?shallow=true"
        resp = await client.get(rtdb_probe)
        if resp and resp.status_code == 200 and resp.text.strip() not in ("null", ""):
            try:
                keys = list(resp.json().keys()) if isinstance(resp.json(), dict) else []
            except ValueError:
                keys = []
            findings.append(
                Finding(
                    rule_id="VH-FB-001",
                    title="Firebase Realtime Database Publicly Readable",
                    severity=Severity.CRITICAL,
                    category="Firebase RTDB",
                    description="Realtime Database responded to an unauthenticated shallow root read, indicating open .read security rules.",
                    evidence=f"top_keys=[{', '.join(keys[:10])}]",
                    remediation="Restrict Firebase Realtime Database rules to require auth != null and scope paths by auth.uid.",
                    location=rtdb_probe,
                    cwe="CWE-862",
                    cvss_score=9.1,
                    cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
                    fix_prompt="Lock down Firebase Realtime Database rules so '.read' and '.write' require request.auth != null and user-owned path matching.",
                )
            )

    if cfg.project_id:
        async def check_collection(collection: str) -> Finding | None:
            fs_url = (
                f"https://firestore.googleapis.com/v1/projects/{cfg.project_id}"
                f"/databases/(default)/documents/{collection}?pageSize=1"
            )
            resp = await client.get(fs_url)
            if not resp or resp.status_code != 200:
                return None
            try:
                body = resp.json()
            except ValueError:
                return None
            docs = body.get("documents") if isinstance(body, dict) else None
            if not docs:
                return None
            fields = list(docs[0].get("fields", {}).keys()) if isinstance(docs[0], dict) else []
            return Finding(
                rule_id="VH-FB-002",
                title=f"Firestore Collection '{collection}' Publicly Readable",
                severity=Severity.CRITICAL if collection in ("users", "orders", "payments") else Severity.HIGH,
                category="Firebase Firestore",
                description=f"Unauthenticated REST request read documents from Firestore collection '{collection}'.",
                evidence=f"sample_fields=[{', '.join(fields[:10])}]",
                remediation=f"Update firestore.rules to deny public read access on /{collection}/{{docId}} and validate request.auth.uid.",
                location=fs_url,
                cwe="CWE-862",
                fix_prompt=f"Add strict Firestore security rules for collection '{collection}' requiring request.auth != null and owner validation.",
            )

        fs_results = await asyncio.gather(*(check_collection(c) for c in COMMON_FIRESTORE_COLLECTIONS))
        findings.extend(f for f in fs_results if f is not None)

    return findings


async def _audit_pocketbase(client: AuditClient, base_api_url: str) -> list[Finding]:
    findings: list[Finding] = []
    probe_url = f"{base_api_url}/users/records?perPage=1"
    resp = await client.get(probe_url)
    if resp and resp.status_code == 200:
        try:
            payload = resp.json()
        except ValueError:
            return findings
        items = payload.get("items") if isinstance(payload, dict) else None
        if isinstance(items, list) and items:
            fields = list(items[0].keys()) if isinstance(items[0], dict) else []
            findings.append(
                Finding(
                    rule_id="VH-PB-001",
                    title="PocketBase 'users' Collection Readable Without Auth",
                    severity=Severity.HIGH,
                    category="PocketBase",
                    description="PocketBase returned user records to an unauthenticated request.",
                    evidence=f"totalItems={payload.get('totalItems', '?')} | fields=[{', '.join(fields[:8])}]",
                    remediation="Restrict List/View API rules on the 'users' collection to '@request.auth.id != \"\" && id = @request.auth.id'.",
                    location=probe_url,
                    cwe="CWE-862",
                )
            )
    return findings


async def audit_other_baas(client: AuditClient, ctx: ScanContext) -> list[Finding]:
    """Audit Firebase, PocketBase, Convex, and Appwrite backends discovered in bundles."""
    findings: list[Finding] = []

    fb_tasks = [_audit_firebase_config(client, cfg) for cfg in ctx.firebase_configs]
    pb_tasks = [_audit_pocketbase(client, url) for url in ctx.pocketbase_urls]

    for group in await asyncio.gather(*fb_tasks, *pb_tasks):
        findings.extend(group)

    for convex_url in sorted(ctx.convex_urls):
        findings.append(
            Finding(
                rule_id="VH-CVX-001",
                title="Convex Backend Endpoint Discovered",
                severity=Severity.INFO,
                category="Convex",
                description="Convex deployment URL detected in frontend bundles. Verify all public queries and mutations call ctx.auth.getUserIdentity() before returning or modifying user records.",
                evidence=convex_url,
                remediation="Enforce identity checks inside every Convex query/mutation or mark internal functions with internalMutation/internalQuery.",
                location=convex_url,
            )
        )

    for aw_url in sorted(ctx.appwrite_endpoints):
        findings.append(
            Finding(
                rule_id="VH-AW-001",
                title="Appwrite Backend Endpoint Discovered",
                severity=Severity.INFO,
                category="Appwrite",
                description="Appwrite endpoint detected in client code. Verify document-level permissions do not grant Role.any() read/write access on user tables.",
                evidence=aw_url,
                remediation="Review Appwrite collection permissions and replace Role.any() with user-scoped Role.user(userId) rules.",
                location=aw_url,
            )
        )

    return findings
