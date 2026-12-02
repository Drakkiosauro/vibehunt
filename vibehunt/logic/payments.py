"""Static analyzer for client-side payment logic anti-patterns and webhook inventory."""

import re

from ..models import Finding, ScanContext, Severity

CLIENT_AMOUNT_RE = re.compile(
    r"""(?:fetch|axios\.post)\([^)]*["'](/api/[^"']*(?:checkout|pay|payment|order|billing|stripe|credits|subscribe)[^"']*)["'][^;]{0,350}?(?:amount|price|total|unit_amount|credits|discount)\s*:""",
    re.IGNORECASE | re.DOTALL,
)

WEBHOOK_ROUTE_HINTS = ("webhook", "stripe", "lemonsqueezy", "mercadopago", "paddle")


def audit_payment_logic(ctx: ScanContext) -> list[Finding]:
    """Inspect client bundles for client-supplied pricing parameters and inventory payment webhooks."""
    findings: list[Finding] = []

    for artifact in ctx.artifacts:
        if artifact.kind == "html":
            continue
        loc = f"{artifact.url} -> {artifact.original_path}" if artifact.original_path else artifact.url

        for match in CLIENT_AMOUNT_RE.finditer(artifact.content):
            route = match.group(1)
            findings.append(
                Finding(
                    rule_id="VH-PAY-001",
                    title=f"Client Passes Price or Credit Amount to {route}",
                    severity=Severity.HIGH,
                    category="Payment Logic",
                    description="Frontend checkout code sends monetary amounts, prices, or credit counts directly to an API endpoint. Ensure the server ignores client-supplied prices and resolves totals from a server-side catalog.",
                    evidence=match.group(0)[:140].replace("\n", " "),
                    remediation="Accept only item/plan identifiers from the client and look up authoritative prices on the server or payment provider.",
                    location=loc,
                    cwe="CWE-602",
                    fix_prompt=f"Refactor {route} so the server derives checkout totals exclusively from database or Stripe Price IDs rather than client-supplied amount/price fields.",
                )
            )

    webhook_routes = sorted(
        r for r in ctx.api_routes if any(hint in r.lower() for hint in WEBHOOK_ROUTE_HINTS)
    )
    for route in webhook_routes:
        findings.append(
            Finding(
                rule_id="VH-PAY-002",
                title=f"Payment Webhook Route Referenced in Client: {route}",
                severity=Severity.INFO,
                category="Payment Logic",
                description="A payment or webhook route appears in client-accessible assets. Verify that it enforces cryptographic signature validation (for example, stripe.webhooks.constructEvent) over the raw request body.",
                evidence=route,
                remediation="Verify webhook signatures against the raw request payload using provider signing secrets and remove unnecessary client references to server-only webhook URLs.",
                location=f"{ctx.target_url}{route}",
                cwe="CWE-345",
            )
        )

    return findings
