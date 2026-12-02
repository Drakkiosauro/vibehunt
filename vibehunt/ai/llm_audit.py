"""Static analyzer for browser-side LLM SDK usage and exposed AI route inventory."""

import re

from ..models import Finding, ScanContext, Severity

BROWSER_SDK_FLAG_RE = re.compile(r"dangerouslyAllowBrowser\s*:\s*true", re.IGNORECASE)
DIRECT_LLM_HOST_RE = re.compile(
    r"https://(?:api\.openai\.com|api\.anthropic\.com|api\.groq\.com|generativelanguage\.googleapis\.com)/[^\s\"'`]+",
    re.IGNORECASE,
)
AI_ROUTE_HINTS = ("/chat", "/generate", "/completion", "/completions", "/assistant", "/agent", "/llm", "/openai", "/claude", "/gemini")


def audit_ai_endpoints(ctx: ScanContext) -> list[Finding]:
    """Detect browser-side LLM SDK initialization and inventory AI API routes."""
    findings: list[Finding] = []

    for artifact in ctx.artifacts:
        if artifact.kind == "html":
            continue
        loc = f"{artifact.url} -> {artifact.original_path}" if artifact.original_path else artifact.url

        if BROWSER_SDK_FLAG_RE.search(artifact.content):
            findings.append(
                Finding(
                    rule_id="VH-AI-001",
                    title="LLM SDK Configured With dangerouslyAllowBrowser: true",
                    severity=Severity.HIGH,
                    category="AI Integration",
                    description="Client code explicitly enables browser-side LLM SDK execution, which typically indicates API keys or provider requests are handled directly in the user browser.",
                    evidence="dangerouslyAllowBrowser: true",
                    remediation="Move all LLM SDK calls to a server-side route protected by authentication and per-user rate limits.",
                    location=loc,
                    cwe="CWE-798",
                    fix_prompt="Remove dangerouslyAllowBrowser: true from client code and proxy LLM requests through an authenticated server route with rate limiting.",
                )
            )

        for match in DIRECT_LLM_HOST_RE.finditer(artifact.content):
            findings.append(
                Finding(
                    rule_id="VH-AI-002",
                    title="Direct Browser Request to LLM Provider API",
                    severity=Severity.MEDIUM,
                    category="AI Integration",
                    description="Client bundle references a direct third-party LLM provider endpoint instead of a backend proxy.",
                    evidence=match.group(0)[:120],
                    remediation="Route all model provider calls through a backend service to protect API credentials, enforce quotas, and filter prompts.",
                    location=loc,
                    cwe="CWE-602",
                )
            )

    for route in sorted(ctx.api_routes):
        if any(hint in route.lower() for hint in AI_ROUTE_HINTS):
            findings.append(
                Finding(
                    rule_id="VH-AI-003",
                    title=f"AI / LLM API Route Discovered: {route}",
                    severity=Severity.INFO,
                    category="AI Integration",
                    description="Client code invokes an AI/LLM backend route. Confirm it enforces user authentication, token/cost budgets, and per-user rate limiting to prevent billing abuse.",
                    evidence=route,
                    remediation="Add session verification, max_tokens caps, and sliding-window rate limiting on this route.",
                    location=f"{ctx.target_url}{route}",
                    cwe="CWE-770",
                    fix_prompt=f"Add authentication, max_tokens limits, and per-user rate limiting to {route}.",
                )
            )

    return findings
