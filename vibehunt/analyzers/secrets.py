"""Client-side secret scanner combining provider signatures, JWT inspection, and Shannon entropy."""

import base64
import json
import math
import re
from dataclasses import dataclass

from ..models import Finding, ScanContext, Severity, SourceArtifact


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    name: str
    severity: Severity
    pattern: re.Pattern[str]
    remediation: str
    min_entropy: float = 3.2


SECRET_RULES: list[SecretRule] = [
    SecretRule(
        "VH-SEC-001",
        "OpenAI API Key",
        Severity.CRITICAL,
        re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b"),
        "Rotate the OpenAI key and proxy all model calls through a server-side endpoint with authentication.",
    ),
    SecretRule(
        "VH-SEC-002",
        "Anthropic API Key",
        Severity.CRITICAL,
        re.compile(r"\bsk-ant-api03-[A-Za-z0-9_-]{40,}\b"),
        "Rotate the Anthropic key immediately and move SDK initialization to a backend route.",
    ),
    SecretRule(
        "VH-SEC-003",
        "Stripe Secret / Restricted Key",
        Severity.CRITICAL,
        re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b"),
        "Revoke the Stripe key and never bundle secret/restricted keys in client-side JavaScript.",
    ),
    SecretRule(
        "VH-SEC-004",
        "Groq API Key",
        Severity.HIGH,
        re.compile(r"\bgsk_[A-Za-z0-9]{40,}\b"),
        "Revoke the Groq key and call the API only from server-side code.",
    ),
    SecretRule(
        "VH-SEC-005",
        "Resend API Key",
        Severity.HIGH,
        re.compile(r"\bre_[A-Za-z0-9_]{28,}\b"),
        "Revoke the Resend key; exposed keys allow sending spoofed emails from your domain.",
    ),
    SecretRule(
        "VH-SEC-006",
        "GitHub Personal Access Token",
        Severity.CRITICAL,
        re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b"),
        "Revoke the GitHub token immediately and audit recent repository activity.",
    ),
    SecretRule(
        "VH-SEC-007",
        "AWS Access Key ID",
        Severity.HIGH,
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "Rotate the IAM access key and use short-lived STS credentials or backend presigned URLs.",
        min_entropy=2.8,
    ),
    SecretRule(
        "VH-SEC-008",
        "Slack Bot / User Token",
        Severity.HIGH,
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{24,}\b"),
        "Revoke the Slack token and move Slack webhook/bot integrations to the backend.",
    ),
    SecretRule(
        "VH-SEC-009",
        "SendGrid API Key",
        Severity.HIGH,
        re.compile(r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{30,}\b"),
        "Revoke the SendGrid key and restrict outbound email calls to server-side handlers.",
    ),
    SecretRule(
        "VH-SEC-010",
        "Database Connection URI with Credentials",
        Severity.CRITICAL,
        re.compile(r"\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis)://[^/\s\"'`]+:[^@\s\"'`]+@[^\s\"'`]+"),
        "Remove database connection strings from client bundles and rotate the database password.",
        min_entropy=2.5,
    ),
    SecretRule(
        "VH-SEC-011",
        "HuggingFace Access Token",
        Severity.HIGH,
        re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),
        "Revoke the HuggingFace token and route inference calls through a server-side proxy.",
    ),
    SecretRule(
        "VH-SEC-012",
        "Private Key Material (PEM)",
        Severity.CRITICAL,
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "Remove private key material from client assets and rotate the associated certificate/keypair.",
        min_entropy=2.0,
    ),
]

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}")

SENSITIVE_ASSIGNMENT_RE = re.compile(
    r"""(?i)\b(admin_?pass(?:word)?|master_?key|jwt_?secret|webhook_?secret|service_?role_?key|supabase_?service_?role)\b\s*[:=]\s*["'`]([^"'`\s]{12,120})["'`]"""
)

PLACEHOLDER_TOKENS = (
    "example",
    "placeholder",
    "changeme",
    "your_",
    "replace_",
    "dummy",
    "xxxx",
    "000000",
)


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def mask_secret(value: str) -> str:
    if len(value) <= 10:
        return "***"
    return f"{value[:6]}...{value[-4:]}"


def _looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    if any(token in lowered for token in PLACEHOLDER_TOKENS):
        return True
    if lowered.startswith(("http://", "https://", "process.env", "import.meta", "test_")):
        return True
    return False


def _artifact_label(artifact: SourceArtifact) -> str:
    if artifact.original_path:
        return f"{artifact.url} -> {artifact.original_path}"
    return artifact.url


def _inspect_embedded_jwts(artifact: SourceArtifact) -> list[Finding]:
    """Decode JWT payloads embedded in bundles to catch minified Supabase service_role or admin tokens."""
    findings: list[Finding] = []
    location = _artifact_label(artifact)
    for token in set(JWT_RE.findall(artifact.content)):
        parts = token.split(".")
        try:
            padded = parts[1] + "=" * (-len(parts[1]) % 4)
            claims = json.loads(base64.urlsafe_b64decode(padded))
        except (ValueError, json.JSONDecodeError):
            continue

        if not isinstance(claims, dict):
            continue

        role = str(claims.get("role", "")).lower()
        if role == "service_role":
            findings.append(
                Finding(
                    rule_id="VH-SEC-013",
                    title="Supabase service_role JWT Exposed in Client Bundle",
                    severity=Severity.CRITICAL,
                    category="Secret Exposure",
                    description="A JWT with claim role='service_role' is embedded in client-side code. This key bypasses all Row Level Security policies and grants full database admin access.",
                    evidence=f"JWT {mask_secret(token)} (iss={claims.get('iss', 'unknown')}, role=service_role)",
                    remediation="Remove the service_role key from all NEXT_PUBLIC_/VITE_ environment variables and rotate it immediately in the Supabase dashboard.",
                    location=location,
                    cwe="CWE-798",
                    cvss_score=9.9,
                    cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                    fix_prompt="Remove the Supabase service_role key from frontend code and environment variables prefixed with NEXT_PUBLIC_ or VITE_. Use only the anon key client-side and move privileged queries to server routes.",
                )
            )
    return findings


def scan_secrets(ctx: ScanContext) -> list[Finding]:
    """Scan all collected HTML, JS bundles, and reconstructed source maps for exposed secrets."""
    findings: list[Finding] = []
    for artifact in ctx.artifacts:
        location = _artifact_label(artifact)
        text = artifact.content

        findings.extend(_inspect_embedded_jwts(artifact))

        for rule in SECRET_RULES:
            for match in rule.pattern.finditer(text):
                raw = match.group(0)
                if _looks_like_placeholder(raw):
                    continue
                if shannon_entropy(raw) < rule.min_entropy:
                    continue
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=f"Exposed {rule.name} in Client Code",
                        severity=rule.severity,
                        category="Secret Exposure",
                        description=f"Detected a hardcoded {rule.name} shipped to the browser.",
                        evidence=f"{mask_secret(raw)} (entropy={shannon_entropy(raw):.2f})",
                        remediation=rule.remediation,
                        location=location,
                        cwe="CWE-798",
                        fix_prompt=f"Remove the exposed {rule.name} from frontend code ({location}), rotate the credential, and move the integration to a server-side route.",
                    )
                )

        for match in SENSITIVE_ASSIGNMENT_RE.finditer(text):
            var_name, val = match.group(1), match.group(2)
            if _looks_like_placeholder(val):
                continue
            entropy = shannon_entropy(val)
            if entropy < 3.4:
                continue
            findings.append(
                Finding(
                    rule_id="VH-SEC-014",
                    title=f"Hardcoded High-Entropy Secret Assignment ({var_name})",
                    severity=Severity.HIGH,
                    category="Secret Exposure",
                    description=f"Variable '{var_name}' is assigned a high-entropy literal directly in client-accessible code.",
                    evidence=f"{var_name}={mask_secret(val)} (entropy={entropy:.2f})",
                    remediation="Move this secret to server-only environment variables and rotate the exposed value.",
                    location=location,
                    cwe="CWE-798",
                    fix_prompt=f"Move '{var_name}' out of client-side code into a server-only environment variable and rotate the secret.",
                )
            )

    return findings
