"""Session cookie attributes, client-side token storage, and OAuth/redirect anti-pattern auditor."""

import re

from ..models import Finding, ScanContext, Severity

LOCALSTORAGE_TOKEN_RE = re.compile(
    r"""(?:localStorage|sessionStorage)\.(?:setItem|getItem)\(\s*["']([^"']*(?:token|jwt|auth|session|secret|api_?key)[^"']*)["']""",
    re.IGNORECASE,
)

CLIENT_ONLY_ADMIN_RE = re.compile(
    r"""(?:user|profile|session)\??\.(?:role\s*===?\s*["']admin["']|isAdmin\b|is_admin\b|email\s*===?\s*["'][^"']+@[^"']+["'])""",
    re.IGNORECASE,
)

OPEN_REDIRECT_RE = re.compile(
    r"""(?:window\.location(?:\.href)?\s*=|router\.(?:push|replace)\()\s*(?:searchParams\.get|urlParams\.get)\(\s*["'](redirect|next|returnTo|callbackUrl|redirect_uri)["']\)""",
    re.IGNORECASE,
)

SESSION_COOKIE_HINTS = ("session", "token", "auth", "jwt", "sid", "sb-", "next-auth", "__clerk")


def _audit_cookies(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    is_https = ctx.target_url.startswith("https://")

    for raw_cookie in ctx.root_cookies:
        parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        flags = {p.lower().split("=", 1)[0]: p for p in parts[1:]}
        is_session_like = any(hint in name.lower() for hint in SESSION_COOKIE_HINTS)

        missing: list[str] = []
        if is_https and "secure" not in flags:
            missing.append("Secure")
        if is_session_like and "httponly" not in flags:
            missing.append("HttpOnly")
        if "samesite" not in flags:
            missing.append("SameSite")

        if missing:
            findings.append(
                Finding(
                    rule_id="VH-AUTH-001",
                    title=f"Cookie '{name}' Missing Security Flags ({', '.join(missing)})",
                    severity=Severity.HIGH if is_session_like and "HttpOnly" in missing else Severity.MEDIUM,
                    category="Session Security",
                    description=f"Response sets cookie '{name}' without recommended browser protections.",
                    evidence=f"Set-Cookie: {name}=... (missing: {', '.join(missing)})",
                    remediation="Set HttpOnly, Secure, and SameSite=Lax (or Strict) on all authentication and session cookies.",
                    location=ctx.target_url,
                    cwe="CWE-614",
                    fix_prompt=f"Update cookie configuration for '{name}' to include HttpOnly, Secure, and SameSite=Lax attributes.",
                )
            )
    return findings


def audit_auth_and_session(ctx: ScanContext) -> list[Finding]:
    """Audit Set-Cookie flags and client-side authentication anti-patterns in JS artifacts."""
    findings = _audit_cookies(ctx)

    for artifact in ctx.artifacts:
        if artifact.kind == "html":
            continue
        loc = f"{artifact.url} -> {artifact.original_path}" if artifact.original_path else artifact.url

        token_keys = {m.group(1) for m in LOCALSTORAGE_TOKEN_RE.finditer(artifact.content)}
        if token_keys:
            findings.append(
                Finding(
                    rule_id="VH-AUTH-002",
                    title="Auth Tokens Persisted in Web Storage (localStorage / sessionStorage)",
                    severity=Severity.MEDIUM,
                    category="Session Security",
                    description="Client code reads or writes authentication tokens in browser Web Storage, making session tokens immediately readable if any XSS occurs.",
                    evidence=f"keys=[{', '.join(sorted(token_keys)[:6])}]",
                    remediation="Store session tokens in HttpOnly, Secure, SameSite cookies managed by the backend.",
                    location=loc,
                    cwe="CWE-922",
                )
            )

        admin_match = CLIENT_ONLY_ADMIN_RE.search(artifact.content)
        if admin_match:
            snippet = admin_match.group(0)
            is_hardcoded_email = "email" in snippet.lower()
            findings.append(
                Finding(
                    rule_id="VH-AUTH-003",
                    title="Hardcoded Admin Email Check in Frontend" if is_hardcoded_email else "Client-Side Admin Role Check Detected",
                    severity=Severity.MEDIUM if is_hardcoded_email else Severity.LOW,
                    category="Client Authorization",
                    description=(
                        "Frontend code compares against a literal admin email address or role flag. "
                        "Ensure equivalent authorization checks are enforced on every backend route and database policy."
                    ),
                    evidence=snippet[:120],
                    remediation="Enforce admin authorization strictly server-side using verified role claims or database checks, and remove hardcoded admin emails from client bundles.",
                    location=loc,
                    cwe="CWE-602",
                )
            )

        redirect_match = OPEN_REDIRECT_RE.search(artifact.content)
        if redirect_match:
            findings.append(
                Finding(
                    rule_id="VH-AUTH-004",
                    title=f"Unvalidated Client Redirect From Query Parameter '{redirect_match.group(1)}'",
                    severity=Severity.MEDIUM,
                    category="Open Redirect / OAuth",
                    description="Client navigation directly passes a URL query parameter into window.location or router.push, creating an open-redirect or OAuth token-phishing risk if unvalidated.",
                    evidence=redirect_match.group(0)[:120],
                    remediation="Validate redirect targets against an allowlist of same-origin relative paths (must start with '/' and not '//').",
                    location=loc,
                    cwe="CWE-601",
                )
            )

    return findings
