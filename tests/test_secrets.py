"""Tests for secret scanner, JWT service_role detection, and entropy filtering."""

import base64
import json

from vibehunt.analyzers.secrets import mask_secret, scan_secrets, shannon_entropy
from vibehunt.models import ScanContext, Severity, SourceArtifact


def _build_jwt(payload: dict) -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    sig = "signaturevalue1234567890"
    return f"{header}.{body}.{sig}"


def test_detects_minified_supabase_service_role_jwt_and_skips_placeholders() -> None:
    service_jwt = _build_jwt({"iss": "supabase", "role": "service_role"})
    anon_jwt = _build_jwt({"iss": "supabase", "role": "anon"})
    bundle = (
        f'const a = "{anon_jwt}";\n'
        f'const b = "{service_jwt}";\n'
        'const fake = "sk-proj-example_placeholder_00000000000000000000";\n'
        'const stripeKey = "sk_live_51N9xAbCdEfGhIjKlMnOpQrStUvWxYz0123456";\n'
        'const admin_password = "X9#kLm!2pQ8zR4vW7nB";\n'
    )

    ctx = ScanContext(target_url="https://demo.test")
    ctx.artifacts.append(SourceArtifact(url="https://demo.test/assets/app.js", content=bundle, kind="bundle"))

    findings = scan_secrets(ctx)
    rule_ids = {f.rule_id for f in findings}

    assert "VH-SEC-013" in rule_ids
    assert "VH-SEC-003" in rule_ids
    assert "VH-SEC-014" in rule_ids
    assert "VH-SEC-001" not in rule_ids
    assert any(f.severity == Severity.CRITICAL for f in findings)


def test_entropy_and_masking_helpers() -> None:
    assert shannon_entropy("aaaaaaaaaaaa") == 0.0
    assert shannon_entropy("aB3$x9K!mP2@qZ7") > 3.5
    assert mask_secret("short") == "***"
    assert mask_secret("sk_live_1234567890abcd") == "sk_liv...abcd"
