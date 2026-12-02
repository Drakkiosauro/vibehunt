"""CVSS v4.0 presets, finding deduplication, and aggregate risk scoring."""

from dataclasses import replace

from .models import SEVERITY_ORDER, Finding, Severity

DEFAULT_CVSS_BY_SEVERITY: dict[Severity, tuple[float, str]] = {
    Severity.CRITICAL: (9.3, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N"),
    Severity.HIGH: (8.2, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"),
    Severity.MEDIUM: (5.3, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"),
    Severity.LOW: (3.1, "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"),
    Severity.INFO: (0.0, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"),
}

SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 18,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}


def enrich_cvss(finding: Finding) -> Finding:
    """Fill default CVSS v4.0 score and vector when a rule omits explicit metrics."""
    if finding.cvss_score > 0.0 and finding.cvss_vector:
        return finding
    score, vector = DEFAULT_CVSS_BY_SEVERITY[finding.severity]
    return replace(
        finding,
        cvss_score=finding.cvss_score if finding.cvss_score > 0.0 else score,
        cvss_vector=finding.cvss_vector or vector,
    )


def deduplicate_and_sort(findings: list[Finding]) -> list[Finding]:
    """Drop duplicate findings by rule, location, and evidence; sort highest risk first."""
    seen: set[tuple[str, str, str]] = set()
    unique: list[Finding] = []
    for raw in findings:
        key = (raw.rule_id, raw.location, raw.evidence)
        if key in seen:
            continue
        seen.add(key)
        unique.append(enrich_cvss(raw))

    unique.sort(key=lambda f: (SEVERITY_ORDER[f.severity], -f.cvss_score, f.rule_id, f.location))
    return unique


def calculate_risk_score(findings: list[Finding]) -> tuple[int, str]:
    """Return a 0-100 exposure score (higher is worse) and letter grade (A-F)."""
    raw_score = sum(SEVERITY_WEIGHTS[f.severity] for f in findings)
    score = min(100, raw_score)
    if score == 0:
        return score, "A"
    if score <= 15:
        return score, "B"
    if score <= 35:
        return score, "C"
    if score <= 65:
        return score, "D"
    return score, "F"
