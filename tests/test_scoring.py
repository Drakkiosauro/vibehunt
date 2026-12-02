"""Tests for CVSS enrichment, deduplication, and risk score grading."""

from vibehunt.models import Finding, Severity
from vibehunt.scoring import calculate_risk_score, deduplicate_and_sort


def _make_finding(rule_id: str, severity: Severity, location: str = "https://app.test") -> Finding:
    return Finding(
        rule_id=rule_id,
        title=f"Issue {rule_id}",
        severity=severity,
        category="Test",
        description="desc",
        evidence="ev",
        remediation="fix",
        location=location,
    )


def test_deduplicate_and_sort_orders_by_severity_and_fills_cvss() -> None:
    items = [
        _make_finding("VH-LOW", Severity.LOW),
        _make_finding("VH-CRIT", Severity.CRITICAL),
        _make_finding("VH-CRIT", Severity.CRITICAL),
        _make_finding("VH-HIGH", Severity.HIGH),
    ]
    cleaned = deduplicate_and_sort(items)
    assert [f.rule_id for f in cleaned] == ["VH-CRIT", "VH-HIGH", "VH-LOW"]
    assert cleaned[0].cvss_score >= 9.0
    assert cleaned[0].cvss_vector and cleaned[0].cvss_vector.startswith("CVSS:4.0/")


def test_risk_score_caps_at_100_and_grades_correctly() -> None:
    assert calculate_risk_score([]) == (0, "A")
    assert calculate_risk_score([_make_finding("A", Severity.MEDIUM)]) == (8, "B")
    score, grade = calculate_risk_score([_make_finding(f"C{i}", Severity.CRITICAL) for i in range(5)])
    assert score == 100
    assert grade == "F"
