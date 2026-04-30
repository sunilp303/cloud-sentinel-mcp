"""Tests for the blast radius estimator."""

from cloud_sentinel.models import Severity
from cloud_sentinel.tools.blast_radius import estimate_blast_radius


def test_auth_service_is_critical() -> None:
    result = estimate_blast_radius("auth-service")
    assert not result.passed
    critical = [f for f in result.findings if f.severity == Severity.CRITICAL]
    assert len(critical) >= 1


def test_auth_service_has_many_dependents() -> None:
    result = estimate_blast_radius("auth-service")
    # auth-service should cascade to api-gateway, web-frontend, mobile-app at minimum
    desc = " ".join(f.description for f in result.findings)
    assert "api-gateway" in desc or "web-frontend" in desc


def test_unknown_service_returns_info() -> None:
    result = estimate_blast_radius("nonexistent-service-xyz")
    assert result.passed  # INFO only = passed
    assert result.findings[0].rule_id == "BR-UNKNOWN"


def test_analytics_service_lower_severity() -> None:
    result = estimate_blast_radius("analytics-service")
    # analytics is tier-3 — should not have CRITICAL findings
    critical = [f for f in result.findings if f.severity == Severity.CRITICAL]
    assert len(critical) == 0


def test_database_primary_triggers_slo_breach() -> None:
    result = estimate_blast_radius("database-primary")
    rule_ids = {f.rule_id for f in result.findings}
    assert "BR-003" in rule_ids  # SLO breach finding for 100% user impact


def test_payment_service_cascades_to_orders() -> None:
    result = estimate_blast_radius("payment-service")
    desc = " ".join(f.description for f in result.findings)
    assert "order-service" in desc


def test_target_includes_service_name() -> None:
    result = estimate_blast_radius("cache-cluster")
    assert "cache-cluster" in result.target


def test_leaf_service_no_cascade() -> None:
    # notification-service has no dependents in the graph
    result = estimate_blast_radius("notification-service")
    cascade_findings = [f for f in result.findings if f.rule_id == "BR-002"]
    assert len(cascade_findings) == 0


def test_case_insensitive_lookup() -> None:
    result_lower = estimate_blast_radius("auth-service")
    result_mixed = estimate_blast_radius("Auth-Service")
    assert result_lower.passed == result_mixed.passed
