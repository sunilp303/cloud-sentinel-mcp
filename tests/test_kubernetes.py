"""Tests for the Kubernetes manifest security analyzer."""

from cloud_sentinel.models import Severity
from cloud_sentinel.tools.kubernetes import analyze_kubernetes_manifest


def test_bad_deployment_fails(bad_deployment: str) -> None:
    result = analyze_kubernetes_manifest(bad_deployment)
    assert not result.passed


def test_bad_deployment_detects_privileged(bad_deployment: str) -> None:
    result = analyze_kubernetes_manifest(bad_deployment)
    rule_ids = {f.rule_id for f in result.findings}
    assert "K8S-SEC-001" in rule_ids


def test_bad_deployment_detects_root_user(bad_deployment: str) -> None:
    result = analyze_kubernetes_manifest(bad_deployment)
    rule_ids = {f.rule_id for f in result.findings}
    assert "K8S-SEC-002" in rule_ids


def test_bad_deployment_detects_missing_limits(bad_deployment: str) -> None:
    result = analyze_kubernetes_manifest(bad_deployment)
    rule_ids = {f.rule_id for f in result.findings}
    assert "K8S-SEC-003" in rule_ids


def test_good_deployment_passes(good_deployment: str) -> None:
    result = analyze_kubernetes_manifest(good_deployment)
    assert result.passed
    critical = [f for f in result.findings if f.severity == Severity.CRITICAL]
    high = [f for f in result.findings if f.severity == Severity.HIGH]
    assert len(critical) == 0
    assert len(high) == 0


def test_cluster_admin_binding_critical(cluster_admin_binding: str) -> None:
    result = analyze_kubernetes_manifest(cluster_admin_binding)
    assert not result.passed
    rule_ids = {f.rule_id for f in result.findings}
    assert "K8S-RBAC-001" in rule_ids
    critical = [f for f in result.findings if f.severity == Severity.CRITICAL]
    assert len(critical) >= 1


def test_invalid_yaml_returns_error() -> None:
    result = analyze_kubernetes_manifest("{ invalid yaml: [")
    assert not result.passed
    assert result.findings[0].rule_id == "K8S-PARSE-ERR"


def test_scan_result_summary_counts(bad_deployment: str) -> None:
    result = analyze_kubernetes_manifest(bad_deployment)
    total = sum(result.summary.values())
    assert total == len(result.findings)


def test_findings_have_references(bad_deployment: str) -> None:
    result = analyze_kubernetes_manifest(bad_deployment)
    for finding in result.findings:
        assert finding.reference, f"Finding {finding.rule_id} has no reference"
        assert finding.remediation, f"Finding {finding.rule_id} has no remediation"


def test_role_with_wildcard_detected() -> None:
    role_yaml = """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: wildcard-role
  namespace: default
rules:
- apiGroups: ["*"]
  resources: ["*"]
  verbs: ["*"]
"""
    result = analyze_kubernetes_manifest(role_yaml)
    rule_ids = {f.rule_id for f in result.findings}
    assert "K8S-RBAC-002" in rule_ids
