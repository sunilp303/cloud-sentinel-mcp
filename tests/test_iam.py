"""Tests for the AWS IAM policy analyzer."""

from cloud_sentinel.models import Severity
from cloud_sentinel.tools.iam import analyze_iam_policy


def test_bad_iam_policy_fails(bad_iam_policy: str) -> None:
    result = analyze_iam_policy(bad_iam_policy)
    assert not result.passed


def test_full_admin_policy_detected(bad_iam_policy: str) -> None:
    result = analyze_iam_policy(bad_iam_policy)
    rule_ids = {f.rule_id for f in result.findings}
    assert "IAM-001" in rule_ids
    critical = [f for f in result.findings if f.severity == Severity.CRITICAL]
    assert len(critical) >= 1


def test_scoped_policy_passes(scoped_iam_policy: str) -> None:
    result = analyze_iam_policy(scoped_iam_policy)
    assert result.passed


def test_passrole_without_condition(passrole_iam_policy: str) -> None:
    result = analyze_iam_policy(passrole_iam_policy)
    rule_ids = {f.rule_id for f in result.findings}
    assert "IAM-006" in rule_ids
    assert not result.passed


def test_invalid_json_returns_error() -> None:
    result = analyze_iam_policy("{ not valid json")
    assert not result.passed
    assert result.findings[0].rule_id == "IAM-PARSE-ERR"


def test_notaction_policy_detected() -> None:
    policy = """{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "NotActionTest",
    "Effect": "Allow",
    "NotAction": ["iam:DeleteUser"],
    "Resource": "*"
  }]
}"""
    result = analyze_iam_policy(policy)
    rule_ids = {f.rule_id for f in result.findings}
    assert "IAM-004" in rule_ids


def test_notresource_policy_detected() -> None:
    policy = """{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "NotResourceTest",
    "Effect": "Allow",
    "Action": ["s3:GetObject"],
    "NotResource": "arn:aws:s3:::prod-bucket/*"
  }]
}"""
    result = analyze_iam_policy(policy)
    rule_ids = {f.rule_id for f in result.findings}
    assert "IAM-005" in rule_ids


def test_deny_statements_not_flagged() -> None:
    policy = """{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "DenyAll",
    "Effect": "Deny",
    "Action": "*",
    "Resource": "*"
  }]
}"""
    result = analyze_iam_policy(policy)
    # Deny statements should not trigger any findings
    assert result.passed
    assert len(result.findings) == 0


def test_wildcard_action_on_resource_detected() -> None:
    policy = """{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "WildcardAction",
    "Effect": "Allow",
    "Action": "*",
    "Resource": "arn:aws:s3:::some-bucket"
  }]
}"""
    result = analyze_iam_policy(policy)
    rule_ids = {f.rule_id for f in result.findings}
    assert "IAM-002" in rule_ids


def test_scan_result_target_includes_policy_id() -> None:
    result = analyze_iam_policy('{"Id": "my-policy", "Statement": []}')
    assert "my-policy" in result.target
