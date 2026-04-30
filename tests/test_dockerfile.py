"""Tests for the Dockerfile security analyzer."""

from cloud_sentinel.models import Severity
from cloud_sentinel.tools.dockerfile import analyze_dockerfile


def test_bad_dockerfile_fails(bad_dockerfile: str) -> None:
    result = analyze_dockerfile(bad_dockerfile)
    assert not result.passed


def test_bad_dockerfile_detects_no_user(bad_dockerfile: str) -> None:
    result = analyze_dockerfile(bad_dockerfile)
    rule_ids = {f.rule_id for f in result.findings}
    assert "DF-SEC-001" in rule_ids


def test_bad_dockerfile_detects_latest_tag(bad_dockerfile: str) -> None:
    result = analyze_dockerfile(bad_dockerfile)
    rule_ids = {f.rule_id for f in result.findings}
    assert "DF-SEC-002" in rule_ids


def test_bad_dockerfile_detects_secret_in_env(bad_dockerfile: str) -> None:
    result = analyze_dockerfile(bad_dockerfile)
    rule_ids = {f.rule_id for f in result.findings}
    assert "DF-SEC-003" in rule_ids


def test_bad_dockerfile_detects_add_instruction(bad_dockerfile: str) -> None:
    result = analyze_dockerfile(bad_dockerfile)
    rule_ids = {f.rule_id for f in result.findings}
    assert "DF-SEC-004" in rule_ids


def test_bad_dockerfile_detects_curl_pipe_shell(bad_dockerfile: str) -> None:
    result = analyze_dockerfile(bad_dockerfile)
    rule_ids = {f.rule_id for f in result.findings}
    assert "DF-SEC-009" in rule_ids


def test_bad_dockerfile_missing_healthcheck(bad_dockerfile: str) -> None:
    result = analyze_dockerfile(bad_dockerfile)
    rule_ids = {f.rule_id for f in result.findings}
    assert "DF-SEC-005" in rule_ids


def test_bad_dockerfile_single_stage(bad_dockerfile: str) -> None:
    result = analyze_dockerfile(bad_dockerfile)
    rule_ids = {f.rule_id for f in result.findings}
    assert "DF-SEC-006" in rule_ids


def test_good_dockerfile_passes(good_dockerfile: str) -> None:
    result = analyze_dockerfile(good_dockerfile)
    assert result.passed
    critical = [f for f in result.findings if f.severity == Severity.CRITICAL]
    high = [f for f in result.findings if f.severity == Severity.HIGH]
    assert len(critical) == 0
    assert len(high) == 0


def test_empty_dockerfile() -> None:
    result = analyze_dockerfile("")
    # An empty Dockerfile should flag at minimum the missing USER and HEALTHCHECK
    rule_ids = {f.rule_id for f in result.findings}
    assert "DF-SEC-001" in rule_ids


def test_dockerfile_with_sudo() -> None:
    content = "FROM ubuntu:20.04\nRUN sudo apt-get install -y curl\nUSER appuser\n"
    result = analyze_dockerfile(content)
    rule_ids = {f.rule_id for f in result.findings}
    assert "DF-SEC-010" in rule_ids


def test_secret_in_arg() -> None:
    content = "FROM python:3.12-slim\nARG api_key\nUSER appuser\n"
    result = analyze_dockerfile(content)
    rule_ids = {f.rule_id for f in result.findings}
    assert "DF-SEC-008" in rule_ids
