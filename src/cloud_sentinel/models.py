"""Shared Pydantic models for scan findings and results."""

from enum import Enum

from pydantic import BaseModel


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


class Finding(BaseModel):
    rule_id: str
    severity: Severity
    title: str
    description: str
    remediation: str
    reference: str


class ScanResult(BaseModel):
    target: str
    findings: list[Finding]
    summary: dict[str, int]
    passed: bool

    @classmethod
    def build(cls, target: str, findings: list[Finding]) -> "ScanResult":
        summary: dict[str, int] = {s.value: 0 for s in Severity}
        for f in findings:
            summary[f.severity.value] += 1
        passed = summary[Severity.CRITICAL.value] == 0 and summary[Severity.HIGH.value] == 0
        return cls(target=target, findings=findings, summary=summary, passed=passed)
