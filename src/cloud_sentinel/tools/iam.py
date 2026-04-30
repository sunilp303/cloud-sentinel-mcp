"""AWS IAM policy analyzer — NIST AC-6 least-privilege checks."""

import json
from typing import Any

from cloud_sentinel.models import Finding, ScanResult, Severity

# Actions that are sensitive and should never use wildcard resources
_SENSITIVE_WRITE_ACTIONS = frozenset(
    [
        "s3:DeleteObject",
        "s3:PutObject",
        "iam:CreateUser",
        "iam:DeleteUser",
        "iam:AttachUserPolicy",
        "iam:AttachRolePolicy",
        "iam:CreateAccessKey",
        "iam:PassRole",
        "ec2:TerminateInstances",
        "ec2:RunInstances",
        "kms:Decrypt",
        "kms:ScheduleKeyDeletion",
        "secretsmanager:GetSecretValue",
        "sts:AssumeRole",
        "lambda:InvokeFunction",
        "rds:DeleteDBInstance",
    ]
)


def analyze_iam_policy(policy_json: str) -> ScanResult:
    """Analyze an AWS IAM policy document for least-privilege violations."""
    try:
        policy: dict[str, Any] = json.loads(policy_json)
    except json.JSONDecodeError as exc:
        return ScanResult.build(
            target="<invalid json>",
            findings=[
                Finding(
                    rule_id="IAM-PARSE-ERR",
                    severity=Severity.CRITICAL,
                    title="Invalid JSON",
                    description=f"Failed to parse IAM policy: {exc}",
                    remediation="Fix JSON syntax errors before scanning.",
                    reference="N/A",
                )
            ],
        )

    findings: list[Finding] = []
    statements: list[dict[str, Any]] = policy.get("Statement", [])
    policy_id = policy.get("Id", "unnamed-policy")

    for i, stmt in enumerate(statements):
        sid = stmt.get("Sid", f"Statement[{i}]")
        effect = stmt.get("Effect", "Allow")

        if effect != "Allow":
            # Deny statements are not a misconfiguration — skip
            continue

        actions = _normalize_list(stmt.get("Action", []))
        resources = _normalize_list(stmt.get("Resource", []))
        conditions = stmt.get("Condition", {})

        # IAM-001: Full admin (*:* on *)
        if "*" in actions and "*" in resources:
            findings.append(
                Finding(
                    rule_id="IAM-001",
                    severity=Severity.CRITICAL,
                    title=f"Statement '{sid}': full administrative access granted",
                    description=(
                        "Action: '*' on Resource: '*' is equivalent to AdministratorAccess — "
                        "the most permissive policy possible. Any principal with this policy "
                        "can do anything in the AWS account."
                    ),
                    remediation=(
                        "Replace with a scoped policy granting only the actions needed "
                        "on specific resource ARNs. Use AWS managed policies like "
                        "ReadOnlyAccess as a starting point."
                    ),
                    reference="NIST SP 800-53 AC-6 — Least Privilege / CIS AWS Foundations §1.16",
                )
            )

        # IAM-002: Wildcard action on any resource
        elif "*" in actions:
            findings.append(
                Finding(
                    rule_id="IAM-002",
                    severity=Severity.HIGH,
                    title=f"Statement '{sid}': wildcard Action on scoped resource",
                    description=(
                        "Action: '*' grants every current and future AWS action to the principal, "
                        "including dangerous operations that may not exist today."
                    ),
                    remediation=(
                        "Enumerate only the specific actions required "
                        "(e.g. 's3:GetObject', 's3:PutObject') rather than using '*'."
                    ),
                    reference="NIST SP 800-53 AC-6 — Least Privilege",
                )
            )

        # IAM-003: Sensitive write action on wildcard resource
        for action in actions:
            service_action = action if ":" in action else f"*:{action}"
            if service_action in _SENSITIVE_WRITE_ACTIONS and "*" in resources:
                findings.append(
                    Finding(
                        rule_id="IAM-003",
                        severity=Severity.HIGH,
                        title=f"Statement '{sid}': sensitive action '{action}' on wildcard resource",
                        description=(
                            f"Action '{action}' is a sensitive write/privilege operation "
                            "granted on Resource: '*'. This allows the principal to act on "
                            "every resource of that type in the account."
                        ),
                        remediation=(
                            f"Scope the resource ARN for '{action}' to specific resource identifiers "
                            "(e.g. 'arn:aws:s3:::my-specific-bucket/*')."
                        ),
                        reference="NIST SP 800-53 AC-6(9) — Auditing of Privileged Functions",
                    )
                )

        # IAM-004: NotAction usage (allowlist inversion)
        if stmt.get("NotAction"):
            findings.append(
                Finding(
                    rule_id="IAM-004",
                    severity=Severity.MEDIUM,
                    title=f"Statement '{sid}': NotAction used — allowlist inversion",
                    description=(
                        "NotAction allows everything EXCEPT the listed actions. "
                        "This is almost always overly permissive and hard to audit."
                    ),
                    remediation=(
                        "Replace NotAction with an explicit Action list. "
                        "NotAction is rarely the right tool — prefer explicit allow."
                    ),
                    reference="AWS IAM Best Practices — Avoid NotAction",
                )
            )

        # IAM-005: NotResource usage
        if stmt.get("NotResource"):
            findings.append(
                Finding(
                    rule_id="IAM-005",
                    severity=Severity.MEDIUM,
                    title=f"Statement '{sid}': NotResource used — resource inversion",
                    description=(
                        "NotResource allows actions on every resource EXCEPT the listed ones. "
                        "New resources created in the future will be automatically included."
                    ),
                    remediation=(
                        "Replace NotResource with explicit Resource ARNs. "
                        "Explicit allow is easier to audit and less prone to scope creep."
                    ),
                    reference="AWS IAM Best Practices — Explicit Resource ARNs",
                )
            )

        # IAM-006: iam:PassRole without condition
        if "iam:PassRole" in actions and not conditions:
            findings.append(
                Finding(
                    rule_id="IAM-006",
                    severity=Severity.HIGH,
                    title=f"Statement '{sid}': iam:PassRole without Condition constraint",
                    description=(
                        "iam:PassRole without a Condition allows the principal to pass any role "
                        "to any AWS service, enabling privilege escalation to more powerful roles."
                    ),
                    remediation=(
                        "Restrict iam:PassRole with a Condition: "
                        '`"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}` '
                        "and scope the Resource to specific role ARNs."
                    ),
                    reference="AWS IAM Security Best Practices — iam:PassRole",
                )
            )

        # IAM-007: Sensitive action without MFA condition
        sensitive_found = any(a in _SENSITIVE_WRITE_ACTIONS for a in actions)
        has_mfa_condition = "aws:MultiFactorAuthPresent" in str(conditions)
        if sensitive_found and not has_mfa_condition and not conditions:
            findings.append(
                Finding(
                    rule_id="IAM-007",
                    severity=Severity.MEDIUM,
                    title=f"Statement '{sid}': sensitive actions without MFA condition",
                    description=(
                        "Sensitive destructive or privilege-escalation actions are allowed "
                        "without requiring MFA authentication."
                    ),
                    remediation=(
                        "Add a Condition: "
                        '`"Bool": {"aws:MultiFactorAuthPresent": "true"}` '
                        "for statements granting sensitive actions to human identities."
                    ),
                    reference="CIS AWS Foundations §1.14 — MFA for sensitive operations",
                )
            )

    return ScanResult.build(target=f"iam-policy:{policy_id}", findings=findings)


def _normalize_list(value: str | list[str]) -> list[str]:
    if isinstance(value, str):
        return [value]
    return list(value)
