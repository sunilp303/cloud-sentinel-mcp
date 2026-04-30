"""Static reference data resources — CIS Kubernetes Benchmark, OWASP Container Top 10, IAM patterns."""

from typing import Any

RESOURCES: dict[str, dict[str, Any]] = {
    "security://cis-k8s-benchmarks": {
        "name": "CIS Kubernetes Benchmark v1.8",
        "description": "Summary of CIS Kubernetes Benchmark v1.8 security controls",
    },
    "security://owasp-container-top10": {
        "name": "OWASP Container Security Top 10",
        "description": "OWASP Docker/Container Top 10 security risks",
    },
    "security://iam-policy-patterns": {
        "name": "AWS IAM Dangerous Policy Patterns",
        "description": "Reference table of common overly-permissive IAM policy patterns",
    },
}

_CIS_K8S_BENCHMARKS = """
CIS Kubernetes Benchmark v1.8 — Control Summary
================================================

SECTION 1: Control Plane Components
  1.1  API Server
       §1.1.1  Ensure anonymous auth is disabled (--anonymous-auth=false)
       §1.1.2  Ensure basic auth is not used (--basic-auth-file not set)
       §1.1.12 Ensure admission plugins include NodeRestriction

SECTION 4: Worker Nodes
  4.1  Worker Node Configuration Files
       §4.1.1  Ensure kubelet service file permissions are 644 or more restrictive
  4.2  Kubelet
       §4.2.1  Ensure anonymous auth is disabled (--anonymous-auth=false)
       §4.2.6  Ensure protect-kernel-defaults is set to true

SECTION 5: Policies
  5.1  RBAC and Service Accounts
       §5.1.1  CRITICAL — Ensure cluster-admin role is only used where required
       §5.1.3  HIGH     — Minimize wildcard use in Roles and ClusterRoles
       §5.1.6  HIGH     — Ensure automountServiceAccountToken is disabled unless needed

  5.2  Pod Security Standards
       §5.2.1  CRITICAL — Do not admit privileged containers
       §5.2.2  HIGH     — Do not admit containers wishing to share the host process ID namespace
       §5.2.3  HIGH     — Do not admit containers with allowPrivilegeEscalation
       §5.2.4  HIGH     — Require CPU and memory limits on all containers
       §5.2.5  HIGH     — Do not admit containers running as root (runAsNonRoot: true)
       §5.2.6  MEDIUM   — Require readOnlyRootFilesystem
       §5.2.7  MEDIUM   — Reject containers with added capabilities not in the allowed set

  5.3  Network Policies
       §5.3.2  MEDIUM   — Ensure all namespaces have a NetworkPolicy defined

  5.4  Secrets Management
       §5.4.1  HIGH     — Prefer using secrets as files over environment variables
       §5.4.2  HIGH     — Consider external secrets management (Vault, AWS SSM)

Cloud Sentinel Rule Mapping
---------------------------
K8S-SEC-001 → §5.2.1  (privileged containers)
K8S-SEC-002 → §5.2.5  (runAsNonRoot)
K8S-SEC-003 → §5.2.4  (resource limits)
K8S-SEC-004 → §5.1.6  (automountServiceAccountToken)
K8S-SEC-005 → §5.2.6  (readOnlyRootFilesystem)
K8S-SEC-009 → §5.2.3  (allowPrivilegeEscalation)
K8S-RBAC-001 → §5.1.1 (cluster-admin binding)
K8S-RBAC-002 → §5.1.3 (RBAC wildcards)
"""

_OWASP_CONTAINER_TOP10 = """
OWASP Docker / Container Security Top 10
=========================================

D01 — Secure User Mapping
     Run containers as non-root users. Map container UIDs to non-privileged host UIDs.
     Never use --privileged or --user root in production.

D02 — Patch Management Strategy
     Keep base images updated. Use minimal base images (distroless, alpine, -slim).
     Automate vulnerability scanning in CI (Trivy, Grype, Snyk).

D03 — Network Segmentation and Firewalling
     Use Kubernetes NetworkPolicies to restrict pod-to-pod communication.
     Apply default-deny ingress/egress rules and explicitly allow required traffic.

D04 — Secure Defaults and Hardening
     Drop all Linux capabilities, add back only what is needed.
     Set seccomp and AppArmor profiles. Use read-only root filesystem.

D05 — Maintain Security Contexts
     Set runAsNonRoot, runAsUser, fsGroup in securityContext.
     Disable allowPrivilegeEscalation. Use Pod Security Standards (restricted profile).

D06 — Protect Secrets
     Never hardcode secrets in Dockerfiles, ENV instructions, or image layers.
     Use Kubernetes Secrets (encrypted at rest), Vault, or AWS SSM Parameter Store.
     Mount secrets as files rather than environment variables.

D07 — Resource Protection
     Always set CPU and memory limits. Use LimitRange and ResourceQuota objects.
     Protect the runtime: use seccomp, AppArmor, or gVisor for workload isolation.

D08 — Container Image Integrity and Origin
     Sign images with Cosign/Notary. Verify signatures in admission controllers (Kyverno, OPA Gatekeeper).
     Pin images to digests. Scan for CVEs before deployment.

D09 — Follow Immutable Paradigm
     Containers should be stateless and immutable. Use read-only root filesystems.
     Mount only explicitly required writable volumes. Rebuild and redeploy rather than patching in place.

D10 — Logging and Monitoring
     Collect container stdout/stderr logs centrally. Use audit logging in Kubernetes API server.
     Alert on privilege escalation, unexpected process spawning, and network anomalies.

Cloud Sentinel Rule Mapping
---------------------------
DF-SEC-001 → D01  (non-root user)
DF-SEC-002 → D02  (mutable image tag)
DF-SEC-003 → D06  (secrets in ENV)
DF-SEC-004 → D09  (ADD vs COPY)
DF-SEC-005 → D10  (HEALTHCHECK)
DF-SEC-006 → D07  (multi-stage build)
DF-SEC-009 → D07  (curl-pipe-shell)
"""

_IAM_POLICY_PATTERNS = """
AWS IAM Dangerous Policy Patterns Reference
===========================================

PATTERN 1: Full Admin (CRITICAL)
  { "Effect": "Allow", "Action": "*", "Resource": "*" }
  Risk: Equivalent to AdministratorAccess. Any credential compromise = full account takeover.
  Fix:  Use AWS managed policy ReadOnlyAccess as baseline; add write actions per service need.

PATTERN 2: Wildcard Action (HIGH)
  { "Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::specific-bucket" }
  Risk: Grants every current AND future AWS action on the resource.
  Fix:  Enumerate explicit actions: ["s3:GetObject", "s3:PutObject"].

PATTERN 3: Wildcard Resource on Write (HIGH)
  { "Effect": "Allow", "Action": "s3:DeleteObject", "Resource": "*" }
  Risk: Allows deleting objects from every bucket in the account.
  Fix:  Scope to specific ARN: "arn:aws:s3:::my-bucket/*".

PATTERN 4: NotAction Inversion (MEDIUM)
  { "Effect": "Allow", "NotAction": ["iam:*"], "Resource": "*" }
  Risk: Allows everything except IAM — still extremely broad. Future services automatically included.
  Fix:  Use explicit Action lists. NotAction is rarely correct.

PATTERN 5: NotResource Inversion (MEDIUM)
  { "Effect": "Allow", "Action": "s3:*", "NotResource": "arn:aws:s3:::prod-*" }
  Risk: Allows S3 actions on every bucket except prod-*. New buckets automatically in scope.
  Fix:  Use explicit Resource ARNs.

PATTERN 6: iam:PassRole Without Condition (HIGH)
  { "Effect": "Allow", "Action": "iam:PassRole", "Resource": "*" }
  Risk: Allows attaching any IAM role (including admin roles) to EC2/Lambda/etc — privilege escalation.
  Fix:  Add Condition: {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}
        and scope Resource to specific role ARNs.

PATTERN 7: Sensitive Actions Without MFA (MEDIUM)
  { "Effect": "Allow", "Action": ["iam:CreateUser", "kms:Decrypt"], "Resource": "*" }
  Risk: Human identities can perform destructive actions without step-up authentication.
  Fix:  Add Condition: {"Bool": {"aws:MultiFactorAuthPresent": "true"}}.

PATTERN 8: Cross-Account Trust Without Condition (HIGH)
  Principal: { "AWS": "arn:aws:iam::ACCOUNT_ID:root" }
  Risk: Trusts the entire external account root — any IAM entity in that account can assume this role.
  Fix:  Restrict to specific role ARN and add ExternalId condition.

NIST / CIS Control Mapping
--------------------------
IAM-001 → NIST AC-6, CIS AWS §1.16
IAM-002 → NIST AC-6
IAM-003 → NIST AC-6(9), NIST AU-9
IAM-004 → NIST AC-3
IAM-005 → NIST AC-3
IAM-006 → AWS IAM Best Practices §PassRole
IAM-007 → CIS AWS §1.14, NIST IA-5
"""

_RESOURCE_CONTENT: dict[str, str] = {
    "security://cis-k8s-benchmarks": _CIS_K8S_BENCHMARKS,
    "security://owasp-container-top10": _OWASP_CONTAINER_TOP10,
    "security://iam-policy-patterns": _IAM_POLICY_PATTERNS,
}


def get_resource_content(uri: str) -> str | None:
    return _RESOURCE_CONTENT.get(uri)
