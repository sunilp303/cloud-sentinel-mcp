"""Kubernetes manifest security analyzer — CIS Kubernetes Benchmark v1.8."""

from typing import Any

import yaml

from cloud_sentinel.models import Finding, ScanResult, Severity


def analyze_kubernetes_manifest(manifest_yaml: str) -> ScanResult:
    """Scan a Kubernetes YAML manifest for security misconfigurations."""
    try:
        docs: list[Any] = list(yaml.safe_load_all(manifest_yaml))
    except yaml.YAMLError as exc:
        return ScanResult.build(
            target="<invalid yaml>",
            findings=[
                Finding(
                    rule_id="K8S-PARSE-ERR",
                    severity=Severity.CRITICAL,
                    title="Invalid YAML",
                    description=f"Failed to parse manifest: {exc}",
                    remediation="Fix YAML syntax errors before scanning.",
                    reference="N/A",
                )
            ],
        )

    findings: list[Finding] = []
    target = "kubernetes-manifest"

    for doc in docs:
        if not isinstance(doc, dict):
            continue

        kind = doc.get("kind", "")
        name = doc.get("metadata", {}).get("name", "<unnamed>")
        target = f"{kind}/{name}"

        if kind in ("Deployment", "DaemonSet", "StatefulSet", "Job", "CronJob"):
            _check_pod_spec(doc, kind, name, findings)
        elif kind == "ClusterRoleBinding":
            _check_cluster_role_binding(doc, name, findings)
        elif kind == "Role":
            _check_role(doc, name, findings)

    return ScanResult.build(target=target, findings=findings)


def _get_pod_spec(doc: dict[str, Any]) -> dict[str, Any]:
    kind = doc.get("kind", "")
    if kind == "CronJob":
        return (
            doc.get("spec", {})
            .get("jobTemplate", {})
            .get("spec", {})
            .get("template", {})
            .get("spec", {})
        )
    return doc.get("spec", {}).get("template", {}).get("spec", {})


def _check_pod_spec(
    doc: dict[str, Any], kind: str, name: str, findings: list[Finding]
) -> None:
    pod_spec = _get_pod_spec(doc)
    containers: list[dict[str, Any]] = pod_spec.get("containers", []) + pod_spec.get(
        "initContainers", []
    )

    # K8S-SEC-004: automountServiceAccountToken defaults to true
    if pod_spec.get("automountServiceAccountToken", True):
        findings.append(
            Finding(
                rule_id="K8S-SEC-004",
                severity=Severity.HIGH,
                title=f"{kind}/{name}: automountServiceAccountToken not disabled",
                description=(
                    "Service account tokens are automatically mounted into every pod by default, "
                    "giving containers unnecessary API server access."
                ),
                remediation="Set `spec.automountServiceAccountToken: false` unless the pod explicitly needs API access.",
                reference="CIS Kubernetes Benchmark v1.8 §5.1.6",
            )
        )

    for container in containers:
        cname = container.get("name", "<unnamed>")
        sc = container.get("securityContext", {})
        resources = container.get("resources", {})
        image: str = container.get("image", "")

        # K8S-SEC-001: privileged container
        if sc.get("privileged") is True:
            findings.append(
                Finding(
                    rule_id="K8S-SEC-001",
                    severity=Severity.CRITICAL,
                    title=f"Container '{cname}': privileged mode enabled",
                    description=(
                        "Privileged containers have full access to the host kernel and devices, "
                        "equivalent to running as root on the node."
                    ),
                    remediation="Remove `securityContext.privileged: true`. Use specific capabilities instead.",
                    reference="CIS Kubernetes Benchmark v1.8 §5.2.1",
                )
            )

        # K8S-SEC-002: runAsNonRoot not enforced
        if not sc.get("runAsNonRoot") and sc.get("runAsUser", 0) == 0:
            findings.append(
                Finding(
                    rule_id="K8S-SEC-002",
                    severity=Severity.CRITICAL,
                    title=f"Container '{cname}': running as root",
                    description="Container may run as UID 0 (root), giving it elevated privileges on the host.",
                    remediation=(
                        "Set `securityContext.runAsNonRoot: true` and `runAsUser` to a non-zero UID."
                    ),
                    reference="CIS Kubernetes Benchmark v1.8 §5.2.6",
                )
            )

        # K8S-SEC-003: missing resource limits
        limits = resources.get("limits", {})
        if not limits.get("cpu") or not limits.get("memory"):
            findings.append(
                Finding(
                    rule_id="K8S-SEC-003",
                    severity=Severity.HIGH,
                    title=f"Container '{cname}': missing resource limits",
                    description=(
                        "Containers without CPU/memory limits can consume unbounded resources, "
                        "causing node exhaustion and denial-of-service."
                    ),
                    remediation="Define `resources.limits.cpu` and `resources.limits.memory` for every container.",
                    reference="CIS Kubernetes Benchmark v1.8 §5.2.4",
                )
            )

        # K8S-SEC-005: readOnlyRootFilesystem not set
        if not sc.get("readOnlyRootFilesystem"):
            findings.append(
                Finding(
                    rule_id="K8S-SEC-005",
                    severity=Severity.MEDIUM,
                    title=f"Container '{cname}': writable root filesystem",
                    description=(
                        "A writable root filesystem allows an attacker to modify binaries or drop payloads."
                    ),
                    remediation="Set `securityContext.readOnlyRootFilesystem: true` and mount writable volumes explicitly.",
                    reference="CIS Kubernetes Benchmark v1.8 §5.2.3",
                )
            )

        # K8S-SEC-006: missing liveness/readiness probes
        if not container.get("livenessProbe") or not container.get("readinessProbe"):
            findings.append(
                Finding(
                    rule_id="K8S-SEC-006",
                    severity=Severity.MEDIUM,
                    title=f"Container '{cname}': missing liveness or readiness probe",
                    description=(
                        "Without health probes, Kubernetes cannot detect unhealthy containers "
                        "and traffic may be routed to broken pods."
                    ),
                    remediation="Define both `livenessProbe` and `readinessProbe` for every container.",
                    reference="Kubernetes Production Best Practices — Health Checks",
                )
            )

        # K8S-SEC-007: image using latest tag
        if image.endswith(":latest") or (":" not in image and "@" not in image):
            findings.append(
                Finding(
                    rule_id="K8S-SEC-007",
                    severity=Severity.LOW,
                    title=f"Container '{cname}': image uses mutable tag",
                    description=(
                        f"Image '{image}' uses the 'latest' tag or no tag, making deployments non-deterministic "
                        "and vulnerable to supply-chain attacks."
                    ),
                    remediation="Pin images to an immutable digest (e.g. `image@sha256:...`) or a specific semver tag.",
                    reference="NIST SP 800-190 §4.1 — Container Image Security",
                )
            )

        # K8S-SEC-008: imagePullPolicy not Always for mutable tags
        pull_policy = container.get("imagePullPolicy", "")
        if not pull_policy or pull_policy != "Always":
            findings.append(
                Finding(
                    rule_id="K8S-SEC-008",
                    severity=Severity.INFO,
                    title=f"Container '{cname}': imagePullPolicy is not 'Always'",
                    description=(
                        "Without `imagePullPolicy: Always`, nodes may use a stale cached image "
                        "instead of the latest pushed version."
                    ),
                    remediation="Set `imagePullPolicy: Always` when using mutable image tags.",
                    reference="Kubernetes Documentation — Image Pull Policy",
                )
            )

        # K8S-SEC-009: allowPrivilegeEscalation not disabled
        if sc.get("allowPrivilegeEscalation", True):
            findings.append(
                Finding(
                    rule_id="K8S-SEC-009",
                    severity=Severity.HIGH,
                    title=f"Container '{cname}': allowPrivilegeEscalation not disabled",
                    description=(
                        "Allows setuid binaries to elevate privileges, enabling container escape paths."
                    ),
                    remediation="Set `securityContext.allowPrivilegeEscalation: false`.",
                    reference="CIS Kubernetes Benchmark v1.8 §5.2.5",
                )
            )


def _check_cluster_role_binding(
    doc: dict[str, Any], name: str, findings: list[Finding]
) -> None:
    role_ref = doc.get("roleRef", {})
    if role_ref.get("name") == "cluster-admin":
        subjects = doc.get("subjects", [])
        for subject in subjects:
            findings.append(
                Finding(
                    rule_id="K8S-RBAC-001",
                    severity=Severity.CRITICAL,
                    title=f"ClusterRoleBinding '{name}': cluster-admin bound to {subject.get('name')}",
                    description=(
                        "Binding cluster-admin grants unrestricted access to all Kubernetes resources "
                        "across all namespaces."
                    ),
                    remediation=(
                        "Replace cluster-admin with a minimal Role scoped to specific namespaces "
                        "and resource types."
                    ),
                    reference="CIS Kubernetes Benchmark v1.8 §5.1.1",
                )
            )


def _check_role(doc: dict[str, Any], name: str, findings: list[Finding]) -> None:
    for rule in doc.get("rules", []):
        verbs: list[str] = rule.get("verbs", [])
        resources: list[str] = rule.get("resources", [])
        if "*" in verbs or "*" in resources:
            findings.append(
                Finding(
                    rule_id="K8S-RBAC-002",
                    severity=Severity.HIGH,
                    title=f"Role '{name}': wildcard verb or resource in RBAC rule",
                    description=(
                        f"Rule grants wildcard access: verbs={verbs}, resources={resources}. "
                        "Overly permissive RBAC can allow lateral movement within the cluster."
                    ),
                    remediation="Replace wildcards with explicit verbs (get, list, watch) and specific resource names.",
                    reference="CIS Kubernetes Benchmark v1.8 §5.1.3",
                )
            )
