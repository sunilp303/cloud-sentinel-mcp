"""Blast radius estimator — SRE fault isolation analysis using a mock service graph."""

from cloud_sentinel.models import Finding, ScanResult, Severity

# Mock service dependency graph: service -> list of downstream dependents
# This represents a realistic microservices topology for demo purposes
_DEPENDENCY_GRAPH: dict[str, list[str]] = {
    "auth-service": ["api-gateway", "user-service", "payment-service", "notification-service"],
    "api-gateway": ["web-frontend", "mobile-app"],
    "payment-service": ["order-service", "invoice-service", "fraud-detection"],
    "order-service": ["inventory-service", "fulfillment-service", "notification-service"],
    "user-service": ["profile-service", "recommendation-engine"],
    "database-primary": [
        "auth-service",
        "user-service",
        "payment-service",
        "order-service",
        "inventory-service",
    ],
    "message-broker": ["notification-service", "fulfillment-service", "analytics-service"],
    "cache-cluster": ["api-gateway", "auth-service", "recommendation-engine"],
    "inventory-service": ["fulfillment-service"],
    "notification-service": [],
    "fulfillment-service": [],
    "invoice-service": [],
    "fraud-detection": ["payment-service"],
    "profile-service": [],
    "recommendation-engine": ["web-frontend"],
    "web-frontend": [],
    "mobile-app": [],
    "analytics-service": [],
}

# Estimated user-facing impact per service (% of total users affected if service is down)
_USER_IMPACT: dict[str, float] = {
    "auth-service": 100.0,
    "api-gateway": 100.0,
    "database-primary": 100.0,
    "payment-service": 45.0,
    "order-service": 40.0,
    "user-service": 60.0,
    "cache-cluster": 80.0,
    "message-broker": 30.0,
    "inventory-service": 35.0,
    "fulfillment-service": 35.0,
    "notification-service": 15.0,
    "invoice-service": 10.0,
    "fraud-detection": 45.0,
    "profile-service": 25.0,
    "recommendation-engine": 20.0,
    "web-frontend": 70.0,
    "mobile-app": 30.0,
    "analytics-service": 5.0,
}

# Criticality tier for SLO impact
_CRITICALITY: dict[str, str] = {
    "auth-service": "tier-0",
    "api-gateway": "tier-0",
    "database-primary": "tier-0",
    "payment-service": "tier-1",
    "order-service": "tier-1",
    "user-service": "tier-1",
    "cache-cluster": "tier-1",
    "message-broker": "tier-1",
    "inventory-service": "tier-2",
    "fulfillment-service": "tier-2",
    "notification-service": "tier-2",
    "invoice-service": "tier-2",
    "fraud-detection": "tier-2",
    "profile-service": "tier-2",
    "recommendation-engine": "tier-3",
    "web-frontend": "tier-1",
    "mobile-app": "tier-1",
    "analytics-service": "tier-3",
}


def estimate_blast_radius(service_name: str) -> ScanResult:
    """Estimate downstream impact if the named service becomes unavailable."""
    normalized = service_name.strip().lower()

    if normalized not in _DEPENDENCY_GRAPH:
        known = ", ".join(sorted(_DEPENDENCY_GRAPH.keys()))
        return ScanResult.build(
            target=service_name,
            findings=[
                Finding(
                    rule_id="BR-UNKNOWN",
                    severity=Severity.INFO,
                    title=f"Service '{service_name}' not found in dependency graph",
                    description=(
                        f"The service '{service_name}' is not in the mock topology. "
                        f"Known services: {known}"
                    ),
                    remediation="Check the service name or extend the dependency graph with real topology data.",
                    reference="SRE Book — Identifying Critical Dependencies",
                )
            ],
        )

    affected = _get_all_dependents(normalized)
    user_impact = _USER_IMPACT.get(normalized, 0.0)
    tier = _CRITICALITY.get(normalized, "tier-3")
    findings: list[Finding] = []

    # Primary service failure finding
    tier_severity = {
        "tier-0": Severity.CRITICAL,
        "tier-1": Severity.HIGH,
        "tier-2": Severity.MEDIUM,
        "tier-3": Severity.LOW,
    }
    sev = tier_severity.get(tier, Severity.MEDIUM)

    findings.append(
        Finding(
            rule_id="BR-001",
            severity=sev,
            title=f"Service '{normalized}' failure: {tier} impact",
            description=(
                f"A failure in '{normalized}' ({tier}) directly or transitively affects "
                f"{len(affected)} downstream service(s): {', '.join(sorted(affected)) if affected else 'none'}. "
                f"Estimated user impact: {user_impact:.0f}% of active users."
            ),
            remediation=(
                f"Ensure '{normalized}' has circuit breakers, retries with exponential backoff, "
                "and fallback behavior in all callers. "
                f"Review SLO error budget burn rate for all {tier} dependencies."
            ),
            reference="Google SRE Book Ch.3 — Embracing Risk / SLO Error Budgets",
        )
    )

    # Cascade findings for affected services
    for dep in sorted(affected):
        dep_tier = _CRITICALITY.get(dep, "tier-3")
        dep_impact = _USER_IMPACT.get(dep, 0.0)
        if dep_impact > 0:
            findings.append(
                Finding(
                    rule_id="BR-002",
                    severity=Severity.MEDIUM if dep_tier in ("tier-0", "tier-1") else Severity.LOW,
                    title=f"Cascading failure risk: '{dep}' ({dep_tier})",
                    description=(
                        f"'{dep}' depends on '{normalized}' (directly or transitively). "
                        f"If unmitigated, {dep_impact:.0f}% of users may experience degradation."
                    ),
                    remediation=(
                        f"Add graceful degradation to '{dep}': timeout budget, fallback response, "
                        "or cached last-known-good state."
                    ),
                    reference="Google SRE Book Ch.19 — Front-End Infrastructure",
                )
            )

    # SLO impact finding
    if user_impact >= 50:
        findings.append(
            Finding(
                rule_id="BR-003",
                severity=Severity.CRITICAL,
                title=f"SLO breach likely: {user_impact:.0f}% user impact",
                description=(
                    f"A '{normalized}' outage would affect {user_impact:.0f}% of users, "
                    "likely burning through the monthly error budget within minutes."
                ),
                remediation=(
                    "Declare an incident immediately. Page on-call SRE. "
                    "Initiate runbook for rapid failover or rollback. "
                    "Post status update within 5 minutes."
                ),
                reference="Google SRE Book Ch.14 — Managing Incidents",
            )
        )

    return ScanResult.build(target=f"blast-radius:{normalized}", findings=findings)


def _get_all_dependents(service: str, visited: set[str] | None = None) -> set[str]:
    if visited is None:
        visited = set()
    for dependent in _DEPENDENCY_GRAPH.get(service, []):
        if dependent not in visited:
            visited.add(dependent)
            _get_all_dependents(dependent, visited)
    return visited
