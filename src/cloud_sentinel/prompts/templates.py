"""Reusable MCP prompt templates for security reviews and incident response."""

from typing import Any

import mcp.types as types

PROMPTS: dict[str, dict[str, Any]] = {
    "security-review": {
        "description": (
            "Perform a comprehensive cloud security posture review. "
            "Analyzes Kubernetes manifests, Dockerfiles, or IAM policies for misconfigurations."
        ),
        "arguments": [
            types.PromptArgument(
                name="artifact",
                description="The artifact to review: raw YAML manifest, Dockerfile content, or IAM policy JSON",
                required=True,
            ),
            types.PromptArgument(
                name="artifact_type",
                description="Type of artifact: 'kubernetes', 'dockerfile', or 'iam'",
                required=True,
            ),
            types.PromptArgument(
                name="context",
                description="Optional context about the workload or environment (e.g. 'production payment service')",
                required=False,
            ),
        ],
    },
    "incident-response": {
        "description": (
            "SRE incident response triage template. "
            "Structures the initial response for a triggered alert."
        ),
        "arguments": [
            types.PromptArgument(
                name="alert_name",
                description="Name of the triggering alert (e.g. 'HighErrorRate', 'PodCrashLooping')",
                required=True,
            ),
            types.PromptArgument(
                name="severity",
                description="Incident severity: P1 (critical), P2 (major), P3 (minor)",
                required=True,
            ),
            types.PromptArgument(
                name="service",
                description="Affected service name",
                required=False,
            ),
        ],
    },
}


def render_prompt(
    name: str, arguments: dict[str, str]
) -> list[types.PromptMessage] | None:
    if name == "security-review":
        return _render_security_review(arguments)
    if name == "incident-response":
        return _render_incident_response(arguments)
    return None


def _render_security_review(args: dict[str, str]) -> list[types.PromptMessage]:
    artifact = args.get("artifact", "<paste artifact here>")
    artifact_type = args.get("artifact_type", "unknown")
    context = args.get("context", "")

    tool_map = {
        "kubernetes": "analyze_kubernetes_manifest",
        "dockerfile": "analyze_dockerfile",
        "iam": "analyze_iam_policy",
    }
    tool = tool_map.get(artifact_type, "analyze_kubernetes_manifest")
    param = {"kubernetes": "manifest", "dockerfile": "dockerfile", "iam": "policy"}.get(
        artifact_type, "manifest"
    )

    context_line = f"\nContext: {context}" if context else ""

    return [
        types.PromptMessage(
            role="user",
            content=types.TextContent(
                type="text",
                text=f"""You are a senior cloud security engineer conducting a posture review.{context_line}

Please use the `{tool}` tool to scan the following {artifact_type} artifact, then:

1. **Summarize findings** grouped by severity (CRITICAL → INFO)
2. **Prioritize the top 3 remediations** by risk reduction impact
3. **Provide a hardened version** of the artifact with all CRITICAL and HIGH findings resolved
4. **Reference the relevant compliance controls** (CIS, NIST, OWASP) for each finding

Artifact:
```
{artifact}
```

After scanning, use the `security://cis-k8s-benchmarks`, `security://owasp-container-top10`, or `security://iam-policy-patterns` resource for additional context on relevant controls.""",
            ),
        )
    ]


def _render_incident_response(args: dict[str, str]) -> list[types.PromptMessage]:
    alert = args.get("alert_name", "<alert>")
    severity = args.get("severity", "P2")
    service = args.get("service", "")

    service_line = f" in `{service}`" if service else ""
    blast_line = (
        f"\n\nAlso use the `estimate_blast_radius` tool for `{service}` to assess downstream impact."
        if service
        else ""
    )

    return [
        types.PromptMessage(
            role="user",
            content=types.TextContent(
                type="text",
                text=f"""You are an on-call SRE responding to a {severity} incident.

Alert: **{alert}**{service_line}
Severity: **{severity}**
Time: now{blast_line}

Please structure the incident response following this runbook:

## 1. Impact Assessment (< 2 min)
- What is currently broken?
- Who is affected and what % of users?
- Is this a complete outage or degraded service?

## 2. Immediate Mitigation (< 5 min)
- What is the fastest rollback or failover action?
- Should traffic be shed or rerouted?
- Who else needs to be paged?

## 3. Root Cause Hypotheses
- List the top 3 most likely causes in order of probability
- What signals (metrics, logs, traces) confirm or rule out each?

## 4. Communication
- Draft a status page update (public-facing, <100 words)
- Draft an internal Slack incident post

## 5. Resolution Criteria
- How will we know the incident is resolved?
- What monitors should return to green?
- Is a postmortem required? (Yes for all P1, P2)""",
            ),
        )
    ]
