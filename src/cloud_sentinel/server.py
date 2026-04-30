"""Cloud Sentinel MCP server — registers tools, resources, and prompts."""

import json
import logging

import mcp.server.stdio
import mcp.types as types
from mcp.server import Server

from cloud_sentinel.prompts.templates import PROMPTS, render_prompt
from cloud_sentinel.resources.benchmarks import RESOURCES, get_resource_content
from cloud_sentinel.tools.blast_radius import estimate_blast_radius
from cloud_sentinel.tools.dockerfile import analyze_dockerfile
from cloud_sentinel.tools.iam import analyze_iam_policy
from cloud_sentinel.tools.kubernetes import analyze_kubernetes_manifest

logger = logging.getLogger(__name__)

app = Server("cloud-sentinel")


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------

@app.list_tools()
async def list_tools() -> list[types.Tool]:
    return [
        types.Tool(
            name="analyze_kubernetes_manifest",
            description=(
                "Scan a Kubernetes manifest (YAML string) for security misconfigurations. "
                "Checks CIS Kubernetes Benchmark v1.8 controls including privileged containers, "
                "missing resource limits, insecure security contexts, and RBAC wildcards."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "manifest": {
                        "type": "string",
                        "description": "Raw Kubernetes YAML manifest content",
                    }
                },
                "required": ["manifest"],
            },
        ),
        types.Tool(
            name="analyze_dockerfile",
            description=(
                "Scan a Dockerfile for security best-practice violations. "
                "Checks OWASP Container Top 10 including root user, latest tags, "
                "secrets in ENV vars, missing HEALTHCHECK, and ADD misuse."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "dockerfile": {
                        "type": "string",
                        "description": "Raw Dockerfile content",
                    }
                },
                "required": ["dockerfile"],
            },
        ),
        types.Tool(
            name="analyze_iam_policy",
            description=(
                "Analyze an AWS IAM policy document (JSON string) for least-privilege violations. "
                "Detects wildcard actions/resources, NotAction anti-patterns, missing conditions, "
                "and admin-equivalent policies. References NIST AC-6 and AWS Security Best Practices."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "policy": {
                        "type": "string",
                        "description": "AWS IAM policy document as a JSON string",
                    }
                },
                "required": ["policy"],
            },
        ),
        types.Tool(
            name="estimate_blast_radius",
            description=(
                "Estimate the blast radius of a service failure using a mock dependency graph. "
                "Returns downstream services affected, estimated user impact, and SLO consequences."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "service_name": {
                        "type": "string",
                        "description": "Name of the failing service (e.g. 'payment-service')",
                    }
                },
                "required": ["service_name"],
            },
        ),
    ]


@app.call_tool()
async def call_tool(name: str, arguments: dict[str, object]) -> list[types.TextContent]:
    if name == "analyze_kubernetes_manifest":
        manifest = str(arguments.get("manifest", ""))
        result = analyze_kubernetes_manifest(manifest)
    elif name == "analyze_dockerfile":
        dockerfile = str(arguments.get("dockerfile", ""))
        result = analyze_dockerfile(dockerfile)
    elif name == "analyze_iam_policy":
        policy = str(arguments.get("policy", ""))
        result = analyze_iam_policy(policy)
    elif name == "estimate_blast_radius":
        service_name = str(arguments.get("service_name", ""))
        result = estimate_blast_radius(service_name)
    else:
        return [types.TextContent(type="text", text=f"Unknown tool: {name}")]

    return [types.TextContent(type="text", text=json.dumps(result.model_dump(), indent=2))]


# ---------------------------------------------------------------------------
# Resources
# ---------------------------------------------------------------------------

@app.list_resources()
async def list_resources() -> list[types.Resource]:
    return [
        types.Resource(
            uri=types.AnyUrl(uri),
            name=meta["name"],
            description=meta["description"],
            mimeType="text/plain",
        )
        for uri, meta in RESOURCES.items()
    ]


@app.read_resource()
async def read_resource(uri: types.AnyUrl) -> str:
    content = get_resource_content(str(uri))
    if content is None:
        raise ValueError(f"Unknown resource: {uri}")
    return content


# ---------------------------------------------------------------------------
# Prompts
# ---------------------------------------------------------------------------

@app.list_prompts()
async def list_prompts() -> list[types.Prompt]:
    return [
        types.Prompt(
            name=name,
            description=meta["description"],
            arguments=meta["arguments"],
        )
        for name, meta in PROMPTS.items()
    ]


@app.get_prompt()
async def get_prompt(
    name: str, arguments: dict[str, str] | None
) -> types.GetPromptResult:
    messages = render_prompt(name, arguments or {})
    if messages is None:
        raise ValueError(f"Unknown prompt: {name}")
    return types.GetPromptResult(messages=messages)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    logging.basicConfig(level=logging.INFO)
    import asyncio
    asyncio.run(mcp.server.stdio.stdio_server(app))


if __name__ == "__main__":
    main()
