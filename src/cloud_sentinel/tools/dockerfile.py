"""Dockerfile security analyzer — OWASP Container Top 10."""

import re

from cloud_sentinel.models import Finding, ScanResult, Severity

# Patterns that suggest secrets are being baked into images.
# Matches variable names (not values) — catches common naming conventions.
_SECRET_PATTERNS = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|private[_-]?key|"
    r"aws[_-]?access|aws[_-]?secret|credential|ssh[_-]?key|_pass\b|_pwd\b)",
    re.IGNORECASE,
)


def analyze_dockerfile(dockerfile: str) -> ScanResult:
    """Scan a Dockerfile for security best-practice violations."""
    lines = dockerfile.splitlines()
    findings: list[Finding] = []

    has_user_instruction = False
    has_healthcheck = False
    has_multi_stage = False
    from_count = 0
    base_images: list[str] = []

    for lineno, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        instruction = line.split()[0].upper() if line.split() else ""

        if instruction == "FROM":
            from_count += 1
            if from_count > 1:
                has_multi_stage = True
            image_part = line.split()[1] if len(line.split()) > 1 else ""
            base_images.append(image_part)
            _check_from(image_part, lineno, findings)

        elif instruction == "USER":
            user_arg = line.split()[1] if len(line.split()) > 1 else ""
            if user_arg not in ("root", "0"):
                has_user_instruction = True

        elif instruction == "ENV":
            _check_env_secrets(line, lineno, findings)

        elif instruction == "ARG":
            _check_arg_secrets(line, lineno, findings)

        elif instruction == "ADD":
            _check_add_instruction(line, lineno, findings)

        elif instruction == "HEALTHCHECK":
            has_healthcheck = True

        elif instruction == "RUN":
            _check_run_instruction(line, lineno, findings)

    # File-level checks
    if not has_user_instruction:
        findings.append(
            Finding(
                rule_id="DF-SEC-001",
                severity=Severity.CRITICAL,
                title="No non-root USER instruction",
                description=(
                    "The Dockerfile does not switch to a non-root user. "
                    "Containers running as root can escalate to host root if a breakout occurs."
                ),
                remediation=(
                    "Add `RUN useradd --no-create-home --uid 1000 appuser` "
                    "and `USER appuser` before the final CMD/ENTRYPOINT."
                ),
                reference="OWASP Docker Top 10 #D02 — Patch Management Strategy",
            )
        )

    if not has_healthcheck:
        findings.append(
            Finding(
                rule_id="DF-SEC-005",
                severity=Severity.MEDIUM,
                title="Missing HEALTHCHECK instruction",
                description=(
                    "Without a HEALTHCHECK, Docker and Kubernetes cannot detect when the container "
                    "is unhealthy, leading to traffic being sent to broken instances."
                ),
                remediation="Add a `HEALTHCHECK` instruction, e.g. `HEALTHCHECK CMD curl -f http://localhost/health || exit 1`.",
                reference="Docker Best Practices — HEALTHCHECK",
            )
        )

    if not has_multi_stage and from_count == 1:
        findings.append(
            Finding(
                rule_id="DF-SEC-006",
                severity=Severity.LOW,
                title="Single-stage build — consider multi-stage",
                description=(
                    "Single-stage builds include build tools, compilers, and intermediate artifacts "
                    "in the final image, increasing the attack surface."
                ),
                remediation=(
                    "Use multi-stage builds: build in a full image, copy only the artifact "
                    "into a minimal runtime image (e.g. distroless or -slim)."
                ),
                reference="OWASP Docker Top 10 #D07 — Container Runtime Protection",
            )
        )

    return ScanResult.build(target="Dockerfile", findings=findings)


def _check_from(image: str, lineno: int, findings: list[Finding]) -> None:
    if image.lower() in ("scratch", ""):
        return

    # latest tag or no tag
    if image.endswith(":latest") or (":" not in image and "@" not in image):
        findings.append(
            Finding(
                rule_id="DF-SEC-002",
                severity=Severity.HIGH,
                title=f"Line {lineno}: base image uses mutable tag",
                description=(
                    f"Base image `{image}` uses the 'latest' tag or no tag. "
                    "This makes builds non-deterministic and vulnerable to supply-chain attacks."
                ),
                remediation="Pin the base image to a specific digest: `FROM image@sha256:<digest>`.",
                reference="NIST SP 800-190 §4.1 — Image Supply Chain Security",
            )
        )

    # Detect high-risk base images
    risky_bases = ["ubuntu", "centos", "debian", "fedora", "amazonlinux"]
    image_name = image.split(":")[0].split("/")[-1].lower()
    if image_name in risky_bases:
        findings.append(
            Finding(
                rule_id="DF-SEC-007",
                severity=Severity.INFO,
                title=f"Line {lineno}: consider a minimal base image",
                description=(
                    f"Base image `{image}` is a full OS distribution. "
                    "Full OS images ship many unused packages that increase the attack surface."
                ),
                remediation="Consider `gcr.io/distroless`, `alpine`, or a `-slim` variant to reduce attack surface.",
                reference="OWASP Docker Top 10 #D07",
            )
        )


def _check_env_secrets(line: str, lineno: int, findings: list[Finding]) -> None:
    if _SECRET_PATTERNS.search(line):
        findings.append(
            Finding(
                rule_id="DF-SEC-003",
                severity=Severity.CRITICAL,
                title=f"Line {lineno}: possible secret in ENV instruction",
                description=(
                    "ENV variables are baked into the image layer and visible via `docker inspect`. "
                    "Hardcoding secrets in ENV is a supply-chain and runtime security risk."
                ),
                remediation=(
                    "Remove secrets from ENV. Pass secrets at runtime via Docker secrets, "
                    "Kubernetes Secrets mounted as volumes, or a secrets manager (Vault, AWS SSM)."
                ),
                reference="OWASP Docker Top 10 #D09 — Secret Management",
            )
        )


def _check_arg_secrets(line: str, lineno: int, findings: list[Finding]) -> None:
    if _SECRET_PATTERNS.search(line):
        findings.append(
            Finding(
                rule_id="DF-SEC-008",
                severity=Severity.HIGH,
                title=f"Line {lineno}: possible secret in ARG instruction",
                description=(
                    "Build ARGs containing secrets are visible in the image build history "
                    "(`docker history`) even if not set in the final ENV."
                ),
                remediation=(
                    "Use Docker BuildKit secret mounts (`--mount=type=secret`) "
                    "to pass secrets to the build without storing them in layers."
                ),
                reference="OWASP Docker Top 10 #D09 — Secret Management",
            )
        )


def _check_add_instruction(line: str, lineno: int, findings: list[Finding]) -> None:
    findings.append(
        Finding(
            rule_id="DF-SEC-004",
            severity=Severity.MEDIUM,
            title=f"Line {lineno}: ADD used instead of COPY",
            description=(
                "ADD can automatically extract tar archives and fetch remote URLs, "
                "introducing unexpected behavior and remote code execution risks."
            ),
            remediation=(
                "Replace ADD with COPY for local files. "
                "To fetch remote files, use RUN curl/wget with explicit checksum verification."
            ),
            reference="Docker Best Practices — ADD vs COPY",
        )
    )


def _check_run_instruction(line: str, lineno: int, findings: list[Finding]) -> None:
    # Detect curl | bash patterns (supply chain attack vector)
    if re.search(r"(curl|wget).*(bash|sh|python|ruby|perl)", line, re.IGNORECASE):
        findings.append(
            Finding(
                rule_id="DF-SEC-009",
                severity=Severity.HIGH,
                title=f"Line {lineno}: curl-pipe-shell pattern detected",
                description=(
                    "Piping a remote script directly to a shell (curl | bash) blindly executes "
                    "remote code without integrity verification — a classic supply-chain attack vector."
                ),
                remediation=(
                    "Download the script separately, verify its checksum (sha256sum), "
                    "then execute it. Or use a package manager instead."
                ),
                reference="OWASP Docker Top 10 #D07 — Supply Chain",
            )
        )

    # Detect sudo usage inside container
    if re.search(r"\bsudo\b", line):
        findings.append(
            Finding(
                rule_id="DF-SEC-010",
                severity=Severity.MEDIUM,
                title=f"Line {lineno}: sudo used in RUN instruction",
                description=(
                    "Using sudo inside a container adds unnecessary complexity and surface area. "
                    "Build steps in Dockerfiles already run as the current user."
                ),
                remediation="Remove sudo. RUN instructions execute as the current USER context.",
                reference="Docker Best Practices — Least Privilege",
            )
        )
