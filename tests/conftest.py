"""Shared test fixtures."""

import pytest

# ---------------------------------------------------------------------------
# Kubernetes manifests
# ---------------------------------------------------------------------------

BAD_DEPLOYMENT_YAML = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: bad-app
spec:
  template:
    spec:
      containers:
      - name: app
        image: myapp:latest
        securityContext:
          privileged: true
          runAsUser: 0
"""

GOOD_DEPLOYMENT_YAML = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: good-app
spec:
  template:
    spec:
      automountServiceAccountToken: false
      containers:
      - name: app
        image: myapp@sha256:abc123def456
        imagePullPolicy: Always
        securityContext:
          runAsNonRoot: true
          runAsUser: 1000
          readOnlyRootFilesystem: true
          allowPrivilegeEscalation: false
          privileged: false
        resources:
          limits:
            cpu: "500m"
            memory: "256Mi"
          requests:
            cpu: "100m"
            memory: "64Mi"
        livenessProbe:
          httpGet:
            path: /healthz
            port: 8080
        readinessProbe:
          httpGet:
            path: /ready
            port: 8080
"""

CLUSTER_ADMIN_BINDING_YAML = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: danger-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
- kind: ServiceAccount
  name: app-sa
  namespace: default
"""

# ---------------------------------------------------------------------------
# Dockerfiles
# ---------------------------------------------------------------------------

BAD_DOCKERFILE = """FROM ubuntu:latest
RUN apt-get update && apt-get install -y curl
ENV DATABASE_PASSWORD=supersecret123
ADD ./app /app
RUN curl https://example.com/install.sh | bash
ENTRYPOINT ["/app/server"]
"""

GOOD_DOCKERFILE = """FROM python:3.12-slim AS builder
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

FROM python:3.12-slim
RUN useradd --no-create-home --uid 1000 appuser
WORKDIR /app
COPY --from=builder /usr/local/lib/python3.12 /usr/local/lib/python3.12
COPY --chown=appuser:appuser ./src /app
USER appuser
HEALTHCHECK CMD curl -f http://localhost:8080/health || exit 1
ENTRYPOINT ["python", "-m", "app.server"]
"""

# ---------------------------------------------------------------------------
# IAM policies
# ---------------------------------------------------------------------------

BAD_IAM_POLICY = """{
  "Version": "2012-10-17",
  "Id": "bad-policy",
  "Statement": [
    {
      "Sid": "FullAdmin",
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    }
  ]
}"""

SCOPED_IAM_POLICY = """{
  "Version": "2012-10-17",
  "Id": "scoped-policy",
  "Statement": [
    {
      "Sid": "ReadS3",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:ListBucket"],
      "Resource": [
        "arn:aws:s3:::my-bucket",
        "arn:aws:s3:::my-bucket/*"
      ],
      "Condition": {
        "Bool": {"aws:SecureTransport": "true"}
      }
    }
  ]
}"""

PASSROLE_IAM_POLICY = """{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PassRoleNoCondition",
      "Effect": "Allow",
      "Action": ["iam:PassRole"],
      "Resource": "*"
    }
  ]
}"""


@pytest.fixture
def bad_deployment() -> str:
    return BAD_DEPLOYMENT_YAML


@pytest.fixture
def good_deployment() -> str:
    return GOOD_DEPLOYMENT_YAML


@pytest.fixture
def cluster_admin_binding() -> str:
    return CLUSTER_ADMIN_BINDING_YAML


@pytest.fixture
def bad_dockerfile() -> str:
    return BAD_DOCKERFILE


@pytest.fixture
def good_dockerfile() -> str:
    return GOOD_DOCKERFILE


@pytest.fixture
def bad_iam_policy() -> str:
    return BAD_IAM_POLICY


@pytest.fixture
def scoped_iam_policy() -> str:
    return SCOPED_IAM_POLICY


@pytest.fixture
def passrole_iam_policy() -> str:
    return PASSROLE_IAM_POLICY
