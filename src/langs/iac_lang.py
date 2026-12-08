"""
CVEHunterAI — Infrastructure-as-Code, Config & API Schema Analyzer
Covers Dockerfile, Kubernetes/GitHub Actions YAML, Terraform HCL, XML/SVG, and GraphQL.
"""
from typing import List, Dict
import re
from src.langs.common import run_regex_rules


DOCKERFILE_RULES = [
    (
        r"(?i)^\s*USER\s+root\b",
        "docker-running-as-root",
        "Container explicitly runs as root (USER root) — container escape grants host root access risk.",
        "WARNING",
        "CWE-250",
        "Create and switch to a non-privileged user: RUN useradd -r appuser && USER appuser.",
        "A05:2021 - Security Misconfiguration",
    ),
    (
        r"(?i)^\s*FROM\s+[^\s:]+(?::latest)?\s*$",
        "docker-unpinned-latest-tag",
        "Docker base image uses ':latest' or omits version/digest pin — susceptible to supply chain drift.",
        "INFO",
        "CWE-1104",
        "Pin base images to an immutable version tag and SHA-256 digest.",
        "A08:2021 - Software and Data Integrity Failures",
        "MEDIUM",
    ),
    (
        r"(?i)^\s*ADD\s+https?://",
        "docker-add-remote-url",
        "Dockerfile ADD downloads remote URLs over the network without checksum verification.",
        "WARNING",
        "CWE-494",
        "Use curl/wget with explicit SHA-256 checksum verification, or COPY local verified artifacts.",
        "A08:2021 - Software and Data Integrity Failures",
    ),
    (
        r"(?i)(?:curl|wget)\s+[^|]+\|\s*(?:bash|sh)",
        "docker-pipe-to-shell",
        "Dockerfile pipes untrusted remote script directly into shell (curl | bash).",
        "ERROR",
        "CWE-494",
        "Download script, verify checksum/GPG signature, and execute.",
        "A08:2021 - Software and Data Integrity Failures",
    ),
    (
        r"(?i)^\s*(?:ENV|ARG)\s+\S*(?:PASSWORD|SECRET|API_KEY|TOKEN|PRIVATE_KEY)\S*\s*=?\s*\S+",
        "docker-hardcoded-env-secret",
        "Secret or password baked into Dockerfile ENV/ARG layer — persists in image history.",
        "ERROR",
        "CWE-798",
        "Pass runtime secrets via Docker secrets, --mount=type=secret, or runtime env injection.",
        "A07:2021 - Identification and Authentication Failures",
    ),
    (
        r"(?i)^\s*EXPOSE\s+.*\b(?:22|2375)\b",
        "docker-dangerous-port-exposed",
        "Dangerous port exposed (SSH 22 or unencrypted Docker daemon 2375).",
        "WARNING",
        "CWE-284",
        "Remove SSH/Docker daemon ports from containers; use TLS-authenticated APIs or docker exec.",
        "A05:2021 - Security Misconfiguration",
    ),
]


YAML_K8S_GHA_RULES = [
    (
        r"(?i)privileged\s*:\s*true",
        "k8s-privileged-container",
        "Kubernetes container runs with privileged: true — grants near-full host kernel access.",
        "ERROR",
        "CWE-250",
        "Set securityContext.privileged: false and drop unnecessary Linux capabilities.",
        "A05:2021 - Security Misconfiguration",
    ),
    (
        r"(?i)allowPrivilegeEscalation\s*:\s*true",
        "k8s-privilege-escalation-allowed",
        "allowPrivilegeEscalation: true allows child processes to gain higher privileges than parent.",
        "WARNING",
        "CWE-269",
        "Set allowPrivilegeEscalation: false in pod/container securityContext.",
        "A01:2021 - Broken Access Control",
    ),
    (
        r"(?i)(?:hostNetwork|hostPID|hostIPC)\s*:\s*true",
        "k8s-host-namespace-shared",
        "Pod shares host network/PID/IPC namespace — allows sniffing host traffic or inspecting host processes.",
        "ERROR",
        "CWE-250",
        "Remove hostNetwork/hostPID/hostIPC unless strictly required by CNI/node daemons.",
        "A05:2021 - Security Misconfiguration",
    ),
    (
        r"/var/run/docker\.sock",
        "k8s-docker-socket-mount",
        "Mounting /var/run/docker.sock gives the container complete root control over the host node.",
        "ERROR",
        "CWE-250",
        "Never mount docker.sock inside application containers; use rootless Kaniko/BuildKit.",
        "A01:2021 - Broken Access Control",
    ),
    (
        r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_commit|discussion|pages)[^}]*\.(?:title|body|name|label|message|email)\s*\}\}",
        "gha-script-injection",
        "GitHub Actions expression (${{ github.event... }}) interpolated directly in run script — CI/CD RCE ('Pwn Request').",
        "ERROR",
        "CWE-94",
        "Assign untrusted context values to an intermediate env: variable and reference \"$ENV_VAR\" safely.",
        "A03:2021 - Injection",
    ),
    (
        r"(?i)\bpull_request_target\b",
        "gha-pull-request-target-risk",
        "GitHub Actions uses pull_request_target — runs with write tokens/secrets if checking out fork PR code.",
        "WARNING",
        "CWE-829",
        "Use standard pull_request trigger for untrusted code builds/tests, or never checkout PR head ref.",
        "A08:2021 - Software and Data Integrity Failures",
        "MEDIUM",
    ),
]


TERRAFORM_RULES = [
    (
        r"(?i)cidr_blocks\s*=\s*\[\s*[\"']0\.0\.0\.0/0[\"']\s*\]",
        "tf-open-security-group-world",
        "Security group allows unrestricted 0.0.0.0/0 network access — verify sensitive ports (22/3389/DB) are not exposed.",
        "WARNING",
        "CWE-284",
        "Restrict cidr_blocks to corporate VPN/bastion CIDRs or specific internal subnets.",
        "A01:2021 - Broken Access Control",
    ),
    (
        r"(?i)acl\s*=\s*[\"']public-read(?:-write)?[\"']",
        "tf-public-s3-bucket",
        "S3 bucket configured with public-read / public-read-write ACL — data exposure risk.",
        "ERROR",
        "CWE-732",
        "Set acl = \"private\" and enable aws_s3_bucket_public_access_block.",
        "A01:2021 - Broken Access Control",
    ),
    (
        r"(?i)(?:storage_encrypted|encrypted)\s*=\s*false",
        "tf-unencrypted-storage",
        "Cloud storage/database encryption explicitly disabled (encrypted = false).",
        "ERROR",
        "CWE-311",
        "Set encrypted = true / storage_encrypted = true using KMS CMK.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r"(?i)\"Action\"\s*:\s*\"\*\"|actions\s*=\s*\[\s*\"\*\"\s*\]",
        "tf-iam-wildcard-admin",
        "IAM policy grants wildcard ('*') actions — violates Principle of Least Privilege.",
        "WARNING",
        "CWE-269",
        "Scope IAM actions and resources strictly to the minimum permissions required.",
        "A01:2021 - Broken Access Control",
    ),
]


XML_SVG_RULES = [
    (
        r"(?i)<!ENTITY\s+\w+\s+SYSTEM\b|<!DOCTYPE[^>]+SYSTEM\b",
        "xml-xxe-entity-declaration",
        "XML External Entity (XXE) declaration detected — can exfiltrate local files or trigger SSRF.",
        "ERROR",
        "CWE-611",
        "Remove <!ENTITY> / external DTD references and disable DTD processing in the parser.",
        "A05:2021 - Security Misconfiguration",
    ),
    (
        r"(?i)<svg[\s\S]*?(?:<script\b|\bon(?:load|error|click|mouseover)\s*=)",
        "svg-embedded-xss-script",
        "SVG contains embedded <script> or inline event handler — stored XSS vector when served directly.",
        "ERROR",
        "CWE-79",
        "Sanitize uploaded SVGs, strip script/event elements, and serve with Content-Security-Policy sandbox.",
        "A03:2021 - Injection",
    ),
]


GRAPHQL_RULES = [
    (
        r"(?i)introspection\s*:\s*true",
        "graphql-introspection-enabled",
        "GraphQL introspection explicitly enabled — exposes complete API schema, mutations, and internal types.",
        "WARNING",
        "CWE-200",
        "Disable GraphQL introspection in production environments.",
        "A05:2021 - Security Misconfiguration",
    ),
    (
        r"(?i)__schema|__type\b",
        "graphql-introspection-query",
        "GraphQL schema introspection query detected — restrict introspection in production.",
        "INFO",
        "CWE-200",
        "Ensure query depth limiting, cost analysis, and disabled introspection in production.",
        "A05:2021 - Security Misconfiguration",
    ),
]


def analyze_dockerfile(code: str) -> List[Dict]:
    return run_regex_rules(code, DOCKERFILE_RULES, flags=re.MULTILINE)


def analyze_yaml(code: str) -> List[Dict]:
    return run_regex_rules(code, YAML_K8S_GHA_RULES, flags=re.MULTILINE)


def analyze_terraform(code: str) -> List[Dict]:
    return run_regex_rules(code, TERRAFORM_RULES, flags=re.MULTILINE)


def analyze_xml_svg(code: str) -> List[Dict]:
    return run_regex_rules(code, XML_SVG_RULES, flags=re.MULTILINE)


def analyze_graphql(code: str) -> List[Dict]:
    return run_regex_rules(code, GRAPHQL_RULES, flags=re.MULTILINE)
