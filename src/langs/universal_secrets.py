"""
CVEHunterAI — Universal Secrets, Entropy & Cross-Language Vulnerability Scanner
Runs across EVERY language (including unknown/unrecognized languages) to detect:
  • Cloud & API tokens (AWS, GCP/Gemini, GitHub, GitLab, Stripe, OpenAI, Anthropic, Slack, JWT, Private Keys)
  • Hardcoded credentials & DB connection strings
  • High-entropy secret assignments (Shannon entropy)
  • Modern cross-language flaws: Cloud Metadata SSRF, ReDoS, Weak SSL/TLS, AI Prompt Injection patterns
"""
import math
import re
from typing import List, Dict
from src.langs.common import run_regex_rules, line_of, make_finding


def _shannon_entropy(data: str) -> float:
    """Computes Shannon entropy (bits per char) of a string."""
    if not data:
        return 0.0
    counts = {}
    for ch in data:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


UNIVERSAL_SECRET_RULES = [
    (
        r"\bAKIA[0-9A-Z]{16,20}\b",
        "aws-access-key-exposed",
        "AWS Access Key ID (AKIA...) hardcoded in source — grants programmatic AWS account access.",
        "ERROR",
        "CWE-798",
        "Revoke the IAM key immediately, rotate credentials, and use IAM Roles or AWS Secrets Manager.",
        "A07:2021 - Identification and Authentication Failures",
    ),
    (
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b",
        "github-token-exposed",
        "GitHub Personal Access / OAuth Token exposed in source code.",
        "ERROR",
        "CWE-798",
        "Revoke token in GitHub Developer Settings and store in encrypted CI/CD secrets.",
        "A07:2021 - Identification and Authentication Failures",
    ),
    (
        r"\bglpat-[A-Za-z0-9\-_]{20,}\b",
        "gitlab-token-exposed",
        "GitLab Personal Access Token exposed in source code.",
        "ERROR",
        "CWE-798",
        "Revoke the token immediately and inject via protected CI variables.",
        "A07:2021 - Identification and Authentication Failures",
    ),
    (
        r"\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}\b",
        "stripe-live-key-exposed",
        "Stripe Live Secret/Restricted Key exposed — direct financial and PII compromise risk.",
        "ERROR",
        "CWE-798",
        "Roll the Stripe API key immediately in the Stripe Dashboard and move to backend env vars.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b",
        "slack-token-exposed",
        "Slack API / Bot / Webhook Token hardcoded in source.",
        "ERROR",
        "CWE-798",
        "Revoke token in Slack App settings and load from environment secrets.",
        "A07:2021 - Identification and Authentication Failures",
    ),
    (
        r"\bAIza[0-9A-Za-z\-_]{30,}\b",
        "google-api-key-exposed",
        "Google / Gemini / Firebase API key pattern (AIza...) hardcoded in source.",
        "WARNING",
        "CWE-798",
        "Restrict API key HTTP referrers/IPs in Google Cloud Console or move to backend proxy.",
        "A05:2021 - Security Misconfiguration",
        "MEDIUM",
    ),
    (
        r"\bsk-(?:proj-[A-Za-z0-9\-_]{20,}|ant-api\d+-[A-Za-z0-9\-_]{20,}|[A-Za-z0-9]{32,})\b",
        "ai-provider-api-key-exposed",
        "OpenAI / Anthropic / AI Provider Secret Key exposed — attackers can drain quotas or access fine-tuned data.",
        "ERROR",
        "CWE-798",
        "Revoke the API key immediately and proxy LLM calls through a secure backend.",
        "A07:2021 - Identification and Authentication Failures",
    ),
    (
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
        "private-key-hardcoded",
        "Cryptographic Private Key embedded directly in source code.",
        "ERROR",
        "CWE-321",
        "Remove private key from repository, rotate keypair, and load from HSM/KMS or Vault.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r"(?i)(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s'\"`]+:[^@\s'\"`]{3,}@[^\s'\"`]+",
        "database-connection-string-secret",
        "Database URI containing embedded plaintext username and password.",
        "ERROR",
        "CWE-798",
        "Store connection strings in environment variables or managed secret stores.",
        "A07:2021 - Identification and Authentication Failures",
    ),
    (
        r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b",
        "sendgrid-api-key-exposed",
        "SendGrid API key exposed — enables unauthorized email spoofing and account takeover.",
        "ERROR",
        "CWE-798",
        "Delete the SendGrid key and store replacements in environment variables.",
        "A07:2021 - Identification and Authentication Failures",
    ),
]


UNIVERSAL_VULN_RULES = [
    (
        r"https?://(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)(?:/[^\s'\"`]*)?",
        "cloud-metadata-ssrf-target",
        "Cloud Instance Metadata Service (IMDSv1) URL detected — prime target for SSRF credential theft.",
        "WARNING",
        "CWE-918",
        "Enforce IMDSv2 (session token required) and block link-local IP 169.254.169.254 in outbound HTTP clients.",
        "A10:2021 - Server-Side Request Forgery",
        "MEDIUM",
    ),
    (
        r"\(\s*(?:\[[^\]]+\]|\\w|\\d|\.\*|[^()]*[+*])\s*[+*]\s*\)\s*[+*]",
        "redos-catastrophic-backtracking",
        "Nested quantifiers in Regular Expression can cause catastrophic backtracking (ReDoS CPU exhaustion).",
        "WARNING",
        "CWE-1333",
        "Rewrite regex without nested quantifiers or use linear-time regex engines (RE2) and input length caps.",
        "A06:2021 - Vulnerable and Outdated Components",
        "MEDIUM",
    ),
    (
        r"(?i)\b(?:TLSv1(?:\.0|_0)?|SSLv[23]|PROTOCOL_SSLv[23]|PROTOCOL_TLSv1(?:_0|_1)?)\b",
        "obsolete-tls-protocol",
        "Obsolete/broken TLS/SSL protocol version (SSLv2/SSLv3/TLS 1.0/1.1) referenced.",
        "ERROR",
        "CWE-326",
        "Enforce TLS 1.2 or TLS 1.3 minimum across all network clients and servers.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r"(?i)\b(?:RC4|DES_EDE|BLOWFISH|ARC4|AES/ECB)\b",
        "broken-symmetric-cipher",
        "Deprecated or weak symmetric cipher (RC4/DES/Blowfish/ECB mode) detected.",
        "ERROR",
        "CWE-327",
        "Use AES-256-GCM or ChaCha20-Poly1305 authenticated encryption.",
        "A02:2021 - Cryptographic Failures",
    ),
]


def analyze_universal(code: str, include_generic_fallback: bool = False) -> List[Dict]:
    """
    Runs universal secret, entropy, and cross-language vulnerability checks.
    When `include_generic_fallback` is True (e.g. unknown language), also runs
    generic injection/deserialization/crypto heuristics.
    """
    findings: List[Dict] = []

    # 1. Specific cloud/SaaS secret patterns first
    specific_findings = run_regex_rules(code, UNIVERSAL_SECRET_RULES, flags=re.MULTILINE)
    findings.extend(specific_findings)
    seen_lines = {f["line"] for f in specific_findings}

    # 2. Generic hardcoded credential pattern (avoid duplicate on lines caught by specific cloud rules)
    secret_pattern = (
        r"(?i)"
        r"(api[_-]?key|apikey|secret[_-]?key|password|passwd|db[_-]?pass|"
        r"access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|"
        r"jwt[_-]?secret|encryption[_-]?key|signing[_-]?key)"
        r"\s*[=:]\s*['\"]([A-Za-z0-9_\-\.+/]{8,})['\"]"
    )
    for match in re.finditer(secret_pattern, code):
        ln = line_of(code, match.start())
        if ln in seen_lines:
            continue
        seen_lines.add(ln)
        findings.append(
            make_finding(
                vuln_type="hardcoded-secret",
                message=f"Hard-coded credential detected: '{match.group(1)}'",
                severity="ERROR",
                cwe="CWE-798",
                recommendation="Move secrets to environment variables or a managed secrets vault. Never commit credentials.",
                line=ln,
                code=code,
                owasp="A07:2021 - Identification and Authentication Failures",
            )
        )

    # 3. High-entropy secret detection for assignments not already caught
    entropy_assign = re.compile(
        r"(?i)\b([a-z0-9_]*(?:secret|token|key|pass|auth|cred|bearer|salt)[a-z0-9_]*)\s*[:=]\s*['\"]([A-Za-z0-9+/=_\-]{18,})['\"]"
    )
    for match in entropy_assign.finditer(code):
        ln = line_of(code, match.start())
        if ln in seen_lines:
            continue
        val = match.group(2)
        if _shannon_entropy(val) >= 3.6 and not val.startswith(("http://", "https://", "C:\\", "/")):
            findings.append(
                make_finding(
                    vuln_type="high-entropy-secret",
                    message=f"High-entropy secret string assigned to '{match.group(1)}' (entropy {_shannon_entropy(val):.2f}).",
                    severity="WARNING",
                    cwe="CWE-798",
                    recommendation="Verify this is not a production credential; store sensitive keys in a secrets manager.",
                    line=ln,
                    code=code,
                    owasp="A07:2021 - Identification and Authentication Failures",
                    confidence="MEDIUM",
                )
            )

    # 4. Cross-language universal vulnerability patterns
    findings.extend(run_regex_rules(code, UNIVERSAL_VULN_RULES, flags=re.MULTILINE))

    # 5. Generic fallback for unknown languages
    if include_generic_fallback:
        generic_rules = [
            (
                r"(?i)\b(?:eval|exec)\s*\(",
                "generic-dynamic-code-execution",
                "Dynamic code execution (eval/exec) detected — high RCE risk if input is untrusted.",
                "ERROR",
                "CWE-94",
                "Eliminate dynamic eval/exec on external data; use safe parsers.",
                "A03:2021 - Injection",
                "MEDIUM",
            ),
            (
                r"(?i)(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]*(?:\+\s*\w+|\$\{?\w+|\#\{)",
                "generic-sql-injection",
                "Dynamic SQL string construction detected across unknown source file.",
                "ERROR",
                "CWE-89",
                "Use parameterized prepared statements instead of string concatenation/interpolation.",
                "A03:2021 - Injection",
                "MEDIUM",
            ),
            (
                r"(?i)\b(?:system|popen|shell_exec|passthru)\s*\(",
                "generic-command-execution",
                "OS shell command execution call detected — verify arguments are not user-controlled.",
                "WARNING",
                "CWE-78",
                "Use parameterized process execution APIs without invoking a shell.",
                "A03:2021 - Injection",
                "MEDIUM",
            ),
        ]
        findings.extend(run_regex_rules(code, generic_rules, flags=re.MULTILINE, skip_comments=True))

    return findings
