"""
CVEHunterAI — Bash / Shell Script Vulnerability Analyzer
Advanced static analysis for Bash, POSIX sh, and shell scripts.
"""
from typing import List, Dict
import re


def _line_of(code: str, pos: int) -> int:
    return code[:pos].count('\n') + 1


def analyze(code: str) -> List[Dict]:
    """
    Analyzes Shell/Bash source code for security vulnerabilities.
    Returns a list of finding dicts with type, message, severity, cwe, recommendation, line.
    """
    findings = []

    regex_patterns = [
        # ── Pipe to shell (curl/wget | bash) ──────────────────────────────────────
        (
            r'(?:curl|wget)\s+[^|]+\|\s*(?:bash|sh|zsh|sudo\s+bash)',
            "bash-pipe-to-shell",
            "Piping downloaded remote content directly to a shell (curl | bash) — remote code execution risk without integrity check.",
            "ERROR",
            "CWE-494",
            "Download script to a file first, inspect contents, and verify checksum before execution.",
        ),
        # ── Unsafe eval ───────────────────────────────────────────────────────────
        (
            r'\beval\s+[\"\']?\$',
            "bash-unsafe-eval",
            "eval command executed with variable input — enables arbitrary shell command injection.",
            "ERROR",
            "CWE-78",
            "Avoid eval in shell scripts. Use arrays, functions, or indirect references instead.",
        ),
        # ── Insecure temporary file in /tmp ───────────────────────────────────────
        (
            r'\/tmp\/[a-zA-Z0-9_\-]+\.(?:\$\$|tmp|txt|log)',
            "bash-insecure-tmp-file",
            "Predictable temporary file in /tmp ($$ or static name) — vulnerable to symlink attacks and race conditions.",
            "WARNING",
            "CWE-377",
            "Use mktemp -t prefix.XXXXXX to create temporary files securely with unique unguessable paths.",
        ),
        # ── Hardcoded credentials in shell ────────────────────────────────────────
        (
            r'(?i)(?:PASSWORD|API_KEY|TOKEN|SECRET|AWS_SECRET_ACCESS_KEY)\s*=\s*["\'][A-Za-z0-9_\-\.]{8,}["\']',
            "bash-hardcoded-secret",
            "Hardcoded sensitive secret or API key in shell script.",
            "ERROR",
            "CWE-798",
            "Source secrets from protected environment variables, Vault, or AWS Secrets Manager.",
        ),
        # ── Wildcard injection in sensitive commands ──────────────────────────────
        (
            r'\b(?:chmod|chown|tar|rsync)\s+[^;|\n]*\*(?!\/)',
            "bash-wildcard-injection-risk",
            "Wildcard (*) used with command that accepts options from filenames — argument/wildcard injection risk.",
            "WARNING",
            "CWE-155",
            "Use -- to indicate end of command options before wildcard, or iterate using globbing safely.",
        ),
        # ── Sudo without password / unrestricted sudo ─────────────────────────────
        (
            r'sudo\s+(?:NOPASSWD|ALL=\(ALL\)\s+ALL)',
            "bash-insecure-sudoers-rule",
            "Overly permissive sudoers configuration detected.",
            "WARNING",
            "CWE-250",
            "Restrict sudo permissions to specific binaries and require authentication.",
        ),
    ]

    for pattern, vuln_type, message, severity, cwe, recommendation in regex_patterns:
        for match in re.finditer(pattern, code, re.DOTALL):
            findings.append({
                "type": vuln_type,
                "message": message,
                "severity": severity,
                "cwe": cwe,
                "recommendation": recommendation,
                "line": _line_of(code, match.start()),
            })

    return findings
