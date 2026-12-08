"""
CVEHunterAI — Bash / Shell Script Security Vulnerability Analyzer
"""
from typing import List, Dict
import re
from src.langs.common import run_regex_rules


BASH_RULES = [
    (
        r'(?:curl|wget)\s+[^|]+\|\s*(?:bash|sh|zsh|sudo\s+bash)',
        "bash-pipe-to-shell",
        "Piping downloaded remote content directly to a shell (curl | bash) — remote code execution risk without integrity check.",
        "ERROR",
        "CWE-494",
        "Download script to a file first, inspect contents, and verify SHA-256 checksum before execution.",
        "A08:2021 - Software and Data Integrity Failures",
    ),
    (
        r'\beval\s+[\"\']?\$',
        "bash-unsafe-eval",
        "eval command executed with variable input — enables arbitrary shell command injection.",
        "ERROR",
        "CWE-78",
        "Avoid eval in shell scripts. Use arrays, functions, or indirect references instead.",
        "A03:2021 - Injection",
    ),
    (
        r'/tmp/[a-zA-Z0-9_\-]+\.(?:\$\$|tmp|txt|log)',
        "bash-insecure-tmp-file",
        "Predictable temporary file in /tmp ($$ or static name) — vulnerable to symlink attacks and race conditions.",
        "WARNING",
        "CWE-377",
        "Use mktemp -t prefix.XXXXXX to create temporary files securely with unique unguessable paths.",
        "A04:2021 - Insecure Design",
    ),
    (
        r'(?i)(?:PASSWORD|API_KEY|TOKEN|SECRET|AWS_SECRET_ACCESS_KEY)\s*=\s*["\'][A-Za-z0-9_\-\.]{8,}["\']',
        "bash-hardcoded-secret",
        "Hardcoded sensitive secret or API key in shell script.",
        "ERROR",
        "CWE-798",
        "Source secrets from protected environment variables, Vault, or AWS Secrets Manager.",
        "A07:2021 - Identification and Authentication Failures",
    ),
    (
        r'\b(?:chmod|chown|tar|rsync)\s+[^;|\n]*\*(?!/)',
        "bash-wildcard-injection-risk",
        "Wildcard (*) used with command that accepts options from filenames — argument/wildcard injection risk.",
        "WARNING",
        "CWE-155",
        "Use -- to indicate end of command options before wildcard, or iterate safely.",
        "A03:2021 - Injection",
    ),
    (
        r'sudo\s+(?:NOPASSWD|ALL=\(ALL\)\s+ALL)',
        "bash-insecure-sudoers-rule",
        "Overly permissive sudoers configuration detected.",
        "WARNING",
        "CWE-250",
        "Restrict sudo permissions to specific binaries and require authentication.",
        "A01:2021 - Broken Access Control",
    ),
    (
        r'\bchmod\s+(?:-R\s+)?0?777\b',
        "bash-world-writable-chmod-777",
        "chmod 777 grants read/write/execute permissions to every user on the system.",
        "ERROR",
        "CWE-732",
        "Use least-privilege permissions (e.g., chmod 750 for directories, 640 or 600 for files).",
        "A01:2021 - Broken Access Control",
    ),
    (
        r'StrictHostKeyChecking\s*=\s*no',
        "bash-ssh-mitm-disabled-host-check",
        "SSH StrictHostKeyChecking=no disables SSH host key verification — allows MITM attacks.",
        "WARNING",
        "CWE-295",
        "Pre-populate known_hosts via ssh-keyscan or signed SSH host certificates.",
        "A02:2021 - Cryptographic Failures",
    ),
]


def analyze(code: str) -> List[Dict]:
    return run_regex_rules(code, BASH_RULES, flags=re.MULTILINE)
