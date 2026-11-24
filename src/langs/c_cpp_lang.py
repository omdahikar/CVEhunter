"""
CVEHunterAI — C/C++ Security Vulnerability Analyzer
Advanced static analysis for memory safety, buffer overflows, and C/C++ vulnerabilities.
"""
from typing import List, Dict
import re


def _line_of(code: str, pos: int) -> int:
    return code[:pos].count('\n') + 1


def analyze(code: str) -> List[Dict]:
    """
    Analyzes C/C++ source code for security vulnerabilities.
    Returns a list of finding dicts with type, message, severity, cwe, recommendation, line.
    """
    findings = []

    regex_patterns = [
        # ── Unsafe gets() ──────────────────────────────────────────────────────────
        (
            r'\bgets\s*\(',
            "c-unsafe-gets",
            "gets() is fundamentally unsafe and cannot prevent buffer overflows — removed in C11.",
            "ERROR",
            "CWE-242",
            "Use fgets(buf, sizeof(buf), stdin) or getline() instead.",
        ),
        # ── Insecure strcpy / strcat ──────────────────────────────────────────────
        (
            r'\b(?:strcpy|strcat)\s*\(',
            "c-unsafe-string-copy",
            "strcpy()/strcat() does not check destination buffer boundaries — high risk of buffer overflow.",
            "ERROR",
            "CWE-120",
            "Use snprintf(), strncpy(), strncat(), or strlcpy()/strlcat() with explicit size limits.",
        ),
        # ── Insecure sprintf / vsprintf ───────────────────────────────────────────
        (
            r'\b(?:sprintf|vsprintf)\s*\(',
            "c-unsafe-sprintf",
            "sprintf()/vsprintf() writes without buffer length bound checks — classic stack overflow vector.",
            "ERROR",
            "CWE-120",
            "Use snprintf() or vsnprintf() specifying the maximum buffer capacity.",
        ),
        # ── Format String Vulnerability ───────────────────────────────────────────
        (
            r'\b(?:printf|fprintf|dprintf|syslog)\s*\(\s*(?:stderr\s*,\s*|stdout\s*,\s*|\w+\s*,\s*)?[a-zA-Z_]\w*\s*\)',
            "c-format-string-vulnerability",
            "printf-family function called with variable as format string — format string vulnerability (%x, %n).",
            "ERROR",
            "CWE-134",
            "Always use a static format string: printf(\"%s\", variable). Never pass variables directly as format argument.",
        ),
        # ── Command Injection via system() / popen() ──────────────────────────────
        (
            r'\b(?:system|popen)\s*\(\s*(?!["\'][^"\']*["\']\s*\))',
            "c-command-injection",
            "system() or popen() executed with dynamic variable — OS command injection risk.",
            "ERROR",
            "CWE-78",
            "Avoid shell execution. Use execve() or posix_spawn() passing arguments in an array without invoking a shell.",
        ),
        # ── Insecure Temporary File Creation ──────────────────────────────────────
        (
            r'\b(?:tmpnam|tempnam|mktemp)\s*\(',
            "c-insecure-temp-file",
            "Insecure temporary file creation function vulnerable to race conditions (TOCTOU / symlink attacks).",
            "WARNING",
            "CWE-377",
            "Use mkstemp() which opens the file with O_EXCL safely creating the descriptor.",
        ),
        # ── Unbounded scanf ───────────────────────────────────────────────────────
        (
            r'\bscanf\s*\(\s*["\'][^"\']*%s[^"\']*["\']',
            "c-unbounded-scanf",
            "scanf() with '%s' reads unbounded input into buffer — causes stack/heap buffer overflow.",
            "ERROR",
            "CWE-120",
            "Specify buffer width in format specifier: scanf(\"%63s\", buf) or use fgets().",
        ),
        # ── Potential Integer Overflow in Malloc ───────────────────────────────────
        (
            r'\b(?:malloc|calloc)\s*\(\s*\w+\s*\*\s*(?:sizeof|\w+)',
            "c-integer-overflow-malloc",
            "Arithmetic multiplication directly inside malloc/calloc argument — integer overflow can allocate small buffer.",
            "WARNING",
            "CWE-190",
            "Verify that multiplication does not overflow (e.g. check a > SIZE_MAX / b) before passing to memory allocator.",
        ),
        # ── Hardcoded Secret in C/C++ ─────────────────────────────────────────────
        (
            r'(?i)(?:const\s+char\s*\*|char\s*\[\])\s*(?:apiKey|password|secret|token)\s*=\s*["\'][A-Za-z0-9_\-\.]{8,}["\']',
            "c-hardcoded-secret",
            "Hardcoded sensitive secret or password in C/C++ source code.",
            "ERROR",
            "CWE-798",
            "Load credentials dynamically from environment variables (getenv) or a secure key store.",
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
