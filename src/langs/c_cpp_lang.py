"""
CVEHunterAI — C/C++ Memory Safety & Security Vulnerability Analyzer
Detects buffer overflows, format strings, gets(), command injection, integer overflow,
use-after-free, double-free, and insecure temp files.
"""
from typing import List, Dict
import re
from src.langs.common import run_regex_rules


C_CPP_RULES = [
    (
        r'\bgets\s*\(',
        "c-unsafe-gets",
        "gets() is fundamentally unsafe and cannot prevent buffer overflows — removed in C11.",
        "ERROR",
        "CWE-242",
        "Use fgets(buf, sizeof(buf), stdin) or getline() instead.",
        "A06:2021 - Vulnerable and Outdated Components",
    ),
    (
        r'\b(?:strcpy|strcat|wcscpy|wcscat)\s*\(',
        "c-unsafe-string-copy",
        "strcpy()/strcat() does not check destination buffer boundaries — high risk of stack/heap buffer overflow.",
        "ERROR",
        "CWE-120",
        "Use snprintf(), strncpy(), strncat(), or strlcpy()/strlcat() with explicit size limits.",
        "A06:2021 - Vulnerable and Outdated Components",
    ),
    (
        r'\b(?:sprintf|vsprintf)\s*\(',
        "c-unsafe-sprintf",
        "sprintf()/vsprintf() writes without buffer length bound checks — classic stack overflow vector.",
        "ERROR",
        "CWE-120",
        "Use snprintf() or vsnprintf() specifying the maximum buffer capacity.",
        "A06:2021 - Vulnerable and Outdated Components",
    ),
    (
        r'\b(?:printf|fprintf|dprintf|syslog)\s*\(\s*(?:stderr\s*,\s*|stdout\s*,\s*|\w+\s*,\s*)?[a-zA-Z_]\w*\s*\)',
        "c-format-string-vulnerability",
        "printf-family function called with variable as format string — format string vulnerability (%x, %n).",
        "ERROR",
        "CWE-134",
        "Always use a static format string: printf(\"%s\", variable). Never pass variables directly as format argument.",
        "A03:2021 - Injection",
    ),
    (
        r'\b(?:system|popen)\s*\(\s*(?!["\'][^"\']*["\']\s*\))',
        "c-command-injection",
        "system() or popen() executed with dynamic variable — OS command injection risk.",
        "ERROR",
        "CWE-78",
        "Avoid shell execution. Use execve() or posix_spawn() passing arguments in an array without invoking a shell.",
        "A03:2021 - Injection",
    ),
    (
        r'\b(?:tmpnam|tempnam|mktemp)\s*\(',
        "c-insecure-temp-file",
        "Insecure temporary file creation function vulnerable to race conditions (TOCTOU / symlink attacks).",
        "WARNING",
        "CWE-377",
        "Use mkstemp() which opens the file with O_EXCL safely creating the descriptor.",
        "A04:2021 - Insecure Design",
    ),
    (
        r'\bscanf\s*\(\s*["\'][^"\']*%s[^"\']*["\']',
        "c-unbounded-scanf",
        "scanf() with '%s' reads unbounded input into buffer — causes stack/heap buffer overflow.",
        "ERROR",
        "CWE-120",
        "Specify buffer width in format specifier: scanf(\"%63s\", buf) or use fgets().",
        "A06:2021 - Vulnerable and Outdated Components",
    ),
    (
        r'\b(?:malloc|calloc)\s*\(\s*\w+\s*\*\s*(?:sizeof|\w+)',
        "c-integer-overflow-malloc",
        "Arithmetic multiplication directly inside malloc/calloc argument — integer overflow can allocate undersized buffer.",
        "WARNING",
        "CWE-190",
        "Verify multiplication does not overflow (e.g. size_t overflow check) or use calloc(count, size).",
        "A04:2021 - Insecure Design",
    ),
    (
        r'\bmemcpy\s*\([^,]+,[^,]+,\s*(?:strlen|len|size|n)\b',
        "c-unchecked-memcpy",
        "memcpy() with dynamic length — ensure length never exceeds destination buffer capacity (Heartbleed-style OOB).",
        "WARNING",
        "CWE-120",
        "Validate len <= dest_size before copying, or use memcpy_s() / std::span.",
        "A04:2021 - Insecure Design",
        "MEDIUM",
    ),
    (
        r'free\s*\(\s*(\w+)\s*\)\s*;(?![^\n]*\1\s*=\s*NULL)',
        "c-dangling-pointer-uaf-risk",
        "Pointer is not nulled after free() — risks Use-After-Free (CWE-416) or Double-Free (CWE-415).",
        "WARNING",
        "CWE-416",
        "Immediately set ptr = NULL; after free(ptr) or use smart pointers (std::unique_ptr) in C++.",
        "A04:2021 - Insecure Design",
        "MEDIUM",
    ),
    (
        r'(?i)(?:const\s+char\s*\*|char\s*\[\])\s*(?:apiKey|password|secret|token)\s*=\s*["\'][A-Za-z0-9_\-\.]{8,}["\']',
        "c-hardcoded-secret",
        "Hardcoded sensitive secret or password in C/C++ source code.",
        "ERROR",
        "CWE-798",
        "Load credentials dynamically from environment variables (getenv) or a secure key store.",
        "A07:2021 - Identification and Authentication Failures",
    ),
]


def analyze(code: str) -> List[Dict]:
    return run_regex_rules(code, C_CPP_RULES, flags=re.MULTILINE)
