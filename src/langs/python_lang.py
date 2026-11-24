"""
CVEHunterAI — Python Language Vulnerability Analyzer
Advanced static analysis using regex patterns and Python AST.
"""
from typing import List, Dict
import re
import ast


def _line_of(code: str, pos: int) -> int:
    """Returns the 1-indexed line number for a character position."""
    return code[:pos].count('\n') + 1


def analyze(code: str) -> List[Dict]:
    """
    Analyzes Python source code for security vulnerabilities.
    Returns a list of finding dicts with type, message, severity, cwe, recommendation, line.
    """
    findings = []

    # ─────────────────────────────────────────────
    # REGEX-BASED CHECKS
    # ─────────────────────────────────────────────
    regex_patterns = [
        (
            r"\byaml\.load\s*\(",
            "insecure-yaml-load",
            "yaml.load() deserializes arbitrary Python objects — attacker-controlled YAML can execute code.",
            "ERROR",
            "CWE-502",
            "Replace with yaml.safe_load(). Only use yaml.load() with a trusted Loader argument.",
        ),
        (
            r"\beval\s*\(|\bexec\s*\(",
            "code-execution-eval-exec",
            "eval() / exec() with user-controlled input enables arbitrary code execution (ACE/RCE).",
            "ERROR",
            "CWE-94",
            "Avoid eval/exec entirely. Use ast.literal_eval() for safe data parsing.",
        ),
        (
            r"\bos\.system\s*\(",
            "os-system-shell-injection",
            "os.system() passes a raw shell string — vulnerable to command injection.",
            "ERROR",
            "CWE-78",
            "Use subprocess.run(['cmd', 'arg'], shell=False) with a list of arguments.",
        ),
        (
            r"\bhashlib\.(md5|sha1)\s*\(",
            "weak-cryptographic-hash",
            "MD5 and SHA-1 are cryptographically broken — do not use for integrity checks or passwords.",
            "WARNING",
            "CWE-327",
            "Use hashlib.sha256() or hashlib.sha3_256(). For passwords, use bcrypt, scrypt, or argon2.",
        ),
        (
            r"\brandom\.(random|randint|choice|randrange|shuffle|sample)\s*\(",
            "insecure-random-for-security",
            "Python's random module is a PRNG — not suitable for cryptographic tokens, passwords, or salts.",
            "WARNING",
            "CWE-338",
            "Use the secrets module: secrets.token_hex(32) or secrets.token_urlsafe(32).",
        ),
        (
            r"\bDEBUG\s*=\s*True\b",
            "debug-mode-enabled",
            "DEBUG=True exposes stack traces, source code snippets, and env variables to end users.",
            "ERROR",
            "CWE-489",
            "Set DEBUG=False in production. Load from environment: DEBUG = os.getenv('DEBUG', 'False') == 'True'",
        ),
        (
            r"(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE)\s[^\n]*\+\s*\w",
            "sql-injection-string-format",
            "SQL query built with string concatenation or formatting — classic SQL injection vector.",
            "ERROR",
            "CWE-89",
            "Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id = %s', (user_id,))",
        ),
        (
            r"os\.path\.join\s*\([^)]*request\.",
            "path-traversal-risk",
            "File path constructed from user input — may allow path traversal (../../../etc/passwd).",
            "WARNING",
            "CWE-22",
            "Use os.path.realpath() and verify the result starts with an allowed base directory.",
        ),
        (
            r"\bimport\s+marshal\b|marshal\.(loads?|dumps?)\s*\(",
            "insecure-marshal",
            "marshal module deserializes data that can execute arbitrary code — equivalent risk to pickle.",
            "ERROR",
            "CWE-502",
            "Avoid marshal for untrusted data. Use JSON or msgpack with schema validation.",
        ),
        (
            r"\bssl\._create_unverified_context\b|ssl\.CERT_NONE\b|verify\s*=\s*False",
            "ssl-verification-disabled",
            "SSL/TLS certificate verification is disabled — vulnerable to man-in-the-middle attacks.",
            "ERROR",
            "CWE-295",
            "Never disable SSL verification in production. Remove verify=False and use proper CA bundles.",
        ),
        (
            r"\bpickle\.dumps?\s*\(|\bpickle\.loads?\s*\(",
            "pickle-usage-detected",
            "pickle module detected — deserializing untrusted pickle data leads to RCE.",
            "ERROR",
            "CWE-502",
            "Never unpickle data from untrusted sources. Use JSON, msgpack, or protobuf instead.",
        ),
    ]

    for pattern, vuln_type, message, severity, cwe, recommendation in regex_patterns:
        for match in re.finditer(pattern, code):
            findings.append({
                "type": vuln_type,
                "message": message,
                "severity": severity,
                "cwe": cwe,
                "recommendation": recommendation,
                "line": _line_of(code, match.start()),
            })

    # ─────────────────────────────────────────────
    # AST-BASED CHECKS  (more precise, context-aware)
    # ─────────────────────────────────────────────
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return findings  # Can't parse — return regex findings only

    for node in ast.walk(tree):

        # --- subprocess with shell=True ---
        if isinstance(node, ast.Call):
            func = node.func
            func_name = getattr(func, 'attr', None) or getattr(func, 'id', None)

            if func_name in ("run", "Popen", "call", "check_call", "check_output"):
                for kw in getattr(node, 'keywords', []):
                    if (kw.arg == 'shell'
                            and isinstance(kw.value, ast.Constant)
                            and kw.value.value is True):
                        findings.append({
                            "type": "subprocess-shell-true",
                            "message": "subprocess called with shell=True — enables shell injection if args include user input.",
                            "severity": "ERROR",
                            "cwe": "CWE-78",
                            "recommendation": "Use shell=False with argument list: subprocess.run(['cmd', user_arg]).",
                            "line": node.lineno,
                        })

            # --- Dangerous deserialization ---
            if func_name in ("load", "loads"):
                call_src = ast.get_source_segment(code, node) or ""
                # Check surrounding lines for pickle/marshal references
                start_line = max(0, node.lineno - 3)
                surrounding = "\n".join(code.split('\n')[start_line:node.lineno + 1])
                if any(mod in surrounding for mod in ('pickle', 'marshal', 'shelve')):
                    findings.append({
                        "type": "unsafe-deserialization",
                        "message": "Unsafe deserialization detected (pickle/marshal/shelve) — RCE risk.",
                        "severity": "ERROR",
                        "cwe": "CWE-502",
                        "recommendation": "Replace with JSON or validate that data comes from a trusted, authenticated source.",
                        "line": node.lineno,
                    })

        # --- assert used for auth/security ---
        if isinstance(node, ast.Assert):
            # Only flag if it looks security-related
            test_src = ast.get_source_segment(code, node.test) or ""
            security_keywords = ('auth', 'login', 'admin', 'permission', 'role', 'token', 'secret', 'password', 'user')
            if any(kw in test_src.lower() for kw in security_keywords):
                findings.append({
                    "type": "assert-for-security-check",
                    "message": "assert used for a security check — assert statements are stripped with python -O flag.",
                    "severity": "WARNING",
                    "cwe": "CWE-617",
                    "recommendation": "Replace with explicit: if not condition: raise PermissionError('...')",
                    "line": node.lineno,
                })

    return findings
