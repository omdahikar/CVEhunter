"""
CVEHunterAI — Go (Golang) Security Vulnerability Analyzer
Advanced static analysis for Golang security vulnerabilities.
"""
from typing import List, Dict
import re


def _line_of(code: str, pos: int) -> int:
    return code[:pos].count('\n') + 1


def analyze(code: str) -> List[Dict]:
    """
    Analyzes Go source code for security vulnerabilities.
    Returns a list of finding dicts with type, message, severity, cwe, recommendation, line.
    """
    findings = []

    regex_patterns = [
        # ── SQL Injection via concatenation or Sprintf ─────────────────────────────
        (
            r'(?i)\.(?:Query|QueryRow|Exec)\s*\(\s*(?:fmt\.Sprintf\(["\'][^"\']*SELECT|["\'][^"\']*(?:SELECT|INSERT|UPDATE|DELETE)[^"\']*["\']\s*\+)',
            "go-sql-injection",
            "SQL query constructed using string concatenation or fmt.Sprintf — SQL injection risk.",
            "ERROR",
            "CWE-89",
            "Use parameterized queries with placeholders: db.Query(\"SELECT * FROM users WHERE id = ?\", id).",
        ),
        # ── Command Injection via exec.Command ────────────────────────────────────
        (
            r'exec\.Command\s*\(\s*["\'](?:sh|bash|cmd|powershell)["\']\s*,\s*["\']-[cC]["\']\s*,\s*(?!["\'])',
            "go-command-injection-shell",
            "exec.Command invokes a shell with dynamic argument string — command injection risk.",
            "ERROR",
            "CWE-78",
            "Execute the binary directly with discrete arguments rather than invoking 'sh -c'.",
        ),
        # ── Unescaped HTML Template (XSS) ─────────────────────────────────────────
        (
            r'template\.HTML\s*\(\s*(?!["\'])',
            "go-unescaped-html-xss",
            "template.HTML bypasses contextual auto-escaping — enables Cross-Site Scripting (XSS) if input is user-controlled.",
            "ERROR",
            "CWE-79",
            "Use standard html/template type without casting unvalidated strings to template.HTML.",
        ),
        # ── Disabled TLS Verification ─────────────────────────────────────────────
        (
            r'InsecureSkipVerify\s*:\s*true',
            "go-tls-insecure-skip-verify",
            "TLS InsecureSkipVerify is set to true — disables certificate validation (Man-In-The-Middle vulnerability).",
            "ERROR",
            "CWE-295",
            "Remove InsecureSkipVerify: true. Configure a valid RootCAs pool if custom certificates are required.",
        ),
        # ── SSRF via http.Get / http.Post ──────────────────────────────────────────
        (
            r'(?i)http\.(?:Get|Post|Head)\s*\(\s*(?:r\.URL|c\.Query|params|url|targetUrl)',
            "go-potential-ssrf",
            "HTTP request issued directly to user-supplied URL — Server-Side Request Forgery (SSRF) risk.",
            "WARNING",
            "CWE-918",
            "Validate and whitelist allowed destination hosts. Prevent connections to internal IP addresses.",
        ),
        # ── Path Traversal ────────────────────────────────────────────────────────
        (
            r'(?i)os\.(?:Open|ReadFile|WriteFile|Create)\s*\([^)]*\+\s*\w+',
            "go-path-traversal",
            "File opened using dynamic path concatenation — path traversal risk.",
            "WARNING",
            "CWE-22",
            "Use filepath.Clean() and ensure the resolved path resides within the intended root directory.",
        ),
        # ── Insecure PRNG ─────────────────────────────────────────────────────────
        (
            r'math\/rand',
            "go-math-rand-insecure",
            "math/rand is pseudo-random and predictable — unsuitable for cryptographic or security purposes.",
            "WARNING",
            "CWE-338",
            "Use crypto/rand (e.g. crypto/rand.Read) for generating keys, tokens, or nonces.",
        ),
        # ── Weak Cryptographic Hash ───────────────────────────────────────────────
        (
            r'crypto\/(?:md5|sha1)',
            "go-weak-cryptographic-hash",
            "MD5 / SHA-1 package imported — obsolete and vulnerable to hash collision attacks.",
            "WARNING",
            "CWE-327",
            "Use crypto/sha256, crypto/sha512, or golang.org/x/crypto/argon2 for password hashing.",
        ),
        # ── Hardcoded Secret ──────────────────────────────────────────────────────
        (
            r'(?i)(?:var|const)\s+(?:apiKey|api_key|password|jwtSecret|secretKey)\s*=\s*["\'][A-Za-z0-9_\-\.]{8,}["\']',
            "go-hardcoded-secret",
            "Hardcoded sensitive secret or API key in Go source code.",
            "ERROR",
            "CWE-798",
            "Retrieve secrets from environment variables (os.Getenv) or a secrets manager.",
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
