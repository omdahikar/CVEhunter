"""
CVEHunterAI — Go (Golang) Security Vulnerability Analyzer
Covers SQLi, command injection, template XSS, TLS skip verify, SSRF, path traversal, Zip Slip, and weak crypto.
"""
from typing import List, Dict
import re
from src.langs.common import run_regex_rules


GO_RULES = [
    (
        r'(?i)\.(?:Query|QueryRow|Exec)\s*\(\s*(?:fmt\.Sprintf\(["\'][^"\']*SELECT|["\'][^"\']*(?:SELECT|INSERT|UPDATE|DELETE)[^"\']*["\']\s*\+)',
        "go-sql-injection",
        "SQL query constructed using string concatenation or fmt.Sprintf — SQL injection risk.",
        "ERROR",
        "CWE-89",
        "Use parameterized queries with placeholders: db.Query(\"SELECT * FROM users WHERE id = ?\", id).",
        "A03:2021 - Injection",
    ),
    (
        r'exec\.Command\s*\(\s*["\'](?:sh|bash|cmd|powershell)["\']\s*,\s*["\']-[cC]["\']\s*,\s*(?!["\'])',
        "go-command-injection-shell",
        "exec.Command invokes a shell with dynamic argument string — command injection risk.",
        "ERROR",
        "CWE-78",
        "Execute the binary directly with discrete arguments rather than invoking 'sh -c'.",
        "A03:2021 - Injection",
    ),
    (
        r'template\.HTML\s*\(\s*(?!["\'])',
        "go-unescaped-html-xss",
        "template.HTML bypasses contextual auto-escaping — enables Cross-Site Scripting (XSS).",
        "ERROR",
        "CWE-79",
        "Use standard html/template type without casting unvalidated strings to template.HTML.",
        "A03:2021 - Injection",
    ),
    (
        r'InsecureSkipVerify\s*:\s*true',
        "go-tls-insecure-skip-verify",
        "TLS InsecureSkipVerify is set to true — disables certificate validation (Man-In-The-Middle vulnerability).",
        "ERROR",
        "CWE-295",
        "Remove InsecureSkipVerify: true. Configure a valid RootCAs pool if custom certificates are required.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r'(?i)http\.(?:Get|Post|Head)\s*\(\s*(?:r\.URL|c\.Query|params|url|targetUrl)',
        "go-potential-ssrf",
        "HTTP request issued directly to user-supplied URL — Server-Side Request Forgery (SSRF) risk.",
        "WARNING",
        "CWE-918",
        "Validate and whitelist allowed destination hosts. Prevent connections to internal IP addresses.",
        "A10:2021 - Server-Side Request Forgery",
    ),
    (
        r'(?i)os\.(?:Open|ReadFile|WriteFile|Create)\s*\([^)]*\+\s*\w+',
        "go-path-traversal",
        "File opened using dynamic path concatenation — path traversal risk.",
        "WARNING",
        "CWE-22",
        "Use filepath.Clean() and verify the resolved path resides within the intended root directory.",
        "A01:2021 - Broken Access Control",
    ),
    (
        r'filepath\.Join\s*\([^,]+,\s*\w+\.Name\s*\)',
        "go-zip-slip-traversal",
        "Archive entry Name joined directly to filepath.Join without '..' traversal check (Zip Slip).",
        "ERROR",
        "CWE-22",
        "Verify strings.HasPrefix(destPath, filepath.Clean(destDir) + string(os.PathSeparator)) before writing.",
        "A01:2021 - Broken Access Control",
    ),
    (
        r'math/rand',
        "go-math-rand-insecure",
        "math/rand is pseudo-random and predictable — unsuitable for cryptographic or security purposes.",
        "WARNING",
        "CWE-338",
        "Use crypto/rand (e.g. crypto/rand.Read) for generating keys, tokens, or nonces.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r'crypto/(?:md5|sha1)',
        "go-weak-cryptographic-hash",
        "MD5 / SHA-1 package imported — obsolete and vulnerable to hash collision attacks.",
        "WARNING",
        "CWE-327",
        "Use crypto/sha256, crypto/sha512, or golang.org/x/crypto/argon2 for password hashing.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r'(?i)(?:var|const)\s+(?:apiKey|api_key|password|jwtSecret|secretKey)\s*=\s*["\'][A-Za-z0-9_\-\.]{8,}["\']',
        "go-hardcoded-secret",
        "Hardcoded sensitive secret or API key in Go source code.",
        "ERROR",
        "CWE-798",
        "Retrieve secrets from environment variables (os.Getenv) or a secrets manager.",
        "A07:2021 - Identification and Authentication Failures",
    ),
]


def analyze(code: str) -> List[Dict]:
    return run_regex_rules(code, GO_RULES, flags=re.MULTILINE)
