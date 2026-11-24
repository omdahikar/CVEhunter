"""
CVEHunterAI — PHP Language Vulnerability Analyzer
Advanced static analysis for common PHP security vulnerabilities.
"""
from typing import List, Dict
import re


def _line_of(code: str, pos: int) -> int:
    return code[:pos].count('\n') + 1


def analyze(code: str) -> List[Dict]:
    """
    Analyzes PHP source code for security vulnerabilities.
    Returns a list of finding dicts with type, message, severity, cwe, recommendation, line.
    """
    findings = []

    regex_patterns = [
        # ── SQL Injection ──────────────────────────────────────────────────────────
        (
            r"(?i)(mysqli_query|mysql_query|pg_query|mssql_query|sqlite_query)\s*\([^)]*[\"'].*?\.\s*\$",
            "php-sql-injection-concat",
            "SQL query built by concatenating a PHP variable — classic SQL injection.",
            "ERROR",
            "CWE-89",
            "Use MySQLi/PDO prepared statements: $stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?'); $stmt->execute([$id]);",
        ),
        (
            r"(?i)(mysqli_query|mysql_query|pg_query)\s*\(\s*\$\w+\s*,\s*[\"'].*\$",
            "php-sql-injection-variable",
            "PHP variable interpolated directly into a SQL query string.",
            "ERROR",
            "CWE-89",
            "Use parameterized queries with PDO or MySQLi prepared statements.",
        ),
        # ── Command Injection ──────────────────────────────────────────────────────
        (
            r"(?i)(shell_exec|exec|system|passthru|popen|proc_open)\s*\(\s*\$",
            "php-command-injection",
            "User-controlled variable passed to a shell execution function — OS command injection.",
            "ERROR",
            "CWE-78",
            "Avoid executing OS commands with user input. If unavoidable, use escapeshellarg() and validate strictly.",
        ),
        # ── XSS ───────────────────────────────────────────────────────────────────
        (
            r"(?i)echo\s+.*\$_(GET|POST|REQUEST|COOKIE|SERVER)",
            "php-reflected-xss",
            "User-controlled $_GET/$_POST/$_REQUEST echoed directly — reflected XSS.",
            "ERROR",
            "CWE-79",
            "Always escape output: echo htmlspecialchars($var, ENT_QUOTES, 'UTF-8');",
        ),
        (
            r"(?i)print\s+.*\$_(GET|POST|REQUEST|COOKIE)",
            "php-print-xss",
            "User-controlled input printed without escaping — XSS risk.",
            "WARNING",
            "CWE-79",
            "Use htmlspecialchars() or htmlentities() before outputting user data.",
        ),
        # ── PHP eval / Code Injection ──────────────────────────────────────────────
        (
            r"\beval\s*\(\s*\$",
            "php-eval-rce",
            "eval() called with a PHP variable — enables arbitrary code execution.",
            "ERROR",
            "CWE-94",
            "Never use eval() with user-controlled input. Refactor to eliminate dynamic code execution.",
        ),
        (
            r"(?i)\bassert\s*\(\s*\$",
            "php-assert-rce",
            "assert() with a string argument evaluates PHP code — same risk as eval().",
            "ERROR",
            "CWE-94",
            "Avoid assert() with dynamic string arguments. Use strict boolean conditions only.",
        ),
        # ── File Inclusion ─────────────────────────────────────────────────────────
        (
            r"(?i)(include|require|include_once|require_once)\s*\(\s*\$",
            "php-file-inclusion",
            "Dynamic file inclusion with a user-controlled path — Local/Remote File Inclusion (LFI/RFI).",
            "ERROR",
            "CWE-98",
            "Use a whitelist of allowed filenames. Never include files from user input directly.",
        ),
        # ── SSRF ──────────────────────────────────────────────────────────────────
        (
            r"(?i)file_get_contents\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)",
            "php-ssrf-file-get-contents",
            "file_get_contents() called with user-supplied URL — Server-Side Request Forgery (SSRF).",
            "ERROR",
            "CWE-918",
            "Validate the URL against an allowlist of trusted domains. Block private IP ranges.",
        ),
        (
            r"(?i)(curl_setopt|curl_exec).*\$_(GET|POST|REQUEST)",
            "php-ssrf-curl",
            "cURL used with user-controlled URL — SSRF risk allowing access to internal services.",
            "ERROR",
            "CWE-918",
            "Validate and allowlist URLs. Block internal IP ranges and local file URIs.",
        ),
        # ── PHP Object Injection ───────────────────────────────────────────────────
        (
            r"(?i)unserialize\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)",
            "php-object-injection",
            "unserialize() on user-controlled data — PHP Object Injection, leading to RCE.",
            "ERROR",
            "CWE-502",
            "Never unserialize untrusted data. Use json_decode() instead, or sign/verify serialized data.",
        ),
        # ── Weak Hashing ──────────────────────────────────────────────────────────
        (
            r"(?i)\bmd5\s*\(\s*\$",
            "php-md5-password-hash",
            "MD5 is cryptographically broken — not suitable for password hashing or integrity.",
            "WARNING",
            "CWE-327",
            "Use password_hash($password, PASSWORD_BCRYPT) and password_verify() for passwords.",
        ),
        (
            r"(?i)\bsha1\s*\(\s*\$",
            "php-sha1-weak-hash",
            "SHA-1 is cryptographically weak — collisions have been demonstrated.",
            "WARNING",
            "CWE-327",
            "Use password_hash() for passwords and hash('sha256', $data) for integrity checks.",
        ),
        # ── Open Redirect ─────────────────────────────────────────────────────────
        (
            r"(?i)header\s*\(\s*[\"']Location:\s*[\"']\s*\.\s*\$",
            "php-open-redirect",
            "header('Location:') with user-controlled value — open redirect / phishing vector.",
            "WARNING",
            "CWE-601",
            "Validate redirect targets against a whitelist of allowed URLs/paths.",
        ),
        # ── Missing exit after redirect ───────────────────────────────────────────
        (
            r"(?i)header\s*\(\s*[\"']Location:",
            "php-redirect-without-exit",
            "header('Location:') found — ensure an exit/die() follows immediately to prevent continued execution.",
            "INFO",
            "CWE-698",
            "Always call exit() or die() immediately after header('Location: ...');",
        ),
        # ── PHP_SELF XSS ──────────────────────────────────────────────────────────
        (
            r"\$_SERVER\s*\[\s*[\"']PHP_SELF[\"']\s*\]",
            "php-self-xss",
            "$_SERVER['PHP_SELF'] can be manipulated by an attacker to inject script tags.",
            "WARNING",
            "CWE-79",
            "Use htmlspecialchars($_SERVER['PHP_SELF'], ENT_QUOTES, 'UTF-8') when outputting.",
        ),
        # ── Hardcoded DB credentials ──────────────────────────────────────────────
        (
            r"(?i)(mysql_connect|mysqli_connect|pg_connect|new\s+PDO)\s*\(\s*[\"'][^\"']*[\"']\s*,\s*[\"'][^\"']+[\"']\s*,\s*[\"'][^\"']{4,}[\"']",
            "php-hardcoded-db-credentials",
            "Database connection with hardcoded credentials detected.",
            "ERROR",
            "CWE-798",
            "Store database credentials in environment variables or a config file excluded from version control.",
        ),
        # ── Dangerous PHP functions ────────────────────────────────────────────────
        (
            r"(?i)\b(phpinfo|var_dump|print_r|var_export)\s*\(",
            "php-debug-function",
            "Debug function detected — must not appear in production code.",
            "WARNING",
            "CWE-489",
            "Remove phpinfo(), var_dump(), print_r() from production. Use proper logging instead.",
        ),
        # ── CSRF (missing token check) ─────────────────────────────────────────────
        (
            r"(?i)\$_POST\[|if\s*\(\s*\$_SERVER\[[\"']REQUEST_METHOD[\"']\]\s*==\s*[\"']POST",
            "php-csrf-check-needed",
            "POST handler detected — verify a CSRF token is validated before processing.",
            "INFO",
            "CWE-352",
            "Implement CSRF token validation: generate a random token in session, verify on every state-changing POST.",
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