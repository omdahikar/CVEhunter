"""
CVEHunterAI v2.0 — Advanced Hybrid SAST + AI Security Analyzer
=================================================================
Hybrid static analysis engine combining:
  • Language-specific heuristics (Python, PHP, JS, HTML)
  • Semgrep community + custom rule scanning
  • NVD CVE database lookups per CWE
  • AI-powered deep analysis (Gemini 2.5 Flash / OpenRouter fallback)
  • Beautiful Rich terminal output with tables, panels, and progress
"""

import os
import sys
import re
import shutil
import subprocess
import json
import argparse
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich import box
from rich.rule import Rule
from rich.markdown import Markdown

try:
    from openai import OpenAI
except ImportError:
    OpenAI = None
try:
    import google.generativeai as genai
except ImportError:
    genai = None
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from src.langs.python_lang import analyze as _analyze_python
from src.langs.php_lang import analyze as _analyze_php
from src.langs.js_lang import analyze as _analyze_js
from src.langs.html_lang import analyze as _analyze_html
from src.langs.java_lang import analyze as _analyze_java
from src.langs.c_cpp_lang import analyze as _analyze_c_cpp
from src.langs.go_lang import analyze as _analyze_go
from src.langs.solidity_lang import analyze as _analyze_solidity
from src.langs.bash_lang import analyze as _analyze_bash
from src.langs.rust_lang import analyze as _analyze_rust
from src.langs.csharp_lang import analyze as _analyze_csharp
from src.langs.ruby_lang import analyze as _analyze_ruby
from src.langs.mobile_lang import (
    analyze_kotlin as _analyze_kotlin,
    analyze_swift as _analyze_swift,
    analyze_dart as _analyze_dart,
)
from src.langs.systems_scripting_lang import (
    analyze_scala as _analyze_scala,
    analyze_powershell as _analyze_powershell,
    analyze_perl as _analyze_perl,
    analyze_lua as _analyze_lua,
    analyze_elixir as _analyze_elixir,
    analyze_r as _analyze_r,
)
from src.langs.sql_lang import analyze as _analyze_sql
from src.langs.iac_lang import (
    analyze_dockerfile as _analyze_dockerfile,
    analyze_yaml as _analyze_yaml,
    analyze_terraform as _analyze_terraform,
    analyze_xml_svg as _analyze_xml_svg,
    analyze_graphql as _analyze_graphql,
)
from src.langs.sca_deps import analyze as _analyze_deps
from src.langs.universal_secrets import analyze_universal as _analyze_universal
from src.langs.common import deduplicate_findings as _dedup_findings
from src.cve_db_handler import load_cve_database, find_cves_by_cwe, get_cve_stats

# ─────────────────────────────────────────────────────────────────────────────
# GLOBALS
# ─────────────────────────────────────────────────────────────────────────────
console = Console()

OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

SUPPORTED_EXTENSIONS = {
    '.py':         'python',
    '.pyw':        'python',
    '.php':        'php',
    '.phtml':      'php',
    '.js':         'js',
    '.mjs':        'js',
    '.cjs':        'js',
    '.jsx':        'js',
    '.ts':         'js',
    '.tsx':        'js',
    '.vue':        'js',
    '.svelte':     'js',
    '.html':       'html',
    '.htm':        'html',
    '.java':       'java',
    '.jsp':        'java',
    '.c':          'c_cpp',
    '.cpp':        'c_cpp',
    '.cc':         'c_cpp',
    '.cxx':        'c_cpp',
    '.h':          'c_cpp',
    '.hpp':        'c_cpp',
    '.go':         'go',
    '.sol':        'solidity',
    '.sh':         'bash',
    '.bash':       'bash',
    '.zsh':        'bash',
    '.rs':         'rust',
    '.cs':         'csharp',
    '.cshtml':     'csharp',
    '.vb':         'csharp',
    '.rb':         'ruby',
    '.erb':        'ruby',
    '.kt':         'kotlin',
    '.kts':        'kotlin',
    '.swift':      'swift',
    '.dart':       'dart',
    '.scala':      'scala',
    '.ps1':        'powershell',
    '.psm1':       'powershell',
    '.pl':         'perl',
    '.pm':         'perl',
    '.lua':        'lua',
    '.ex':         'elixir',
    '.exs':        'elixir',
    '.r':          'r',
    '.sql':        'sql',
    '.dockerfile': 'dockerfile',
    '.yml':        'yaml',
    '.yaml':       'yaml',
    '.tf':         'terraform',
    '.tfvars':     'terraform',
    '.hcl':        'terraform',
    '.xml':        'xml',
    '.svg':        'xml',
    '.graphql':    'graphql',
    '.gql':        'graphql',
}

SPECIAL_FILENAMES = {
    'dockerfile':       'dockerfile',
    'package.json':     'deps',
    'requirements.txt': 'deps',
    'composer.json':    'deps',
    'pom.xml':          'deps',
    'go.mod':           'deps',
    'cargo.toml':       'deps',
    'gemfile':          'deps',
}

SEVERITY_STYLE = {
    "ERROR":   "bold red",
    "WARNING": "bold yellow",
    "INFO":    "bold cyan",
}

SEVERITY_ICON = {
    "ERROR":   "🔴",
    "WARNING": "🟡",
    "INFO":    "🔵",
}

SEVERITY_RANK = {"ERROR": 3, "WARNING": 2, "INFO": 1}


# ─────────────────────────────────────────────────────────────────────────────
# LANGUAGE DETECTION
# ─────────────────────────────────────────────────────────────────────────────

def detect_language(file_path: str, lang_hint: str = "auto") -> str:
    if lang_hint and lang_hint != "auto":
        return lang_hint
    p = Path(file_path)
    if p.name.lower() in SPECIAL_FILENAMES:
        return SPECIAL_FILENAMES[p.name.lower()]
    if p.name.lower().startswith("dockerfile"):
        return "dockerfile"
    return SUPPORTED_EXTENSIONS.get(p.suffix.lower(), "unknown")


def auto_infer_language_from_code(code: str) -> str:
    """Heuristically infers the programming language or manifest from raw source code."""
    s = code.strip()
    if not s:
        return "unknown"
    if re.search(r"^\s*<\?php\b|\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b", s, re.MULTILINE):
        return "php"
    if re.search(r"^\s*pragma\s+solidity\b|\bcontract\s+\w+\s*\{|\btx\.origin\b|\bmsg\.sender\b", s, re.MULTILINE):
        return "solidity"
    if re.search(r"^\s*FROM\s+[a-zA-Z0-9_.\-/]+", s, re.MULTILINE):
        return "dockerfile"
    if (s.startswith("{") and ('"dependencies"' in s or '"devDependencies"' in s or '"require"' in s)) or ("<artifactId>" in s and "<dependency>" in s):
        return "deps"
    if re.search(r"^\s*package\s+\w+\b|func\s+\w+\s*\(|InsecureSkipVerify\s*:\s*true", s, re.MULTILINE):
        return "go"
    if re.search(r"\bfn\s+\w+\s*\(.*\)\s*(?:->|\{)|\blet\s+mut\s+|\bunsafe\s*\{|sqlx::query", s):
        return "rust"
    if re.search(r"\busing\s+System;|\bnamespace\s+\w+|\bBinaryFormatter\b|\bSqlCommand\b|ServerCertificate(?:Custom)?ValidationCallback", s):
        return "csharp"
    if re.search(r"^\s*#include\s*[<\"].*\.(?:h|hpp)[>\"]|\bprintf\s*\(|\bstrcpy\s*\(|\bgets\s*\(", s, re.MULTILINE):
        return "c_cpp"
    if re.search(r"\bpublic\s+class\s+\w+|\bSystem\.out\.println|\bInitialContext\b|Runtime\.getRuntime\(\)", s):
        return "java"
    if re.search(r"^\s*def\s+\w+\s*\(|^\s*import\s+\w+|pickle\.loads|torch\.load|yaml\.load|render_template_string", s, re.MULTILINE):
        return "python"
    if re.search(r"\b(?:const|let|var|function|export|import)\b|\.(?:innerHTML|outerHTML)\b|localStorage\.|req\.(?:body|query|params)|document\.write", s):
        return "js"
    if re.search(r"\bYAML\.load\b|\bMarshal\.load\b|\.permit!|\.html_safe\b|User\.where\(", s):
        return "ruby"
    if re.search(r"\baddJavascriptInterface\b|\brawQuery\b|\bMODE_WORLD_READABLE\b", s):
        return "kotlin"
    if re.search(r"\bUserDefaults\.standard\b|\bevaluateJavaScript\b|\bCC_MD5\b|\bUIWebView\b", s):
        return "swift"
    if re.search(r"\bbadCertificateCallback\b|\bprefs\.setString\b", s):
        return "dart"
    if re.search(r"\bInvoke-Expression\b|\bConvertTo-SecureString\b", s, re.IGNORECASE):
        return "powershell"
    if re.search(r":erlang\.binary_to_term|\bCode\.eval_string\b", s):
        return "elixir"
    if re.search(r"\beval\s*\(\s*parse\s*\(\s*text\s*=", s):
        return "r"
    if re.search(r"\bloadstring\s*\(|\bos\.execute\s*\(", s):
        return "lua"
    if re.search(r"^\s*(?:resource|provider|variable)\s+\"[^\"]+\"|\bacl\s*=\s*\"public-read\"|\bcidr_blocks\s*=", s, re.MULTILINE):
        return "terraform"
    if re.search(r"^\s*<!DOCTYPE\s+[^>]*SYSTEM|<!ENTITY\s+|<svg\b", s, re.IGNORECASE | re.MULTILINE):
        return "xml"
    if re.search(r"\bintrospection\s*:\s*true|\b__schema\b", s):
        return "graphql"
    if re.search(r"^\s*(?:<!DOCTYPE\s+html|<html|<form|<script|<a\s+href)", s, re.IGNORECASE | re.MULTILINE):
        return "html"
    if re.search(r"^\s*(?:privileged|allowPrivilegeEscalation|hostNetwork)\s*:|\$\{\{\s*github\.event", s, re.MULTILINE):
        return "yaml"
    if re.search(r"^\s*#!/bin/(?:ba)?sh|\|\s*(?:bash|sh)\b|\bchmod\s+0?777\b", s, re.MULTILINE):
        return "bash"
    if re.search(r"^\s*(?:EXEC\s+xp_cmdshell|CREATE\s+USER\b|GRANT\s+ALL\s+PRIVILEGES)", s, re.IGNORECASE | re.MULTILINE):
        return "sql"
    return "unknown"


# ─────────────────────────────────────────────────────────────────────────────
# CORE CODE ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────

def compute_security_score(findings: list) -> dict:
    """Computes a 0-100 Security Posture Score and Letter Grade (A+ to F)."""
    penalty = 0
    for f in findings:
        sev = f.get("severity", "INFO")
        if sev == "ERROR":
            penalty += 18
        elif sev == "WARNING":
            penalty += 7
        else:
            penalty += 2
    score = max(0, 100 - penalty)
    if score >= 95:
        grade = "A+"
    elif score >= 85:
        grade = "A"
    elif score >= 70:
        grade = "B"
    elif score >= 50:
        grade = "C"
    elif score >= 30:
        grade = "D"
    else:
        grade = "F"
    return {"score": score, "grade": grade}


def analyze_code(code: str, lang: str = "auto") -> list:
    """
    Unified entry point for all source code analysis across 25+ languages & formats.
    Dispatches to language-specific analyzers and runs universal secret/vulnerability checks.
    """
    lang_analyzers = {
        "python":     _analyze_python,
        "py":         _analyze_python,
        "php":        _analyze_php,
        "js":         _analyze_js,
        "javascript": _analyze_js,
        "typescript": _analyze_js,
        "ts":         _analyze_js,
        "tsx":        _analyze_js,
        "jsx":        _analyze_js,
        "html":       _analyze_html,
        "htm":        _analyze_html,
        "java":       _analyze_java,
        "c":          _analyze_c_cpp,
        "cpp":        _analyze_c_cpp,
        "c_cpp":      _analyze_c_cpp,
        "go":         _analyze_go,
        "golang":     _analyze_go,
        "solidity":   _analyze_solidity,
        "sol":        _analyze_solidity,
        "bash":       _analyze_bash,
        "sh":         _analyze_bash,
        "shell":      _analyze_bash,
        "rust":       _analyze_rust,
        "rs":         _analyze_rust,
        "csharp":     _analyze_csharp,
        "cs":         _analyze_csharp,
        "dotnet":     _analyze_csharp,
        "ruby":       _analyze_ruby,
        "rb":         _analyze_ruby,
        "kotlin":     _analyze_kotlin,
        "kt":         _analyze_kotlin,
        "swift":      _analyze_swift,
        "dart":       _analyze_dart,
        "scala":      _analyze_scala,
        "powershell": _analyze_powershell,
        "ps1":        _analyze_powershell,
        "perl":       _analyze_perl,
        "lua":        _analyze_lua,
        "elixir":     _analyze_elixir,
        "r":          _analyze_r,
        "sql":        _analyze_sql,
        "dockerfile": _analyze_dockerfile,
        "docker":     _analyze_dockerfile,
        "yaml":       _analyze_yaml,
        "yml":        _analyze_yaml,
        "k8s":        _analyze_yaml,
        "terraform":  _analyze_terraform,
        "tf":         _analyze_terraform,
        "xml":        _analyze_xml_svg,
        "svg":        _analyze_xml_svg,
        "graphql":    _analyze_graphql,
        "deps":       _analyze_deps,
        "sca":        _analyze_deps,
    }

    lang_key = lang.lower() if lang else "auto"
    if lang_key in ("auto", "unknown", ""):
        inferred = auto_infer_language_from_code(code)
        lang_key = inferred if inferred != "unknown" else "unknown"

    use_generic_fallback = lang_key not in lang_analyzers

    findings = _analyze_universal(code, include_generic_fallback=use_generic_fallback)

    if lang_key in lang_analyzers:
        findings.extend(lang_analyzers[lang_key](code))

    return _dedup_findings(findings)


# ─────────────────────────────────────────────────────────────────────────────
# HTTP REQUEST ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────

def parse_http_request(text: str) -> dict:
    """
    Robust HTTP request parser supporting CRLF and LF line endings.
    Handles multi-request files by parsing the first request.
    """
    text = text.strip()
    sep = '\r\n\r\n' if '\r\n\r\n' in text else '\n\n'
    parts = text.split(sep, 1)
    header_block = parts[0]
    body = parts[1] if len(parts) > 1 else ""
    line_sep = '\r\n' if '\r\n' in header_block else '\n'
    lines = header_block.split(line_sep)

    first_line = lines[0].strip() if lines else ""
    first_tokens = first_line.split()
    if len(first_tokens) >= 2:
        method = first_tokens[0].upper()
        if first_tokens[-1].upper().startswith("HTTP/"):
            version = first_tokens[-1]
            path = first_line[len(method):len(first_line) - len(version)].strip()
        else:
            path = first_line[len(method):].strip()
    elif len(first_tokens) == 1:
        method, path = first_tokens[0].upper(), "/"
    else:
        method, path = "UNKNOWN", "/"

    headers = {}
    for line in lines[1:]:
        if ':' in line:
            k, v = line.split(':', 1)
            headers[k.strip().lower()] = v.strip()

    return {"method": method, "path": path, "headers": headers, "body": body}


def analyze_http_request(content: str) -> list:
    """Runs all HTTP request checks and returns combined findings."""
    findings = []
    try:
        req = parse_http_request(content)
        findings.extend(_check_security_headers(req))
        findings.extend(_check_cookies(req))
        findings.extend(_check_injection_patterns(req))
        findings.extend(_check_auth_issues(req))
    except Exception as e:
        console.print(f"[red]Failed to parse HTTP request: {e}[/red]")
    return findings


def _check_security_headers(req: dict) -> list:
    findings = []
    SECURITY_HEADERS = {
        "Strict-Transport-Security": {
            "attack": "SSL Stripping / MITM — attacker downgrades HTTPS to HTTP.",
            "recommendation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
        },
        "Content-Security-Policy": {
            "attack": "XSS — attacker injects malicious scripts into your page.",
            "recommendation": "Implement a strict CSP: default-src 'self'; script-src 'self'",
        },
        "X-Content-Type-Options": {
            "attack": "MIME Sniffing — browser executes disguised malicious file uploads.",
            "recommendation": "Add: X-Content-Type-Options: nosniff",
        },
        "X-Frame-Options": {
            "attack": "Clickjacking — attacker embeds your page in an invisible iframe.",
            "recommendation": "Add: X-Frame-Options: DENY (or use CSP frame-ancestors 'none')",
        },
        "Permissions-Policy": {
            "attack": "Browser API abuse — attacker accesses camera/mic/location.",
            "recommendation": "Add Permissions-Policy header to restrict browser feature access.",
        },
        "Referrer-Policy": {
            "attack": "Information leakage — sensitive URLs sent to third-party sites via Referer.",
            "recommendation": "Add: Referrer-Policy: strict-origin-when-cross-origin",
        },
        "Cache-Control": {
            "attack": "Sensitive data may be cached by proxies or browser.",
            "recommendation": "Add: Cache-Control: no-store, no-cache, must-revalidate for sensitive endpoints.",
        },
    }
    for header, info in SECURITY_HEADERS.items():
        if header.lower() not in req["headers"]:
            findings.append({
                "type":           "missing-security-header",
                "message":        f"Missing: {header} → Risk: {info['attack']}",
                "severity":       "WARNING",
                "cwe":            "CWE-16",
                "recommendation": info["recommendation"],
            })
    return findings


def _check_cookies(req: dict) -> list:
    findings = []
    raw_cookies = req["headers"].get("cookie", "")
    if raw_cookies:
        findings.append({
            "type":           "cookie-flags-check",
            "message":        "Cookies present — verify the server sets Secure, HttpOnly, and SameSite flags.",
            "severity":       "INFO",
            "cwe":            "CWE-614",
            "recommendation": "Server should set: Set-Cookie: token=...; HttpOnly; Secure; SameSite=Strict",
        })
        # Check for session token patterns in cookies
        if re.search(r'(?i)(session|sess|phpsessid|jsessionid|asp\.net_sessionid)', raw_cookies):
            findings.append({
                "type":           "session-cookie-detected",
                "message":        "Session cookie detected — ensure it is regenerated after login to prevent session fixation.",
                "severity":       "INFO",
                "cwe":            "CWE-384",
                "recommendation": "Regenerate session ID after login. Use long, cryptographically random session tokens.",
            })
    return findings


def _check_injection_patterns(req: dict) -> list:
    findings = []
    surface = req['path'] + "  " + req['body']
    PATTERNS = {
        "SQL Injection": {
            "regex": r"(?i)('\s*(--|or|and)\s*'?[0-9]|union\s+select|sleep\s*\(\d|benchmark\s*\(|drop\s+table|information_schema)",
            "cwe": "CWE-89", "severity": "ERROR",
            "recommendation": "Use server-side parameterized queries. Never build SQL from user input.",
        },
        "Cross-Site Scripting (XSS)": {
            "regex": r"(?i)(<script[\s>]|javascript:|onerror\s*=|onload\s*=|alert\s*\(|<img[^>]+src\s*=\s*[\"']?x\s+onerror)",
            "cwe": "CWE-79", "severity": "ERROR",
            "recommendation": "HTML-encode all output. Implement Content-Security-Policy header.",
        },
        "Path Traversal": {
            "regex": r"(\.\./|\.\.\\|%2e%2e%2f|%252e%252e|\.\.%2f)",
            "cwe": "CWE-22", "severity": "ERROR",
            "recommendation": "Canonicalize paths and verify they start with an allowed base directory.",
        },
        "Command Injection": {
            "regex": r"(?i)(;|\|{1,2}|&{1,2})\s*(ls|dir|whoami|id|cat|type|curl|wget|bash|sh|cmd|powershell|ping|nc|ncat)\b",
            "cwe": "CWE-78", "severity": "ERROR",
            "recommendation": "Never pass user input to OS commands. Use parameterized APIs.",
        },
        "Server-Side Request Forgery (SSRF)": {
            "regex": r"(?i)(url|dest|redirect|next|target|link|ref)\s*=\s*(https?://(?:127\.|10\.|192\.168\.|172\.1[6-9]\.|localhost)|file://|dict://|gopher://)",
            "cwe": "CWE-918", "severity": "ERROR",
            "recommendation": "Allowlist trusted external URLs. Block private IP ranges on your HTTP client.",
        },
        "Open Redirect": {
            "regex": r"(?i)(redirect|next|return_to|url|continue)\s*=\s*https?://(?!your-trusted-domain)",
            "cwe": "CWE-601", "severity": "WARNING",
            "recommendation": "Validate redirect targets against an allowlist of trusted domains.",
        },
        "XML External Entity (XXE)": {
            "regex": r"(?i)(<!ENTITY\s|SYSTEM\s+[\"']file:|<!DOCTYPE[^>]+SYSTEM)",
            "cwe": "CWE-611", "severity": "ERROR",
            "recommendation": "Disable external entity processing in your XML parser.",
        },
        "LDAP Injection": {
            "regex": r"(?i)(\(|\)|\*|\\|user\s*=\s*\*|cn\s*=\s*\*|uid\s*=)",
            "cwe": "CWE-90", "severity": "WARNING",
            "recommendation": "Sanitize LDAP input — escape special characters: ( ) * \\ NUL",
        },
        "Server-Side Template Injection (SSTI)": {
            "regex": r"(\{\{.*?\*.*?|\$\{.*?7\*7|\#\{.*?7\*7|<%.*?%>)",
            "cwe": "CWE-1336", "severity": "ERROR",
            "recommendation": "Never render untrusted user input as a server-side template expression.",
        },
        "CRLF / HTTP Response Splitting": {
            "regex": r"(?i)(%0d%0a|%0d|%0a|\\r\\n)[^\s]*(?:Set-Cookie|Location|Content-Type)",
            "cwe": "CWE-113", "severity": "ERROR",
            "recommendation": "Strip CR and LF characters from all values written into HTTP response headers.",
        },
        "Next.js Middleware Bypass (CVE-2025-29927)": {
            "regex": r"(?i)x-middleware-subrequest",
            "cwe": "CWE-287", "severity": "ERROR",
            "recommendation": "Block external x-middleware-subrequest headers at the edge/proxy and upgrade Next.js.",
        },
    }
    for name, details in PATTERNS.items():
        if re.search(details["regex"], surface):
            findings.append({
                "type":           f"potential-{name.lower().replace(' ', '-').replace('(', '').replace(')', '').replace('/', '-').replace('--', '-')}",
                "message":        f"Potential {name} pattern detected in request.",
                "severity":       details["severity"],
                "cwe":            details["cwe"],
                "recommendation": details["recommendation"],
            })

    # HTTP Request Smuggling (CL.TE / TE.CL desync)
    if "transfer-encoding" in req["headers"] and "content-length" in req["headers"]:
        findings.append({
            "type":           "potential-http-request-smuggling",
            "message":        "Both Transfer-Encoding and Content-Length headers present — potential HTTP Request Smuggling (CL.TE / TE.CL).",
            "severity":       "ERROR",
            "cwe":            "CWE-444",
            "recommendation": "Reject ambiguous requests containing both Transfer-Encoding and Content-Length per RFC 9112.",
        })
    return findings


def _check_auth_issues(req: dict) -> list:
    findings = []
    headers = req["headers"]

    if req["method"] == "GET" and re.search(r"(?i)(password|passwd|pwd|secret|token)=", req["path"]):
        findings.append({
            "type":           "credentials-in-url",
            "message":        "Credentials detected in URL — GET params are logged in access logs and Referer headers.",
            "severity":       "ERROR",
            "cwe":            "CWE-598",
            "recommendation": "Use POST requests with body parameters for credential submission.",
        })

    auth_header = headers.get("authorization", "")
    if auth_header.lower().startswith("basic "):
        findings.append({
            "type":           "http-basic-auth",
            "message":        "HTTP Basic Authentication — credentials are only Base64 encoded, not encrypted.",
            "severity":       "WARNING",
            "cwe":            "CWE-522",
            "recommendation": "Replace Basic Auth with Bearer tokens or OAuth2 over HTTPS.",
        })

    if req["method"] in ("POST", "PUT", "DELETE", "PATCH"):
        if not auth_header and "cookie" not in headers:
            findings.append({
                "type":           "unauthenticated-state-change",
                "message":        f"{req['method']} request with no Authorization or Cookie — verify this endpoint requires auth.",
                "severity":       "INFO",
                "cwe":            "CWE-306",
                "recommendation": "All state-changing endpoints must require authentication.",
            })

    # JWT checks
    bearer = auth_header[7:] if auth_header.lower().startswith("bearer ") else ""
    if bearer:
        parts = bearer.split('.')
        if len(parts) == 3:
            import base64
            try:
                # Decode header to check algorithm
                padded = parts[0] + '=' * (-len(parts[0]) % 4)
                header_json = json.loads(base64.urlsafe_b64decode(padded))
                alg = header_json.get("alg", "")
                if alg.lower() == "none":
                    findings.append({
                        "type":           "jwt-algorithm-none",
                        "message":        "JWT uses 'none' algorithm — signature is not verified, authentication is bypassed.",
                        "severity":       "ERROR",
                        "cwe":            "CWE-347",
                        "recommendation": "Always verify the JWT algorithm server-side. Reject tokens with alg=none.",
                    })
                elif alg.upper() in ("HS256", "HS384", "HS512"):
                    findings.append({
                        "type":           "jwt-symmetric-algorithm",
                        "message":        f"JWT uses symmetric algorithm {alg} — if the secret is weak, tokens can be brute-forced.",
                        "severity":       "INFO",
                        "cwe":            "CWE-345",
                        "recommendation": "Use a strong random secret (256+ bits) or switch to RS256/ES256 asymmetric signing.",
                    })
            except Exception:
                pass

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# SEMGREP INTEGRATION
# ─────────────────────────────────────────────────────────────────────────────

def run_semgrep(target_path: str, verbose: bool = False) -> list:
    """Runs Semgrep with community + custom rules and parses JSON output."""
    custom_rules = os.path.join(os.path.dirname(__file__), "semgrep_rules", "simple_rules.yml")
    venv_scripts = os.path.dirname(sys.executable)
    ext = ".exe" if sys.platform == "win32" else ""
    semgrep_exe = os.path.join(venv_scripts, f"semgrep{ext}")

    if os.path.exists(semgrep_exe):
        cmd_base = [semgrep_exe]
    elif shutil.which("semgrep"):
        cmd_base = [shutil.which("semgrep")]
    else:
        cmd_base = [sys.executable, "-m", "semgrep"]

    cmd = (
        cmd_base
        + ["--config", "r/python", "--config", "r/javascript",
           "--config", "r/php", "--config", "r/html"]
        + ["--config", custom_rules, "--json", "--quiet", target_path]
    )

    if verbose:
        console.print(f"[dim]Semgrep cmd: {' '.join(cmd)}[/dim]")

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', timeout=180)
    except subprocess.TimeoutExpired:
        console.print("[yellow]⚠  Semgrep timed out (180s).[/yellow]")
        return []
    except FileNotFoundError:
        if verbose:
            console.print("[yellow]⚠  Semgrep not found — skipping.[/yellow]")
        return []

    try:
        start = res.stdout.find('{')
        if start == -1:
            return []
        data = json.loads(res.stdout[start:])
        results = []
        for item in data.get('results', []):
            meta = item.get('extra', {}).get('metadata', {})
            cwe = meta.get('cwe') or item.get('extra', {}).get('cwe')
            if isinstance(cwe, list):
                cwe = cwe[0] if cwe else None
            results.append({
                'type':           item.get('check_id', 'semgrep-finding'),
                'message':        item.get('extra', {}).get('message', ''),
                'severity':       item.get('extra', {}).get('severity', 'WARNING').upper(),
                'path':           item.get('path'),
                'line':           item.get('start', {}).get('line'),
                'cwe':            cwe,
                'recommendation': item.get('extra', {}).get('fix') or item.get('extra', {}).get('metadata', {}).get('fix'),
            })
        return results
    except (json.JSONDecodeError, Exception):
        return []


# ─────────────────────────────────────────────────────────────────────────────
# DIRECTORY SCANNER
# ─────────────────────────────────────────────────────────────────────────────

def scan_directory(dir_path: str, lang_hint: str = "auto", verbose: bool = False) -> dict:
    """Recursively scans all supported files in a directory."""
    path = Path(dir_path)
    # Exclude common non-source directories
    EXCLUDE_DIRS = {'.git', 'venv', '__pycache__', 'node_modules', '.mypy_cache', '.pytest_cache', 'dist', 'build'}

    files = [
        f for f in path.rglob("*")
        if f.is_file()
        and f.suffix.lower() in SUPPORTED_EXTENSIONS
        and not any(part in EXCLUDE_DIRS for part in f.parts)
    ]

    if not files:
        console.print("[yellow]No supported source files found in directory.[/yellow]")
        return {}

    console.print(f"\n[bold cyan]📁 Scanning {len(files)} file(s) in [white]{dir_path}[/white][/bold cyan]\n")
    results = {}

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        transient=True,
    ) as progress:
        task = progress.add_task("[cyan]Analyzing...", total=len(files))
        for f in files:
            lang = detect_language(str(f), lang_hint)
            try:
                code = f.read_text(encoding='utf-8', errors='ignore')
                findings = analyze_code(code, lang)
                sg = run_semgrep(str(f), verbose)
                findings.extend(sg)
                if findings:
                    results[str(f)] = findings
            except Exception as e:
                if verbose:
                    console.print(f"[red]Error scanning {f}: {e}[/red]")
            progress.advance(task)

    return results


# ─────────────────────────────────────────────────────────────────────────────
# REPORTING (Rich Terminal Output)
# ─────────────────────────────────────────────────────────────────────────────

def _sort_findings(findings: list) -> list:
    return sorted(findings, key=lambda f: SEVERITY_RANK.get(f.get('severity', 'INFO'), 0), reverse=True)


def print_report(findings: list, file_path: str = None, cve_db: dict = None):
    """Prints a rich, color-coded terminal report with table + recommendation panels."""
    findings = _sort_findings(findings)

    if not findings:
        console.print(Panel.fit(
            "[bold green]✅  No vulnerabilities detected![/bold green]\n"
            "[dim]The scanner found no issues in this file.\n"
            "Consider running with --verbose for Semgrep details,[/dim]\n"
            "[dim]or without --no-ai for a deep AI manual review.[/dim]",
            border_style="green",
            title="[bold green]Clean Scan[/bold green]",
        ))
        return

    fname = Path(file_path).name if file_path else "analysis"
    errors   = sum(1 for f in findings if f.get('severity') == 'ERROR')
    warnings = sum(1 for f in findings if f.get('severity') == 'WARNING')
    infos    = sum(1 for f in findings if f.get('severity') not in ('ERROR', 'WARNING'))

    # ── Main findings table ─────────────────────────────────────────────────
    table = Table(
        title=f"[bold red]🚨 {len(findings)} Finding(s)  ·  {fname}[/bold red]",
        box=box.ROUNDED,
        show_header=True,
        header_style="bold magenta",
        border_style="bright_black",
        show_lines=True,
        expand=False,
    )
    table.add_column("#",        style="dim",       width=3,  justify="right")
    table.add_column("SEV",                         width=10)
    table.add_column("Type",     style="cyan",      width=32)
    table.add_column("Message",                     width=50)
    table.add_column("CWE",      style="yellow",    width=10)
    table.add_column("Line",     style="dim",       width=5,  justify="right")

    for i, f in enumerate(findings, 1):
        sev   = f.get('severity', 'INFO')
        color = SEVERITY_STYLE.get(sev, "white")
        icon  = SEVERITY_ICON.get(sev, "⚪")
        cwe   = f.get('cwe') or ''
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else ''
        line  = str(f.get('line', '?'))
        # Truncate long messages
        msg = f.get('message', '')
        if len(msg) > 75:
            msg = msg[:72] + "..."
        table.add_row(
            str(i),
            Text(f"{icon} {sev}", style=color),
            f.get('type', 'unknown'),
            msg,
            str(cwe),
            line,
        )

    console.print(table)
    console.print(
        f"\n  [bold red]🔴 {errors} ERROR(S)[/bold red]  "
        f"[bold yellow]🟡 {warnings} WARNING(S)[/bold yellow]  "
        f"[bold cyan]🔵 {infos} INFO(S)[/bold cyan]"
    )

    # ── Recommendation panels ───────────────────────────────────────────────
    console.print()
    console.print(Rule("[dim]Detailed Findings & Recommendations[/dim]"))
    console.print()

    for i, f in enumerate(findings, 1):
        sev   = f.get('severity', 'INFO')
        icon  = SEVERITY_ICON.get(sev, "⚪")
        cwe   = f.get('cwe') or ''
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else ''

        # CVE DB lookup
        cve_block = ""
        if cve_db and cwe:
            related = find_cves_by_cwe(cwe, cve_db, limit=3)
            if related:
                cve_lines = "  ".join(f"[yellow]{c['id']}[/yellow] (CVSS {c['score']} · {c['severity']})" for c in related)
                cve_block = f"\n[dim]🔗 Related CVEs: {cve_lines}[/dim]"

        loc = ""
        if f.get('path'):
            loc = f"\n[dim]📍 {f['path']}:{f.get('line', '?')}[/dim]"
        elif f.get('line'):
            loc = f"\n[dim]📍 Line {f['line']}[/dim]"

        border = "red" if sev == "ERROR" else "yellow" if sev == "WARNING" else "cyan"

        console.print(Panel(
            f"[bold]{icon} Finding #{i} · [white]{f.get('type', '')}[/white][/bold]"
            f"{loc}\n\n"
            f"[dim]{f.get('message', '')}[/dim]\n\n"
            f"[green]✅ Fix:[/green] {f.get('recommendation', 'Refer to the CWE documentation.')}"
            f"{cve_block}",
            border_style=border,
            expand=False,
        ))


def print_directory_report(results: dict, cve_db: dict = None):
    """Summary report for directory scan mode."""
    if not results:
        console.print(Panel("[bold green]✅  No vulnerabilities found in any scanned file![/bold green]", border_style="green"))
        return

    total = sum(len(v) for v in results.values())
    console.print(Rule(f"[bold red]🚨 {total} Finding(s) across {len(results)} file(s)[/bold red]"))

    for file_path, findings in sorted(results.items()):
        console.print(f"\n[bold magenta]📄 {file_path}[/bold magenta]")
        print_report(findings, file_path=file_path, cve_db=cve_db)
        console.print()


def save_to_json(findings: list, output_file: str, metadata: dict = None):
    """Exports findings to a structured JSON report file."""
    try:
        payload = {
            "tool":    "CVEHunterAI v2.0",
            "metadata": metadata or {},
            "summary": {
                "total":    len(findings),
                "errors":   sum(1 for f in findings if f.get('severity') == 'ERROR'),
                "warnings": sum(1 for f in findings if f.get('severity') == 'WARNING'),
                "infos":    sum(1 for f in findings if f.get('severity') not in ('ERROR', 'WARNING')),
            },
            "findings": findings,
        }
        Path(output_file).write_text(json.dumps(payload, indent=4), encoding='utf-8')
        console.print(f"[green]📄 JSON report saved → {output_file}[/green]")
    except Exception as e:
        console.print(f"[red]❌ Failed to save JSON report: {e}[/red]")


def save_to_markdown(findings: list, output_file: str, metadata: dict = None, cve_db: dict = None):
    """Exports findings to a formatted Markdown report."""
    try:
        meta = metadata or {}
        target = meta.get("target", "Target")
        lines = [
            "# 🕵️ CVEHunterAI Security Assessment Report",
            "",
            f"- **Target:** `{target}`",
            f"- **Mode:** `{meta.get('mode', 'Analysis')}`",
            f"- **Total Findings:** {len(findings)}",
            "",
            "## Executive Summary",
            "",
            "| Severity | Count |",
            "| :--- | :--- |",
            f"| 🔴 ERROR | {sum(1 for f in findings if f.get('severity') == 'ERROR')} |",
            f"| 🟡 WARNING | {sum(1 for f in findings if f.get('severity') == 'WARNING')} |",
            f"| 🔵 INFO | {sum(1 for f in findings if f.get('severity') not in ('ERROR', 'WARNING'))} |",
            "",
            "## Findings Table",
            "",
            "| # | Severity | Type | CWE | Line | Message |",
            "| :---: | :--- | :--- | :--- | :---: | :--- |",
        ]

        for i, f in enumerate(findings, 1):
            sev = f.get('severity', 'INFO')
            sev_badge = "🔴 ERROR" if sev == "ERROR" else ("🟡 WARNING" if sev == "WARNING" else "🔵 INFO")
            cwe = f.get('cwe') or 'N/A'
            if isinstance(cwe, list):
                cwe = cwe[0] if cwe else 'N/A'
            line = str(f.get('line', '-'))
            msg = f.get('message', '').replace('|', '\\|')
            lines.append(f"| {i} | {sev_badge} | `{f.get('type', '')}` | `{cwe}` | {line} | {msg} |")

        lines.extend([
            "",
            "## Detailed Findings & Remediations",
            "",
        ])

        for i, f in enumerate(findings, 1):
            sev = f.get('severity', 'INFO')
            cwe = f.get('cwe') or 'N/A'
            if isinstance(cwe, list):
                cwe = cwe[0] if cwe else 'N/A'
            lines.extend([
                f"### {i}. [{sev}] `{f.get('type', 'vulnerability')}`",
                f"- **Location:** Line {f.get('line', '?')}",
                f"- **CWE:** {cwe}",
                f"- **Description:** {f.get('message', '')}",
                f"- **Remediation:** {f.get('recommendation', 'N/A')}",
            ])
            if cve_db and cwe and cwe != 'N/A':
                cves = find_cves_by_cwe(cwe, cve_db, limit=3)
                if cves:
                    cve_str = ", ".join(f"**{c['id']}** (CVSS {c['score']})" for c in cves)
                    lines.append(f"- **Known NVD CVEs:** {cve_str}")
            lines.append("")

        Path(output_file).write_text("\n".join(lines), encoding='utf-8')
        console.print(f"[green]📄 Markdown report saved → {output_file}[/green]")
    except Exception as e:
        console.print(f"[red]❌ Failed to save Markdown report: {e}[/red]")


def generate_sarif(findings: list, target: str = "CVEHunterAI-scan") -> dict:
    """Generates a SARIF v2.1.0 compliant report for GitHub Code Scanning & CI/CD."""
    rules_map = {}
    results = []
    level_map = {"ERROR": "error", "WARNING": "warning", "INFO": "note"}

    for f in findings:
        rule_id = f.get("type", "cvehunter-finding")
        cwe = f.get("cwe") or "CWE-20"
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": f.get("message", rule_id)[:120]},
                "help": {"text": f.get("recommendation", "Remediate according to CWE guidelines.")},
                "properties": {"tags": ["security", cwe]},
            }
        results.append({
            "ruleId": rule_id,
            "level": level_map.get(f.get("severity", "INFO"), "note"),
            "message": {"text": f.get("message", "")},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.get("path") or target},
                    "region": {"startLine": max(1, int(f.get("line") or 1))},
                }
            }],
        })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "CVEHunterAI",
                    "version": "3.0.0",
                    "informationUri": "https://cvehunterai-app.web.app",
                    "rules": list(rules_map.values()),
                }
            },
            "results": results,
        }],
    }


def save_report(findings: list, output_file: str, metadata: dict = None, cve_db: dict = None):
    """Saves findings as SARIF, Markdown, or JSON based on file extension."""
    low = output_file.lower()
    if low.endswith('.sarif'):
        sarif_data = generate_sarif(findings, target=(metadata or {}).get("target", "source"))
        Path(output_file).write_text(json.dumps(sarif_data, indent=2), encoding='utf-8')
        console.print(f"[green]📄 SARIF 2.1.0 report saved → {output_file}[/green]")
    elif low.endswith(('.md', '.markdown')):
        save_to_markdown(findings, output_file, metadata, cve_db=cve_db)
    else:
        save_to_json(findings, output_file, metadata)


# ─────────────────────────────────────────────────────────────────────────────
# AI INTEGRATION
# ─────────────────────────────────────────────────────────────────────────────

def _load_prompt_template(name: str) -> str:
    """Loads a prompt template from the prompts/ directory, or returns empty string."""
    tpl_path = Path(__file__).parent / "prompts" / f"{name}.txt"
    try:
        return tpl_path.read_text(encoding='utf-8')
    except FileNotFoundError:
        return ""


def _build_code_prompt(findings: list, code: str, lang: str) -> str:
    base_template = _load_prompt_template("code_analysis")
    findings_json = json.dumps(findings, indent=2)

    if not findings:
        base = (
            f"You are a senior cybersecurity code reviewer performing a manual deep review.\n"
            f"The automated scanner found NO issues in this {lang.upper()} code.\n"
            f"Look for: subtle business logic flaws, race conditions, insecure deserialization,\n"
            f"authentication bypass, authorization issues, and language-specific pitfalls.\n\n"
            f"**Code to review:**\n```{lang}\n{code}\n```\n\n"
            f"Provide a structured report. If the code is secure, state that explicitly with reasoning."
        )
    else:
        base = (
            f"You are an expert cybersecurity analyst. An automated SAST scanner found these issues "
            f"in {lang.upper()} code. Your job is to verify, expand, and explain each finding.\n\n"
            f"**Scanner Findings (JSON):**\n```json\n{findings_json}\n```\n\n"
            f"**Vulnerable Code:**\n```{lang}\n{code}\n```\n\n"
            f"For EACH finding, provide:\n"
            f"1. **Vulnerability Analysis** — explain the risk, impact, and attack scenario\n"
            f"2. **Proof of Concept (PoC)** — step-by-step exploit or attack script\n"
            f"3. **Secure Remediation** — patched version of the vulnerable code\n"
            f"4. **Security Checklist** — 3-5 bullet points to prevent this class of vulnerability\n"
        )

    return base_template.format(base=base, findings=findings_json, code=code, lang=lang) if base_template else base


def _build_http_prompt(findings: list, request_content: str) -> str:
    base_template = _load_prompt_template("http_analysis")
    findings_json = json.dumps(findings, indent=2)
    base = (
        f"You are an expert penetration tester / red team operator.\n"
        f"Analyze the following raw HTTP request for security vulnerabilities.\n\n"
        f"**Preliminary Scanner Findings:**\n```json\n{findings_json}\n```\n\n"
        f"**Raw HTTP Request:**\n```http\n{request_content[:3000]}\n```\n\n"
        f"Structure your report:\n"
        f"1. **Vulnerability Analysis** — vulnerabilities missed by the scanner, severity, impact\n"
        f"2. **Proof of Concept** — curl/Python/Burp Suite commands to demonstrate\n"
        f"3. **Attack Scenario** — how a real attacker would chain these vulnerabilities\n"
        f"4. **Developer Remediation Checklist** — actionable server-side fixes\n"
    )
    return base_template.format(base=base, findings=findings_json, request=request_content[:3000]) if base_template else base


def analyze_with_ai(prompt: str, verbose: bool = False) -> bool:
    """
    Sends a prompt to the best available AI backend.
    Tries Gemini 2.5 Flash first, falls back to OpenRouter Mistral.
    """
    # ── Gemini ─────────────────────────────────────────────────────────────
    if GEMINI_API_KEY and genai:
        try:
            if verbose:
                console.print("[dim]Using Google Gemini 2.5 Flash...[/dim]")
            genai.configure(api_key=GEMINI_API_KEY)
            model = genai.GenerativeModel("gemini-2.5-flash")
            with console.status("[bold cyan]🤖  Gemini is analyzing...[/bold cyan]", spinner="dots"):
                resp = model.generate_content(prompt)
            console.print()
            console.print(Rule("[bold cyan]🤖  AI Security Analysis  ·  Gemini 2.5 Flash[/bold cyan]"))
            console.print(Markdown(resp.text))
            console.print(Rule())
            return True
        except Exception as e:
            console.print(f"[yellow]⚠  Gemini failed ({e}). Trying OpenRouter...[/yellow]")

    # ── OpenRouter fallback ─────────────────────────────────────────────────
    if OPENROUTER_API_KEY and OpenAI:
        try:
            if verbose:
                console.print("[dim]Using OpenRouter (mistralai/mistral-7b-instruct)...[/dim]")
            client = OpenAI(api_key=OPENROUTER_API_KEY, base_url="https://openrouter.ai/api/v1")
            with console.status("[bold cyan]🤖  Mistral is analyzing...[/bold cyan]", spinner="dots"):
                resp = client.chat.completions.create(
                    model="mistralai/mistral-7b-instruct",
                    messages=[{"role": "user", "content": prompt}],
                    temperature=0.25,
                )
            console.print()
            console.print(Rule("[bold cyan]🤖  AI Security Analysis  ·  Mistral (OpenRouter)[/bold cyan]"))
            console.print(Markdown(resp.choices[0].message.content))
            console.print(Rule())
            return True
        except Exception as e:
            console.print(f"[red]❌  OpenRouter failed: {e}[/red]")

    console.print(
        "[yellow]⚠  No AI backends available. "
        "Set GEMINI_API_KEY or OPENROUTER_API_KEY in your .env file.[/yellow]"
    )
    return False


# ─────────────────────────────────────────────────────────────────────────────
# MAIN CLI DISPATCHER
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog="cvehunterai",
        description="CVEHunterAI v2.0 — Advanced Hybrid SAST + AI Security Analyzer",
        epilog=(
            "Examples:\n"
            "  cvehunterai app.py\n"
            "  cvehunterai request.http\n"
            "  cvehunterai app.js --lang js --no-ai\n"
            "  cvehunterai . --scan-dir --output-file report.json\n"
            "  cvehunterai app.py --verbose"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target",        nargs="?", default=None, help="File to analyze, .http request file, or directory")
    parser.add_argument("--lang",        default="auto",  help="Language override (python, js, php, java, c_cpp, go, rust, csharp, ruby, solidity, kotlin, swift, bash, sql, dockerfile, yaml, terraform, deps, etc.)")
    parser.add_argument("--output-file", metavar="FILE",  help="Save findings to JSON, Markdown, or SARIF (.json/.md/.sarif)")
    parser.add_argument("--no-ai",       action="store_true", help="Offline mode — skip AI analysis")
    parser.add_argument("--scan-dir",    action="store_true", help="Recursively scan all supported files in a directory")
    parser.add_argument("--verbose",     action="store_true", help="Show extended debug output")
    args = parser.parse_args()

    if not args.target:
        if args.scan_dir:
            args.target = "."
        else:
            parser.print_help()
            sys.exit(0)

    # ── Banner ─────────────────────────────────────────────────────────────
    console.print()
    console.print(Panel.fit(
        "[bold red]🕵️   CVEHunterAI[/bold red]  [bold white]v3.0[/bold white]\n"
        "[dim]Universal Hybrid SAST + Taint + SCA + AI Security Platform[/dim]\n"
        "[dim]25+ Languages · Classic & 2024-2026 CVEs · Semgrep · Gemini AI[/dim]",
        border_style="red",
        padding=(0, 2),
    ))
    console.print()

    # ── Load CVE DB ────────────────────────────────────────────────────────
    cve_db = None
    with console.status("[dim]Loading CVE database...[/dim]", spinner="point"):
        cve_db = load_cve_database()
    if cve_db:
        stats = get_cve_stats(cve_db)
        console.print(f"[dim]📚 CVE database: {stats.get('total_cves', '?'):,} entries loaded[/dim]")
    elif args.verbose:
        console.print("[yellow]⚠  CVE database not found — CWE→CVE lookups disabled.[/yellow]")

    # ── DIRECTORY SCAN MODE ────────────────────────────────────────────────
    target_path = Path(args.target)
    if args.scan_dir or target_path.is_dir():
        results = scan_directory(args.target, lang_hint=args.lang, verbose=args.verbose)
        print_directory_report(results, cve_db=cve_db)
        if args.output_file:
            all_findings = [f for lst in results.values() for f in lst]
            save_report(all_findings, args.output_file, {"target": args.target, "mode": "directory-scan"}, cve_db=cve_db)
        sys.exit(0)

    # ── HTTP REQUEST ANALYSIS MODE ─────────────────────────────────────────
    if args.target.endswith(('.http', '.req')):
        console.print(f"[bold]🔬  Mode:[/bold] [cyan]HTTP Request Analysis[/cyan]  →  {args.target}\n")
        try:
            content = Path(args.target).read_text(encoding='utf-8', errors='ignore')
        except FileNotFoundError:
            console.print(f"[red]❌  File not found: {args.target}[/red]")
            sys.exit(1)

        with console.status("[cyan]Analyzing HTTP request...[/cyan]", spinner="dots"):
            findings = analyze_http_request(content)

        print_report(findings, file_path=args.target, cve_db=cve_db)

        if args.output_file:
            save_report(findings, args.output_file, {"target": args.target, "mode": "http-request"}, cve_db=cve_db)

        if not args.no_ai:
            analyze_with_ai(_build_http_prompt(findings, content), verbose=args.verbose)
        sys.exit(0)

    # ── CODE ANALYSIS MODE ─────────────────────────────────────────────────
    lang = detect_language(args.target, args.lang)
    console.print(f"[bold]🔍  Mode:[/bold] [cyan]Code Analysis[/cyan]  →  {args.target}  [dim]({lang})[/dim]\n")

    try:
        code = Path(args.target).read_text(encoding='utf-8', errors='ignore')
    except FileNotFoundError:
        console.print(f"[red]❌  File not found: {args.target}[/red]")
        sys.exit(1)

    findings = []

    with console.status("[cyan]Running local heuristic analysis...[/cyan]", spinner="dots"):
        findings = analyze_code(code, lang=lang)
        h_count = len(findings)

    with console.status("[cyan]Running Semgrep static analysis...[/cyan]", spinner="dots"):
        sg_findings = run_semgrep(args.target, verbose=args.verbose)
        findings.extend(sg_findings)

    if args.verbose:
        console.print(f"[dim]Local heuristics: {h_count} finding(s)  |  Semgrep: {len(sg_findings)} finding(s)[/dim]")

    print_report(findings, file_path=args.target, cve_db=cve_db)

    if args.output_file:
        save_report(findings, args.output_file, {"target": args.target, "lang": lang, "mode": "code-analysis"}, cve_db=cve_db)

    if not args.no_ai:
        analyze_with_ai(_build_code_prompt(findings, code, lang), verbose=args.verbose)


if __name__ == "__main__":
    main()