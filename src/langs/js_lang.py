"""
CVEHunterAI — JavaScript / TypeScript Language Vulnerability Analyzer
Advanced static analysis for common JS/TS security vulnerabilities.
"""
from typing import List, Dict
import re


def _line_of(code: str, pos: int) -> int:
    return code[:pos].count('\n') + 1


def analyze(code: str) -> List[Dict]:
    """
    Analyzes JavaScript/TypeScript source code for security vulnerabilities.
    Returns a list of finding dicts with type, message, severity, cwe, recommendation, line.
    """
    findings = []

    regex_patterns = [
        # ── XSS via innerHTML ──────────────────────────────────────────────────────
        (
            r"\binnerHTML\s*=\s*(?![\"\'][\"\'])",
            "js-innerhtml-xss",
            "Assignment to innerHTML — if the value includes user input, this enables DOM-based XSS.",
            "ERROR",
            "CWE-79",
            "Use textContent or innerText for plain text. For HTML, use DOMPurify.sanitize(input) before assigning.",
        ),
        (
            r"\bouterHTML\s*=\s*",
            "js-outerhtml-xss",
            "Assignment to outerHTML can cause DOM-based XSS.",
            "ERROR",
            "CWE-79",
            "Use textContent or a sanitization library like DOMPurify.",
        ),
        # ── document.write ────────────────────────────────────────────────────────
        (
            r"\bdocument\.write\s*\(",
            "js-document-write-xss",
            "document.write() with dynamic content can execute injected scripts (XSS).",
            "ERROR",
            "CWE-79",
            "Avoid document.write(). Use DOM manipulation (createElement, appendChild) instead.",
        ),
        # ── eval / new Function ───────────────────────────────────────────────────
        (
            r"\beval\s*\(|new\s+Function\s*\(",
            "js-eval-code-injection",
            "eval() / new Function() with user-controlled input enables JavaScript code injection.",
            "ERROR",
            "CWE-94",
            "Never use eval() or new Function() with user input. Use JSON.parse() for data parsing.",
        ),
        (
            r"setTimeout\s*\(\s*[\"']|setInterval\s*\(\s*[\"']",
            "js-settimeout-string-eval",
            "setTimeout/setInterval called with a string argument — equivalent to eval().",
            "WARNING",
            "CWE-94",
            "Pass a function reference, not a string: setTimeout(() => doSomething(), delay).",
        ),
        # ── Open Redirect ─────────────────────────────────────────────────────────
        (
            r"(?i)(?:window\.location|location\.href|location\.replace|location\.assign)\s*=\s*(?:\w*[Uu]rl|.*\+)",
            "js-open-redirect",
            "window.location set with a dynamic value — open redirect if user can control the URL.",
            "WARNING",
            "CWE-601",
            "Validate redirect targets against an allowlist. Never redirect to user-supplied URLs directly.",
        ),
        # ── Sensitive data in localStorage / sessionStorage ───────────────────────
        (
            r"(?i)localStorage\.setItem\s*\(\s*[\"'](token|jwt|password|secret|auth|api.?key|access.?key)[\"']",
            "js-sensitive-data-localstorage",
            "Sensitive credential stored in localStorage — accessible to any script on the page (XSS risk).",
            "ERROR",
            "CWE-312",
            "Store auth tokens in httpOnly cookies (inaccessible to JS). Never store secrets in localStorage.",
        ),
        (
            r"(?i)sessionStorage\.setItem\s*\(\s*[\"'](password|secret|private.?key)[\"']",
            "js-sensitive-data-sessionstorage",
            "Sensitive data stored in sessionStorage — readable by all scripts on the page.",
            "WARNING",
            "CWE-312",
            "Use httpOnly, Secure cookies for auth tokens. Avoid storing secrets in Web Storage.",
        ),
        # ── React dangerouslySetInnerHTML ─────────────────────────────────────────
        (
            r"dangerouslySetInnerHTML\s*=\s*\{",
            "react-dangerous-inner-html",
            "dangerouslySetInnerHTML used — XSS if the HTML value includes unsanitized user input.",
            "ERROR",
            "CWE-79",
            "Sanitize the HTML with DOMPurify before passing to dangerouslySetInnerHTML: {{ __html: DOMPurify.sanitize(html) }}",
        ),
        # ── postMessage without origin check ──────────────────────────────────────
        (
            r"addEventListener\s*\(\s*[\"']message[\"']",
            "js-postmessage-missing-origin-check",
            "postMessage listener detected — ensure event.origin is validated to prevent cross-origin attacks.",
            "WARNING",
            "CWE-346",
            "Always verify: if (event.origin !== 'https://trusted.com') return; inside the message handler.",
        ),
        # ── Prototype Pollution ───────────────────────────────────────────────────
        (
            r"Object\.assign\s*\(\s*\{\s*\}|__proto__|constructor\.prototype",
            "js-prototype-pollution-risk",
            "Potential prototype pollution vector — Object.assign with unvalidated user data can corrupt prototypes.",
            "WARNING",
            "CWE-1321",
            "Use Object.create(null) for storing user data. Validate keys against allowlists.",
        ),
        # ── Hardcoded secrets in JS ───────────────────────────────────────────────
        (
            r"(?i)const\s+(apiKey|api_key|secret|token|password|authKey)\s*=\s*[\"'][A-Za-z0-9_\-\.]{8,}[\"']",
            "js-hardcoded-secret",
            "Hardcoded secret/API key in JavaScript — visible to anyone who can view the source.",
            "ERROR",
            "CWE-798",
            "Load secrets server-side. Never hardcode API keys in client-side JavaScript.",
        ),
        # ── jQuery .html() with user input ────────────────────────────────────────
        (
            r"\$\([^)]+\)\.html\s*\(",
            "js-jquery-html-xss",
            "jQuery .html() called — if argument includes user input, XSS is possible.",
            "WARNING",
            "CWE-79",
            "Use .text() for plain text. For HTML, sanitize with DOMPurify before passing to .html().",
        ),
        # ── Insecure CORS ─────────────────────────────────────────────────────────
        (
            r"(?i)Access-Control-Allow-Origin[\"']?\s*:\s*[\"']?\s*\*",
            "js-cors-wildcard",
            "CORS wildcard (*) allows any origin to make cross-origin requests.",
            "WARNING",
            "CWE-942",
            "Restrict Access-Control-Allow-Origin to specific trusted origins.",
        ),
        # ── Disabled security in axios ────────────────────────────────────────────
        (
            r"(?i)httpsAgent\s*=\s*new\s+https\.Agent\s*\(\s*\{\s*rejectUnauthorized\s*:\s*false",
            "js-ssl-verification-disabled",
            "SSL certificate verification is disabled in HTTPS agent — MITM attacks possible.",
            "ERROR",
            "CWE-295",
            "Remove rejectUnauthorized: false. Use proper certificates in production.",
        ),
        # ── SQL via Node.js ───────────────────────────────────────────────────────
        (
            r"(?i)(query|execute)\s*\(\s*[`\"'].*\$\{|\s*[`\"'].*\+\s*\w+.*(?:SELECT|INSERT|UPDATE|DELETE|WHERE)",
            "js-sql-injection-template",
            "SQL query built with template literals or concatenation — SQL injection risk.",
            "ERROR",
            "CWE-89",
            "Use parameterized queries: db.query('SELECT * FROM users WHERE id = ?', [userId])",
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
