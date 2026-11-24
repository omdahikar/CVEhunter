"""
CVEHunterAI — HTML Language Vulnerability Analyzer
Static analysis for common HTML/template injection security vulnerabilities.
"""
from typing import List, Dict
import re


def _line_of(code: str, pos: int) -> int:
    return code[:pos].count('\n') + 1


def analyze(code: str) -> List[Dict]:
    """
    Analyzes HTML source code for security vulnerabilities.
    Returns a list of finding dicts with type, message, severity, cwe, recommendation, line.
    """
    findings = []

    regex_patterns = [
        # ── XSS: javascript: in href / src ────────────────────────────────────────
        (
            r'(?i)<a[^>]+href\s*=\s*["\']?\s*javascript\s*:',
            "html-javascript-href-xss",
            "Anchor tag uses 'javascript:' URI — a classic XSS vector if the value is user-controlled.",
            "ERROR",
            "CWE-79",
            "Never use javascript: URIs. Use event listeners in external JS files instead.",
        ),
        (
            r'(?i)<(img|iframe|embed|object|script)[^>]+src\s*=\s*["\']?\s*javascript\s*:',
            "html-javascript-src-xss",
            "Element src attribute uses 'javascript:' — XSS vector.",
            "ERROR",
            "CWE-79",
            "Remove javascript: from src attributes. Validate all URL inputs.",
        ),
        # ── Inline event handlers with dynamic content ─────────────────────────────
        (
            r'(?i)\bon\w+\s*=\s*["\'][^"\']*\$\{|\bon\w+\s*=\s*["\'][^"\']*<%',
            "html-inline-event-template-injection",
            "Inline event handler contains a template expression — possible XSS if server-rendered.",
            "ERROR",
            "CWE-79",
            "Avoid inline event handlers with server-rendered values. Use addEventListener in external scripts.",
        ),
        (
            r'(?i)\s(onclick|onmouseover|onerror|onload|onfocus|onblur|onkeyup|onsubmit)\s*=\s*["\']',
            "html-inline-event-handler",
            "Inline event handler detected — bypasses CSP and increases XSS attack surface.",
            "WARNING",
            "CWE-79",
            "Remove inline event handlers (onclick=, onerror=). Attach events via external JavaScript.",
        ),
        # ── Missing CSP meta tag ───────────────────────────────────────────────────
        (
            r'(?i)<meta\s[^>]*http-equiv\s*=\s*["\']Content-Security-Policy["\']',
            "_csp_meta_found",  # Marker: CSP IS present
            "",
            "INFO",
            "",
            "",
        ),
        # ── Clickjacking: missing X-Frame-Options ─────────────────────────────────
        (
            r'(?i)<frame\s|<iframe\s',
            "html-iframe-detected",
            "iframe/frame element detected — ensure X-Frame-Options or CSP frame-ancestors is set.",
            "INFO",
            "CWE-1021",
            "Add CSP: frame-ancestors 'none' or X-Frame-Options: DENY to prevent clickjacking.",
        ),
        # ── Autocomplete on password fields ───────────────────────────────────────
        (
            r'(?i)<input[^>]+type\s*=\s*["\']password["\'][^>]*(?!autocomplete\s*=\s*["\']off["\'])',
            "html-password-autocomplete",
            "Password field without autocomplete='off' — browser may store the password insecurely.",
            "INFO",
            "CWE-522",
            "Add autocomplete='off' or autocomplete='new-password' to password input fields.",
        ),
        # ── Form without CSRF token ────────────────────────────────────────────────
        (
            r'(?i)<form[^>]+method\s*=\s*["\']post["\']',
            "html-form-missing-csrf",
            "POST form detected — verify a CSRF token (hidden input) is included.",
            "WARNING",
            "CWE-352",
            "Add a hidden CSRF token: <input type='hidden' name='csrf_token' value='...'> to every POST form.",
        ),
        # ── Meta refresh redirect ───────────────────────────────────────────────────
        (
            r'(?i)<meta[^>]+http-equiv\s*=\s*["\']refresh["\'][^>]+url\s*=\s*["\']?https?://',
            "html-meta-refresh-redirect",
            "meta refresh tag redirects to an external URL — possible open redirect / phishing.",
            "WARNING",
            "CWE-601",
            "Avoid meta refresh for redirects. If needed, validate target URLs against an allowlist.",
        ),
        # ── Target=_blank without noopener ─────────────────────────────────────────
        (
            r'(?i)<a[^>]+target\s*=\s*["\']_blank["\'][^>]*>',
            "html-target-blank-no-noopener",
            "Link with target='_blank' without rel='noopener noreferrer' — vulnerable to reverse tabnapping.",
            "WARNING",
            "CWE-1022",
            "Always add rel='noopener noreferrer' to links with target='_blank'.",
        ),
        # ── HTML comments with sensitive info ──────────────────────────────────────
        (
            r'(?i)<!--[^>]*(password|secret|api.?key|token|todo.?fix|credentials)[^>]*-->',
            "html-sensitive-comment",
            "HTML comment may contain sensitive information visible in page source.",
            "WARNING",
            "CWE-615",
            "Remove HTML comments containing credentials, TODOs, or debug information from production.",
        ),
        # ── Script tags loading from CDN without SRI ──────────────────────────────
        (
            r'(?i)<script[^>]+src\s*=\s*["\']https?://(?!localhost)[^"\']+["\'][^>]*>(?![^<]*integrity)',
            "html-script-missing-sri",
            "External script loaded without Subresource Integrity (SRI) check — supply chain attack risk.",
            "WARNING",
            "CWE-829",
            "Add integrity and crossorigin attributes to external scripts: <script src='...' integrity='sha384-...' crossorigin='anonymous'>",
        ),
        # ── Input without validation attributes ────────────────────────────────────
        (
            r'(?i)<input[^>]+type\s*=\s*["\']text["\'][^>]*(?!pattern\s*=)',
            "html-input-no-pattern",
            "Text input without a pattern attribute — no client-side validation constraint set.",
            "INFO",
            "CWE-20",
            "Add pattern, minlength, maxlength attributes to inputs. Remember: always validate on the server too.",
        ),
        # ── Mixed content ─────────────────────────────────────────────────────────
        (
            r'(?i)<(img|script|link|iframe)[^>]+(?:src|href)\s*=\s*["\']http://',
            "html-mixed-content",
            "HTTP resource loaded on a likely HTTPS page — mixed content warning, may be blocked by browsers.",
            "WARNING",
            "CWE-311",
            "Use HTTPS for all external resources. Update all http:// resource URLs to https://.",
        ),
    ]

    csp_found = False

    for pattern, vuln_type, message, severity, cwe, recommendation in regex_patterns:
        if vuln_type == "_csp_meta_found":
            if re.search(pattern, code):
                csp_found = True
            continue

        for match in re.finditer(pattern, code, re.DOTALL):
            findings.append({
                "type": vuln_type,
                "message": message,
                "severity": severity,
                "cwe": cwe,
                "recommendation": recommendation,
                "line": _line_of(code, match.start()),
            })

    # Report missing CSP if no meta tag found
    if not csp_found and '<html' in code.lower():
        findings.append({
            "type": "html-missing-csp",
            "message": "No Content-Security-Policy meta tag found in document.",
            "severity": "WARNING",
            "cwe": "CWE-693",
            "recommendation": "Add: <meta http-equiv='Content-Security-Policy' content=\"default-src 'self'\">",
            "line": 1,
        })

    return findings
