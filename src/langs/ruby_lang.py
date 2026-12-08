"""
CVEHunterAI — Ruby & Rails Security Vulnerability Analyzer
Detects SQLi, YAML/Marshal RCE, command injection, ERB XSS, mass assignment, and send() injection.
"""
from typing import List, Dict
import re
from src.langs.common import run_regex_rules


RUBY_RULES = [
    (
        r"""\.(?:where|find_by_sql|order|group|having|pluck|select)\s*\(\s*(?:"[^"\n]*#\{|'[^'\n]*#\{)""",
        "ruby-rails-sqli-interpolation",
        "ActiveRecord query uses string interpolation (#{}) — direct SQL injection risk.",
        "ERROR",
        "CWE-89",
        "Use parameterized conditions: User.where('email = ?', params[:email]).",
        "A03:2021 - Injection",
    ),
    (
        r"\bYAML\.load\s*\(|\bMarshal\.load\s*\(|\bMarshal\.restore\s*\(",
        "ruby-unsafe-deserialization",
        "YAML.load() or Marshal.load() deserializes arbitrary Ruby objects — Remote Code Execution (RCE).",
        "ERROR",
        "CWE-502",
        "Use YAML.safe_load() or JSON.parse() for untrusted data.",
        "A08:2021 - Software and Data Integrity Failures",
    ),
    (
        r"\b(?:eval|instance_eval|class_eval|module_eval)\s*\(",
        "ruby-code-injection-eval",
        "Dynamic Ruby eval/instance_eval detected — arbitrary code execution if input is user-controlled.",
        "ERROR",
        "CWE-94",
        "Refactor logic to avoid dynamic eval(); use safe dispatch tables.",
        "A03:2021 - Injection",
    ),
    (
        r"\b(?:system|exec|spawn)\s*\([^)]*(?:#\{|params\[)|\bIO\.popen\s*\(|`[^`]*#\{|%x\{[^}]*#\{",
        "ruby-command-injection",
        "Shell execution with dynamic input — OS command injection vulnerability.",
        "ERROR",
        "CWE-78",
        "Pass command and arguments separately: system('ls', '-la', path) without interpolation.",
        "A03:2021 - Injection",
    ),
    (
        r"\.html_safe\b|\braw\s*\(|<%==",
        "ruby-rails-xss-html-safe",
        "html_safe / raw() bypasses Rails automatic HTML escaping — enables Cross-Site Scripting (XSS).",
        "ERROR",
        "CWE-79",
        "Remove .html_safe / raw() or sanitize with sanitize(user_html) first.",
        "A03:2021 - Injection",
    ),
    (
        r"\.send\s*\(\s*params\[|\.public_send\s*\(\s*params\[",
        "ruby-arbitrary-method-invocation",
        "Dynamic method dispatch (.send) directly from params — attackers can invoke dangerous methods.",
        "ERROR",
        "CWE-470",
        "Validate method names against an explicit allowlist before calling public_send.",
        "A01:2021 - Broken Access Control",
    ),
    (
        r"\.permit!",
        "ruby-rails-mass-assignment",
        "params.permit! permits ALL attributes for mass assignment — allows privilege escalation (e.g. admin=true).",
        "ERROR",
        "CWE-915",
        "Explicitly whitelist permitted fields: params.require(:user).permit(:name, :email).",
        "A01:2021 - Broken Access Control",
    ),
    (
        r"OpenSSL::SSL::VERIFY_NONE\b",
        "ruby-ssl-verify-none",
        "OpenSSL VERIFY_NONE disables TLS certificate verification (MITM vulnerability).",
        "ERROR",
        "CWE-295",
        "Use OpenSSL::SSL::VERIFY_PEER for all HTTPS connections.",
        "A02:2021 - Cryptographic Failures",
    ),
]


def analyze(code: str) -> List[Dict]:
    return run_regex_rules(code, RUBY_RULES, flags=re.MULTILINE, skip_comments=True)
