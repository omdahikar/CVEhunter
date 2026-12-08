"""
CVEHunterAI — Python Language Vulnerability Analyzer
Advanced hybrid static analysis combining:
  • Comprehensive regex signatures (classic + 2024-2026 modern CVEs & OWASP LLM/API Top 10)
  • Python AST inspection & Taint/Dataflow Tracking (source -> variable -> sink)
"""
from typing import List, Dict, Set
import re
import ast
from src.langs.common import run_regex_rules, make_finding


PYTHON_REGEX_RULES = [
    (
        r"\byaml\.load\s*\(",
        "insecure-yaml-load",
        "yaml.load() deserializes arbitrary Python objects — attacker-controlled YAML can execute code.",
        "ERROR",
        "CWE-502",
        "Replace with yaml.safe_load(). Only use yaml.load() with a trusted Loader argument.",
        "A08:2021 - Software and Data Integrity Failures",
    ),
    (
        r"\beval\s*\(|\bexec\s*\(",
        "code-execution-eval-exec",
        "eval() / exec() with user-controlled input enables arbitrary code execution (ACE/RCE).",
        "ERROR",
        "CWE-94",
        "Avoid eval/exec entirely. Use ast.literal_eval() for safe data parsing.",
        "A03:2021 - Injection",
    ),
    (
        r"\bos\.system\s*\(|\bos\.popen\s*\(",
        "os-system-shell-injection",
        "os.system() / os.popen() passes a raw shell string — vulnerable to command injection.",
        "ERROR",
        "CWE-78",
        "Use subprocess.run(['cmd', 'arg'], shell=False) with a list of arguments.",
        "A03:2021 - Injection",
    ),
    (
        r"\bhashlib\.(md5|sha1)\s*\(",
        "weak-cryptographic-hash",
        "MD5 and SHA-1 are cryptographically broken — do not use for integrity checks or passwords.",
        "WARNING",
        "CWE-327",
        "Use hashlib.sha256() or hashlib.sha3_256(). For passwords, use bcrypt, scrypt, or argon2.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r"\brandom\.(random|randint|choice|randrange|shuffle|sample)\s*\(",
        "insecure-random-for-security",
        "Python's random module is a PRNG — not suitable for cryptographic tokens, passwords, or salts.",
        "WARNING",
        "CWE-338",
        "Use the secrets module: secrets.token_hex(32) or secrets.token_urlsafe(32).",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r"\bDEBUG\s*=\s*True\b",
        "debug-mode-enabled",
        "DEBUG=True exposes stack traces, source code snippets, and env variables to end users.",
        "ERROR",
        "CWE-489",
        "Set DEBUG=False in production. Load from environment: DEBUG = os.getenv('DEBUG', 'False') == 'True'",
        "A05:2021 - Security Misconfiguration",
    ),
    (
        r"(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE)\s[^\n]*(?:\+\s*\w+|\.format\s*\(|%\s*(?:\w+|\())|f[\"'](?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*\{",
        "sql-injection-string-format",
        "SQL query built with string concatenation, f-string, or formatting — classic SQL injection vector.",
        "ERROR",
        "CWE-89",
        "Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id = %s', (user_id,))",
        "A03:2021 - Injection",
    ),
    (
        r"os\.path\.join\s*\([^)]*request\.",
        "path-traversal-risk",
        "File path constructed from user input — may allow path traversal (../../../etc/passwd).",
        "WARNING",
        "CWE-22",
        "Use os.path.realpath() and verify the result starts with an allowed base directory.",
        "A01:2021 - Broken Access Control",
    ),
    (
        r"\bimport\s+marshal\b|marshal\.(loads?|dumps?)\s*\(",
        "insecure-marshal",
        "marshal module deserializes data that can execute arbitrary code — equivalent risk to pickle.",
        "ERROR",
        "CWE-502",
        "Avoid marshal for untrusted data. Use JSON or msgpack with schema validation.",
        "A08:2021 - Software and Data Integrity Failures",
    ),
    (
        r"\bssl\._create_unverified_context\b|ssl\.CERT_NONE\b|verify\s*=\s*False",
        "ssl-verification-disabled",
        "SSL/TLS certificate verification is disabled — vulnerable to man-in-the-middle attacks.",
        "ERROR",
        "CWE-295",
        "Never disable SSL verification in production. Remove verify=False and use proper CA bundles.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r"\bpickle\.dumps?\s*\(|\bpickle\.loads?\s*\(|\bcloudpickle\.loads?\s*\(|\bjsonpickle\.decode\s*\(",
        "pickle-usage-detected",
        "pickle / cloudpickle / jsonpickle deserialization executes arbitrary Python code (RCE).",
        "ERROR",
        "CWE-502",
        "Never unpickle data from untrusted sources. Use JSON, msgpack, or safetensors instead.",
        "A08:2021 - Software and Data Integrity Failures",
    ),
    # ── Modern 2024-2026 & Advanced Python Checks ────────────────────────────
    (
        r"\btorch\.load\s*\((?![^)]*weights_only\s*=\s*True)",
        "python-torch-load-rce",
        "PyTorch torch.load() without weights_only=True uses pickle internally (CVE-2025-32434 RCE).",
        "ERROR",
        "CWE-502",
        "Pass weights_only=True: torch.load(path, weights_only=True) or use safetensors.",
        "A08:2021 - Software and Data Integrity Failures",
    ),
    (
        r"\brender_template_string\s*\(|jinja2\.Template\s*\(",
        "python-ssti-template-injection",
        "Server-Side Template Injection (SSTI) risk — passing user input to render_template_string / Template enables RCE.",
        "ERROR",
        "CWE-1336",
        "Use render_template() with static template files and context variables instead of building templates from strings.",
        "A03:2021 - Injection",
    ),
    (
        r"\.(?:extractall|extract)\s*\(",
        "python-zip-slip-traversal",
        "tarfile/zipfile extractall() without member path validation is vulnerable to Zip Slip arbitrary file overwrite.",
        "WARNING",
        "CWE-22",
        "Validate each member path resolves inside target dir (or use tarfile filter='data' in Python 3.12+).",
        "A01:2021 - Broken Access Control",
    ),
    (
        r"\bjwt\.decode\s*\([^)]*(?:verify_signature\s*[:=]\s*False|verify\s*=\s*False)",
        "python-jwt-signature-bypass",
        "JWT decoded with signature verification disabled — allows trivial authentication/role forgery.",
        "ERROR",
        "CWE-347",
        "Verify JWT signatures with strict algorithm pinning: jwt.decode(token, key, algorithms=['RS256']).",
        "A07:2021 - Identification and Authentication Failures",
    ),
    (
        r"\bxml\.etree\.ElementTree\b|\bxml\.dom\.minidom\b|\bxml\.sax\b",
        "python-xxe-xml-parser",
        "Standard library Python XML parsers are vulnerable to XML entity expansion (Billion Laughs / XXE).",
        "WARNING",
        "CWE-611",
        "Use defusedxml (defusedxml.ElementTree) when parsing untrusted XML.",
        "A05:2021 - Security Misconfiguration",
    ),
    (
        r"\b(?:mktemp|NamedTemporaryFile\s*\([^)]*delete\s*=\s*False)\b",
        "python-insecure-tempfile",
        "tempfile.mktemp() / predictable temp file creation is vulnerable to symlink/TOCTOU race conditions.",
        "WARNING",
        "CWE-377",
        "Use tempfile.NamedTemporaryFile() or tempfile.TemporaryDirectory() securely.",
        "A04:2021 - Insecure Design",
    ),
    (
        r"(?i)(?:openai|genai|anthropic|llm|prompt|messages)[^\n]{0,80}(?:user_input|request\.(?:args|form|json)|input\()",
        "ai-llm-prompt-injection",
        "Untrusted user input interpolated directly into AI/LLM prompt context (OWASP LLM01 Prompt Injection risk).",
        "WARNING",
        "CWE-77",
        "Separate system instructions from user data, enforce strict output schemas, and never execute raw LLM output.",
        "LLM01:2025 - Prompt Injection",
        "MEDIUM",
    ),
    (
        r"\brequests\.(?:get|post|put|delete|head|request)\s*\(\s*(?:url|target|endpoint|request\.)",
        "python-ssrf-requests",
        "Outbound HTTP request to dynamic variable — verify destination against allowlist to prevent SSRF.",
        "WARNING",
        "CWE-918",
        "Validate URL scheme (https only), resolve DNS, and reject private/loopback/link-local IPs.",
        "A10:2021 - Server-Side Request Forgery",
        "MEDIUM",
    ),
]


TAINT_SOURCES = ("request", "args", "form", "json", "params", "query", "input", "argv", "environ", "stdin", "llm_output", "ai_response")
TAINT_SINKS = {
    "execute": ("taint-sql-injection", "CWE-89", "Tainted user input flows into SQL execute() call — SQL injection.", "Use parameterized queries."),
    "executemany": ("taint-sql-injection", "CWE-89", "Tainted user input flows into SQL executemany() call.", "Use parameterized queries."),
    "raw": ("taint-orm-raw-sql", "CWE-89", "Tainted input flows into ORM .raw() query.", "Use parameterized ORM queries."),
    "system": ("taint-command-injection", "CWE-78", "Tainted input flows into os.system() — OS Command Injection.", "Use subprocess.run(..., shell=False) with list args."),
    "popen": ("taint-command-injection", "CWE-78", "Tainted input flows into popen() — OS Command Injection.", "Avoid shell invocation."),
    "eval": ("taint-code-injection", "CWE-94", "Tainted input flows into eval() — Remote Code Execution.", "Use ast.literal_eval() or JSON."),
    "exec": ("taint-code-injection", "CWE-94", "Tainted input flows into exec() — Remote Code Execution.", "Never execute dynamic strings."),
    "loads": ("taint-deserialization", "CWE-502", "Tainted input flows into deserialization loads() call.", "Use safe JSON serialization."),
    "render_template_string": ("taint-ssti", "CWE-1336", "Tainted input flows into render_template_string() — SSTI RCE.", "Use static templates with render_template()."),
}


def _collect_tainted_vars(tree: ast.AST) -> Set[str]:
    """Tracks simple intra-procedural dataflow from untrusted sources across assignments."""
    tainted: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            for arg in node.args.args:
                if any(s in arg.arg.lower() for s in ("user", "input", "payload", "query", "cmd", "url", "path", "req", "data")):
                    tainted.add(arg.arg)
        if isinstance(node, ast.Assign):
            rhs_src = ast.unparse(node.value) if hasattr(ast, "unparse") else ""
            is_tainted = any(src in rhs_src.lower() for src in TAINT_SOURCES) or any(
                re.search(rf"\b{re.escape(tv)}\b", rhs_src) for tv in tainted
            )
            if is_tainted:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        tainted.add(tgt.id)
    return tainted


def analyze(code: str) -> List[Dict]:
    """
    Analyzes Python source code for security vulnerabilities.
    Combines regex heuristics, AST structural checks, and AST taint propagation.
    """
    findings = run_regex_rules(code, PYTHON_REGEX_RULES, flags=re.MULTILINE)

    try:
        tree = ast.parse(code)
    except SyntaxError:
        return findings

    tainted_vars = _collect_tainted_vars(tree)
    seen_ast = {(f["type"], f["line"]) for f in findings}

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            func_name = getattr(func, "attr", None) or getattr(func, "id", None)

            # 1. subprocess with shell=True
            if func_name in ("run", "Popen", "call", "check_call", "check_output"):
                for kw in getattr(node, "keywords", []):
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        key = ("subprocess-shell-true", node.lineno)
                        if key not in seen_ast:
                            seen_ast.add(key)
                            findings.append(
                                make_finding(
                                    vuln_type="subprocess-shell-true",
                                    message="subprocess called with shell=True — enables shell injection if args include user input.",
                                    severity="ERROR",
                                    cwe="CWE-78",
                                    recommendation="Use shell=False with argument list: subprocess.run(['cmd', user_arg]).",
                                    line=node.lineno,
                                    code=code,
                                    owasp="A03:2021 - Injection",
                                )
                            )

            # 2. Dangerous deserialization
            if func_name in ("load", "loads"):
                start_line = max(0, node.lineno - 3)
                surrounding = "\n".join(code.split("\n")[start_line:node.lineno + 1])
                if any(mod in surrounding for mod in ("pickle", "marshal", "shelve")):
                    key = ("unsafe-deserialization", node.lineno)
                    if key not in seen_ast:
                        seen_ast.add(key)
                        findings.append(
                            make_finding(
                                vuln_type="unsafe-deserialization",
                                message="Unsafe deserialization detected (pickle/marshal/shelve) — RCE risk.",
                                severity="ERROR",
                                cwe="CWE-502",
                                recommendation="Replace with JSON or validate that data comes from a trusted, authenticated source.",
                                line=node.lineno,
                                code=code,
                                owasp="A08:2021 - Software and Data Integrity Failures",
                            )
                        )

            # 3. AST Taint-to-Sink Dataflow Tracking
            if func_name in TAINT_SINKS and node.args:
                arg_src = ast.unparse(node.args[0]) if hasattr(ast, "unparse") else ""
                if any(re.search(rf"\b{re.escape(tv)}\b", arg_src) for tv in tainted_vars) or any(
                    src in arg_src.lower() for src in ("request.", "input(", "argv")
                ):
                    vtype, cwe, msg, rec = TAINT_SINKS[func_name]
                    key = (vtype, node.lineno)
                    if key not in seen_ast:
                        seen_ast.add(key)
                        findings.append(
                            make_finding(
                                vuln_type=vtype,
                                message=f"[AST Dataflow] {msg}",
                                severity="ERROR",
                                cwe=cwe,
                                recommendation=rec,
                                line=node.lineno,
                                code=code,
                                owasp="A03:2021 - Injection",
                                confidence="HIGH",
                            )
                        )

        # 4. assert used for auth/security
        if isinstance(node, ast.Assert):
            test_src = ast.get_source_segment(code, node.test) or ""
            security_keywords = ("auth", "login", "admin", "permission", "role", "token", "secret", "password", "user")
            if any(kw in test_src.lower() for kw in security_keywords):
                findings.append(
                    make_finding(
                        vuln_type="assert-for-security-check",
                        message="assert used for a security check — assert statements are stripped with python -O flag.",
                        severity="WARNING",
                        cwe="CWE-617",
                        recommendation="Replace with explicit: if not condition: raise PermissionError('...')",
                        line=node.lineno,
                        code=code,
                        owasp="A04:2021 - Insecure Design",
                    )
                )

    return findings
