
# # CVEHunterAI Analyzer - Clean, modern CLI and importable module
# import os
# import sys
# import ast
# import re
# import shutil
# import subprocess
# import json
# from termcolor import cprint
# # At the top of analyzer.py
# from src.cve_db_handler import load_cve_database, find_cves_by_cwe
# try:
#     from openai import OpenAI
# except ImportError:
#     OpenAI = None
# try:
#     import google.generativeai as genai
# except ImportError:
#     genai = None
# try:
#     from dotenv import load_dotenv
#     load_dotenv()
# except ImportError:
#     pass

# OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY")
# GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

# def analyze_code(code: str, lang: str = "auto"):
#     """Performs basic, regex-based static analysis for common patterns."""
#     findings = []
#     # --- Python-specific patterns ---
#     if lang == "python":
#         if re.search(r"\byaml\.load\(", code):
#             findings.append({
#                 "type": "insecure-yaml-load",
#                 "message": "Use of yaml.load detected. This can execute arbitrary constructors for untrusted data.",
#                 "cwe": "CWE-20 / CWE-94",
#                 "recommendation": "Use yaml.safe_load() for untrusted input or validate the input before loading.",
#             })
#         if re.search(r"\beval\(|\bexec\(", code):
#             findings.append({
#                 "type": "code-execution",
#                 "message": "Use of eval() or exec() detected, which may allow arbitrary code execution.",
#                 "cwe": "CWE-94",
#                 "recommendation": "Avoid eval/exec; use safer parsing or restricted evaluation libraries.",
#             })
    
#     # Generic hardcoded secret check for all languages
#     for match in re.finditer(r"(?i)(api_key|apikey|secret|password)\s*=\s*['\"]([A-Za-z0-9_\-]{8,})['\"]", code):
#         findings.append({
#             "type": "hardcoded-secret",
#             "message": f"Possible hard-coded secret found: {match.group(1)}",
#             "cwe": "CWE-522",
#             "recommendation": "Move secrets to environment variables or a secrets manager; do not commit them to source control.",
#         })

#     try:
#         # Dynamically import and run language-specific analyzers
#         if lang == "python":
#             from src.langs.python_lang import analyze as lang_analyze
#         elif lang == "php":
#             from src.langs.php_lang import analyze as lang_analyze
#         elif lang == "js":
#             from src.langs.js_lang import analyze as lang_analyze
#         else:
#             lang_analyze = None
        
#         if lang_analyze:
#             findings.extend(lang_analyze(code))

#         # Python AST checks for more complex patterns
#         if lang == "python":
#             tree = ast.parse(code)
#             for node in ast.walk(tree):
#                 if isinstance(node, ast.Call):
#                     func = node.func
#                     func_name = getattr(func, 'attr', None) or getattr(func, 'id', None)
#                     if func_name in ("load", "loads"):
#                         src_segment = ast.get_source_segment(code, node) or ""
#                         if 'pickle' in src_segment or 'pickle' in code[max(0, node.lineno-5):node.lineno]:
#                             findings.append({
#                                 "type": "unsafe-pickle",
#                                 "message": "Use of pickle.load(s) detected. Untrusted pickle data can lead to remote code execution.",
#                                 "cwe": "CWE-502",
#                                 "recommendation": "Avoid pickle for untrusted data. Use safe serializers like JSON or validate/sanitize data.",
#                             })
#                     if func_name in ("run", "Popen", "call"):
#                         for kw in getattr(node, 'keywords', []):
#                             if kw.arg == 'shell' and isinstance(kw.value, ast.Constant) and kw.value.value is True:
#                                 findings.append({
#                                     "type": "subprocess-shell-true",
#                                     "message": "subprocess call with shell=True detected. This can allow shell injection if inputs are not sanitized.",
#                                     "cwe": "CWE-78",
#                                     "recommendation": "Avoid shell=True or sanitize/validate inputs. Use list args instead of shell strings.",
#                                 })
#     except Exception:
#         pass # Suppress errors for non-python code or parsing issues
#     return findings

# # --- HTTP REQUEST ANALYSIS FUNCTIONS ---

# def parse_http_request(request_text: str):
#     """A simple parser for raw HTTP requests, now including the body."""
#     parts = request_text.strip().split('\r\n\r\n', 1)
#     header_block = parts[0]
#     body = parts[1] if len(parts) > 1 else ""
    
#     lines = header_block.split('\r\n')
    
#     request_line = lines[0]
#     method, path, _ = request_line.split(' ', 2)
    
#     headers = {}
#     for line in lines[1:]:
#         if ':' in line:
#             key, value = line.split(':', 1)
#             headers[key.strip().lower()] = value.strip()
            
#     return {"method": method, "path": path, "headers": headers, "body": body}

# def analyze_http_request(request_content: str):
#     """Analyzes a raw HTTP request for vulnerabilities using a rule-based approach."""
#     findings = []
#     try:
#         request = parse_http_request(request_content)
#     except Exception as e:
#         cprint(f"Failed to parse HTTP request: {e}", "red")
#         return []

#     findings.extend(check_missing_security_headers(request))
#     findings.extend(check_insecure_cookies(request))
#     findings.extend(check_for_injection_patterns(request))
#     return findings

# def check_for_injection_patterns(request):
#     """Looks for common injection attack patterns in the path and body."""
#     findings = []
#     # Combine path and body to test against all parts of the request
#     test_surface = request['path'] + " " + request['body']

#     attack_patterns = {
#         "SQL Injection": {
#             "regex": r"(\'|\"|\s)(--|or|union|select|insert|update|delete|#)",
#             "cwe": "CWE-89",
#             "severity": "ERROR"
#         },
#         "Cross-Site Scripting (XSS)": {
#             "regex": r"<script>|<img src=x onerror=|onload=|alert\(",
#             "cwe": "CWE-79",
#             "severity": "WARNING"
#         },
#         "Path Traversal": {
#             "regex": r"\.\./|\.\.\\",
#             "cwe": "CWE-22",
#             "severity": "ERROR"
#         },
#         "Command Injection": {
#             "regex": r";\s*(ls|dir|whoami|id|cat|type)|\|\s*(ls|dir|whoami|id|cat|type)",
#             "cwe": "CWE-78",
#             "severity": "ERROR"
#         }
#     }

#     for attack, details in attack_patterns.items():
#         if re.search(details["regex"], test_surface, re.IGNORECASE):
#             findings.append({
#                 "type": f"potential-{attack.lower().replace(' ', '-')}",
#                 "message": f"Potential {attack} pattern detected in the request.",
#                 "severity": details["severity"],
#                 "cwe": details["cwe"],
#                 "recommendation": "The server application should validate and sanitize all user-supplied input from this request."
#             })
#     return findings

# def check_missing_security_headers(request):
#     """Checks for important security headers with detailed attack info."""
#     findings = []
#     headers = request["headers"]
    
#     security_headers = {
#         "Strict-Transport-Security": {
#             "attack": "SSL Stripping (Man-in-the-Middle). An attacker could downgrade a user's connection from HTTPS to HTTP, allowing them to intercept sensitive data like passwords.",
#             "recommendation": "Implement HSTS to enforce the use of HTTPS for all future visits."
#         },
#         "Content-Security-Policy": {
#             "attack": "Cross-Site Scripting (XSS). Without a CSP, an attacker could inject malicious scripts into your website, which can then steal user data or perform actions on their behalf.",
#             "recommendation": "Implement a strong CSP to control which resources (scripts, styles, etc.) are allowed to load."
#         },
#         "X-Content-Type-Options": {
#             "attack": "MIME-Type Sniffing. An attacker could upload a file disguised as an image (e.g., a .jpg) that is actually a malicious script. If this header is missing, the browser might execute the script.",
#             "recommendation": "Set 'X-Content-Type-Options: nosniff' to prevent the browser from guessing content types."
#         },
#         "X-Frame-Options": {
#             "attack": "Clickjacking. An attacker could load your website in a transparent iframe over their own malicious site, tricking users into clicking buttons or links they can't see.",
#             "recommendation": "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' to prevent your site from being framed."
#         }
#     }
    
#     for header, details in security_headers.items():
#         if header.lower() not in headers:
#             findings.append({
#                 "type": "missing-security-header",
#                 "message": f"Missing Header: {header}. This could lead to a {details['attack']}",
#                 "severity": "WARNING",
#                 "recommendation": details['recommendation']
#             })
#     return findings

# def check_insecure_cookies(request):
#     """Checks for insecure cookie configurations with detailed attack info."""
#     findings = []
    
#     if 'cookie' in request["headers"]:
#         findings.append({
#             "type": "cookie-security",
#             "message": "Cookies are used. Ensure server sets 'Secure' and 'HttpOnly' flags. Missing 'HttpOnly' allows XSS to steal cookies. Missing 'Secure' allows sending cookies over unencrypted HTTP.",
#             "severity": "INFO",
#             "recommendation": "On the server, set cookies with the 'Secure' flag to ensure they are only sent over HTTPS, and the 'HttpOnly' flag to prevent JavaScript access."
#         })
#     return findings

# # --- UTILITY AND REPORTING FUNCTIONS ---

# def print_report(findings):
#     if not findings:
#         cprint("✅ No issues found.", "green")
#         return

#     cprint("🚨 Analysis findings:", "yellow")
#     severity_map = {"ERROR": 2, "WARNING": 1, "INFO": 0}
#     findings.sort(key=lambda f: severity_map.get(f.get('severity'), -1), reverse=True)

#     for i, f in enumerate(findings, start=1):
#         severity = f.get('severity', 'INFO')
#         color = "red" if severity == "ERROR" else "yellow" if severity == "WARNING" else "cyan"
#         cprint(f"{i}. [{severity}] {f.get('message', 'No message')}", color)
        
#         if f.get('path') and f.get('start'):
#             line = f['start'].get('line', '?')
#             print(f"   └─── 📍 Location: {f['path']}:{line}")
        
#         if f.get('cwe'):
#             print(f"   ├─── 🔗 CWE: {f.get('cwe')}")
#         if f.get('recommendation'):
#             print(f"   └─── ✅ Recommendation: {f.get('recommendation')}")
#         print()

# def analyze_with_gemini(prompt_text: str) -> bool:
#     if not GEMINI_API_KEY or genai is None:
#         cprint("Skipping Gemini: key or library not available.", "yellow")
#         return False
#     try:
#         genai.configure(api_key=GEMINI_API_KEY)
#         model = genai.GenerativeModel("gemini-2.5-pro")
#         response = model.generate_content(prompt_text)
#         cprint("\n🔍 Gemini Analysis Result:\n", "cyan")
#         print(response.text)
#         return True
#     except Exception as e:
#         cprint(f"❌ Gemini Error: {e}", "red")
#         return False

# def analyze_with_openrouter(prompt_text: str) -> bool:
#     if not OPENROUTER_API_KEY or OpenAI is None:
#         cprint("Skipping OpenRouter: key or library not available.", "yellow")
#         return False
#     try:
#         client = OpenAI(
#             api_key=OPENROUTER_API_KEY,
#             base_url="https://openrouter.ai/api/v1",
#         )

#         response = client.chat.completions.create(
#             model="mistralai/mistral-8x7b-instruct",
#             messages=[{"role": "user", "content": prompt_text}],
#             temperature=0.4,
#         )
        
#         cprint("\n🔍 OpenRouter (Mixtral) Analysis Result:\n", "cyan")
#         print(response.choices[0].message.content)
#         return True
#     except Exception as e:
#         cprint(f"❌ OpenRouter Error: {e}", "red")
#         return False

# def run_semgrep(target_path: str):
#     """Runs the Semgrep static analysis engine with a curated set of rules."""
#     custom_rules_path = os.path.join(os.path.dirname(__file__), "semgrep_rules", "simple_rules.yml")
    
#     venv_scripts = os.path.dirname(sys.executable)
#     semgrep_exe = os.path.join(venv_scripts, "semgrep.exe")
#     if not os.path.exists(semgrep_exe):
#         semgrep_exe = os.path.join(venv_scripts, "semgrep")
    
#     cmd_base = []
#     if os.path.exists(semgrep_exe):
#         cmd_base = [semgrep_exe]
#     elif shutil.which("semgrep"):
#         cmd_base = [shutil.which("semgrep")]
#     else:
#         cmd_base = [sys.executable or "python", "-m", "semgrep"]

#     # --- UPDATED: Added HTML and CSS rulesets ---
#     community_rules = [
#         "--config", "r/generic",
#         "--config", "r/javascript",
#         "--config", "r/python",
#         "--config", "r/php",
#         "--config", "r/html",
#         "--config", "r/css"
#     ]
#     cmd = cmd_base + community_rules + ["--config", custom_rules_path, "--json", target_path]
    
#     findings = []
#     try:
#         res = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', timeout=180)
#     except Exception as e:
#         cprint(f"An unexpected error occurred while running Semgrep: {e}", "red")
#         return []
    
#     if not res.stdout:
#         if res.stderr:
#             cprint(f"Semgrep produced an error:\n{res.stderr}", "yellow")
#         return []
        
#     try:
#         data = json.loads(res.stdout)
#     except Exception:
#         first_brace = res.stdout.find('{')
#         if first_brace == -1:
#             cprint(f"Could not find JSON in Semgrep output:\n{res.stdout}", "yellow")
#             return []
#         try:
#             data = json.loads(res.stdout[first_brace:])
#         except Exception:
#             cprint(f"Failed to parse JSON from Semgrep output:\n{res.stdout}", "yellow")
#             return []

#     for res_item in data.get('results', []):
#         findings.append({
#             'type': res_item.get('check_id'),
#             'message': res_item.get('extra', {}).get('message'),
#             'severity': res_item.get('extra', {}).get('severity'),
#             'path': res_item.get('path'),
#             'start': res_item.get('start'),
#         })
#     return findings

# # --- MAIN DISPATCHER ---

# def main():
#     if len(sys.argv) < 2:
#         print("Usage: cvehunterai <file_path>")
#         sys.exit(1)
    
#     file_path = sys.argv[1]
    
#     # Check if we are in HTTP Request Analysis mode
#     if file_path.endswith((".http", ".req")):
#         print(f"🔬 Running in HTTP Request Analysis mode for {file_path}")
#         findings = []
#         request_content = ""
#         try:
#             with open(file_path, "r", encoding="utf-8") as f:
#                 request_content = f.read()
#             findings = analyze_http_request(request_content)
#             print_report(findings)
#         except FileNotFoundError:
#             cprint(f"File not found: {file_path}", "red")
#             sys.exit(2)
        
#         prompt = f"""
# You are an expert penetration tester. Analyze the following raw HTTP request. Structure your report with these sections:
# 1.  **Vulnerability Analysis:** Describe any vulnerabilities, their severity, and potential impact.
# 2.  **Proof of Concept (PoC):** Provide a step-by-step guide with example commands (e.g., using curl) to demonstrate the vulnerability.
# 3.  **Developer Security Checklist (Pre-Attack):** Provide a short checklist of secure design principles to prevent this class of vulnerability.

# Preliminary Findings from a basic scanner:
# {json.dumps(findings, indent=2)}

# Raw HTTP Request:
# ---
# {request_content}
# ---
# """
#         if not analyze_with_gemini(prompt):
#             analyze_with_openrouter(prompt)
        
#         sys.exit(0)

#     # --- Default to Code Analysis mode ---
#     lang = "auto"
#     if file_path.endswith(".py"): lang = "python"
#     elif file_path.endswith(".php"): lang = "php"
#     elif file_path.endswith((".js", ".jsx", ".ts", ".tsx")): lang = "js"
#     # --- UPDATED: Added HTML and CSS detection ---
#     elif file_path.endswith(".html"): lang = "html"
#     elif file_path.endswith(".css"): lang = "css"


#     try:
#         with open(file_path, "r", encoding="utf-8") as f:
#             code = f.read()
#     except Exception as e:
#         cprint(f"Failed to read file {file_path}: {e}", "red")
#         sys.exit(3)
    
#     findings = analyze_code(code, lang=lang)
#     semgrep_findings = run_semgrep(file_path)
#     if semgrep_findings:
#         findings.extend(semgrep_findings)

#     print_report(findings)

#     prompt = ""
#     if not findings:
#         prompt = f"""
# Do this without Halusanating with anything else just tell me on the basis of the code given
# You are a senior cybersecurity code reviewer. 
# The automated scanner found no issues in the following {lang.capitalize()} code.
# Please perform a manual review for subtle bugs, logic flaws, or uncommon vulnerabilities.
# """
#     else:
#         prompt = f"""
# Without halusanating tell me on the given things only.. 
# You are an expert cybersecurity analyst. An automated scanner found the following issues.
# Structure your report with these sections for EACH finding:
# 1.  **Vulnerability Analysis:** Explain the risk, impact, and how it works in detail.
# 2.  **Proof of Concept (PoC):** Provide a step-by-step guide or a small script to demonstrate the vulnerability.
# 3.  **Remediation:** Provide a secure, patched version of the code.
# 4.  **Developer Security Checklist (Pre-Attack):** Provide a short checklist of secure coding practices to prevent this class of vulnerability in the future.

# Scanner Findings (JSON):
# {json.dumps(findings, indent=2)}

# Vulnerable Code ({lang.capitalize()}):
# {code}
# """
#     if not analyze_with_gemini(prompt):
#         analyze_with_openrouter(prompt)

# if __name__ == "__main__":
#     main()    

























# CVEHunterAI Analyzer - Final Version (No CVE DB)
import os
import sys
import ast
import re
import shutil
import subprocess
import json
import argparse
from termcolor import cprint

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

# --- Global Configuration ---
OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

# --- Code Analysis Functions ---
def analyze_code(code: str, lang: str = "auto"):
    findings = []
    
    for match in re.finditer(r"(?i)(api_key|apikey|secret|password)\s*=\s*['\"]([A-Za-z0-9_\-]{8,})['\"]", code):
        findings.append({
            "type": "hardcoded-secret", "message": f"Possible hard-coded secret found: {match.group(1)}",
            "cwe": "CWE-798", "recommendation": "Move secrets to environment variables or a secrets manager."
        })

    if lang == "php":
        if re.search(r"mysqli_query\s*\(\s*\$conn,\s*\".*?=\s*\"?\s*\.\s*\$_(GET|POST)", code, re.IGNORECASE):
            findings.append({"type": "potential-php-sqli", "message": "Potential PHP SQL Injection: Concatenating user input into a query.", "severity": "ERROR", "cwe": "CWE-89", "recommendation": "Use prepared statements."})

    if lang == "python":
        if re.search(r"\byaml\.load\(", code):
            findings.append({"type": "insecure-yaml-load", "message": "Use of unsafe yaml.load() detected.", "cwe": "CWE-502", "recommendation": "Use yaml.safe_load() for untrusted input."})
        if re.search(r"\beval\(|\bexec\(", code):
            findings.append({"type": "code-execution", "message": "Use of eval() or exec() with untrusted input.", "cwe": "CWE-94", "recommendation": "Avoid eval/exec with user-controlled input."})
        
        try:
            tree = ast.parse(code)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func_name = getattr(node.func, 'attr', None) or getattr(node.func, 'id', None)
                    if func_name in ("load", "loads") and 'pickle' in (ast.get_source_segment(code, node) or ""):
                        findings.append({"type": "unsafe-pickle", "message": "Unsafe pickle deserialization detected.", "cwe": "CWE-502", "recommendation": "Avoid pickle for untrusted data."})
                    if func_name in ("run", "Popen", "call"):
                        for kw in getattr(node, 'keywords', []):
                            if kw.arg == 'shell' and isinstance(kw.value, (ast.Constant, ast.NameConstant)) and kw.value.value is True:
                                findings.append({"type": "subprocess-shell-true", "message": "Subprocess call with shell=True detected.", "cwe": "CWE-78", "recommendation": "Avoid shell=True; use a list of args instead."})
        except Exception:
            pass
            
    return findings

# --- HTTP Request Analysis Functions ---
def parse_http_request(request_text: str):
    parts = request_text.strip().split('\r\n\r\n', 1)
    header_block, body = (parts[0], parts[1]) if len(parts) > 1 else (parts[0], "")
    lines = header_block.split('\r\n')
    method, path, _ = lines[0].split(' ', 2)
    headers = {k.strip().lower(): v.strip() for k, v in (line.split(':', 1) for line in lines[1:] if ':' in line)}
    return {"method": method, "path": path, "headers": headers, "body": body}

def analyze_http_request(request_content: str):
    findings = []
    try:
        request = parse_http_request(request_content)
        findings.extend(check_missing_security_headers(request))
        findings.extend(check_insecure_cookies(request))
        findings.extend(check_for_injection_patterns(request))
    except Exception as e:
        cprint(f"Failed to parse HTTP request: {e}", "red")
    return findings

def check_for_injection_patterns(request):
    findings = []
    test_surface = request['path'] + " " + request['body']
    attack_patterns = {
        "SQL Injection": {"regex": r"(\'|\"|\s)(--|or|union|select|insert|update|delete|#)", "cwe": "CWE-89", "severity": "ERROR"},
        "Cross-Site Scripting (XSS)": {"regex": r"<script>|<img src=x onerror=|onload=|alert\(", "cwe": "CWE-79", "severity": "WARNING"},
        "Path Traversal": {"regex": r"\.\./|\.\.\\", "cwe": "CWE-22", "severity": "ERROR"},
        "Command Injection": {"regex": r";\s*(ls|dir|whoami|id|cat|type)|\|\s*(ls|dir|whoami|id|cat|type)", "cwe": "CWE-78", "severity": "ERROR"}
    }
    for attack, details in attack_patterns.items():
        if re.search(details["regex"], test_surface, re.IGNORECASE):
            findings.append({"type": f"potential-{attack.lower().replace(' ', '-')}", "message": f"Potential {attack} pattern detected.", "severity": details["severity"], "cwe": details["cwe"], "recommendation": "Sanitize all user-supplied input."})
    return findings

def check_missing_security_headers(request):
    findings = []
    security_headers = {
        "Strict-Transport-Security": {"attack": "SSL Stripping (Man-in-the-Middle).", "recommendation": "Implement HSTS to enforce HTTPS."},
        "Content-Security-Policy": {"attack": "Cross-Site Scripting (XSS).", "recommendation": "Implement a strong CSP to control allowed resources."},
        "X-Content-Type-Options": {"attack": "MIME-Type Sniffing.", "recommendation": "Set 'X-Content-Type-Options: nosniff'."},
        "X-Frame-Options": {"attack": "Clickjacking.", "recommendation": "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN'."}
    }
    for header, details in security_headers.items():
        if header.lower() not in request["headers"]:
            findings.append({"type": "missing-security-header", "message": f"Missing Header: {header}. This could lead to a {details['attack']}", "severity": "WARNING", "recommendation": details['recommendation']})
    return findings

def check_insecure_cookies(request):
    if 'cookie' in request["headers"]:
        return [{"type": "cookie-security", "message": "Cookies are used. Ensure server sets 'Secure' and 'HttpOnly' flags.", "severity": "INFO", "recommendation": "Set 'Secure' flag for HTTPS-only cookies and 'HttpOnly' to prevent JavaScript access."}]
    return []

# --- External Tool Integration ---
def run_semgrep(target_path: str):
    custom_rules_path = os.path.join(os.path.dirname(__file__), "semgrep_rules", "simple_rules.yml")
    venv_scripts = os.path.dirname(sys.executable)
    semgrep_exe = os.path.join(venv_scripts, "semgrep.exe") if sys.platform == "win32" else os.path.join(venv_scripts, "semgrep")
    cmd_base = [semgrep_exe] if os.path.exists(semgrep_exe) else ["semgrep"]
    
    community_rules = ["--config", "r/generic", "--config", "r/javascript", "--config", "r/python", "--config", "r/php", "--config", "r/html", "--config", "r/css"]
    cmd = cmd_base + community_rules + ["--config", custom_rules_path, "--json", target_path]
    
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', timeout=180)
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        cprint(f"An error occurred while running Semgrep: {e}", "red")
        return []
    
    try:
        first_brace = res.stdout.find('{')
        if first_brace == -1: return []
        data = json.loads(res.stdout[first_brace:])
        findings = []
        for res_item in data.get('results', []):
            finding_cwe = res_item.get('extra', {}).get('metadata', {}).get('cwe')
            if isinstance(finding_cwe, list):
                finding_cwe = finding_cwe[0]
            findings.append({'type': res_item.get('check_id'), 'message': res_item.get('extra', {}).get('message'), 'severity': res_item.get('extra', {}).get('severity'), 'path': res_item.get('path'), 'start': res_item.get('start'), 'cwe': finding_cwe})
        return findings
    except json.JSONDecodeError:
        cprint("Failed to parse Semgrep JSON output.", "yellow")
        return []

# --- Reporting and AI Functions ---
def print_report(findings):
    if not findings:
        cprint("✅ No issues found.", "green")
        return
    cprint("🚨 Analysis findings:", "yellow")
    severity_map = {"ERROR": 2, "WARNING": 1, "INFO": 0}
    findings.sort(key=lambda f: severity_map.get(f.get('severity'), -1), reverse=True)
    for i, f in enumerate(findings, start=1):
        severity = f.get('severity', 'INFO')
        color = "red" if severity == "ERROR" else "yellow" if severity == "WARNING" else "cyan"
        cprint(f"{i}. [{severity}] {f.get('message', 'No message')}", color)
        if f.get('path') and f.get('start'): print(f"   ├─── 📍 Location: {f['path']}:{f['start'].get('line', '?')}")
        if f.get('cwe'): print(f"   ├─── 🔗 CWE: {f.get('cwe')}")
        # --- CVE Database functionality removed to prevent PermissionError ---
        if f.get('recommendation'): print(f"   └─── ✅ Recommendation: {f.get('recommendation')}")
        print()

def save_to_json(findings, output_file):
    try:
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump({"findings": findings}, f, indent=4)
        cprint(f"📄 Report saved to {output_file}", "green")
    except Exception as e:
        cprint(f"❌ Error saving JSON report: {e}", "red")

def analyze_with_gemini(prompt_text: str) -> bool:
    if not GEMINI_API_KEY or genai is None:
        cprint("Skipping Gemini: key or library not available.", "yellow")
        return False
    try:
        genai.configure(api_key=GEMINI_API_KEY)
        model = genai.GenerativeModel("gemini-2.5-flash")
        response = model.generate_content(prompt_text)
        cprint("\n🔍 Gemini Analysis Result:\n", "cyan")
        print(response.text)
        return True
    except Exception as e:
        cprint(f"❌ Gemini Error: {e}", "red")
        return False

def analyze_with_openrouter(prompt_text: str) -> bool:
    if not OPENROUTER_API_KEY or OpenAI is None:
        cprint("Skipping OpenRouter: key or library not available.", "yellow")
        return False
    try:
        client = OpenAI(api_key=OPENROUTER_API_KEY, base_url="https://openrouter.ai/api/v1")
        response = client.chat.completions.create(model="mistralai/mistral-8x7b-instruct", messages=[{"role": "user", "content": prompt_text}], temperature=0.4)
        cprint("\n🔍 OpenRouter (Mixtral) Analysis Result:\n", "cyan")
        print(response.choices[0].message.content)
        return True
    except Exception as e:
        cprint(f"❌ OpenRouter Error: {e}", "red")
        return False

# --- Main Dispatcher ---
def main():
    parser = argparse.ArgumentParser(description="CVEHunterAI: A hybrid SAST and HTTP request analyzer.", epilog="Example: cvehunterai example.js --lang js --output-file report.json")
    parser.add_argument("file_path", help="Path to the source code or HTTP request file to analyze.")
    parser.add_argument("--lang", default="auto", help="Manually specify the language (e.g., python, js, php).")
    parser.add_argument("--output-file", help="Save the analysis results to a file (e.g., report.json).")
    args = parser.parse_args()

    file_path = args.file_path
    
    if file_path.endswith((".http", ".req")):
        print(f"🔬 Running in HTTP Request Analysis mode for {file_path}")
        request_content = ""
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                request_content = f.read()
            findings = analyze_http_request(request_content)
            print_report(findings)
            
            if args.output_file and args.output_file.endswith(".json"):
                save_to_json(findings, args.output_file)

            prompt = f"""
You are an expert penetration tester. Your task is to analyze the following raw HTTP request.
The preliminary scanner has already found these issues: {json.dumps(findings, indent=2)}

**Analyze this specific HTTP request:**
---
{request_content}
---

Structure your report with these sections:
1.  **Vulnerability Analysis:** Describe any vulnerabilities missed by the scanner, their severity, and potential impact.
2.  **Proof of Concept (PoC):** Provide step-by-step commands (e.g., using curl) to demonstrate a key vulnerability.
3.  **Developer Security Checklist:** Provide a short, actionable checklist for developers to prevent these issues.
"""
            if not analyze_with_gemini(prompt):
                analyze_with_openrouter(prompt)
        except FileNotFoundError:
            cprint(f"File not found: {file_path}", "red")
        sys.exit(0)

    # --- Code Analysis Mode ---
    lang = args.lang if args.lang != "auto" else "auto"
    if lang == "auto":
        if file_path.endswith(".py"): lang = "python"
        elif file_path.endswith(".php"): lang = "php"
        elif file_path.endswith((".js", ".jsx", ".ts", ".tsx")): lang = "js"
        elif file_path.endswith(".html"): lang = "html"
        elif file_path.endswith(".css"): lang = "css"

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            code = f.read()
    except Exception as e:
        cprint(f"Failed to read file {file_path}: {e}", "red")
        sys.exit(3)
    
    findings = analyze_code(code, lang=lang)
    semgrep_findings = run_semgrep(file_path)
    if semgrep_findings:
        findings.extend(semgrep_findings)
    
    # --- CVE Database functionality removed to prevent PermissionError ---
    
    print_report(findings)

    if args.output_file and args.output_file.endswith(".json"):
        save_to_json(findings, args.output_file)

    prompt = ""
    if not findings:
        prompt = f"""
You are a senior cybersecurity code reviewer. Your task is to perform a manual review of the following {lang.capitalize()} code snippet.
The automated scanner found no issues, so you must look for subtle bugs, logic flaws, or vulnerabilities that require understanding the code's context.

**Analyze this specific code block:**
{code}
Provide your findings in a structured report. If you find no issues after a thorough review, state that the code appears secure based on the provided snippet.
"""
    else:
        prompt = f"""
You are an expert cybersecurity analyst. An automated scanner found the issues listed below. Your task is to review these findings and the provided code.

**Scanner Findings (JSON):**
{json.dumps(findings, indent=2)}

**Vulnerable Code ({lang.capitalize()}):**
{code}
**Your Report:**
For EACH finding, structure your response with these sections:
1.  **Vulnerability Analysis:** Explain the risk, impact, and how it works in detail, referencing the specific lines of code.
2.  **Proof of Concept (PoC):** Provide a step-by-step guide or a small script to demonstrate the vulnerability.
3.  **Remediation:** Provide a secure, patched version of the vulnerable code section.
4.  **Developer Security Checklist (Pre-Attack):** Provide a short checklist to prevent this class of vulnerability in the future.
"""
    if not analyze_with_gemini(prompt):
        analyze_with_openrouter(prompt)

if __name__ == "__main__":
    main()