"""
CVEHunterAI — Unit Tests
Tests for the core analyze_code() function and HTTP analysis.
"""
import pytest
import sys
import os

# Ensure the project root is in sys.path so `import analyzer` works
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import analyzer


# ─────────────────────────────────────────────────────────────────────────────
# Python analysis tests
# ─────────────────────────────────────────────────────────────────────────────

class TestPythonAnalysis:
    def test_clean_code_no_findings(self):
        code = "x = 1\nprint(x)\n"
        assert analyzer.analyze_code(code, lang="python") == []

    def test_detects_yaml_load(self):
        code = "import yaml\ndata = yaml.load(user_input)\n"
        findings = analyzer.analyze_code(code, lang="python")
        types = {f['type'] for f in findings}
        assert 'insecure-yaml-load' in types

    def test_detects_eval(self):
        code = "result = eval(user_input)\n"
        findings = analyzer.analyze_code(code, lang="python")
        types = {f['type'] for f in findings}
        assert 'code-execution-eval-exec' in types

    def test_detects_exec(self):
        code = "exec(user_cmd)\n"
        findings = analyzer.analyze_code(code, lang="python")
        types = {f['type'] for f in findings}
        assert 'code-execution-eval-exec' in types

    def test_detects_weak_md5(self):
        code = "import hashlib\nhash = hashlib.md5(password)\n"
        findings = analyzer.analyze_code(code, lang="python")
        types = {f['type'] for f in findings}
        assert 'weak-cryptographic-hash' in types

    def test_detects_insecure_random(self):
        code = "import random\ntoken = random.randint(0, 1000000)\n"
        findings = analyzer.analyze_code(code, lang="python")
        types = {f['type'] for f in findings}
        assert 'insecure-random-for-security' in types

    def test_detects_debug_mode(self):
        code = "DEBUG = True\n"
        findings = analyzer.analyze_code(code, lang="python")
        types = {f['type'] for f in findings}
        assert 'debug-mode-enabled' in types

    def test_detects_ssl_verification_disabled(self):
        code = "requests.get(url, verify=False)\n"
        findings = analyzer.analyze_code(code, lang="python")
        types = {f['type'] for f in findings}
        assert 'ssl-verification-disabled' in types

    def test_findings_have_required_fields(self):
        code = "import yaml\nyaml.load(data)\n"
        findings = analyzer.analyze_code(code, lang="python")
        assert len(findings) > 0
        for f in findings:
            assert 'type' in f
            assert 'message' in f
            assert 'severity' in f
            assert 'cwe' in f
            assert 'recommendation' in f

    def test_severity_is_valid(self):
        code = "import yaml\nyaml.load(data)\neval(x)\n"
        findings = analyzer.analyze_code(code, lang="python")
        valid = {'ERROR', 'WARNING', 'INFO'}
        for f in findings:
            assert f['severity'] in valid


# ─────────────────────────────────────────────────────────────────────────────
# PHP analysis tests
# ─────────────────────────────────────────────────────────────────────────────

class TestPHPAnalysis:
    def test_detects_xss(self):
        code = "<?php echo $_GET['name']; ?>"
        findings = analyzer.analyze_code(code, lang="php")
        types = {f['type'] for f in findings}
        assert 'php-reflected-xss' in types

    def test_detects_eval_rce(self):
        code = "<?php eval($user_code); ?>"
        findings = analyzer.analyze_code(code, lang="php")
        types = {f['type'] for f in findings}
        assert 'php-eval-rce' in types

    def test_detects_command_injection(self):
        code = "<?php system($cmd); ?>"
        findings = analyzer.analyze_code(code, lang="php")
        types = {f['type'] for f in findings}
        assert 'php-command-injection' in types

    def test_detects_md5_password(self):
        code = "<?php $hash = md5($password); ?>"
        findings = analyzer.analyze_code(code, lang="php")
        types = {f['type'] for f in findings}
        assert 'php-md5-password-hash' in types


# ─────────────────────────────────────────────────────────────────────────────
# JavaScript analysis tests
# ─────────────────────────────────────────────────────────────────────────────

class TestJavaScriptAnalysis:
    def test_detects_innerhtml_xss(self):
        code = "element.innerHTML = userInput;"
        findings = analyzer.analyze_code(code, lang="js")
        types = {f['type'] for f in findings}
        assert 'js-innerhtml-xss' in types

    def test_detects_eval(self):
        code = "eval(userCode);"
        findings = analyzer.analyze_code(code, lang="js")
        types = {f['type'] for f in findings}
        assert 'js-eval-code-injection' in types

    def test_detects_localstorage_token(self):
        code = "localStorage.setItem('token', jwt);"
        findings = analyzer.analyze_code(code, lang="js")
        types = {f['type'] for f in findings}
        assert 'js-sensitive-data-localstorage' in types

    def test_detects_document_write(self):
        code = "document.write(userInput);"
        findings = analyzer.analyze_code(code, lang="js")
        types = {f['type'] for f in findings}
        assert 'js-document-write-xss' in types


# ─────────────────────────────────────────────────────────────────────────────
# HTTP request analysis tests
# ─────────────────────────────────────────────────────────────────────────────

class TestHTTPAnalysis:
    def _make_request(self, method="GET", path="/", headers=None, body=""):
        headers = headers or {}
        header_lines = "\r\n".join(f"{k}: {v}" for k, v in headers.items())
        return f"{method} {path} HTTP/1.1\r\n{header_lines}\r\n\r\n{body}"

    def test_detects_missing_security_headers(self):
        req = self._make_request("GET", "/", {"Host": "example.com"})
        findings = analyzer.analyze_http_request(req)
        types = {f['type'] for f in findings}
        assert 'missing-security-header' in types

    def test_detects_sql_injection_in_path(self):
        req = self._make_request("GET", "/search?q=' OR 1=1 --", {"Host": "example.com"})
        findings = analyzer.analyze_http_request(req)
        types = {f['type'] for f in findings}
        assert 'potential-sql-injection' in types

    def test_detects_path_traversal(self):
        req = self._make_request("GET", "/files?path=../../../../etc/passwd", {"Host": "example.com"})
        findings = analyzer.analyze_http_request(req)
        types = {f['type'] for f in findings}
        assert 'potential-path-traversal' in types

    def test_detects_credentials_in_url(self):
        req = self._make_request("GET", "/login?password=supersecret123", {"Host": "example.com"})
        findings = analyzer.analyze_http_request(req)
        types = {f['type'] for f in findings}
        assert 'credentials-in-url' in types

    def test_detects_basic_auth(self):
        import base64
        creds = base64.b64encode(b"admin:password").decode()
        req = self._make_request("GET", "/admin", {"Authorization": f"Basic {creds}", "Host": "example.com"})
        findings = analyzer.analyze_http_request(req)
        types = {f['type'] for f in findings}
        assert 'http-basic-auth' in types


# ─────────────────────────────────────────────────────────────────────────────
# HTML analysis tests
# ─────────────────────────────────────────────────────────────────────────────

class TestHTMLAnalysis:
    def test_detects_javascript_href(self):
        html = '<a href="javascript:stealCookie()">Click here</a>'
        findings = analyzer.analyze_code(html, lang="html")
        types = {f['type'] for f in findings}
        assert 'html-javascript-href-xss' in types

    def test_detects_inline_event_handler(self):
        html = '<button onclick="runCode()">Submit</button>'
        findings = analyzer.analyze_code(html, lang="html")
        types = {f['type'] for f in findings}
        assert 'html-inline-event-handler' in types

    def test_detects_missing_csrf_token(self):
        html = '<form method="post" action="/transfer"><input type="text" name="amount"></form>'
        findings = analyzer.analyze_code(html, lang="html")
        types = {f['type'] for f in findings}
        assert 'html-form-missing-csrf' in types

    def test_detects_tabnapping(self):
        html = '<a href="https://untrusted.com" target="_blank">External Link</a>'
        findings = analyzer.analyze_code(html, lang="html")
        types = {f['type'] for f in findings}
        assert 'html-target-blank-no-noopener' in types

    def test_detects_sensitive_comment(self):
        html = '<!-- password: secretCredentials123 -->'
        findings = analyzer.analyze_code(html, lang="html")
        types = {f['type'] for f in findings}
        assert 'html-sensitive-comment' in types

    def test_detects_mixed_content(self):
        html = '<script src="http://insecure-cdn.com/app.js"></script>'
        findings = analyzer.analyze_code(html, lang="html")
        types = {f['type'] for f in findings}
        assert 'html-mixed-content' in types


# ─────────────────────────────────────────────────────────────────────────────
# Universal secret detection
# ─────────────────────────────────────────────────────────────────────────────

class TestSecretDetection:
    def test_detects_hardcoded_api_key(self):
        code = 'api_key = "sk-abcdefghij12345678"'
        findings = analyzer.analyze_code(code, lang="python")
        types = {f['type'] for f in findings}
        assert 'hardcoded-secret' in types

    def test_detects_hardcoded_password_php(self):
        code = "$password = 'supersecretpassword123';"
        findings = analyzer.analyze_code(code, lang="php")
        types = {f['type'] for f in findings}
        assert 'hardcoded-secret' in types

    def test_short_values_not_flagged(self):
        code = 'password = "abc"'  # too short
        findings = analyzer.analyze_code(code, lang="python")
        secret_findings = [f for f in findings if f['type'] == 'hardcoded-secret']
        assert len(secret_findings) == 0


# ─────────────────────────────────────────────────────────────────────────────
# Java analysis tests
# ─────────────────────────────────────────────────────────────────────────────

class TestJavaAnalysis:
    def test_detects_sql_injection(self):
        code = 'stmt.executeQuery("SELECT * FROM users WHERE id = " + userId);'
        findings = analyzer.analyze_code(code, lang="java")
        types = {f['type'] for f in findings}
        assert 'java-sql-injection-concatenation' in types

    def test_detects_command_injection(self):
        code = 'Runtime.getRuntime().exec("sh -c " + cmd);'
        findings = analyzer.analyze_code(code, lang="java")
        types = {f['type'] for f in findings}
        assert 'java-command-injection' in types

    def test_detects_jndi_injection(self):
        code = 'new InitialContext().lookup(userInput);'
        findings = analyzer.analyze_code(code, lang="java")
        types = {f['type'] for f in findings}
        assert 'java-jndi-injection-rce' in types

    def test_detects_insecure_deserialization(self):
        code = 'Object obj = in.readObject();'
        findings = analyzer.analyze_code(code, lang="java")
        types = {f['type'] for f in findings}
        assert 'java-insecure-deserialization' in types


# ─────────────────────────────────────────────────────────────────────────────
# C / C++ analysis tests
# ─────────────────────────────────────────────────────────────────────────────

class TestCCppAnalysis:
    def test_detects_unsafe_strcpy(self):
        code = 'strcpy(dest, src);'
        findings = analyzer.analyze_code(code, lang="c_cpp")
        types = {f['type'] for f in findings}
        assert 'c-unsafe-string-copy' in types

    def test_detects_format_string(self):
        code = 'printf(userInput);'
        findings = analyzer.analyze_code(code, lang="c_cpp")
        types = {f['type'] for f in findings}
        assert 'c-format-string-vulnerability' in types

    def test_detects_unsafe_gets(self):
        code = 'gets(buffer);'
        findings = analyzer.analyze_code(code, lang="c_cpp")
        types = {f['type'] for f in findings}
        assert 'c-unsafe-gets' in types


# ─────────────────────────────────────────────────────────────────────────────
# Go analysis tests
# ─────────────────────────────────────────────────────────────────────────────

class TestGoAnalysis:
    def test_detects_sql_injection(self):
        code = 'rows, err := db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id))'
        findings = analyzer.analyze_code(code, lang="go")
        types = {f['type'] for f in findings}
        assert 'go-sql-injection' in types

    def test_detects_disabled_tls(self):
        code = 'tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}'
        findings = analyzer.analyze_code(code, lang="go")
        types = {f['type'] for f in findings}
        assert 'go-tls-insecure-skip-verify' in types


# ─────────────────────────────────────────────────────────────────────────────
# Solidity analysis tests
# ─────────────────────────────────────────────────────────────────────────────

class TestSolidityAnalysis:
    def test_detects_tx_origin_auth(self):
        code = 'require(tx.origin == owner, "Unauthorized");'
        findings = analyzer.analyze_code(code, lang="solidity")
        types = {f['type'] for f in findings}
        assert 'solidity-tx-origin-auth' in types

    def test_detects_reentrancy_call(self):
        code = '(bool success, ) = msg.sender.call{value: balance}("");'
        findings = analyzer.analyze_code(code, lang="solidity")
        types = {f['type'] for f in findings}
        assert 'solidity-external-call-reentrancy' in types


# ─────────────────────────────────────────────────────────────────────────────
# Bash analysis tests
# ─────────────────────────────────────────────────────────────────────────────

class TestBashAnalysis:
    def test_detects_pipe_to_shell(self):
        code = 'curl -sSL https://get.example.com | bash'
        findings = analyzer.analyze_code(code, lang="bash")
        types = {f['type'] for f in findings}
        assert 'bash-pipe-to-shell' in types

    def test_detects_unsafe_eval(self):
        code = 'eval $USER_COMMAND'
        findings = analyzer.analyze_code(code, lang="bash")
        types = {f['type'] for f in findings}
        assert 'bash-unsafe-eval' in types
