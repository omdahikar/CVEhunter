"""
CVEHunterAI v3.0 — Comprehensive Multi-Language, Modern & Classic CVE, Taint, IaC & SCA Tests
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import analyzer
from src.cve_db_handler import search_cves_keyword, load_cve_database


class TestModernAndClassicPython:
    def test_pytorch_load_cve_2025_32434(self):
        code = "import torch\nmodel = torch.load('weights.pt')\n"
        findings = analyzer.analyze_code(code, lang="python")
        assert any(f["type"] == "python-torch-load-rce" for f in findings)

    def test_ast_taint_tracking_sql_injection(self):
        code = (
            "def handler(request):\n"
            "    uid = request.args.get('id')\n"
            "    q = f'SELECT * FROM users WHERE id = {uid}'\n"
            "    cursor.execute(q)\n"
        )
        findings = analyzer.analyze_code(code, lang="python")
        types = {f["type"] for f in findings}
        assert "taint-sql-injection" in types or "sql-injection-string-format" in types

    def test_ssti_and_jwt_bypass(self):
        code = "render_template_string(user_tpl)\njwt.decode(tok, verify_signature=False)\n"
        findings = analyzer.analyze_code(code, lang="python")
        types = {f["type"] for f in findings}
        assert "python-ssti-template-injection" in types
        assert "python-jwt-signature-bypass" in types


class TestModernJSAndNextJS:
    def test_nextjs_middleware_bypass_cve_2025_29927(self):
        code = "if (req.headers['x-middleware-subrequest']) { return next(); }"
        findings = analyzer.analyze_code(code, lang="js")
        assert any(f["type"] == "nextjs-middleware-bypass-cve-2025-29927" for f in findings)

    def test_nosql_and_mass_assignment(self):
        code = '// CVE-2025-29927 comment\nexec("nslookup " + req.query.host);\nUser.findOne(req.body);\nUser.create(req.body);'
        findings = analyzer.analyze_code(code, lang="js")
        types = {f["type"] for f in findings}
        assert "nodejs-command-injection" in types
        assert "nodejs-nosql-injection" in types
        assert "nodejs-mass-assignment" in types
        assert "nextjs-middleware-bypass-cve-2025-29927" not in types


class TestExpandedLanguages:
    def test_rust_vulnerabilities(self):
        code = 'unsafe { std::slice::from_raw_parts(ptr, n); }\nsqlx::query(&format!("SELECT * FROM u WHERE id={}", id));'
        findings = analyzer.analyze_code(code, lang="rust")
        types = {f["type"] for f in findings}
        assert "rust-unsafe-block" in types
        assert "rust-raw-pointer-slice" in types
        assert "rust-sql-injection-format" in types

    def test_csharp_dotnet_vulnerabilities(self):
        code = 'var cmd = new SqlCommand("SELECT * FROM U WHERE id=" + id);\nvar bf = new BinaryFormatter();'
        findings = analyzer.analyze_code(code, lang="csharp")
        types = {f["type"] for f in findings}
        assert "csharp-sql-injection" in types
        assert "csharp-binaryformatter-deserialization" in types

    def test_ruby_rails_vulnerabilities(self):
        code = 'User.where("name = \'#{params[:name]}\'")\nYAML.load(raw_yaml)\nparams.permit!'
        findings = analyzer.analyze_code(code, lang="ruby")
        types = {f["type"] for f in findings}
        assert "ruby-rails-sqli-interpolation" in types
        assert "ruby-unsafe-deserialization" in types
        assert "ruby-rails-mass-assignment" in types

    def test_mobile_kotlin_swift_dart(self):
        assert any(f["type"] == "kotlin-webview-js-bridge" for f in analyzer.analyze_code("webView.addJavascriptInterface(obj, 'app')", lang="kotlin"))
        assert any(f["type"] == "swift-insecure-userdefaults" for f in analyzer.analyze_code('UserDefaults.standard.set(token, forKey: "auth")', lang="swift"))
        assert any(f["type"] == "dart-tls-cert-bypass" for f in analyzer.analyze_code("client.badCertificateCallback = (cert, host, port) => true;", lang="dart"))

    def test_powershell_sql_and_scripting(self):
        assert any(f["type"] == "powershell-invoke-expression-rce" for f in analyzer.analyze_code("Invoke-Expression $cmd", lang="powershell"))
        assert any(f["type"] == "sql-xp-cmdshell-rce" for f in analyzer.analyze_code("EXEC xp_cmdshell 'whoami';", lang="sql"))
        assert any(f["type"] == "elixir-binary-to-term-rce" for f in analyzer.analyze_code(":erlang.binary_to_term(payload)", lang="elixir"))


class TestIaCSecretsAndSCADeps:
    def test_dockerfile_k8s_gha_terraform(self):
        docker = "FROM ubuntu:latest\nUSER root\nRUN curl -sSL https://x.test/a.sh | bash"
        assert any(f["type"] == "docker-pipe-to-shell" for f in analyzer.analyze_code(docker, lang="dockerfile"))

        gha = 'run: echo "${{ github.event.pull_request.title }}"\nprivileged: true'
        types = {f["type"] for f in analyzer.analyze_code(gha, lang="yaml")}
        assert "gha-script-injection" in types
        assert "k8s-privileged-container" in types

        tf = 'acl = "public-read"\ncidr_blocks = ["0.0.0.0/0"]'
        assert any(f["type"] == "tf-public-s3-bucket" for f in analyzer.analyze_code(tf, lang="terraform"))

    def test_universal_secrets_and_unknown_fallback(self):
        code = 'aws_key = "AKIAIOSFODNN7EXAMPLEKEY"\nhttps_meta = "http://169.254.169.254/latest/meta-data/"\neval(untrusted)'
        findings = analyzer.analyze_code(code, lang="unknown")
        types = {f["type"] for f in findings}
        assert "aws-access-key-exposed" in types
        assert "cloud-metadata-ssrf-target" in types
        assert "generic-dynamic-code-execution" in types

    def test_dependency_sca_and_cve_search(self):
        reqs = "torch==2.5.1\npyyaml==5.3.1\n"
        findings = analyzer.analyze_code(reqs, lang="deps")
        types = {f["type"] for f in findings}
        assert "vulnerable-dependency-cve-2025-32434" in types
        assert "vulnerable-dependency-cve-2020-14343" in types

        db = load_cve_database()
        heartbleed = search_cves_keyword("Heartbleed", db)
        assert any(c["id"] == "CVE-2014-0160" for c in heartbleed)
        nextjs = search_cves_keyword("CVE-2025-29927", db)
        assert any(c["id"] == "CVE-2025-29927" for c in nextjs)

    def test_qa_regression_patterns_and_secret_dedup(self):
        php_code = '$sql = "SELECT * FROM users WHERE name=\'" . $name . "\'";\nsystem("ping -c 1 " . $host);'
        php_types = {f["type"] for f in analyzer.analyze_code(php_code, lang="php")}
        assert "php-sql-injection-concat" in php_types
        assert "php-command-injection" in php_types

        java_code = 'InitialContext ctx = new InitialContext();\nObject o = ctx.lookup(userUrl);'
        java_types = {f["type"] for f in analyzer.analyze_code(java_code, lang="java")}
        assert "java-jndi-injection-rce" in java_types

        cs_code = 'ServicePointManager.ServerCertificateValidationCallback += (s, c, ch, err) => true;'
        cs_types = {f["type"] for f in analyzer.analyze_code(cs_code, lang="csharp")}
        assert "csharp-tls-validation-bypass" in cs_types

        secret_code = 'API_KEY = "sk-proj-supersecretkeyvalue1234567890abcdef"\n'
        secret_findings = [
            f for f in analyzer.analyze_code(secret_code, lang="python")
            if f.get("line") == 1
        ]
        assert len(secret_findings) == 1

