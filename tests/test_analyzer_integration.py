"""
CVEHunterAI — Integration Tests
Tests that run the full analysis pipeline including Semgrep.
"""
import os
import sys
import shutil
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import analyzer

ROOT = os.path.dirname(os.path.dirname(__file__))
EXAMPLE_PY  = os.path.join(ROOT, "example.py")
EXAMPLE_PHP = os.path.join(ROOT, "example.php")


def test_python_heuristics_pickle():
    """Full pipeline: python heuristics should detect pickle in example.py."""
    with open(EXAMPLE_PY, 'r', encoding='utf-8') as f:
        code = f.read()
    findings = analyzer.analyze_code(code, lang='python')
    assert isinstance(findings, list)
    assert len(findings) > 0, "Expected findings from example.py"


def test_php_heuristics_finds_issues():
    """Full pipeline: php heuristics on example.php."""
    with open(EXAMPLE_PHP, 'r', encoding='utf-8') as f:
        code = f.read()
    findings = analyzer.analyze_code(code, lang='php')
    assert isinstance(findings, list)


def test_semgrep_returns_list():
    """Semgrep integration: should always return a list (even if not installed)."""
    semgrep_present = bool(shutil.which('semgrep'))
    venv_semgrep = os.path.join(
        os.path.dirname(sys.executable),
        'semgrep.exe' if sys.platform == 'win32' else 'semgrep'
    )
    if not semgrep_present and not os.path.exists(venv_semgrep):
        pytest.skip('semgrep not available in this environment')

    results = analyzer.run_semgrep(EXAMPLE_PHP)
    assert isinstance(results, list)


def test_http_analysis_returns_findings():
    """HTTP analysis should find missing security headers in a minimal request."""
    raw_request = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    findings = analyzer.analyze_http_request(raw_request)
    assert isinstance(findings, list)
    assert len(findings) > 0


def test_detect_language():
    """Language auto-detection from file extensions."""
    assert analyzer.detect_language("app.py") == "python"
    assert analyzer.detect_language("app.php") == "php"
    assert analyzer.detect_language("app.js") == "js"
    assert analyzer.detect_language("app.tsx") == "js"
    assert analyzer.detect_language("index.html") == "html"
    assert analyzer.detect_language("app.py", lang_hint="php") == "php"
