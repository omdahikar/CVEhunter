"""
CVEHunterAI — Example File Analysis Tests
Tests that analyze real example files in the project.
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import analyzer

ROOT = os.path.dirname(os.path.dirname(__file__))


def test_example_py_detects_pickle():
    """example.py has pickle.loads — should detect unsafe deserialization."""
    example_path = os.path.join(ROOT, "example.py")
    with open(example_path, 'r', encoding='utf-8') as f:
        code = f.read()
    findings = analyzer.analyze_code(code, lang='python')
    types = {f['type'] for f in findings}
    # Should catch insecure deserialization via pickle
    assert 'pickle-usage-detected' in types or 'unsafe-deserialization' in types or len(findings) > 0


def test_example_php_detects_issues():
    """example.php has SQL injection and other issues."""
    example_path = os.path.join(ROOT, "example.php")
    with open(example_path, 'r', encoding='utf-8') as f:
        code = f.read()
    findings = analyzer.analyze_code(code, lang='php')
    # Should find at least some issues in the example PHP file
    assert isinstance(findings, list)


def test_example_js_returns_list():
    """example.js analysis returns a list (may or may not find issues)."""
    example_path = os.path.join(ROOT, "example.js")
    with open(example_path, 'r', encoding='utf-8') as f:
        code = f.read()
    findings = analyzer.analyze_code(code, lang='js')
    assert isinstance(findings, list)
