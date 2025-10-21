import pytest
from src import analyzer

def test_no_issues():
    code = "print('hello world')"
    findings = analyzer.analyze_code(code)
    assert findings == []

def test_yaml_load():
    code = "import yaml\nyaml.load('foo')"
    findings = analyzer.analyze_code(code)
    assert any('yaml.load' in f['message'] for f in findings)
