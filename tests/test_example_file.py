import os
from src import analyzer

def test_example_py_vulnerable():
    example_path = os.path.join(os.path.dirname(__file__), '..', 'example.py')
    with open(example_path, 'r', encoding='utf-8') as f:
        code = f.read()
    findings = analyzer.analyze_code(code)
    assert any(f['type'] == 'insecure-yaml-load' for f in findings)
