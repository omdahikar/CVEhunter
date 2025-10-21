from typing import List, Dict
import re
import ast
from termcolor import cprint


def analyze(code: str) -> List[Dict]:
    findings = []
    if re.search(r"\byaml\.load\(", code):
        findings.append({
            "type": "insecure-yaml-load",
            "message": "Use of yaml.load detected.",
            "cwe": "CWE-20 / CWE-94",
            "recommendation": "Use yaml.safe_load().",
        })
    if re.search(r"\beval\(|\bexec\(", code):
        findings.append({
            "type": "code-execution",
            "message": "Use of eval/exec detected.",
            "cwe": "CWE-94",
            "recommendation": "Avoid eval/exec.",
        })
    try:
        tree = ast.parse(code)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                func_name = getattr(func, 'attr', None) or getattr(func, 'id', None)
                if func_name in ("load", "loads") and 'pickle' in code:
                    findings.append({
                        "type": "unsafe-pickle",
                        "message": "Use of pickle.load(s) detected.",
                        "cwe": "CWE-502",
                        "recommendation": "Avoid pickle for untrusted data.",
                    })
    except Exception:
        pass
    return findings
