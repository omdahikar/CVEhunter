from typing import List, Dict
import re


def analyze(code: str) -> List[Dict]:
    findings = []
    # Basic checks for common JS issues
    if re.search(r"innerHTML\s*=", code):
        findings.append({
            "type": "js-xss",
            "message": "Assignment to innerHTML may cause XSS if content includes user input.",
            "cwe": "CWE-79",
            "recommendation": "Use textContent or proper sanitization.",
        })
    if re.search(r"eval\(|new Function\(|setTimeout\(.*eval", code):
        findings.append({
            "type": "js-code-exec",
            "message": "Use of eval/new Function can lead to code execution.",
            "cwe": "CWE-94",
            "recommendation": "Avoid eval and dynamic code execution.",
        })
    return findings
