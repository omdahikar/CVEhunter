"""
CVEHunterAI — Shared SAST Rule Runner & Analysis Utilities
Provides uniform regex scanning, line/snippet extraction, confidence scoring,
OWASP mapping, and deduplication across all language analyzers.
"""
from typing import List, Dict, Tuple, Any
import re


# Rule tuple shape:
# 6-tuple (legacy): (pattern, type, message, severity, cwe, recommendation)
# 7-tuple:          (pattern, type, message, severity, cwe, recommendation, owasp)
# 8-tuple:          (pattern, type, message, severity, cwe, recommendation, owasp, confidence)
RuleTuple = Tuple[Any, ...]


def line_of(code: str, pos: int) -> int:
    """Returns 1-indexed line number for a character offset."""
    return code[:pos].count('\n') + 1


def extract_snippet(code: str, line_num: int, max_len: int = 140) -> str:
    """Returns the trimmed source line at `line_num` for finding previews."""
    lines = code.splitlines()
    if 1 <= line_num <= len(lines):
        snippet = lines[line_num - 1].strip()
        return (snippet[:max_len] + "...") if len(snippet) > max_len else snippet
    return ""


def is_comment_only_line(line_text: str) -> bool:
    """Heuristically detects single-line comments unless the pattern targets comments."""
    s = line_text.strip()
    return s.startswith("//") or s.startswith("#") or s.startswith("--") or s.startswith("*")


def make_finding(
    vuln_type: str,
    message: str,
    severity: str,
    cwe: str,
    recommendation: str,
    line: int,
    code: str = "",
    owasp: str = "",
    confidence: str = "HIGH",
    cvss: float = None,
) -> Dict:
    """Builds a normalized finding dictionary."""
    if cvss is None:
        cvss = 9.1 if severity == "ERROR" else (6.5 if severity == "WARNING" else 3.5)

    finding = {
        "type": vuln_type,
        "message": message,
        "severity": severity,
        "cwe": cwe,
        "recommendation": recommendation,
        "line": line,
        "confidence": confidence,
        "cvss": cvss,
    }
    if owasp:
        finding["owasp"] = owasp
    if code and line:
        snippet = extract_snippet(code, line)
        if snippet:
            finding["snippet"] = snippet
    return finding


def run_regex_rules(
    code: str,
    rules: List[RuleTuple],
    flags: int = re.DOTALL,
    skip_comments: bool = False,
) -> List[Dict]:
    """
    Executes a list of regex security rules uniformly against source code.
    Supports 6-, 7-, and 8-element rule tuples.
    """
    findings: List[Dict] = []
    seen = set()

    for rule in rules:
        pattern = rule[0]
        vuln_type = rule[1]
        message = rule[2]
        severity = rule[3]
        cwe = rule[4]
        recommendation = rule[5]
        owasp = rule[6] if len(rule) > 6 else ""
        confidence = rule[7] if len(rule) > 7 else "HIGH"

        for match in re.finditer(pattern, code, flags):
            line = line_of(code, match.start())
            if skip_comments:
                line_text = extract_snippet(code, line, max_len=300)
                if is_comment_only_line(line_text):
                    continue

            dedup_key = (vuln_type, line)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            findings.append(
                make_finding(
                    vuln_type=vuln_type,
                    message=message,
                    severity=severity,
                    cwe=cwe,
                    recommendation=recommendation,
                    line=line,
                    code=code,
                    owasp=owasp,
                    confidence=confidence,
                )
            )

    return findings


def deduplicate_findings(findings: List[Dict]) -> List[Dict]:
    """Deduplicates findings sharing the same (type, line)."""
    seen = set()
    unique = []
    for f in findings:
        key = (f.get("type"), f.get("line"), f.get("path", ""))
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique
