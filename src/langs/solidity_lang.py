"""
CVEHunterAI — Solidity (Smart Contracts / Web3) Vulnerability Analyzer
Advanced static analysis for Ethereum/EVM smart contract security flaws.
"""
from typing import List, Dict
import re


def _line_of(code: str, pos: int) -> int:
    return code[:pos].count('\n') + 1


def analyze(code: str) -> List[Dict]:
    """
    Analyzes Solidity smart contract source code for security vulnerabilities.
    Returns a list of finding dicts with type, message, severity, cwe, recommendation, line.
    """
    findings = []

    regex_patterns = [
        # ── tx.origin for Authentication ──────────────────────────────────────────
        (
            r'require\s*\(\s*tx\.origin\s*==|tx\.origin\s*==\s*owner',
            "solidity-tx-origin-auth",
            "Authentication check uses tx.origin instead of msg.sender — vulnerable to phishing/proxy contract attacks.",
            "ERROR",
            "CWE-345",
            "Use msg.sender for authorization. Never rely on tx.origin for access control.",
        ),
        # ── Unchecked Low-Level Call / Reentrancy Risk ─────────────────────────────
        (
            r'\.call\{value:\s*[^}]+\}\s*\(',
            "solidity-external-call-reentrancy",
            "Low-level .call{value: ...} with Ether transfer — vulnerable to Reentrancy attacks if state is updated after call.",
            "ERROR",
            "CWE-841",
            "Follow the Checks-Effects-Interactions pattern and use OpenZeppelin's ReentrancyGuard (nonReentrant modifier).",
        ),
        # ── Unchecked send() return value ─────────────────────────────────────────
        (
            r'\b\w+\.send\s*\(',
            "solidity-unchecked-send",
            "send() return value should be validated — send returns false on failure without reverting the transaction.",
            "WARNING",
            "CWE-252",
            "Check the return value: bool success = payable(to).send(amount); require(success, 'Transfer failed'); or use call with reentrancy guard.",
        ),
        # ── Dangerous selfdestruct / suicide ───────────────────────────────────────
        (
            r'\b(?:selfdestruct|suicide)\s*\(',
            "solidity-selfdestruct-detected",
            "selfdestruct/suicide opcode detected — if unprotected, attackers can destroy contract or drain funds.",
            "ERROR",
            "CWE-284",
            "Ensure strict multi-sig or timelocked access control, or remove selfdestruct (deprecated in Cancun upgrade EIP-6780).",
        ),
        # ── Delegatecall to Arbitrary Target ──────────────────────────────────────
        (
            r'\.delegatecall\s*\(',
            "solidity-dangerous-delegatecall",
            "delegatecall detected — executes code in context of current contract. If target is user-controlled, contract can be taken over.",
            "ERROR",
            "CWE-829",
            "Only delegatecall to strictly verified, immutable implementation addresses.",
        ),
        # ── Block Timestamp for Randomness ────────────────────────────────────────
        (
            r'(?:block\.timestamp|now)\s*(?:%|\*|\+)\s*\w+',
            "solidity-timestamp-dependency",
            "block.timestamp used in arithmetic/randomness calculation — miners can manipulate block timestamps by several seconds.",
            "WARNING",
            "CWE-338",
            "Do not use block.timestamp for pseudo-random number generation. Use Chainlink VRF for verifiable randomness.",
        ),
        # ── Floating Pragma ───────────────────────────────────────────────────────
        (
            r'pragma\s+solidity\s*\^',
            "solidity-floating-pragma",
            "Floating compiler pragma (^) detected — contract may be compiled with an untested or buggy compiler version.",
            "INFO",
            "CWE-664",
            "Lock compiler pragma to a specific tested version, e.g. pragma solidity 0.8.20;",
        ),
    ]

    for pattern, vuln_type, message, severity, cwe, recommendation in regex_patterns:
        for match in re.finditer(pattern, code, re.DOTALL):
            findings.append({
                "type": vuln_type,
                "message": message,
                "severity": severity,
                "cwe": cwe,
                "recommendation": recommendation,
                "line": _line_of(code, match.start()),
            })

    return findings
