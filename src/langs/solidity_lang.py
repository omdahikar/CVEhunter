"""
CVEHunterAI — Solidity (Smart Contracts / Web3) Security Analyzer
Detects classic & modern DeFi smart contract flaws: Reentrancy, tx.origin, delegatecall,
selfdestruct, flash-loan/AMM spot oracle manipulation, ecrecover zero-address, and abi.encodePacked collisions.
"""
from typing import List, Dict
import re
from src.langs.common import run_regex_rules


SOLIDITY_RULES = [
    (
        r'require\s*\(\s*tx\.origin\s*==|tx\.origin\s*==\s*owner',
        "solidity-tx-origin-auth",
        "Authentication check uses tx.origin instead of msg.sender — vulnerable to phishing/proxy contract attacks.",
        "ERROR",
        "CWE-345",
        "Use msg.sender for authorization. Never rely on tx.origin for access control.",
        "SC01 - Access Control",
    ),
    (
        r'\.call\{value:\s*[^}]+\}\s*\(',
        "solidity-external-call-reentrancy",
        "Low-level .call{value: ...} with Ether transfer — vulnerable to Reentrancy attacks if state is updated after call.",
        "ERROR",
        "CWE-841",
        "Follow Checks-Effects-Interactions and apply OpenZeppelin's ReentrancyGuard (nonReentrant modifier).",
        "SC02 - Reentrancy",
    ),
    (
        r'\b\w+\.send\s*\(',
        "solidity-unchecked-send",
        "send() return value should be validated — send returns false on failure without reverting.",
        "WARNING",
        "CWE-252",
        "Check return value or use call{value: ...} with Checks-Effects-Interactions.",
        "SC04 - Unchecked Return Values",
    ),
    (
        r'\b(?:selfdestruct|suicide)\s*\(',
        "solidity-selfdestruct-detected",
        "selfdestruct/suicide opcode detected — if unprotected, attackers can destroy contract or drain funds.",
        "ERROR",
        "CWE-284",
        "Remove selfdestruct (deprecated in EIP-6780) or guard behind multi-sig timelock.",
        "SC01 - Access Control",
    ),
    (
        r'\.delegatecall\s*\(',
        "solidity-dangerous-delegatecall",
        "delegatecall executes code in context of current contract's storage — proxy takeover risk if target is mutable.",
        "ERROR",
        "CWE-829",
        "Only delegatecall to strictly verified, immutable implementation addresses.",
        "SC01 - Access Control",
    ),
    (
        r'(?:block\.timestamp|now)\s*(?:%|\*|\+)\s*\w+',
        "solidity-timestamp-dependency",
        "block.timestamp used in randomness/arithmetic — validators can manipulate timestamps slightly.",
        "WARNING",
        "CWE-338",
        "Use Chainlink VRF for verifiable randomness instead of block.timestamp.",
        "SC06 - Bad Randomness",
    ),
    (
        r'pragma\s+solidity\s*\^',
        "solidity-floating-pragma",
        "Floating compiler pragma (^) detected — contract may compile with untested compiler versions.",
        "INFO",
        "CWE-664",
        "Lock compiler pragma to an exact tested version, e.g. pragma solidity 0.8.24;",
        "SC09 - Compiler Configuration",
    ),
    (
        r'\becrecover\s*\(',
        "solidity-ecrecover-zero-address",
        "ecrecover() returns address(0) on invalid signature — missing != address(0) check enables auth bypass!",
        "WARNING",
        "CWE-347",
        "Use OpenZeppelin ECDSA.recover() which rejects address(0) and signature malleability (s-value check).",
        "SC03 - Cryptographic Verification",
    ),
    (
        r'getReserves\s*\(\s*\)',
        "solidity-flash-loan-spot-oracle",
        "AMM getReserves() used directly — spot reserve ratios can be manipulated in a single Flash Loan transaction!",
        "WARNING",
        "CWE-829",
        "Use decentralized TWAP oracles or Chainlink Price Feeds instead of spot AMM reserves.",
        "SC05 - Flash Loan / Oracle Manipulation",
    ),
    (
        r'abi\.encodePacked\s*\([^)]*,[^)]*\)',
        "solidity-encodepacked-hash-collision",
        "abi.encodePacked() with multiple dynamic arguments risks hash collisions when used inside keccak256().",
        "WARNING",
        "CWE-328",
        "Use abi.encode() instead of abi.encodePacked() when hashing dynamic length arguments.",
        "SC03 - Cryptographic Verification",
        "MEDIUM",
    ),
]


def analyze(code: str) -> List[Dict]:
    return run_regex_rules(code, SOLIDITY_RULES, flags=re.MULTILINE, skip_comments=True)
