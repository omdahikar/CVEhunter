"""
CVEHunterAI — Rust Security Vulnerability Analyzer
Detects memory-safety escapes, command/SQL injection, crypto flaws, and deserialization risks in Rust.
"""
from typing import List, Dict
import re
from src.langs.common import run_regex_rules


RUST_RULES = [
    (
        r"\bunsafe\s*\{",
        "rust-unsafe-block",
        "unsafe {} block bypasses Rust's borrow checker and memory safety guarantees.",
        "WARNING",
        "CWE-119",
        "Minimize unsafe blocks, document safety invariants, and prefer safe std abstractions.",
        "A06:2021 - Vulnerable and Outdated Components",
    ),
    (
        r"\bstd::mem::transmute\b|\btransmute\s*::|<.*>\s*\(",
        "rust-mem-transmute",
        "std::mem::transmute performs unchecked bit reinterpretation — can cause UB or type confusion.",
        "ERROR",
        "CWE-843",
        "Replace transmute with safe From/TryFrom conversions or bytemuck.",
        "A04:2021 - Insecure Design",
    ),
    (
        r"slice::from_raw_parts(?:_mut)?\s*\(",
        "rust-raw-pointer-slice",
        "slice::from_raw_parts creates slices from raw pointers without bounds validation — potential OOB read/write.",
        "ERROR",
        "CWE-125",
        "Validate pointer alignment, non-nullness, and length strictly before calling from_raw_parts.",
        "A04:2021 - Insecure Design",
    ),
    (
        r'Command::new\s*\(\s*"(?:sh|bash|cmd|powershell)"\s*\)',
        "rust-command-injection-shell",
        "std::process::Command invokes a shell — vulnerable to command injection if arguments include user input.",
        "ERROR",
        "CWE-78",
        "Invoke the target executable directly with .arg(...) instead of spawning 'sh -c'.",
        "A03:2021 - Injection",
    ),
    (
        r"(?i)(?:sqlx::query|diesel::sql_query|execute)\s*\(\s*&?\s*format!\s*\(",
        "rust-sql-injection-format",
        "SQL query constructed using format!() macro — classic SQL injection vulnerability.",
        "ERROR",
        "CWE-89",
        "Use bind parameters: sqlx::query(\"SELECT * FROM users WHERE id = $1\").bind(user_id).",
        "A03:2021 - Injection",
    ),
    (
        r"(?i)\b(?:md5|sha1)::|\bMd5::new|\bSha1::new",
        "rust-weak-hash",
        "Weak MD5/SHA-1 hash algorithm used — vulnerable to collision attacks.",
        "WARNING",
        "CWE-327",
        "Use sha2 (Sha256/Sha512) or argon2 for password hashing.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r"danger_accept_invalid_certs\s*\(\s*true\s*\)|danger_accept_invalid_hostnames\s*\(\s*true\s*\)",
        "rust-tls-verification-disabled",
        "reqwest TLS certificate/hostname verification disabled — vulnerable to MITM attacks.",
        "ERROR",
        "CWE-295",
        "Remove danger_accept_invalid_certs(true) and configure proper CA certificates.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r"\.unwrap\s*\(\s*\)",
        "rust-panic-unwrap-dos",
        "Unchecked .unwrap() in production code can panic and crash the service (Denial of Service).",
        "INFO",
        "CWE-248",
        "Propagate errors with '?' or handle Option/Result explicitly via match/unwrap_or.",
        "A04:2021 - Insecure Design",
        "MEDIUM",
    ),
]


def analyze(code: str) -> List[Dict]:
    return run_regex_rules(code, RUST_RULES, flags=re.MULTILINE, skip_comments=True)
