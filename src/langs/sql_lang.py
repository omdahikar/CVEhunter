"""
CVEHunterAI — SQL / T-SQL / PL-SQL Security Vulnerability Analyzer
Detects dynamic SQL execution, xp_cmdshell RCE, plaintext passwords, and overly permissive grants.
"""
from typing import List, Dict
import re
from src.langs.common import run_regex_rules


SQL_RULES = [
    (
        r"(?i)\b(?:EXEC|EXECUTE)\s*(?:\(\s*@\w+|\s+@\w+|\s+IMMEDIATE\s+[^;]*\|\|)",
        "sql-dynamic-exec-injection",
        "Dynamic SQL constructed and executed via EXEC(@var) / EXECUTE IMMEDIATE — second-order SQL injection risk.",
        "ERROR",
        "CWE-89",
        "Use sp_executesql with typed parameters or prepared bind variables (:param).",
        "A03:2021 - Injection",
    ),
    (
        r"(?i)\bxp_cmdshell\b",
        "sql-xp-cmdshell-rce",
        "MSSQL xp_cmdshell extended stored procedure invoked — allows direct OS command execution as SQL Server.",
        "ERROR",
        "CWE-78",
        "Disable xp_cmdshell via sp_configure and remove OS shell execution from SQL scripts.",
        "A03:2021 - Injection",
    ),
    (
        r"(?i)(?:CREATE|ALTER)\s+USER\b[^\n]*\bIDENTIFIED\s+BY\s+['\"][^'\"]+['\"]|(?:CREATE|ALTER)\s+LOGIN\b[^\n]*PASSWORD\s*=\s*['\"][^'\"]+['\"]",
        "sql-hardcoded-user-password",
        "Plaintext database user/login password hardcoded inside SQL DDL script.",
        "ERROR",
        "CWE-798",
        "Inject database credentials via deployment vault variables; never store passwords in .sql migrations.",
        "A07:2021 - Identification and Authentication Failures",
    ),
    (
        r"(?i)\bGRANT\s+ALL\s+PRIVILEGES\s+ON\s+\*\.\*\s+TO\b",
        "sql-excessive-privileges",
        "Overly permissive GRANT ALL PRIVILEGES ON *.* violates Principle of Least Privilege.",
        "WARNING",
        "CWE-250",
        "Grant only specific required privileges (SELECT, INSERT, UPDATE) on explicit schemas/tables.",
        "A01:2021 - Broken Access Control",
    ),
    (
        r"(?i)\b(?:ENCRYPTBYPASSPHRASE|AES_ENCRYPT|HASHBYTES\s*\(\s*'MD5'|MD5\s*\()",
        "sql-weak-crypto",
        "Weak hashing (MD5/SHA1) or passphrase-based encryption inside SQL query.",
        "WARNING",
        "CWE-327",
        "Perform password hashing (Argon2/bcrypt) in the application layer or use SHA2_256+ with salt.",
        "A02:2021 - Cryptographic Failures",
    ),
]


def analyze(code: str) -> List[Dict]:
    return run_regex_rules(code, SQL_RULES, flags=re.MULTILINE, skip_comments=True)
