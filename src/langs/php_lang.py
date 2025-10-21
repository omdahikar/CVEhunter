# In src/langs/php_lang.py

from typing import List, Dict
import re

def analyze(code: str) -> List[Dict]:
    """
    Analyzes PHP code for common vulnerability patterns.
    """
    findings = []

    # --- IMPROVED SQL INJECTION PATTERN ---
    # Looks for common query functions (`mysqli_query`, `mysql_query`, `pg_query`)
    # followed by a string that concatenates a variable (e.g., "SELECT * FROM users WHERE id=" . $id)
    # This is more generic and likely to find real issues.
    if re.search(r"(mysqli_query|mysql_query|pg_query)\s*\(\s*.*?[\"'].*?\.s*\$\w+", code, re.IGNORECASE):
        findings.append({
            "type": "php-sql-injection",
            "message": "Potential SQL Injection. A variable is concatenated directly into a SQL query.",
            "cwe": "CWE-89",
            "recommendation": "Use parameterized queries (prepared statements) with PDO or MySQLi to prevent SQL injection.",
        })

    # --- IMPROVED COMMAND INJECTION PATTERN ---
    # Looks for execution functions with a variable passed directly to them.
    if re.search(r"(shell_exec|exec|system|passthru)\s*\(\s*\$\w+", code):
        findings.append({
            "type": "php-command-injection",
            "message": "Potential OS Command Injection. A variable is passed to a shell execution function.",
            "cwe": "CWE-78",
            "recommendation": "Avoid executing shell commands with user-supplied data. If necessary, use escapeshellarg() or escapeshellcmd() and strictly validate all inputs.",
        })
    
    # --- IMPROVED XSS PATTERN ---
    # Looks for user input from $_GET or $_POST being echoed without sanitization.
    # It avoids the overly broad pattern from before.
    if re.search(r"echo\s+.*\$_(GET|POST|REQUEST)", code):
        findings.append({
            "type": "php-xss",
            "message": "Potential Cross-Site Scripting (XSS). User-controllable data from $_GET/$_POST/$_REQUEST is echoed directly to the page.",
            "cwe": "CWE-79",
            "recommendation": "Sanitize and escape all user output. Use functions like htmlspecialchars() with the ENT_QUOTES flag.",
        })

    return findings