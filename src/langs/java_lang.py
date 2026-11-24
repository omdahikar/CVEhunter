"""
CVEHunterAI — Java Security Vulnerability Analyzer
Advanced static analysis for Java/Spring security vulnerabilities.
"""
from typing import List, Dict
import re


def _line_of(code: str, pos: int) -> int:
    return code[:pos].count('\n') + 1


def analyze(code: str) -> List[Dict]:
    """
    Analyzes Java/Spring source code for security vulnerabilities.
    Returns a list of finding dicts with type, message, severity, cwe, recommendation, line.
    """
    findings = []

    regex_patterns = [
        # ── SQL Injection ──────────────────────────────────────────────────────────
        (
            r'(?i)(?:executeQuery|executeUpdate|execute|createQuery|createNativeQuery)\s*\(\s*["\'].*?\+\s*\w+',
            "java-sql-injection-concatenation",
            "SQL query built using string concatenation with dynamic variables — SQL injection risk.",
            "ERROR",
            "CWE-89",
            "Use PreparedStatement with parameterized queries or Spring Data JPA repository methods.",
        ),
        # ── Command Injection ─────────────────────────────────────────────────────
        (
            r'(?i)Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\(\s*(?:\[|"[^"]*"\s*,|\w+)',
            "java-command-injection",
            "System command execution detected — passing unvalidated input enables OS command injection.",
            "ERROR",
            "CWE-78",
            "Avoid invoking OS commands. If mandatory, validate against a strict whitelist and pass arguments as separate tokens.",
        ),
        # ── JNDI Injection / Log4j ────────────────────────────────────────────────
        (
            r'(?i)(?:InitialContext|Context)\s*\(\s*\)\.lookup\s*\(|\$\{jndi:(?:ldap|rmi|dns):',
            "java-jndi-injection-rce",
            "JNDI lookup with dynamic input — remote code execution (RCE) via malicious LDAP/RMI servers (Log4j/JNDI vector).",
            "ERROR",
            "CWE-917",
            "Disable remote codebase loading (com.sun.jndi.ldap.object.trustURLCodebase=false) and sanitize lookup names.",
        ),
        # ── Insecure Deserialization ──────────────────────────────────────────────
        (
            r'(?i)\.readObject\s*\(\s*\)|new\s+XMLDecoder\s*\(|Yaml\s*\(\s*\)\.load\s*\(',
            "java-insecure-deserialization",
            "Unsafe Java object deserialization detected (readObject / XMLDecoder) — leads to RCE via gadget chains.",
            "ERROR",
            "CWE-502",
            "Use safe serialization formats like JSON (Jackson with safe typing). If ObjectInputStream is needed, use ObjectInputFilter.",
        ),
        # ── XML External Entity (XXE) ─────────────────────────────────────────────
        (
            r'(?i)(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\s*\(\s*\)',
            "java-xxe-vulnerability-risk",
            "XML parser instantiated without explicitly disabling DTDs and external entities — XXE risk.",
            "WARNING",
            "CWE-611",
            "Disable external DTDs: factory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true).",
        ),
        # ── Path Traversal ────────────────────────────────────────────────────────
        (
            r'(?i)new\s+(?:File|FileInputStream|FileOutputStream|FileReader)\s*\([^)]*\+\s*\w+',
            "java-path-traversal",
            "File path constructed with variable concatenation — path traversal risk (arbitrary file read/write).",
            "WARNING",
            "CWE-22",
            "Normalize path using Path.normalize() and verify that path.startsWith(baseDirectory).",
        ),
        # ── Weak Cryptographic Hash ───────────────────────────────────────────────
        (
            r'(?i)MessageDigest\.getInstance\s*\(\s*["\'](?:MD5|SHA-1|SHA1)["\']',
            "java-weak-hash-algorithm",
            "Cryptographically weak hash algorithm (MD5/SHA-1) detected — collision and preimage vulnerable.",
            "WARNING",
            "CWE-327",
            "Use SHA-256, SHA-512, or SHA-3 (e.g. MessageDigest.getInstance(\"SHA-256\")).",
        ),
        # ── Insecure Cipher Mode / DES ────────────────────────────────────────────
        (
            r'(?i)Cipher\.getInstance\s*\(\s*["\'](?:DES|DESede|AES/ECB/PKCS5Padding)["\']',
            "java-insecure-cipher",
            "Insecure cipher or ECB mode detected — ECB leaks pattern information and DES is crackable.",
            "ERROR",
            "CWE-327",
            "Use AES/GCM/NoPadding with a 256-bit key and random Initialization Vector (IV).",
        ),
        # ── Insecure Random ───────────────────────────────────────────────────────
        (
            r'new\s+Random\s*\(\s*\)',
            "java-insecure-prng",
            "java.util.Random is predictable and insecure for security-sensitive tokens or keys.",
            "WARNING",
            "CWE-338",
            "Use java.security.SecureRandom for cryptographic keys, salts, and authentication tokens.",
        ),
        # ── Spring SPEL Injection ─────────────────────────────────────────────────
        (
            r'(?i)SpelExpressionParser|parseExpression\s*\([^)]*\+\s*\w+',
            "java-spel-injection",
            "Spring Expression Language (SpEL) evaluated with dynamic input — arbitrary code execution risk.",
            "ERROR",
            "CWE-94",
            "Use SimpleEvaluationContext instead of StandardEvaluationContext to restrict expression capabilities.",
        ),
        # ── Disabled SSL / TrustAllCerts ──────────────────────────────────────────
        (
            r'(?i)(?:TrustAll|trustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER|checkServerTrusted\s*\([^)]*\)\s*\{\s*\})',
            "java-ssl-verification-disabled",
            "SSL/TLS certificate verification disabled or dummy TrustManager detected — vulnerable to Man-In-The-Middle (MITM).",
            "ERROR",
            "CWE-295",
            "Do not override TrustManager with empty methods. Use valid CA-signed certificates.",
        ),
        # ── Hardcoded Secret ──────────────────────────────────────────────────────
        (
            r'(?i)(?:String|final\s+String)\s+(?:apiKey|api_key|password|secret|jwtSecret|privateKey)\s*=\s*["\'][A-Za-z0-9_\-\.]{8,}["\']',
            "java-hardcoded-secret",
            "Hardcoded credentials or API key in Java source code.",
            "ERROR",
            "CWE-798",
            "Store secrets in environment variables, application properties, or secret vaults (Vault, AWS Secrets Manager).",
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
