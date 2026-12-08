"""
CVEHunterAI — Java / Spring Security Vulnerability Analyzer
Covers classic & modern CVEs: SQLi, Command Injection, JNDI/Log4Shell, Deserialization,
XXE, Path Traversal, Zip Slip, OGNL/SpEL Injection, Weak Crypto, SSRF, and Disabled SSL.
"""
from typing import List, Dict
import re
from src.langs.common import run_regex_rules


JAVA_RULES = [
    (
        r'(?i)(?:executeQuery|executeUpdate|execute|createQuery|createNativeQuery)\s*\(\s*["\'].*?\+\s*\w+',
        "java-sql-injection-concatenation",
        "SQL query built using string concatenation with dynamic variables — SQL injection risk.",
        "ERROR",
        "CWE-89",
        "Use PreparedStatement with parameterized queries or Spring Data JPA repository methods.",
        "A03:2021 - Injection",
    ),
    (
        r'(?i)Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\(\s*(?:\[|"[^"]*"\s*,|\w+)',
        "java-command-injection",
        "System command execution detected — passing unvalidated input enables OS command injection.",
        "ERROR",
        "CWE-78",
        "Avoid invoking OS commands. If mandatory, validate against a strict whitelist and pass arguments as separate tokens.",
        "A03:2021 - Injection",
    ),
    (
        r'(?i)(?:InitialContext|Context)\s*\(\s*\)\.lookup\s*\(|\b\w*[Cc]tx\.lookup\s*\(|\$\{jndi:(?:ldap|rmi|dns):',
        "java-jndi-injection-rce",
        "JNDI lookup with dynamic input — remote code execution (RCE) via malicious LDAP/RMI servers (Log4j/JNDI vector).",
        "ERROR",
        "CWE-917",
        "Disable remote codebase loading (com.sun.jndi.ldap.object.trustURLCodebase=false) and sanitize lookup names.",
        "A03:2021 - Injection",
    ),
    (
        r'(?i)\.readObject\s*\(\s*\)|new\s+XMLDecoder\s*\(|Yaml\s*\(\s*\)\.load\s*\(|enableDefaultTyping\s*\(',
        "java-insecure-deserialization",
        "Unsafe Java object deserialization (readObject / XMLDecoder / Jackson DefaultTyping) — RCE gadget chains.",
        "ERROR",
        "CWE-502",
        "Use safe JSON serialization without polymorphic default typing, or apply strict ObjectInputFilter.",
        "A08:2021 - Software and Data Integrity Failures",
    ),
    (
        r'(?i)(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\s*\(\s*\)',
        "java-xxe-vulnerability-risk",
        "XML parser instantiated without explicitly disabling DTDs and external entities — XXE risk.",
        "WARNING",
        "CWE-611",
        "Disable external DTDs: factory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true).",
        "A05:2021 - Security Misconfiguration",
    ),
    (
        r'(?i)new\s+(?:File|FileInputStream|FileOutputStream|FileReader)\s*\([^)]*\+\s*\w+',
        "java-path-traversal",
        "File path constructed with variable concatenation — path traversal risk (arbitrary file read/write).",
        "WARNING",
        "CWE-22",
        "Normalize path using Path.normalize() and verify that path.startsWith(baseDirectory).",
        "A01:2021 - Broken Access Control",
    ),
    (
        r'(?i)ZipEntry\b[^;\n]*getName\s*\(',
        "java-zip-slip-traversal",
        "ZipEntry.getName() used during archive extraction — verify canonical path stays within target dir (Zip Slip).",
        "WARNING",
        "CWE-22",
        "Verify !destFile.toPath().normalize().startsWith(targetDir.toPath().normalize()) before writing.",
        "A01:2021 - Broken Access Control",
    ),
    (
        r'(?i)MessageDigest\.getInstance\s*\(\s*["\'](?:MD5|SHA-1|SHA1)["\']',
        "java-weak-hash-algorithm",
        "Cryptographically weak hash algorithm (MD5/SHA-1) detected — collision and preimage vulnerable.",
        "WARNING",
        "CWE-327",
        "Use SHA-256, SHA-512, or SHA-3 (e.g. MessageDigest.getInstance(\"SHA-256\")).",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r'(?i)Cipher\.getInstance\s*\(\s*["\'](?:DES|DESede|AES/ECB/PKCS5Padding)["\']',
        "java-insecure-cipher",
        "Insecure cipher or ECB mode detected — ECB leaks pattern information and DES is crackable.",
        "ERROR",
        "CWE-327",
        "Use AES/GCM/NoPadding with a 256-bit key and random Initialization Vector (IV).",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r'new\s+Random\s*\(\s*\)',
        "java-insecure-prng",
        "java.util.Random is predictable and insecure for security-sensitive tokens or keys.",
        "WARNING",
        "CWE-338",
        "Use java.security.SecureRandom for cryptographic keys, salts, and authentication tokens.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r'(?i)SpelExpressionParser|parseExpression\s*\([^)]*\+\s*\w+|Ognl\.getValue\s*\(',
        "java-spel-injection",
        "Spring SpEL / OGNL expression evaluated with dynamic input — arbitrary code execution risk.",
        "ERROR",
        "CWE-94",
        "Use SimpleEvaluationContext instead of StandardEvaluationContext and avoid user-controlled OGNL.",
        "A03:2021 - Injection",
    ),
    (
        r'(?i)(?:TrustAll|trustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER|checkServerTrusted\s*\([^)]*\)\s*\{\s*\})',
        "java-ssl-verification-disabled",
        "SSL/TLS certificate verification disabled or dummy TrustManager detected — vulnerable to MITM.",
        "ERROR",
        "CWE-295",
        "Do not override TrustManager with empty methods. Use valid CA-signed certificates.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r'(?i)(?:String|final\s+String)\s+(?:apiKey|api_key|password|secret|jwtSecret|privateKey)\s*=\s*["\'][A-Za-z0-9_\-\.]{8,}["\']',
        "java-hardcoded-secret",
        "Hardcoded credentials or API key in Java source code.",
        "ERROR",
        "CWE-798",
        "Store secrets in environment variables, application properties, or secret vaults (Vault, AWS Secrets Manager).",
        "A07:2021 - Identification and Authentication Failures",
    ),
]


def analyze(code: str) -> List[Dict]:
    return run_regex_rules(code, JAVA_RULES, flags=re.MULTILINE)
