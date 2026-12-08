"""
CVEHunterAI — C# / .NET Security Vulnerability Analyzer
Detects SQLi, BinaryFormatter/Newtonsoft RCE, XXE, Razor XSS, LDAP/Command injection, and crypto flaws.
"""
from typing import List, Dict
import re
from src.langs.common import run_regex_rules


CSHARP_RULES = [
    (
        r"(?i)new\s+(?:SqlCommand|OleDbCommand|OdbcCommand|MySqlCommand)\s*\([^)]*(?:\+|\$\"|\bstring\.Format)",
        "csharp-sql-injection",
        ".NET SQL command constructed via string concatenation/interpolation — SQL injection risk.",
        "ERROR",
        "CWE-89",
        "Use parameterized SqlCommand parameters: cmd.Parameters.AddWithValue(\"@id\", id).",
        "A03:2021 - Injection",
    ),
    (
        r"\bBinaryFormatter\b|\bNetDataContractSerializer\b|\bSoapFormatter\b|\bObjectStateFormatter\b",
        "csharp-binaryformatter-deserialization",
        "Dangerous .NET formatter (BinaryFormatter/SoapFormatter) detected — leads directly to Remote Code Execution.",
        "ERROR",
        "CWE-502",
        "Migrate to System.Text.Json. BinaryFormatter is obsolete and insecure by design.",
        "A08:2021 - Software and Data Integrity Failures",
    ),
    (
        r"TypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Objects|Auto|Arrays)",
        "csharp-newtonsoft-typenamehandling-rce",
        "Newtonsoft.Json TypeNameHandling allows arbitrary .NET gadget deserialization (RCE).",
        "ERROR",
        "CWE-502",
        "Set TypeNameHandling = TypeNameHandling.None or use a strict custom SerializationBinder.",
        "A08:2021 - Software and Data Integrity Failures",
    ),
    (
        r"Process\.Start\s*\(",
        "csharp-command-injection",
        "System.Diagnostics.Process.Start() executed — verify arguments cannot be controlled by users.",
        "WARNING",
        "CWE-78",
        "Set UseShellExecute = false and pass ArgumentList safely without shell interpolation.",
        "A03:2021 - Injection",
    ),
    (
        r"@Html\.Raw\s*\(|Response\.Write\s*\(",
        "csharp-razor-xss",
        "Unencoded HTML output (@Html.Raw / Response.Write) enables Cross-Site Scripting (XSS).",
        "ERROR",
        "CWE-79",
        "Use standard Razor @variable auto-encoding or sanitize HTML via HtmlSanitizer.",
        "A03:2021 - Injection",
    ),
    (
        r"ServerCertificateCustomValidationCallback\s*=.*=>\s*true|ServerCertificateValidationCallback\s*\+=.*=>\s*true",
        "csharp-tls-validation-bypass",
        "TLS certificate validation callback unconditionally returns true — disables HTTPS trust (MITM).",
        "ERROR",
        "CWE-295",
        "Remove custom bypass delegates and validate certificates via standard X509Chain.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r"\b(?:MD5|SHA1)\.Create\s*\(|\bnew\s+(?:MD5CryptoServiceProvider|SHA1Managed|DESCryptoServiceProvider|RC2CryptoServiceProvider)\b",
        "csharp-weak-crypto",
        "Deprecated cryptographic primitive (MD5/SHA1/DES/RC2) used.",
        "WARNING",
        "CWE-327",
        "Use SHA256.Create(), AesGcm, or Rfc2898DeriveBytes / Argon2 for passwords.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r"DtdProcessing\.Parse\b|XmlResolver\s*=\s*new\s+XmlUrlResolver",
        "csharp-xxe-vulnerability",
        "XML parser configured with DTD processing or XmlUrlResolver — enables XXE file read and SSRF.",
        "ERROR",
        "CWE-611",
        "Set XmlReaderSettings.DtdProcessing = DtdProcessing.Prohibit and XmlResolver = null.",
        "A05:2021 - Security Misconfiguration",
    ),
    (
        r"\[HttpPost\](?![^\[]*ValidateAntiForgeryToken)",
        "csharp-missing-antiforgery",
        "ASP.NET [HttpPost] action without [ValidateAntiForgeryToken] — verify CSRF protection.",
        "INFO",
        "CWE-352",
        "Decorate state-changing actions with [ValidateAntiForgeryToken] or [AutoValidateAntiforgeryToken].",
        "A01:2021 - Broken Access Control",
        "MEDIUM",
    ),
]


def analyze(code: str) -> List[Dict]:
    return run_regex_rules(code, CSHARP_RULES, flags=re.MULTILINE, skip_comments=True)
