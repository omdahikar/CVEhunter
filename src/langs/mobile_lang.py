"""
CVEHunterAI — Mobile Languages Analyzer (Kotlin/Android, Swift/iOS, Dart/Flutter)
Detects WebView RCE/XSS, insecure storage, SSL/TLS pinning bypasses, SQLi, and ATS bypasses.
"""
from typing import List, Dict
import re
from src.langs.common import run_regex_rules


KOTLIN_RULES = [
    (
        r"javaScriptEnabled\s*=\s*true",
        "kotlin-webview-js-enabled",
        "Android WebView JavaScript enabled — paired with addJavascriptInterface or untrusted URLs leads to XSS/RCE.",
        "WARNING",
        "CWE-749",
        "Restrict WebView URLs to trusted HTTPS origins and remove unused @JavascriptInterface bridges.",
        "A05:2021 - Security Misconfiguration",
    ),
    (
        r"addJavascriptInterface\s*\(",
        "kotlin-webview-js-bridge",
        "WebView addJavascriptInterface exposes Java/Kotlin methods to loaded web content.",
        "ERROR",
        "CWE-749",
        "Ensure targetSdkVersion >= 17, annotate only safe methods with @JavascriptInterface, and validate origins.",
        "A04:2021 - Insecure Design",
    ),
    (
        r"(?i)rawQuery\s*\([^)]*(?:\$|\+)|execSQL\s*\([^)]*(?:\$|\+)",
        "kotlin-sqlite-injection",
        "Android SQLite rawQuery/execSQL built via string interpolation or concatenation — SQL injection risk.",
        "ERROR",
        "CWE-89",
        "Use selectionArgs placeholders: db.rawQuery(\"SELECT * FROM users WHERE id = ?\", arrayOf(id)).",
        "A03:2021 - Injection",
    ),
    (
        r"MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE",
        "kotlin-world-readable-file",
        "Deprecated MODE_WORLD_READABLE/WRITEABLE exposes app files to any installed Android app.",
        "ERROR",
        "CWE-732",
        "Use Context.MODE_PRIVATE and EncryptedSharedPreferences / EncryptedFile.",
        "A01:2021 - Broken Access Control",
    ),
    (
        r"(?i)TrustAllCerts|X509TrustManager|ALLOW_ALL_HOSTNAME_VERIFIER|onReceivedSslError\s*\([^)]*\)\s*\{[^}]*\.proceed\(\)",
        "kotlin-ssl-pinning-bypass",
        "TLS certificate check bypassed (handler.proceed() / TrustAllCerts) — enables MITM interception.",
        "ERROR",
        "CWE-295",
        "Call handler.cancel() on SSL errors and configure Android Network Security Config.",
        "A02:2021 - Cryptographic Failures",
    ),
]


SWIFT_RULES = [
    (
        r"\bUIWebView\b",
        "swift-deprecated-uiwebview",
        "Deprecated UIWebView used — lacks modern security controls and triggers App Store rejection.",
        "WARNING",
        "CWE-477",
        "Migrate to WKWebView with strict contentController and navigationDelegate restrictions.",
        "A06:2021 - Vulnerable and Outdated Components",
    ),
    (
        r"evaluateJavaScript\s*\([^)]*\\\(",
        "swift-webview-js-injection",
        "String interpolation inside WKWebView evaluateJavaScript() — enables JavaScript injection / XSS.",
        "ERROR",
        "CWE-79",
        "JSON-encode parameters before passing to evaluateJavaScript.",
        "A03:2021 - Injection",
    ),
    (
        r"UserDefaults\.standard\.set\s*\([^)]*(?:password|token|secret|jwt|apiKey)",
        "swift-insecure-userdefaults",
        "Sensitive credential stored in unencrypted UserDefaults (plist) instead of iOS Keychain.",
        "ERROR",
        "CWE-312",
        "Store secrets, tokens, and passwords in the iOS Keychain (SecItemAdd).",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r"URLCredential\s*\(\s*trust:\s*challenge\.protectionSpace\.serverTrust",
        "swift-tls-trust-bypass",
        "URLSession authentication challenge unconditionally trusts serverTrust — disables certificate validation.",
        "ERROR",
        "CWE-295",
        "Evaluate SecTrustEvaluateWithError and perform certificate/public-key pinning.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r"\bCC_MD5\b|\bCC_SHA1\b|\bInsecure\.MD5\b|\bInsecure\.SHA1\b",
        "swift-weak-crypto",
        "Insecure MD5/SHA-1 hash used in Swift/CryptoKit.",
        "WARNING",
        "CWE-327",
        "Use CryptoKit SHA256 or SHA512.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r"sqlite3_exec\s*\([^)]*\\\(",
        "swift-sqlite-injection",
        "SQLite query built using Swift string interpolation — SQL injection risk.",
        "ERROR",
        "CWE-89",
        "Use sqlite3_prepare_v2 with sqlite3_bind_text parameter binding.",
        "A03:2021 - Injection",
    ),
]


DART_RULES = [
    (
        r"badCertificateCallback\s*=\s*\([^)]*\)\s*=>\s*true",
        "dart-tls-cert-bypass",
        "HttpClient.badCertificateCallback returns true unconditionally — disables SSL verification (MITM).",
        "ERROR",
        "CWE-295",
        "Remove badCertificateCallback bypass in production builds.",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r"(?i)rawQuery\s*\(\s*['\"][^'\"]*\$|rawInsert\s*\(\s*['\"][^'\"]*\$",
        "dart-sqlite-injection",
        "Flutter sqflite rawQuery built via Dart string interpolation ($) — SQL injection risk.",
        "ERROR",
        "CWE-89",
        "Use parameterized arguments: db.rawQuery('SELECT * FROM users WHERE id = ?', [id]).",
        "A03:2021 - Injection",
    ),
    (
        r"(?i)prefs\.setString\s*\(\s*['\"](?:token|password|secret|jwt|api_?key)['\"]",
        "dart-insecure-shared-prefs",
        "Credential stored in plaintext SharedPreferences — readable on rooted/jailbroken devices.",
        "WARNING",
        "CWE-312",
        "Use flutter_secure_storage (Keychain/Keystore backed).",
        "A02:2021 - Cryptographic Failures",
    ),
    (
        r"Process\.run\s*\(\s*['\"](?:sh|bash|cmd)['\"]",
        "dart-command-injection",
        "Process.run invokes a shell — verify inputs are strictly validated against command injection.",
        "ERROR",
        "CWE-78",
        "Invoke binaries directly with discrete argument lists and runInShell: false.",
        "A03:2021 - Injection",
    ),
]


def analyze_kotlin(code: str) -> List[Dict]:
    return run_regex_rules(code, KOTLIN_RULES, flags=re.MULTILINE, skip_comments=True)


def analyze_swift(code: str) -> List[Dict]:
    return run_regex_rules(code, SWIFT_RULES, flags=re.MULTILINE, skip_comments=True)


def analyze_dart(code: str) -> List[Dict]:
    return run_regex_rules(code, DART_RULES, flags=re.MULTILINE, skip_comments=True)
