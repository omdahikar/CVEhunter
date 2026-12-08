"""
CVEHunterAI — Systems & Scripting Languages Analyzer
Covers Scala, PowerShell, Perl, Lua, Elixir, and R.
"""
from typing import List, Dict
import re
from src.langs.common import run_regex_rules


SCALA_RULES = [
    (
        r"(?i)Runtime\.getRuntime\.exec\s*\(|Process\s*\(|\"(?:sh|bash)\"\s*,\s*\"-c\"",
        "scala-command-injection",
        "OS command execution via Runtime.exec / scala.sys.process.Process.",
        "ERROR",
        "CWE-78",
        "Pass command tokens as a Seq[String] without invoking a shell.",
        "A03:2021 - Injection",
    ),
    (
        r"(?i)(?:sql\"|s\"SELECT|s\"INSERT|s\"UPDATE|s\"DELETE).*?\$\{?",
        "scala-sql-injection",
        "Scala string interpolation inside SQL query — SQL injection vulnerability.",
        "ERROR",
        "CWE-89",
        "Use parameterized Slick sql\"...\" or Doobie fr\"...\" bind variables.",
        "A03:2021 - Injection",
    ),
    (
        r"(?i)ObjectInputStream|\.readObject\s*\(\s*\)",
        "scala-insecure-deserialization",
        "Java/Scala ObjectInputStream.readObject() detected — leads to deserialization RCE.",
        "ERROR",
        "CWE-502",
        "Use JSON serialization (circe/play-json) instead of Java serialization.",
        "A08:2021 - Software and Data Integrity Failures",
    ),
]


POWERSHELL_RULES = [
    (
        r"(?i)\b(?:Invoke-Expression|iex)\b",
        "powershell-invoke-expression-rce",
        "Invoke-Expression (iex) executes arbitrary strings as PowerShell code — severe RCE vector.",
        "ERROR",
        "CWE-94",
        "Avoid Invoke-Expression. Invoke specific cmdlets directly with splatted parameter hashtables.",
        "A03:2021 - Injection",
    ),
    (
        r"(?i)(?:Invoke-WebRequest|iwr|curl|wget)\b[^|\n]*\|\s*(?:iex|Invoke-Expression)",
        "powershell-download-cradle",
        "Remote PowerShell download-and-execute cradle detected (iwr | iex).",
        "ERROR",
        "CWE-494",
        "Download scripts, verify Authenticode signatures/hashes, then execute.",
        "A08:2021 - Software and Data Integrity Failures",
    ),
    (
        r"(?i)ConvertTo-SecureString\s+['\"][^'\"]+['\"]\s+-AsPlainText\s+-Force",
        "powershell-plaintext-securestring",
        "Plaintext password hardcoded in ConvertTo-SecureString -AsPlainText -Force.",
        "ERROR",
        "CWE-798",
        "Retrieve credentials interactively (Get-Credential) or from SecretManagement vault.",
        "A07:2021 - Identification and Authentication Failures",
    ),
    (
        r"(?i)ServerCertificateValidationCallback\s*=.*\{\s*\$true\s*\}",
        "powershell-ssl-bypass",
        "SSL/TLS certificate validation disabled in PowerShell ServicePointManager.",
        "ERROR",
        "CWE-295",
        "Remove certificate validation bypass and install trusted root certificates.",
        "A02:2021 - Cryptographic Failures",
    ),
]


PERL_RULES = [
    (
        r"\b(?:system|exec)\s*\([^)]*\$|`[^`]*\$",
        "perl-command-injection",
        "Perl system/exec/backtick invokes shell with variable interpolation.",
        "ERROR",
        "CWE-78",
        "Use multi-argument form: system($bin, @args) to bypass shell interpretation.",
        "A03:2021 - Injection",
    ),
    (
        r"\beval\s+(?:\$|\")",
        "perl-eval-code-injection",
        "String eval() in Perl executes arbitrary Perl code at runtime.",
        "ERROR",
        "CWE-94",
        "Use block eval { ... } for exception handling, never string eval on user input.",
        "A03:2021 - Injection",
    ),
    (
        r"\bopen\s*\(\s*\w+\s*,\s*\$",
        "perl-two-arg-open",
        "Two-argument open() with variable filename allows command execution via '|' prefix.",
        "ERROR",
        "CWE-78",
        "Use three-argument open with explicit mode: open(my $fh, '<', $filename).",
        "A03:2021 - Injection",
    ),
]


LUA_RULES = [
    (
        r"\b(?:loadstring|load|dofile)\s*\(",
        "lua-code-injection",
        "Lua loadstring()/load() compiles and executes untrusted strings as Lua bytecode/code.",
        "ERROR",
        "CWE-94",
        "Parse untrusted data with a JSON parser rather than executing Lua chunks.",
        "A03:2021 - Injection",
    ),
    (
        r"\bos\.execute\s*\(|\bio\.popen\s*\(",
        "lua-command-injection",
        "Lua os.execute / io.popen runs shell commands — command injection risk.",
        "ERROR",
        "CWE-78",
        "Sanitize arguments strictly or avoid shelling out.",
        "A03:2021 - Injection",
    ),
]


ELIXIR_RULES = [
    (
        r"\bCode\.eval_string\s*\(|\bCode\.eval_quoted\s*\(",
        "elixir-code-eval-rce",
        "Elixir Code.eval_string executes dynamic code — Remote Code Execution risk.",
        "ERROR",
        "CWE-94",
        "Avoid evaluating strings as Elixir code.",
        "A03:2021 - Injection",
    ),
    (
        r":erlang\.binary_to_term\s*\(",
        "elixir-binary-to-term-rce",
        ":erlang.binary_to_term without [:safe] option can exhaust atom table or create unsafe functions.",
        "ERROR",
        "CWE-502",
        "Pass the [:safe] option: :erlang.binary_to_term(data, [:safe]) or use JSON.",
        "A08:2021 - Software and Data Integrity Failures",
    ),
    (
        r"System\.cmd\s*\(\s*[\"'](?:sh|bash)[\"']",
        "elixir-command-injection",
        "System.cmd spawning a shell enables command injection.",
        "ERROR",
        "CWE-78",
        "Invoke the binary directly with argument list via System.cmd(binary, args).",
        "A03:2021 - Injection",
    ),
    (
        r"Ecto\.Adapters\.SQL\.query!?\s*\([^,]+,\s*\"[^\"]*#\{",
        "elixir-ecto-sql-injection",
        "Ecto raw SQL query uses string interpolation (#{}) — SQL injection vulnerability.",
        "ERROR",
        "CWE-89",
        "Pass parameters as a list: Ecto.Adapters.SQL.query!(Repo, \"SELECT * FROM users WHERE id = $1\", [id]).",
        "A03:2021 - Injection",
    ),
]


R_RULES = [
    (
        r"\beval\s*\(\s*parse\s*\(\s*text\s*=",
        "r-eval-parse-injection",
        "eval(parse(text=...)) executes arbitrary R expressions — code injection risk.",
        "ERROR",
        "CWE-94",
        "Avoid parsing and evaluating untrusted strings as R code.",
        "A03:2021 - Injection",
    ),
    (
        r"\b(?:system|system2|shell)\s*\(\s*paste0?\s*\(",
        "r-command-injection",
        "OS command built via paste() and passed to system() — command injection risk.",
        "ERROR",
        "CWE-78",
        "Use system2() with discrete, validated args instead of concatenated shell strings.",
        "A03:2021 - Injection",
    ),
    (
        r"\bunserialize\s*\(|\breadRDS\s*\(",
        "r-unsafe-deserialization",
        "Deserializing untrusted R RDS/serialized objects can trigger arbitrary function calls.",
        "WARNING",
        "CWE-502",
        "Use JSON/CSV/Parquet for untrusted external data interchange.",
        "A08:2021 - Software and Data Integrity Failures",
        "MEDIUM",
    ),
]


def analyze_scala(code: str) -> List[Dict]:
    return run_regex_rules(code, SCALA_RULES, flags=re.MULTILINE, skip_comments=True)


def analyze_powershell(code: str) -> List[Dict]:
    return run_regex_rules(code, POWERSHELL_RULES, flags=re.MULTILINE, skip_comments=True)


def analyze_perl(code: str) -> List[Dict]:
    return run_regex_rules(code, PERL_RULES, flags=re.MULTILINE, skip_comments=True)


def analyze_lua(code: str) -> List[Dict]:
    return run_regex_rules(code, LUA_RULES, flags=re.MULTILINE, skip_comments=True)


def analyze_elixir(code: str) -> List[Dict]:
    return run_regex_rules(code, ELIXIR_RULES, flags=re.MULTILINE, skip_comments=True)


def analyze_r(code: str) -> List[Dict]:
    return run_regex_rules(code, R_RULES, flags=re.MULTILINE, skip_comments=True)
