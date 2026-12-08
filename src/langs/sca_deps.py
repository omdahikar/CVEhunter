"""
CVEHunterAI — Software Composition Analysis (SCA) & Dependency Vulnerability Scanner
Parses dependency manifests (package.json, requirements.txt, go.mod, Cargo.toml, pom.xml, Gemfile, composer.json)
and detects both classic and 2024-2026 critical CVEs, unpinned dependencies, and insecure registries.
"""
import json
import re
from typing import List, Dict, Tuple
from src.langs.common import line_of, make_finding


# Curated database of iconic & critical CVEs in open-source packages:
# (ecosystem, package_lower, vulnerable_below_tuple, cve_id, cvss, cwe, summary, fix_version)
KNOWN_VULN_PACKAGES: List[Tuple[str, str, Tuple[int, ...], str, float, str, str, str]] = [
    ("npm", "next", (15, 2, 3), "CVE-2025-29927", 9.1, "CWE-287",
     "Next.js authorization bypass via x-middleware-subrequest header.", "15.2.3+ / 14.2.25+"),
    ("npm", "lodash", (4, 17, 21), "CVE-2021-23337", 7.2, "CWE-1321",
     "Lodash command injection & prototype pollution via template/merge.", "4.17.21+"),
    ("npm", "axios", (1, 7, 4), "CVE-2024-39338", 7.5, "CWE-918",
     "Axios SSRF and credential leakage via protocol-relative URLs.", "1.7.4+"),
    ("npm", "express", (4, 19, 2), "CVE-2024-29041", 6.1, "CWE-601",
     "Express.js open redirect vulnerability in res.location/res.redirect.", "4.19.2+"),
    ("npm", "jsonwebtoken", (9, 0, 0), "CVE-2022-23529", 7.6, "CWE-502",
     "jsonwebtoken insecure key retrieval allows arbitrary code/file overwrite.", "9.0.0+"),
    ("npm", "serialize-javascript", (3, 1, 0), "CVE-2020-7660", 8.1, "CWE-94",
     "serialize-javascript RCE via regex/function serialization.", "3.1.0+"),
    ("npm", "minimist", (1, 2, 6), "CVE-2021-44906", 9.8, "CWE-1321",
     "Prototype pollution in minimist argument parsing.", "1.2.6+"),
    ("pypi", "torch", (2, 6, 0), "CVE-2025-32434", 9.3, "CWE-502",
     "PyTorch torch.load(..., weights_only=True) remote code execution vulnerability.", "2.6.0+"),
    ("pypi", "pyyaml", (5, 4, 0), "CVE-2020-14343", 9.8, "CWE-502",
     "PyYAML arbitrary code execution via full_load / yaml.load.", "5.4.1+"),
    ("pypi", "django", (5, 0, 8), "CVE-2024-41989", 8.8, "CWE-1333",
     "Django memory exhaustion / SQLi / path traversal vulnerabilities.", "5.0.8+ / 5.1+"),
    ("pypi", "flask", (2, 3, 2), "CVE-2023-30861", 7.5, "CWE-539",
     "Flask session cookie leak via Vary: Cookie header caching.", "2.3.2+"),
    ("pypi", "requests", (2, 32, 0), "CVE-2024-35195", 5.6, "CWE-295",
     "Requests Session verify=False reuse bypasses TLS verification.", "2.32.0+"),
    ("pypi", "pillow", (10, 3, 0), "CVE-2024-28219", 9.8, "CWE-120",
     "Pillow buffer overflow in image decoding (_imagingcms).", "10.3.0+"),
    ("pypi", "jinja2", (3, 1, 5), "CVE-2024-56326", 5.4, "CWE-1336",
     "Jinja2 sandbox breakout via str.format / attr filter.", "3.1.5+"),
    ("pypi", "cryptography", (42, 0, 4), "CVE-2024-26130", 7.5, "CWE-476",
     "cryptography NULL pointer dereference DoS on PKCS12 parsing.", "42.0.4+"),
    ("maven", "log4j-core", (2, 17, 1), "CVE-2021-44228", 10.0, "CWE-917",
     "Log4Shell — Apache Log4j2 unauthenticated JNDI Remote Code Execution.", "2.17.1+"),
    ("maven", "spring-webmvc", (5, 3, 18), "CVE-2022-22965", 9.8, "CWE-94",
     "Spring4Shell — Remote Code Execution via ClassLoader manipulation.", "5.3.18+ / 6.0+"),
    ("maven", "fastjson", (1, 2, 83), "CVE-2022-25845", 9.8, "CWE-502",
     "Alibaba Fastjson autoType deserialization bypass leading to RCE.", "1.2.83+ / 2.0+"),
    ("go", "golang.org/x/net", (0, 23, 0), "CVE-2023-45288", 7.5, "CWE-400",
     "HTTP/2 CONTINUATION flood Denial of Service.", "v0.23.0+"),
    ("go", "github.com/dgrijalva/jwt-go", (4, 0, 0), "CVE-2020-26160", 7.7, "CWE-287",
     "Deprecated jwt-go audience validation bypass.", "Migrate to github.com/golang-jwt/jwt/v5"),
]


def _parse_version_tuple(raw: str) -> Tuple[int, ...]:
    nums = re.findall(r"\d+", raw or "")
    if not nums:
        return ()
    return tuple(int(n) for n in nums[:3])


def _is_version_below(ver: Tuple[int, ...], threshold: Tuple[int, ...]) -> bool:
    if not ver:
        return False
    padded_v = ver + (0,) * max(0, len(threshold) - len(ver))
    padded_t = threshold + (0,) * max(0, len(ver) - len(threshold))
    return padded_v < padded_t


def _extract_packages(code: str) -> List[Tuple[str, str, str, int]]:
    """Extracts (ecosystem, package_name, raw_version, line_num) tuples from manifests."""
    extracted: List[Tuple[str, str, str, int]] = []
    stripped = code.strip()

    # 1. package.json / composer.json (JSON)
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
            ecosystem = "composer" if ("require" in data or "require-dev" in data) else "npm"
            dep_keys = ("dependencies", "devDependencies", "require", "require-dev")
            for dk in dep_keys:
                deps = data.get(dk)
                if isinstance(deps, dict):
                    for pkg, ver in deps.items():
                        m = re.search(rf'"{re.escape(pkg)}"', code)
                        ln = line_of(code, m.start()) if m else 1
                        extracted.append((ecosystem, pkg.lower(), str(ver), ln))
            if extracted:
                return extracted
        except Exception:
            pass

    # 2. pom.xml (Maven)
    if "<dependency" in code and "<artifactId>" in code:
        for m in re.finditer(
            r"<artifactId>\s*([^<\s]+)\s*</artifactId>[\s\S]{0,200}?<version>\s*([^<\s]+)\s*</version>",
            code,
        ):
            extracted.append(("maven", m.group(1).lower(), m.group(2), line_of(code, m.start())))
        return extracted

    # 3. go.mod
    if "module " in code and ("require" in code or "go " in code):
        for idx, line in enumerate(code.splitlines(), 1):
            m = re.match(r"^\s*(?:require\s+)?([a-zA-Z0-9.\-_/]+)\s+(v\d+\.\d+\.\d+[^\s]*)", line)
            if m:
                extracted.append(("go", m.group(1).lower(), m.group(2), idx))
        return extracted

    # 4. requirements.txt / pip / Cargo.toml / Gemfile line-by-line
    for idx, line in enumerate(code.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        # Python requirements: pkg==1.2.3, pkg<=1.2.3
        m_py = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:==|<=|~=|<|>=)\s*([0-9][A-Za-z0-9._\-]*)", s)
        if m_py:
            extracted.append(("pypi", m_py.group(1).lower(), m_py.group(2), idx))
            continue
        # Cargo.toml: serde = "1.0.10"
        m_toml = re.match(r'^([A-Za-z0-9_\-]+)\s*=\s*"([0-9][^"]*)"', s)
        if m_toml:
            extracted.append(("crates", m_toml.group(1).lower(), m_toml.group(2), idx))
            continue
        # Gemfile: gem 'rails', '6.0.0'
        m_gem = re.match(r"""^gem\s+['"]([^'"]+)['"]\s*,\s*['"]([~>=<\s0-9.]+)['"]""", s)
        if m_gem:
            extracted.append(("rubygems", m_gem.group(1).lower(), m_gem.group(2), idx))

    return extracted


def analyze(code: str) -> List[Dict]:
    """Scans dependency manifests for known CVEs, wildcard pins, and insecure registries."""
    findings: List[Dict] = []

    # Check insecure http:// registries or unpinned '*' dependencies
    for m in re.finditer(r"""(?:http://[^\s'"]+|:\s*["']\*["'])""", code):
        ln = line_of(code, m.start())
        txt = m.group(0)
        if txt.startswith("http://") and not txt.startswith("http://localhost"):
            findings.append(
                make_finding(
                    vuln_type="sca-insecure-package-registry",
                    message=f"Insecure unencrypted HTTP package URL '{txt}' — vulnerable to MITM dependency hijacking.",
                    severity="ERROR",
                    cwe="CWE-494",
                    recommendation="Use HTTPS package registry URLs with integrity checksums/lockfiles.",
                    line=ln,
                    code=code,
                    owasp="A08:2021 - Software and Data Integrity Failures",
                )
            )
        elif "*" in txt:
            findings.append(
                make_finding(
                    vuln_type="sca-unpinned-wildcard-version",
                    message="Wildcard '*' dependency version pin permits automatic installation of breaking or malicious versions.",
                    severity="WARNING",
                    cwe="CWE-1104",
                    recommendation="Pin dependency versions explicitly and commit your lockfile.",
                    line=ln,
                    code=code,
                    owasp="A06:2021 - Vulnerable and Outdated Components",
                )
            )

    packages = _extract_packages(code)
    for ecosystem, pkg, raw_ver, ln in packages:
        ver_tuple = _parse_version_tuple(raw_ver)
        for v_eco, v_pkg, threshold, cve_id, cvss, cwe, summary, fix_ver in KNOWN_VULN_PACKAGES:
            if pkg == v_pkg and (ecosystem == v_eco or v_eco in ("npm", "pypi", "maven", "go")):
                if _is_version_below(ver_tuple, threshold):
                    sev = "ERROR" if cvss >= 7.0 else "WARNING"
                    findings.append(
                        make_finding(
                            vuln_type=f"vulnerable-dependency-{cve_id.lower()}",
                            message=f"Vulnerable dependency '{pkg}' ({raw_ver}) affected by {cve_id} (CVSS {cvss}): {summary}",
                            severity=sev,
                            cwe=cwe,
                            recommendation=f"Upgrade '{pkg}' to version {fix_ver} immediately.",
                            line=ln,
                            code=code,
                            owasp="A06:2021 - Vulnerable and Outdated Components",
                            confidence="HIGH",
                            cvss=cvss,
                        )
                    )

    return findings
