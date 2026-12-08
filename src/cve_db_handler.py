"""
CVEHunterAI — CVE Database Handler & Live Vulnerability Intelligence
Loads and queries the bundled NVD CVE JSON feed AND augments with curated
classic & 2024-2026 high-impact CVEs (Heartbleed, Log4Shell, Spring4Shell, XZ Utils, Next.js, PyTorch).
"""
import json
import zipfile
import os
import re
from pathlib import Path
from typing import Optional, List, Dict


# Curated high-impact CVEs across old & new eras (guaranteed available even offline)
CURATED_CLASSIC_AND_MODERN_CVES: List[Dict] = [
    {"id": "CVE-2025-29927", "score": 9.1, "severity": "CRITICAL", "cwe": ["CWE-287"],
     "description": "Next.js middleware authorization bypass via x-middleware-subrequest header."},
    {"id": "CVE-2025-32434", "score": 9.3, "severity": "CRITICAL", "cwe": ["CWE-502"],
     "description": "PyTorch torch.load() remote code execution even with weights_only=True in affected versions."},
    {"id": "CVE-2024-3094", "score": 10.0, "severity": "CRITICAL", "cwe": ["CWE-506"],
     "description": "XZ Utils / liblzma supply-chain backdoor enabling unauthorized SSH remote code execution."},
    {"id": "CVE-2024-21626", "score": 8.6, "severity": "HIGH", "cwe": ["CWE-668", "CWE-22"],
     "description": "runc container breakout via leaked file descriptors (Leaky Vessels)."},
    {"id": "CVE-2024-38077", "score": 9.8, "severity": "CRITICAL", "cwe": ["CWE-122", "CWE-120"],
     "description": "Windows Remote Desktop Licensing Service pre-auth heap buffer overflow RCE (MadLicense)."},
    {"id": "CVE-2023-38545", "score": 9.8, "severity": "CRITICAL", "cwe": ["CWE-787", "CWE-120"],
     "description": "cURL SOCKS5 heap-based buffer overflow allowing remote code execution."},
    {"id": "CVE-2022-22965", "score": 9.8, "severity": "CRITICAL", "cwe": ["CWE-94"],
     "description": "Spring4Shell — Spring Framework ClassLoader manipulation RCE."},
    {"id": "CVE-2021-44228", "score": 10.0, "severity": "CRITICAL", "cwe": ["CWE-917", "CWE-502", "CWE-20"],
     "description": "Log4Shell — Apache Log4j2 JNDI lookup remote code execution via LDAP/RMI."},
    {"id": "CVE-2021-23337", "score": 7.2, "severity": "HIGH", "cwe": ["CWE-1321", "CWE-78"],
     "description": "Lodash command injection & prototype pollution vulnerability."},
    {"id": "CVE-2019-0708", "score": 9.8, "severity": "CRITICAL", "cwe": ["CWE-416"],
     "description": "BlueKeep — Windows Remote Desktop Services Use-After-Free wormable RCE."},
    {"id": "CVE-2017-5638", "score": 10.0, "severity": "CRITICAL", "cwe": ["CWE-94", "CWE-20"],
     "description": "Apache Struts2 Jakarta Multipart parser OGNL injection RCE (Equifax breach vector)."},
    {"id": "CVE-2017-0144", "score": 9.3, "severity": "CRITICAL", "cwe": ["CWE-119", "CWE-120"],
     "description": "EternalBlue — SMBv1 buffer overflow remote code execution."},
    {"id": "CVE-2014-6271", "score": 9.8, "severity": "CRITICAL", "cwe": ["CWE-78", "CWE-94"],
     "description": "Shellshock — GNU Bash environment variable function definition code injection."},
    {"id": "CVE-2014-0160", "score": 7.5, "severity": "HIGH", "cwe": ["CWE-125", "CWE-120"],
     "description": "Heartbleed — OpenSSL TLS heartbeat extension out-of-bounds memory disclosure."},
]


def _find_cve_db_path(base_dir: str = None) -> Optional[Path]:
    """Searches common locations for the NVD CVE database."""
    if base_dir is None:
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    candidates = [
        Path(base_dir) / "cve_db" / "nvdcve-1.1-recent.json.zip",
        Path(base_dir) / "cve_db" / "nvdcve-1.1-recent.json",
        Path(base_dir) / "cve_db" / "nvdcve-1.1-modified.json.zip",
        Path(base_dir) / "cve_db" / "nvdcve-1.1-modified.json",
    ]
    for candidate in candidates:
        if candidate.exists() and not candidate.is_dir():
            return candidate
    return None


def load_cve_database(path: str = None) -> Optional[dict]:
    """Loads the NVD CVE database from a JSON file or .zip archive."""
    db_path = Path(path) if path else _find_cve_db_path()
    if db_path is None:
        return None
    try:
        if db_path.suffix == '.zip':
            with zipfile.ZipFile(db_path, 'r') as zf:
                json_files = [name for name in zf.namelist() if name.endswith('.json')]
                if not json_files:
                    return None
                with zf.open(json_files[0]) as jf:
                    return json.load(jf)
        else:
            with open(db_path, 'r', encoding='utf-8') as f:
                return json.load(f)
    except (zipfile.BadZipFile, json.JSONDecodeError, OSError):
        return None


def _extract_item_summary(item: dict) -> Optional[Dict]:
    try:
        cve_id = item['cve']['CVE_data_meta']['ID']
        score = 0.0
        severity = "N/A"
        impact = item.get('impact', {})
        if 'baseMetricV3' in impact:
            score = float(impact['baseMetricV3']['cvssV3']['baseScore'])
            severity = impact['baseMetricV3']['cvssV3'].get('baseSeverity', 'N/A')
        elif 'baseMetricV2' in impact:
            score = float(impact['baseMetricV2']['cvssV2']['baseScore'])
            severity = impact['baseMetricV2'].get('severity', 'N/A')

        cwes = []
        for pt in item['cve']['problemtype']['problemtype_data']:
            for d in pt.get('description', []):
                val = d.get('value', '')
                if val.startswith('CWE-'):
                    cwes.append(val)

        descs = item['cve'].get('description', {}).get('description_data', [])
        description = descs[0].get('value', '') if descs else ''
        return {
            "id": cve_id,
            "score": score,
            "severity": severity,
            "cwe": cwes,
            "description": description,
        }
    except (KeyError, IndexError, ValueError, TypeError):
        return None


def find_cves_by_cwe(cwe_id: str, cve_data: dict, limit: int = 3) -> List[Dict]:
    """
    Searches curated classic/modern CVEs plus loaded NVD CVE data for entries matching `cwe_id`.
    Returns up to `limit` CVEs sorted by CVSS score descending.
    """
    if not cwe_id:
        return []

    match = re.search(r'CWE-\d+', cwe_id)
    if not match:
        return []
    primary_cwe = match.group(0)

    found_map: Dict[str, Dict] = {}

    for curated in CURATED_CLASSIC_AND_MODERN_CVES:
        if primary_cwe in curated.get("cwe", []):
            found_map[curated["id"]] = {
                "id": curated["id"],
                "score": curated["score"],
                "severity": curated["severity"],
                "description": curated["description"],
            }

    if cve_data:
        for item in cve_data.get('CVE_Items', []):
            parsed = _extract_item_summary(item)
            if parsed and primary_cwe in parsed.get("cwe", []):
                found_map.setdefault(parsed["id"], {
                    "id": parsed["id"],
                    "score": parsed["score"],
                    "severity": parsed["severity"],
                    "description": parsed["description"][:220],
                })

    found_cves = sorted(found_map.values(), key=lambda x: x['score'], reverse=True)
    return found_cves[:limit]


def search_cves_keyword(query: str, cve_data: Optional[dict], limit: int = 25) -> List[Dict]:
    """Searches curated CVEs and NVD CVE items by CVE ID, CWE ID, or description keyword."""
    q_clean = query.strip()
    if not q_clean:
        return []

    q_upper = q_clean.upper()
    if q_upper.startswith("CWE-") or q_upper.isdigit():
        cwe_key = q_upper if q_upper.startswith("CWE-") else f"CWE-{q_upper}"
        return find_cves_by_cwe(cwe_key, cve_data, limit=limit)

    q_lower = q_clean.lower()
    results_map: Dict[str, Dict] = {}

    for curated in CURATED_CLASSIC_AND_MODERN_CVES:
        if q_lower in curated["id"].lower() or q_lower in curated["description"].lower():
            results_map[curated["id"]] = curated

    if cve_data:
        for item in cve_data.get('CVE_Items', []):
            parsed = _extract_item_summary(item)
            if not parsed:
                continue
            if q_lower in parsed["id"].lower() or q_lower in parsed["description"].lower():
                results_map.setdefault(parsed["id"], {
                    "id": parsed["id"],
                    "score": parsed["score"],
                    "severity": parsed["severity"],
                    "cwe": parsed["cwe"],
                    "description": parsed["description"][:220] + ("..." if len(parsed["description"]) > 220 else ""),
                })
                if len(results_map) >= limit:
                    break

    return sorted(results_map.values(), key=lambda x: x.get("score", 0.0), reverse=True)[:limit]


def get_cve_stats(cve_data: dict) -> Dict:
    """Returns stats about the loaded CVE database + curated classic/modern entries."""
    if not cve_data:
        return {"loaded": False, "total_cves": len(CURATED_CLASSIC_AND_MODERN_CVES)}
    items = cve_data.get('CVE_Items', [])
    return {
        "loaded": True,
        "total_cves": len(items) + len(CURATED_CLASSIC_AND_MODERN_CVES),
        "feed_type": cve_data.get('CVE_data_type', 'Unknown'),
        "timestamp": cve_data.get('CVE_data_timestamp', 'Unknown'),
    }
