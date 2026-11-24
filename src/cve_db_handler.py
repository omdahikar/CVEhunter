"""
CVEHunterAI — CVE Database Handler
Loads and queries the NVD CVE JSON feed for CVE lookups by CWE ID.
Supports loading from a .zip archive directly (no extraction needed).
"""
import json
import zipfile
import os
import re
from pathlib import Path
from typing import Optional, List, Dict


def _find_cve_db_path(base_dir: str = None) -> Optional[Path]:
    """
    Searches common locations for the NVD CVE database.
    Supports both .zip archives and extracted .json files.
    """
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
    """
    Loads the NVD CVE database from a JSON file or a .zip archive.
    Returns the parsed JSON dict, or None if unavailable.
    """
    db_path = Path(path) if path else _find_cve_db_path()

    if db_path is None:
        return None

    try:
        if db_path.suffix == '.zip':
            with zipfile.ZipFile(db_path, 'r') as zf:
                # Find the JSON file inside the zip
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


def find_cves_by_cwe(cwe_id: str, cve_data: dict, limit: int = 3) -> List[Dict]:
    """
    Searches the loaded NVD CVE data for entries matching a given CWE ID.
    Returns up to `limit` CVEs sorted by CVSS score (highest first).

    Args:
        cwe_id: A CWE identifier string like "CWE-89" or "CWE-89 / CWE-20"
        cve_data: The dict returned by load_cve_database()
        limit: Max number of CVEs to return

    Returns:
        List of dicts: [{"id": "CVE-20XX-XXXXX", "score": 9.8, "severity": "CRITICAL"}, ...]
    """
    if not cve_data or not cwe_id:
        return []

    # Extract primary CWE (handle "CWE-89 / CWE-20" format)
    match = re.search(r'CWE-\d+', cwe_id)
    if not match:
        return []
    primary_cwe = match.group(0)

    found_cves = []

    for item in cve_data.get('CVE_Items', []):
        try:
            problem_types = item['cve']['problemtype']['problemtype_data'][0]['description']
            cwe_match = any(
                desc.get('value', '') == primary_cwe
                for desc in problem_types
            )
            if not cwe_match:
                continue

            cve_id = item['cve']['CVE_data_meta']['ID']
            score = None
            severity = "N/A"

            impact = item.get('impact', {})
            if 'baseMetricV3' in impact:
                score = float(impact['baseMetricV3']['cvssV3']['baseScore'])
                severity = impact['baseMetricV3']['cvssV3'].get('baseSeverity', 'N/A')
            elif 'baseMetricV2' in impact:
                score = float(impact['baseMetricV2']['cvssV2']['baseScore'])
                severity = impact['baseMetricV2'].get('severity', 'N/A')

            found_cves.append({
                "id": cve_id,
                "score": score if score is not None else 0.0,
                "severity": severity,
            })

        except (KeyError, IndexError, ValueError, TypeError):
            continue

    # Sort by CVSS score descending
    found_cves.sort(key=lambda x: x['score'], reverse=True)
    return found_cves[:limit]


def get_cve_stats(cve_data: dict) -> Dict:
    """Returns basic stats about the loaded CVE database."""
    if not cve_data:
        return {"loaded": False}
    items = cve_data.get('CVE_Items', [])
    return {
        "loaded": True,
        "total_cves": len(items),
        "feed_type": cve_data.get('CVE_data_type', 'Unknown'),
        "timestamp": cve_data.get('CVE_data_timestamp', 'Unknown'),
    }