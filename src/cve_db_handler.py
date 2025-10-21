# In src/cve_db_handler.py
import json
from termcolor import cprint

def load_cve_database(path='cve_db/nvdcve-1.1-recent.json'):
    """Loads the NVD CVE database from the specified JSON file."""
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        cprint(f"Warning: CVE database not found at {path}. Related CVEs will not be shown.", "yellow")
        return None
    except json.JSONDecodeError:
        cprint(f"Warning: Failed to parse CVE database at {path}. It may be corrupted.", "yellow")
        return None

def find_cves_by_cwe(cwe_id, cve_data, limit=3):
    """Searches the loaded CVE data for entries matching a given CWE ID."""
    if not cve_data or not cwe_id:
        return []

    primary_cwe = cwe_id.split('/')[0].strip()
    found_cves = []

    for item in cve_data.get('CVE_Items', []):
        try:
            problem_types = item['cve']['problemtype']['problemtype_data'][0]['description']
            for desc in problem_types:
                if desc['value'] == primary_cwe:
                    cve_id = item['cve']['CVE_data_meta']['ID']
                    score = "N/A"
                    if 'baseMetricV3' in item['impact']:
                        score = item['impact']['baseMetricV3']['cvssV3']['baseScore']
                    elif 'baseMetricV2' in item['impact']:
                        score = item['impact']['baseMetricV2']['severity']

                    found_cves.append({"id": cve_id, "score": score})
                    break 
        except (KeyError, IndexError):
            continue

    found_cves.sort(key=lambda x: float(x['score']) if isinstance(x['score'], (int, float)) else 0, reverse=True)
    return found_cves[:limit]