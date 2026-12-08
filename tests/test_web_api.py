"""
CVEHunterAI — Web API Endpoints Tests
Tests for FastAPI live application endpoints.
"""
import pytest
from fastapi.testclient import TestClient
import app


@pytest.fixture(scope="module")
def client():
    with TestClient(app.app) as c:
        yield c


def test_index_page_returns_html(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "CVEHunterAI" in response.text
    assert "Code Scanner" in response.text


def test_stats_endpoint(client):
    response = client.get("/api/stats")
    assert response.status_code == 200
    data = response.json()
    assert data["version"] == "3.0.0"
    assert "python" in data["supported_languages"]
    assert "rust" in data["supported_languages"]
    assert "solidity" in data["supported_languages"]
    assert data["engines"]["cve_db"] == "Active"


def test_deps_scan_and_sarif_export(client):
    manifest = '{"dependencies": {"next": "15.1.0", "lodash": "4.17.15"}}'
    res = client.post("/api/scan/deps", json={"code": manifest, "lang": "deps"})
    assert res.status_code == 200
    data = res.json()
    types = [f["type"] for f in data["findings"]]
    assert any("cve-2025-29927" in t for t in types)
    assert any("cve-2021-23337" in t for t in types)

    sarif_res = client.post("/api/export/sarif", json={"findings": data["findings"], "lang": "package.json"})
    assert sarif_res.status_code == 200
    sarif = sarif_res.json()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 2


def test_scan_code_detects_vulnerabilities(client):
    payload = {
        "code": 'import pickle\npickle.loads(user_data)\nAPI_KEY = "sk-live-1234567890abcdef"',
        "lang": "python",
        "run_ai": False,
    }
    response = client.post("/api/scan", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["summary"]["total"] >= 2
    types = [f["type"] for f in data["findings"]]
    assert any("pickle" in t or "deserialization" in t for t in types)


def test_scan_code_empty_fails(client):
    response = client.post("/api/scan", json={"code": "   ", "lang": "python"})
    assert response.status_code == 400


def test_scan_http_detects_sqli(client):
    raw_req = "GET /search?q=' OR 1=1 -- HTTP/1.1\r\nHost: example.com\r\n\r\n"
    response = client.post("/api/scan/http", json={"request": raw_req})
    assert response.status_code == 200
    data = response.json()
    types = [f["type"] for f in data["findings"]]
    assert "potential-sql-injection" in types


def test_cve_search(client):
    response = client.get("/api/cve/search?q=CWE-89")
    assert response.status_code == 200
    data = response.json()
    assert data["total"] > 0
    assert len(data["results"]) > 0
    assert "id" in data["results"][0]
