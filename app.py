"""
CVEHunterAI — Live Web Application & REST API
High-performance FastAPI security platform accessible worldwide.
"""
import os
import shutil
import tempfile
import zipfile
from pathlib import Path
from typing import Optional, List, Dict, Any

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

import analyzer
from src.cve_db_handler import (
    load_cve_database,
    find_cves_by_cwe,
    search_cves_keyword,
    get_cve_stats,
)
from src.langs.sca_deps import analyze as analyze_deps

# ── Load environment variables ───────────────────────────────────────────────
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

try:
    from openai import OpenAI
except ImportError:
    OpenAI = None

try:
    import google.generativeai as genai
except ImportError:
    genai = None

OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

from contextlib import asynccontextmanager

# ── App Lifespan & Global State ──────────────────────────────────────────────
cve_db: Optional[Dict[str, Any]] = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    global cve_db
    try:
        cve_db = load_cve_database()
    except Exception as e:
        print(f"Warning: Could not load CVE database: {e}")
    yield

# ── App Initialization ───────────────────────────────────────────────────────
app = FastAPI(
    title="CVEHunterAI Live API",
    description="Advanced Hybrid SAST & AI Security Platform for All Languages and Vulnerabilities",
    version="2.5.0",
    lifespan=lifespan,
)

# Enable CORS for worldwide access from any origin/client
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount static assets
STATIC_DIR = Path(__file__).parent / "web" / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ── Pydantic Request Models ──────────────────────────────────────────────────
class CodeScanRequest(BaseModel):
    code: str
    lang: str = "auto"
    run_ai: bool = False


class HttpScanRequest(BaseModel):
    request: str
    run_ai: bool = False


class AiAnalysisRequest(BaseModel):
    prompt: Optional[str] = None
    findings: Optional[List[Dict[str, Any]]] = None
    code: Optional[str] = None
    lang: Optional[str] = "python"
    request_content: Optional[str] = None


# ── Helper Functions ─────────────────────────────────────────────────────────
def _enrich_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Enriches finding dictionaries with related CVEs from the database."""
    global cve_db
    enriched = []
    for f in findings:
        item = dict(f)
        cwe = f.get("cwe")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else ""
        item["cwe"] = cwe

        if cve_db and cwe:
            matches = find_cves_by_cwe(cwe, cve_db, limit=3)
            item["related_cves"] = matches
        else:
            item["related_cves"] = []
        enriched.append(item)
    return enriched


def _summarize(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    return {
        "total": len(findings),
        "errors": sum(1 for f in findings if f.get("severity") == "ERROR"),
        "warnings": sum(1 for f in findings if f.get("severity") == "WARNING"),
        "infos": sum(1 for f in findings if f.get("severity") not in ("ERROR", "WARNING")),
    }


def _execute_ai(prompt: str) -> Dict[str, Any]:
    """Invokes Gemini 2.5 Flash (with 2.0-flash fallback) or OpenRouter Mistral and returns markdown text."""
    if GEMINI_API_KEY and genai:
        genai.configure(api_key=GEMINI_API_KEY)
        for model_name, label in [
            ("gemini-2.5-flash", "Google Gemini 2.5 Flash"),
            ("gemini-2.0-flash", "Google Gemini 2.0 Flash"),
        ]:
            try:
                model = genai.GenerativeModel(model_name)
                resp = model.generate_content(prompt)
                return {"success": True, "analysis": resp.text, "model": label}
            except Exception:
                continue

    if OPENROUTER_API_KEY and OpenAI:
        try:
            client = OpenAI(api_key=OPENROUTER_API_KEY, base_url="https://openrouter.ai/api/v1")
            resp = client.chat.completions.create(
                model="mistralai/mistral-7b-instruct",
                messages=[{"role": "user", "content": prompt}],
                temperature=0.25,
            )
            return {"success": True, "analysis": resp.choices[0].message.content, "model": "Mistral 7B (OpenRouter)"}
        except Exception as e:
            return {"success": False, "error": str(e), "model": "None"}

    return {
        "success": False,
        "error": "No AI API key configured. Add GEMINI_API_KEY or OPENROUTER_API_KEY to your .env file.",
        "model": "None",
    }


# ── Frontend Route ───────────────────────────────────────────────────────────
@app.get("/", response_class=HTMLResponse)
def serve_index():
    tpl_path = Path(__file__).parent / "web" / "templates" / "index.html"
    if not tpl_path.exists():
        raise HTTPException(status_code=404, detail="Web UI template not found")
    return HTMLResponse(content=tpl_path.read_text(encoding="utf-8"))


@app.get("/robots.txt", response_class=HTMLResponse)
def serve_robots():
    robots_path = Path(__file__).parent / "web" / "static" / "robots.txt"
    if robots_path.exists():
        return HTMLResponse(content=robots_path.read_text(encoding="utf-8"), media_type="text/plain")
    return HTMLResponse(content="User-agent: *\nAllow: /\n", media_type="text/plain")


@app.get("/sitemap.xml", response_class=HTMLResponse)
def serve_sitemap():
    sitemap_path = Path(__file__).parent / "web" / "static" / "sitemap.xml"
    if sitemap_path.exists():
        return HTMLResponse(content=sitemap_path.read_text(encoding="utf-8"), media_type="application/xml")
    return HTMLResponse(content="<urlset></urlset>", media_type="application/xml")


@app.get("/ads.txt", response_class=HTMLResponse)
def serve_ads():
    ads_path = Path(__file__).parent / "web" / "static" / "ads.txt"
    if ads_path.exists():
        return HTMLResponse(content=ads_path.read_text(encoding="utf-8"), media_type="text/plain")
    return HTMLResponse(content="google.com, pub-XXXXXXXXXXXXXXXX, DIRECT, f08c47fec0942fa0\n", media_type="text/plain")


# ── API Endpoints ────────────────────────────────────────────────────────────
@app.get("/api/stats")
def get_stats():
    global cve_db
    stats = get_cve_stats(cve_db) if cve_db else {"total_cves": 0, "unique_cwes": 0}
    return {
        "version": "3.0.0",
        "cve_database": stats,
        "supported_languages": [
            "python", "javascript", "typescript", "php", "html", "java", "c_cpp",
            "go", "solidity", "bash", "rust", "csharp", "ruby", "kotlin", "swift",
            "dart", "scala", "powershell", "perl", "lua", "elixir", "r", "sql",
            "dockerfile", "yaml", "terraform", "xml", "graphql", "deps"
        ],
        "engines": {
            "sast_heuristics": "Active (25+ languages, AST Taint Tracking, 30+ Secret Signatures)",
            "semgrep": "Active (Custom + Community OWASP Top 10 rules)",
            "sca_dependencies": "Active (Built-in CVEs + OSV.dev integration)",
            "cve_db": "Active" if cve_db else "Offline",
            "ai_engine": "Gemini 2.5 Flash + Hybrid Zero-Day Second-Pass",
        },
    }


@app.post("/api/scan")
def scan_code(req: CodeScanRequest):
    if not req.code.strip():
        raise HTTPException(status_code=400, detail="Source code cannot be empty")

    raw_findings = analyzer.analyze_code(req.code, lang=req.lang)
    enriched = _enrich_findings(raw_findings)
    summary = _summarize(enriched)
    posture = analyzer.compute_security_score(enriched)

    ai_result = None
    if req.run_ai:
        prompt = analyzer._build_code_prompt(raw_findings, req.code, req.lang)
        ai_result = _execute_ai(prompt)

    return {
        "language": req.lang,
        "summary": summary,
        "posture": posture,
        "findings": enriched,
        "ai_analysis": ai_result,
    }


@app.post("/api/scan/deps")
def scan_dependencies(req: CodeScanRequest):
    if not req.code.strip():
        raise HTTPException(status_code=400, detail="Dependency manifest cannot be empty")
    raw_findings = analyze_deps(req.code)
    enriched = _enrich_findings(raw_findings)
    return {
        "mode": "sca-dependencies",
        "summary": _summarize(enriched),
        "posture": analyzer.compute_security_score(enriched),
        "findings": enriched,
    }


@app.post("/api/export/sarif")
def export_sarif(req: AiAnalysisRequest):
    findings = req.findings or []
    return analyzer.generate_sarif(findings, target=req.lang or "CVEHunterAI-scan")


@app.post("/api/scan/http")
def scan_http(req: HttpScanRequest):
    if not req.request.strip():
        raise HTTPException(status_code=400, detail="HTTP request text cannot be empty")

    raw_findings = analyzer.analyze_http_request(req.request)
    enriched = _enrich_findings(raw_findings)
    summary = _summarize(enriched)

    ai_result = None
    if req.run_ai:
        prompt = analyzer._build_http_prompt(raw_findings, req.request)
        ai_result = _execute_ai(prompt)

    return {
        "mode": "http-request",
        "summary": summary,
        "findings": enriched,
        "ai_analysis": ai_result,
    }


@app.post("/api/scan/upload")
async def scan_upload(file: UploadFile = File(...), run_ai: bool = Form(False)):
    filename = file.filename or "unknown"
    ext = Path(filename).suffix.lower()

    with tempfile.TemporaryDirectory() as tmpdir:
        dest_path = Path(tmpdir) / filename
        with open(dest_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)

        # ZIP archive handling
        if ext == ".zip":
            extract_dir = Path(tmpdir) / "extracted"
            extract_dir.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(dest_path, "r") as zf:
                zf.extractall(extract_dir)

            results_by_file = analyzer.scan_directory(str(extract_dir), lang_hint="auto", verbose=False)
            all_findings = []
            file_breakdown = {}

            for fpath, ffindings in results_by_file.items():
                rel_path = str(Path(fpath).relative_to(extract_dir))
                enriched = _enrich_findings(ffindings)
                file_breakdown[rel_path] = enriched
                all_findings.extend(enriched)

            return {
                "archive": filename,
                "summary": _summarize(all_findings),
                "files_scanned": len(results_by_file),
                "findings_by_file": file_breakdown,
                "all_findings": all_findings,
            }

        # Single source or HTTP file
        content = dest_path.read_text(encoding="utf-8", errors="ignore")
        if ext in (".http", ".req"):
            raw_findings = analyzer.analyze_http_request(content)
        else:
            lang = analyzer.detect_language(filename)
            raw_findings = analyzer.analyze_code(content, lang=lang)

        enriched = _enrich_findings(raw_findings)
        return {
            "filename": filename,
            "summary": _summarize(enriched),
            "findings": enriched,
        }


@app.post("/api/ai/deep-analysis")
def deep_ai_analysis(req: AiAnalysisRequest):
    if req.prompt:
        prompt = req.prompt
    elif req.request_content:
        prompt = analyzer._build_http_prompt(req.findings or [], req.request_content)
    elif req.code:
        prompt = analyzer._build_code_prompt(req.findings or [], req.code, req.lang or "python")
    else:
        raise HTTPException(status_code=400, detail="Must provide code, request_content, or prompt")

    return _execute_ai(prompt)


@app.get("/api/cve/search")
def search_cve(q: str = Query(..., min_length=2, description="Search query: CVE ID, CWE ID (e.g. CWE-89), or keyword")):
    global cve_db
    results = search_cves_keyword(q, cve_db, limit=25)
    return {"query": q, "results": results, "total": len(results)}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)
