# 🕵️ CVEHunterAI v2.5

[![Live Website](https://img.shields.io/badge/Live%20Website-cvehunterai--app.web.app-brightgreen?style=for-the-badge&logo=firebase)](https://cvehunterai-app.web.app)
![Test Status](https://img.shields.io/badge/tests-58%20passed-brightgreen)
![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Web Platform](https://img.shields.io/badge/Web%20UI-FastAPI%20%2B%20Firebase-cyan)
![AI](https://img.shields.io/badge/AI-Gemini%202.5%20Flash%20%2B%20Mistral-orange)

> **Advanced Hybrid SAST & AI Security Platform for All Types of Code & Vulnerabilities**  
> Combines static heuristic engines across 9 programming languages, Semgrep, NVD CVE database lookups, and deep AI security audits with automated exploit PoC and remediation generation.

---

## 🌐 Live Web Platform (Accessible Worldwide)

The project is hosted and live globally on **Google Firebase Cloud Hosting**:

🔗 **Live Global URL:** **[https://cvehunterai-app.web.app](https://cvehunterai-app.web.app)**  
🔗 **Mirror URL:** **[https://cvehunterai-app.firebaseapp.com](https://cvehunterai-app.firebaseapp.com)**  
🔗 **Firebase Console:** [https://console.firebase.google.com/project/cvehunterai-app/overview](https://console.firebase.google.com/project/cvehunterai-app/overview)

Anyone in the world can open the link above and start scanning code instantly!

### Run Locally or Self-Host:
```sh
# Start local web platform (accessible at http://localhost:8000)
python run_web.py

# Launch with instant live public HTTPS tunnel:
python run_web.py --share
```

### ✨ Web Platform Capabilities:
- 💻 **Interactive Code Vulnerability Scanner:** Paste code or pick from 1-click vulnerable test samples.
- 📁 **Drag-and-Drop File & ZIP Upload:** Scan single source files or entire multi-file project `.zip` archives.
- 🌐 **HTTP Request & API Inspector:** Test raw HTTP streams for SQLi, XSS, SSRF, IDOR, path traversal, and missing headers.
- 🔎 **Live CVE & CWE Intelligence Search:** Instant querying across 850+ NVD CVE database entries with CVSS scores.
- 🤖 **AI Exploit PoC & Patch Generator:** Deep security assessment, remediation diffs, and security checklists.
- 📊 **One-Click Security Reports:** Export audit reports in JSON, Markdown, or print to PDF.

---

## 🛡️ Supported Languages & Vulnerability Coverage

| Language | Extensions | Key Vulnerability Classes Detected |
|---|---|---|
| **Python** | `.py` | Insecure Deserialization (`pickle`/`marshal`), Unsafe YAML (`yaml.load`), Code Execution (`eval`/`exec`), Command Injection (`os.system`/`subprocess shell=True`), Hardcoded Secrets, Weak Hashes, Insecure Random, Debug Mode, SSL verification disabled |
| **JavaScript / TypeScript** | `.js`, `.ts`, `.jsx`, `.tsx` | DOM XSS (`innerHTML`/`outerHTML`/`document.write`), `eval()` / `new Function()`, localStorage/sessionStorage credentials, React `dangerouslySetInnerHTML`, postMessage without origin verification, Prototype Pollution, Insecure CORS (`*`), Node.js SQL injection |
| **PHP** | `.php` | SQL Injection (`mysqli_query`, PDO concatenation), Remote Code Execution (`eval`, `assert`), Command Injection (`shell_exec`, `system`), Reflected XSS, LFI/RFI (`include $_GET`), Insecure Deserialization, Weak Cryptography, Open Redirect, CSRF risk |
| **HTML** | `.html`, `.htm` | `javascript:` URI XSS, Inline event handlers, Missing CSRF tokens on POST forms, Reverse Tabnapping (`target="_blank"` without `rel="noopener"`), Mixed content, Missing Subresource Integrity (SRI), Sensitive comments |
| **Java** | `.java` | SQL Injection concatenation, Command Injection (`Runtime.exec`, `ProcessBuilder`), JNDI / Log4j RCE (`InitialContext.lookup`), Java Deserialization (`readObject`, `XMLDecoder`), XXE Injection, Path Traversal, Weak Hashes, Spring SPEL Injection, Disabled SSL |
| **C / C++** | `.c`, `.cpp`, `.h` | Buffer Overflows (`strcpy`, `strcat`, `sprintf`), Unsafe `gets()`, Format String Vulnerability (`printf(var)`), Command Injection (`system`, `popen`), Insecure temp files (`tmpnam`), Unbounded `scanf`, Malloc integer overflow |
| **Go (Golang)** | `.go` | SQL injection (`fmt.Sprintf`), Shell Command Injection (`exec.Command("sh", ...)`), Unescaped template HTML XSS (`template.HTML`), Disabled TLS verification (`InsecureSkipVerify: true`), SSRF, Path traversal, Insecure random |
| **Solidity / Web3** | `.sol` | Reentrancy attacks (`.call{value: ...}` before state reset), `tx.origin` authorization flaw, Unchecked `send()` return value, Dangerous `selfdestruct` / `suicide`, Arbitrary `delegatecall`, Block timestamp dependency, Floating pragma |
| **Bash / Shell** | `.sh`, `.bash` | Pipe to shell (`curl \| bash`), Unsafe `eval $var`, Predictable temp files in `/tmp`, Hardcoded tokens, Wildcard injection (`chmod *`), Insecure sudoers rules |
| **HTTP / API** | `.http`, `.req` | SQL Injection, XSS, Path Traversal, Command Injection, SSRF, Missing HSTS / CSP / X-Frame-Options / Permissions-Policy headers, Insecure Cookies |

---

## 🚀 Quick Start (Local & CLI)

### 1. Installation
```sh
# Clone repository
git clone https://github.com/omdahikar/CVEhunter.git
cd CVEHunterAI

# Create and activate virtual environment
python -m venv venv
venv\Scripts\activate       # Windows
# source venv/bin/activate  # macOS / Linux

# Install dependencies
pip install -r requirements.txt
```

### 2. Configure API Keys (Optional for AI analysis)
```sh
cp .env.example .env
# Add your GEMINI_API_KEY or OPENROUTER_API_KEY
```

### 3. Run Web Dashboard
```sh
python run_web.py
# Open http://localhost:8000 in your browser
```

### 4. Run CLI Scanner
```sh
# Single file scan (offline)
python analyzer.py example_vulnerable.py --no-ai

# Scan entire directory recursively
python analyzer.py . --no-ai

# Inspect raw HTTP request file
python analyzer.py example.http --no-ai

# Export report to Markdown or JSON
python analyzer.py example_vulnerable.py --no-ai --output-file report.md
```

---

## 🐳 Cloud & Docker Deployment

### Run with Docker Compose
```sh
docker compose up -d
# Accessible on port 8000
```

### Free Cloud Deployment
- **Render.com**: Connect repository and select `render.yaml` for 1-click deployment.
- **Railway / Fly.io / Heroku**: Uses included `Procfile` and `Dockerfile` automatically.

---

## 🧪 Testing

Run the full automated test suite (58+ unit and integration tests):
```sh
python -m pytest -v
```

---

## 📜 License
MIT License. Built for security researchers, developers, and red/blue teams.
