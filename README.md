# WASPA Pro — Web Application Security Parameter Analyzer (v2.1)

WASPA Pro is a modular, evidence-driven web application security assessment platform supporting **authorized public HTTP/HTTPS targets** as well as local lab environments.

## Core Capabilities
- **Target & Scope Safety Engine**: HTTP/HTTPS validation, explicit authorization confirmation, audit logging, SSRF IP/DNS blocking (loopback, private, link-local, metadata, multicast), subdomain toggle, redirect destination validation, rate limiting, depth/page ceilings, and scan cancellation.
- **Multi-Source Discovery**: URL query strings (preserving repeated params), HTML forms & multipart metadata, nested JSON schemas, inferred numeric/UUID path IDs, cookies, headers, OpenAPI/Swagger specs, `robots.txt`, `sitemap.xml`, pagination links, JS references, and optional Playwright same-scope network capture.
- **Parameter Intelligence Engine**: Classifies parameters across 10 security categories, infers application purpose and sensitivity, and pairs hypotheses with observed behaviour evidence.
- **Behaviour Differential Engine**: Compares baseline vs single-parameter benign probe responses (status, size, headers, HTML DOM signature, JSON keys, error patterns, and dynamic-noise filtering).
- **Modular Vulnerability Assessment & Risk Scoring**: Non-destructive checks for XSS reflection contexts, SQL error leakage, Open Redirect `Location` headers, security headers, cookie attributes, and evidence-gated severity / CVSS v4.0 scoring.
- **Optional AI Reasoning Layer**: Deterministic evidence-grounded fallback plus optional OpenAI-compatible structured JSON reasoning (treating target content strictly as untrusted data).
- **Reporting & Interfaces**: JSON, CSV, multi-sheet XLSX, HTML, and PDF exports; FastAPI REST API; 6-tab React + TypeScript dashboard; and full CLI.

## Requirements
- Python 3.11+ (3.12+ recommended)
- Node.js 20+

## Installation

### 1. Backend
```powershell
cd WASPA_Pro
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
# Optional JavaScript DOM & browser network discovery:
pip install playwright
playwright install chromium
```

Copy `.env.example` to `.env` and review configuration:
- `WASPA_REQUIRE_ALLOWLIST=false` enables assessing authorized public HTTP/HTTPS targets (with SSRF protection blocking non-public IPs). Set to `true` to restrict scanning strictly to `WASPA_ALLOWED_HOSTS`.
- `WASPA_ALLOWED_HOSTS=localhost,127.0.0.1` allows local lab testing alongside public targets.
- `WASPA_API_KEY` secures the FastAPI endpoints with `X-API-Key`.

Start the API:
```powershell
uvicorn waspa.api:app --host 127.0.0.1 --port 8765
```
*(Port `8000` can also be used unless reserved by Windows Hyper-V/WinNAT; match `VITE_WASPA_API_URL` in `frontend/.env`.)*

### 2. Frontend Dashboard
```powershell
cd WASPA_Pro\frontend
npm install
npm run dev
```
Set `frontend/.env`:
```env
VITE_WASPA_API_URL=http://127.0.0.1:8765
VITE_WASPA_API_KEY=change-this-local-key
```
Open `http://127.0.0.1:5173`.

## Scan Modes
- **Mode A (`passive`)**: Crawls permitted pages, discovers endpoints/parameters, inspects headers/cookies, generates parameter intelligence. Sends no parameter comparison probes.
- **Mode B (`safe`)**: Runs Mode A plus controlled baseline-vs-benign-value differential analysis, reflection context checks, and safe `Location` header checks.
- **Mode C (`authorized`)**: Requires an explicit authorization note and supports optional custom test headers for authorized test environments.

## CLI Usage
```powershell
python -m waspa.cli config
python -m waspa.cli discover --target https://example.com --authorized
python -m waspa.cli scan --target https://example.com --authorized --mode safe --crawl --format html --output report.html
python -m waspa.cli scan --scope scope.example.json --format pdf --output report.pdf
python -m waspa.cli parameters --scan-id <SCAN_ID>
python -m waspa.cli analyze --scan-id <SCAN_ID>
python -m waspa.cli report --scan-id <SCAN_ID> --format xlsx --output report.xlsx
python -m waspa.cli history
```

## API Endpoints
- `GET /health`
- `GET /api/config`
- `GET /api/audit`
- `POST /api/scans?async_mode=true|false`
- `GET /api/scans/{scan_id}/status`
- `POST /api/scans/{scan_id}/cancel`
- `GET /api/scans/{scan_id}`
- `GET /api/scans?limit=50`
- `POST /api/scans/{scan_id}/analyze?use_llm=true|false`
- `GET /api/scans/{scan_id}/report?format=json|csv|xlsx|html|pdf`

## Documentation & Tests
- Parameter Analyzer architecture & limitations: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Sample Parameter Analyzer JSON output: [docs/SAMPLE_REPORT.json](docs/SAMPLE_REPORT.json)
- Domain Intelligence & WHOIS History API docs: [docs/DOMAIN_INTEL_API.md](docs/DOMAIN_INTEL_API.md)
- Sample Domain Intelligence (`example.com`) JSON output: [docs/SAMPLE_DOMAIN_REPORT_example_com.json](docs/SAMPLE_DOMAIN_REPORT_example_com.json)
- Run automated tests:
```powershell
pytest -q
```

## Domain Intelligence & Historical Registration Analyzer
Switch to **Domain Intelligence** in the top navigation bar of the dashboard (or call `/api/domain/...`) to inspect any public domain or URL:
- **Registration & Privacy-Respecting Contacts**: Authoritative IANA bootstrap + Registry RDAP (`python-whois` supplementary cross-check), UTC + local timestamps without fabricating times on date-only records, and `Redacted`/`Unavailable`/`Conflicting` labels.
- **Historical WHOIS & Snapshots**: Appends snapshots across 13 SQLAlchemy tables (`domains`, `registration_records`, `registrant_records`, `whois_snapshots`, `historical_dns_records`, `nameserver_history`, `ip_history`, `certificate_records`, `subdomain_records`, `reputation_records`, `timeline_events`, `data_sources`, `analysis_jobs`) and supports optional external historical WHOIS/Passive DNS APIs.
- **DNS, IP/Hosting, TLS/CT, Passive Subdomains & Reputation**: `dnspython` record/SPF/DMARC/DKIM/DNSSEC analysis, IP RDAP + reverse DNS + cloud identification, live X.509 (`cryptography`) + `crt.sh` Certificate Transparency history, passive subdomain listing, URLhaus + optional VirusTotal reputation, interactive timeline, Recharts visualizations, and JSON/CSV/PDF exports.
