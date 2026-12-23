# WASPA Pro Architecture & Security Limitations

## 1. Component Architecture

| Component | Module | Responsibility |
|---|---|---|
| A. Target & Scope Manager | `waspa/scope.py`, `waspa/config.py` | URL normalization, hostname/subdomain matching, SSRF IP/DNS verification, redirect validation, structured config & JSON logging |
| B. Web Crawler | `waspa/crawler.py`, `waspa/http_client.py` | Depth-limited, concurrency-capped, rate-limited BFS crawl; `robots.txt`, `sitemap.xml`, `openapi.json` discovery; cancellation support |
| C. Endpoint Discovery | `waspa/discovery.py` | HTML links, pagination links, form actions, script references, JS fetch/route strings, OpenAPI routes, JSON response links |
| D. Parameter Discovery | `waspa/discovery.py` | Query strings (preserving duplicates), form/multipart metadata, nested JSON schemas, inferred path IDs, cookies, and auth headers |
| E. Parameter Intelligence | `waspa/intelligence.py` | 10-category taxonomy, likely application purpose, sensitivity, validation cues, confidence scoring, hypothesis framing |
| F. Input Behaviour Analyzer | `waspa/behaviour.py` | Controlled one-parameter-at-a-time baseline vs benign-value comparison (status, size, headers, DOM, JSON keys, error signatures, noise tolerance) |
| G. Vulnerability Assessment | `waspa/assessment.py`, `waspa/audit.py` | Modular checks for XSS reflection contexts, SQL error leakage, Open Redirect `Location` header, cookie/header posture, and safe manual hypotheses |
| H. Evidence Collection | `waspa/evidence.py` | Redacts credentials, tokens, JWTs, cookies, and sensitive query values before assembling `EvidencePackage` |
| I. Risk Scoring | `waspa/scoring.py` | Evidence-gated severity & CVSS v4.0 scoring; weak or name-only evidence cannot yield High/Critical ratings |
| J. AI Reasoning Layer | `waspa/ai_analyzer.py` | Deterministic fallback + optional OpenAI-compatible structured JSON reasoning treating all target text as untrusted data |
| K. Reporting Engine | `waspa/reporting.py` | Exports JSON, CSV, XLSX (multi-sheet), HTML, and pure-Python PDF |
| L. API & Persistence | `waspa/api.py`, `waspa/database.py` | FastAPI endpoints, background execution with status/cancel, SQLite scan history & authorization audit log |
| M. CLI & Web Dashboard | `waspa/cli.py`, `frontend/src/*` | Multi-command CLI (`scan`, `discover`, `parameters`, `analyze`, `report`, `history`, `config`) and 6-tab React/TypeScript UI |

## 2. Public Internet Connectivity & SSRF Controls

- Dashboard hosting origin (`127.0.0.1:5173` or deployed host) is decoupled from scanned target hosts.
- When `WASPA_REQUIRE_ALLOWLIST=false` (default), public `http://` and `https://` targets are permitted after explicit authorization confirmation.
- Before requesting any non-allowlisted host, `waspa/scope.py` resolves DNS via `socket.getaddrinfo` and rejects loopback (`127.0.0.0/8`, `::1`), RFC 1918 private ranges, CGNAT, link-local / cloud metadata (`169.254.169.254`), multicast, reserved, and unspecified addresses.
- TLS certificate verification (`verify=True`) is enabled by default.
- Cross-origin redirects and out-of-scope crawled links are never followed.

## 3. Security Limitations

1. **Authorization is required:** Only assess targets you own or have explicit written permission to test.
2. **Non-destructive boundary:** WASPA Pro does not submit state-changing forms, run exploit payloads, brute-force logins, read server files, or run cross-account IDOR tests.
3. **DNS Rebinding Window:** Although DNS is re-checked before each request in `SafeHttpClient`, Python `requests` performs its own socket lookup unless paired with network egress firewall rules in multi-tenant deployments.
4. **No single-name verdicts:** Parameter classifications (`user_id`, `price`, `file`, `q`, etc.) are hypotheses, not vulnerability confirmations.
