# Domain Intelligence & Historical Registration API Documentation

All endpoints require the `X-API-Key` header when `WASPA_API_KEY` is configured.

## 1. Run or Retrieve Analysis
- `POST /api/domain/analyze`
  - Body: `{"target": "https://example.com", "dkim_selectors": ["default"], "resolve_subdomains": true, "probe_subdomain_http": false, "max_subdomains": 50, "force_refresh": false}`
  - Returns the full `DomainIntelligenceReport` JSON containing `scan_id`, `overview`, `registration`, `registrant`, `whois_snapshots`, `history`, `dns`, `hosting`, `certificates`, `subdomains`, `reputation`, `timeline`, `data_sources`, and `limitations`.
- `GET /api/domain/jobs?limit=25`
  - Lists recent domain analysis jobs stored in SQLite/PostgreSQL.
- `GET /api/domain/report/{scan_id}?format=json|csv|pdf`
  - Downloads a complete Domain Intelligence report in `json`, `csv`, or `pdf`.

## 2. Section Endpoints (`{domain}`)
Each `GET /api/domain/{domain}/...` route loads the latest persisted record for `{domain}`, or executes a fresh lookup if no prior record exists:
- `GET /api/domain/{domain}/overview`
- `GET /api/domain/{domain}/registration`
- `GET /api/domain/{domain}/registrant`
- `GET /api/domain/{domain}/whois`
- `GET /api/domain/{domain}/history`
- `GET /api/domain/{domain}/dns`
- `GET /api/domain/{domain}/hosting`
- `GET /api/domain/{domain}/certificates`
- `GET /api/domain/{domain}/subdomains`
- `GET /api/domain/{domain}/reputation`
- `GET /api/domain/{domain}/timeline`

## 3. Data Classification Rules
Every attribute is classified as one of:
- `Verified`
- `Observed`
- `Historical`
- `Inferred`
- `Unavailable`
- `Redacted`
- `Conflicting`

Date-only values from registries/WHOIS never fabricate an hour/minute (`precision: "date_only"`).
