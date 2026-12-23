import { useEffect, useState } from "react";
import { API_BASE, API_KEY, authHeaders, readJsonSafe } from "./api";
import DomainIntelView from "./domain/DomainIntelView";
import type {
  AuditItem,
  ConfigInfo,
  HistoryItem,
  ScanMode,
  ScanResult,
} from "./types";

type ModuleView = "parameters" | "domain_intel";
type TabId = "overview" | "endpoints" | "intelligence" | "findings" | "history" | "settings";

const EXPORT_FORMATS = ["json", "csv", "xlsx", "html", "pdf"] as const;

export default function App() {
  const [moduleView, setModuleView] = useState<ModuleView>("parameters");
  const [tab, setTab] = useState<TabId>("overview");
  const [urls, setUrls] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [scanMode, setScanMode] = useState<ScanMode>("safe");
  const [includeSubdomains, setIncludeSubdomains] = useState(false);
  const [crawl, setCrawl] = useState(true);
  const [maxDepth, setMaxDepth] = useState(2);
  const [maxPages, setMaxPages] = useState(10);
  const [delaySeconds, setDelaySeconds] = useState(1.0);
  const [timeoutSeconds, setTimeoutSeconds] = useState(10);
  const [browser, setBrowser] = useState(false);
  const [runAi, setRunAi] = useState(false);
  const [customHeaderName, setCustomHeaderName] = useState("");
  const [customHeaderValue, setCustomHeaderValue] = useState("");

  const [busy, setBusy] = useState(false);
  const [progressText, setProgressText] = useState("");
  const [error, setError] = useState("");
  const [scanId, setScanId] = useState("");
  const [results, setResults] = useState<ScanResult[]>([]);
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [config, setConfig] = useState<ConfigInfo | null>(null);
  const [auditLogs, setAuditLogs] = useState<AuditItem[]>([]);
  const [apiOnline, setApiOnline] = useState<boolean | null>(null);
  const [endpointSearch, setEndpointSearch] = useState("");
  const [intelSearch, setIntelSearch] = useState("");
  const [findingSearch, setFindingSearch] = useState("");

  async function refreshMetadata() {
    try {
      const h = await fetch(`${API_BASE}/health`);
      setApiOnline(h.ok);
      if (!h.ok) return;
      const [histRes, cfgRes, auditRes] = await Promise.all([
        fetch(`${API_BASE}/api/scans?limit=30`, { headers: authHeaders(false) }),
        fetch(`${API_BASE}/api/config`, { headers: authHeaders(false) }),
        fetch(`${API_BASE}/api/audit?limit=30`, { headers: authHeaders(false) }),
      ]);
      if (histRes.status === 401 || cfgRes.status === 401) {
        setError("API key mismatch: verify WASPA_API_KEY and VITE_WASPA_API_KEY.");
        return;
      }
      if (histRes.ok) {
        const d = await histRes.json();
        const items: HistoryItem[] = d.items || [];
        setHistory(items);
        if (results.length === 0 && items.length > 0 && items[0].scan_id) {
          const latestRes = await fetch(`${API_BASE}/api/scans/${items[0].scan_id}`, {
            headers: authHeaders(false),
          });
          if (latestRes.ok) {
            const latestData = await latestRes.json();
            setScanId(latestData.scan_id || items[0].scan_id);
            setResults(latestData.results || []);
          }
        }
      }
      if (cfgRes.ok) {
        setConfig(await cfgRes.json());
      }
      if (auditRes.ok) {
        const a = await auditRes.json();
        setAuditLogs(a.items || []);
      }
    } catch {
      setApiOnline(false);
    }
  }

  useEffect(() => {
    refreshMetadata();
  }, []);

  async function pollUntilDone(activeScanId: string, totalTargets: number) {
    while (true) {
      await new Promise((resolve) => setTimeout(resolve, 650));
      const res = await fetch(`${API_BASE}/api/scans/${activeScanId}/status`, {
        headers: authHeaders(false),
      });
      const st = await readJsonSafe<{
        status: string;
        completed_targets: number;
        total_targets: number;
        error?: string | null;
        results: ScanResult[];
      }>(res);
      setProgressText(
        `Status: ${st.status.toUpperCase()} (${st.completed_targets}/${st.total_targets || totalTargets} targets)`
      );
      if (st.status === "failed") {
        throw new Error(st.error || "Background assessment failed.");
      }
      if (st.status === "completed" || st.status === "cancelled") {
        setResults(st.results || []);
        return;
      }
    }
  }

  async function startScan() {
    setBusy(true);
    setError("");
    setResults([]);
    setScanId("");
    setProgressText("Validating scope and initializing assessment...");
    try {
      const targets = urls
        .split("\n")
        .map((x) => x.trim())
        .filter(Boolean);
      const customHeaders: Record<string, string> = {};
      if (customHeaderName.trim() && customHeaderValue.trim()) {
        customHeaders[customHeaderName.trim()] = customHeaderValue.trim();
      }
      const response = await fetch(`${API_BASE}/api/scans?async_mode=true`, {
        method: "POST",
        headers: authHeaders(true),
        body: JSON.stringify({
          urls: targets,
          authorized,
          scan_mode: scanMode,
          include_subdomains: includeSubdomains,
          crawl,
          max_depth: maxDepth,
          max_pages: maxPages,
          request_delay_seconds: delaySeconds,
          timeout_seconds: timeoutSeconds,
          reflection_check: scanMode !== "passive",
          browser,
          custom_headers: customHeaders,
          run_ai_analysis: runAi,
        }),
      });
      setApiOnline(true);
      const data = await readJsonSafe<{ scan_id: string }>(response);
      setScanId(data.scan_id);
      await pollUntilDone(data.scan_id, targets.length);
      await refreshMetadata();
    } catch (e) {
      if (e instanceof TypeError) {
        setApiOnline(false);
        setError(
          `Cannot reach API at ${API_BASE}. Ensure the FastAPI backend is running and CORS allows ${window.location.origin}.`
        );
      } else {
        setError(e instanceof Error ? e.message : "Unknown error");
      }
    } finally {
      setBusy(false);
      setProgressText("");
    }
  }

  async function cancelActiveScan() {
    if (!scanId) return;
    try {
      await fetch(`${API_BASE}/api/scans/${scanId}/cancel`, {
        method: "POST",
        headers: authHeaders(false),
      });
      setProgressText("Cancelling scan cleanly...");
    } catch {
      // Status poll will reflect completion or error.
    }
  }

  async function openHtmlReport(id: string) {
    setError("");
    const win = window.open("", "_blank");
    try {
      const res = await fetch(`${API_BASE}/api/scans/${id}/report?format=html`, {
        headers: API_KEY ? { "X-API-Key": API_KEY } : {},
      });
      if (!res.ok) throw new Error(`Failed to open HTML report (HTTP ${res.status})`);
      const html = await res.text();
      if (win) {
        win.document.open();
        win.document.write(html);
        win.document.close();
      } else {
        const blob = new Blob([html], { type: "text/html;charset=utf-8" });
        const href = URL.createObjectURL(blob);
        window.open(href, "_blank", "noopener,noreferrer");
      }
    } catch (e) {
      if (win) win.close();
      setError(e instanceof Error ? e.message : "Could not open HTML report.");
    }
  }

  async function loadSavedScan(id: string) {
    setError("");
    try {
      const res = await fetch(`${API_BASE}/api/scans/${id}`, {
        headers: authHeaders(false),
      });
      const data = await readJsonSafe<{ scan_id: string; results: ScanResult[] }>(res);
      setScanId(data.scan_id);
      setResults(data.results || []);
      setTab("overview");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not load scan.");
    }
  }

  async function runAiOnCurrentScan() {
    if (!scanId) return;
    setError("");
    try {
      const res = await fetch(`${API_BASE}/api/scans/${scanId}/analyze?use_llm=true`, {
        method: "POST",
        headers: authHeaders(false),
      });
      const data = await readJsonSafe<{ results: ScanResult[] }>(res);
      setResults(data.results || []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Parameter analysis failed.");
    }
  }

  async function download(format: string) {
    if (!scanId) return;
    try {
      const res = await fetch(`${API_BASE}/api/scans/${scanId}/report?format=${format}`, {
        headers: API_KEY ? { "X-API-Key": API_KEY } : {},
      });
      if (!res.ok) throw new Error(`Export failed (HTTP ${res.status})`);
      const blob = await res.blob();
      const href = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = href;
      a.download = `waspa-report-${scanId.slice(0, 8)}.${format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(href);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Download failed");
    }
  }

  const allEndpoints = results.flatMap((r) => r.endpoints);
  const allParams = results.flatMap((r) => r.findings);
  const allIntel = results.flatMap((r) => r.intelligence);
  const allVulns = results.flatMap((r) => r.vulnerability_findings);
  const allAi = results.flatMap((r) => r.ai_analyses);
  const filteredEndpoints = allEndpoints.filter(
    (ep) =>
      !endpointSearch.trim() ||
      ep.endpoint.toLowerCase().includes(endpointSearch.toLowerCase()) ||
      ep.source.toLowerCase().includes(endpointSearch.toLowerCase()) ||
      ep.method.toLowerCase().includes(endpointSearch.toLowerCase())
  );
  const filteredIntel = allIntel.filter(
    (pi) =>
      !intelSearch.trim() ||
      pi.name.toLowerCase().includes(intelSearch.toLowerCase()) ||
      pi.category.toLowerCase().includes(intelSearch.toLowerCase()) ||
      pi.endpoint.toLowerCase().includes(intelSearch.toLowerCase())
  );
  const filteredVulns = allVulns.filter(
    (vf) =>
      !findingSearch.trim() ||
      vf.finding_name.toLowerCase().includes(findingSearch.toLowerCase()) ||
      vf.category.toLowerCase().includes(findingSearch.toLowerCase()) ||
      vf.endpoint.toLowerCase().includes(findingSearch.toLowerCase()) ||
      (vf.parameter || "").toLowerCase().includes(findingSearch.toLowerCase())
  );
  const severityCounts = allVulns.reduce<Record<string, number>>((acc, item) => {
    acc[item.severity] = (acc[item.severity] || 0) + 1;
    return acc;
  }, {});

  return (
    <main className="shell">
      <header className="topbar">
        <div className="brand">
          <div className="logo">W</div>
          <div>
            <h1>
              WASPA <span>PRO</span>
            </h1>
            <p>Web Application Security Parameter Analyzer</p>
          </div>
        </div>
        <div className="headerRight">
          <div className="moduleSwitch">
            <button
              className={moduleView === "parameters" ? "tab active" : "tab"}
              onClick={() => setModuleView("parameters")}
            >
              Parameter Analyzer
            </button>
            <button
              className={moduleView === "domain_intel" ? "tab active" : "tab"}
              onClick={() => setModuleView("domain_intel")}
            >
              Domain Intelligence
            </button>
          </div>
          <span className={apiOnline === false ? "statusBadge offline" : "statusBadge online"}>
            {apiOnline === null ? "● CHECKING API…" : apiOnline ? "● API READY" : "● API OFFLINE"}
          </span>
        </div>
      </header>

      {moduleView === "domain_intel" ? (
        <div key="domain_intel" className="mt-4 viewTransition">
          <DomainIntelView />
        </div>
      ) : (
        <div key="parameters" className="viewTransition">
      <nav className="tabs">
        {(
          [
            ["overview", "Overview"],
            ["endpoints", `Endpoints (${allEndpoints.length})`],
            ["intelligence", `Parameter Intelligence (${allIntel.length})`],
            ["findings", `Findings (${allVulns.length})`],
            ["history", `Scan History (${history.length})`],
            ["settings", "Settings & Audit"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            className={tab === id ? "tab active" : "tab"}
            onClick={() => setTab(id)}
          >
            {label}
          </button>
        ))}
      </nav>

      {error && <div className="errorBanner">{error}</div>}

      <div key={tab} className="viewTransition">
      {tab === "overview" && (
        <>
          <section className="workspace">
            <div className="panel scanPanel">
              <div className="panelTitle">
                <div>
                  <small>01 / TARGET & SCOPE CONFIGURATION</small>
                  <h3>New Security Parameter Assessment</h3>
                </div>
              </div>

              <label>
                Target Public or Local Authorized URLs{" "}
                <small>ONE PER LINE · HTTP / HTTPS</small>
              </label>
              <textarea
                rows={4}
                value={urls}
                onChange={(e) => setUrls(e.target.value)}
                placeholder={"https://example.com\nhttps://staging.yourcompany.com/search?q=demo"}
              />

              <div className="gridOpts">
                <label className="field">
                  Scan Mode
                  <select value={scanMode} onChange={(e) => setScanMode(e.target.value as ScanMode)}>
                    <option value="passive">Mode A: Passive Discovery</option>
                    <option value="safe">Mode B: Safe Assessment (Baseline Diff)</option>
                  </select>
                </label>
                <label className="field">
                  Max Pages
                  <select value={maxPages} onChange={(e) => setMaxPages(Number(e.target.value))}>
                    {[5, 10, 15, 20, 30, 50].map((n) => (
                      <option key={n} value={n}>
                        {n}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="field">
                  Max Depth
                  <select value={maxDepth} onChange={(e) => setMaxDepth(Number(e.target.value))}>
                    {[1, 2, 3, 4, 5].map((n) => (
                      <option key={n} value={n}>
                        {n}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="field">
                  Delay (s)
                  <input
                    type="number"
                    min={0}
                    max={10}
                    step={0.25}
                    value={delaySeconds}
                    onChange={(e) => setDelaySeconds(Number(e.target.value))}
                  />
                </label>
              </div>

              <div className="options">
                <label className="toggle">
                  <input type="checkbox" checked={crawl} onChange={(e) => setCrawl(e.target.checked)} />
                  Crawl same-scope links
                </label>
                <label className="toggle">
                  <input
                    type="checkbox"
                    checked={includeSubdomains}
                    onChange={(e) => setIncludeSubdomains(e.target.checked)}
                  />
                  Include target subdomains
                </label>
                <label className="toggle">
                  <input type="checkbox" checked={browser} onChange={(e) => setBrowser(e.target.checked)} />
                  Render JS (Playwright)
                </label>
                <label className="toggle">
                  <input type="checkbox" checked={runAi} onChange={(e) => setRunAi(e.target.checked)} />
                  LLM reasoning (if configured)
                </label>
              </div>

              <label className="authConfirm">
                <input
                  type="checkbox"
                  checked={authorized}
                  onChange={(e) => setAuthorized(e.target.checked)}
                />
                <span>
                  I confirm that I own the target or have explicit written authorization to assess it.
                  Private/loopback/metadata IPs are blocked for public URLs.
                </span>
              </label>

              <div className="actionRow">
                <button
                  className="primary"
                  disabled={busy || !urls.trim() || !authorized}
                  onClick={startScan}
                >
                  {busy ? "ASSESSMENT RUNNING…" : "START ASSESSMENT →"}
                </button>
                {busy && scanId && (
                  <button className="dangerBtn" onClick={cancelActiveScan}>
                    CANCEL SCAN
                  </button>
                )}
              </div>
              {progressText && <p className="progress">{progressText}</p>}
            </div>

            <aside className="panel summaryPanel">
              <small>02 / LIVE OVERVIEW</small>
              <h3>Assessment Telemetry</h3>
              <div className="statsGrid">
                <div>
                  <strong>{results.length}</strong>
                  <span>Targets</span>
                </div>
                <div>
                  <strong>{allEndpoints.length}</strong>
                  <span>Endpoints</span>
                </div>
                <div>
                  <strong>{allParams.length}</strong>
                  <span>Parameters</span>
                </div>
                <div>
                  <strong>{allVulns.length}</strong>
                  <span>Findings</span>
                </div>
              </div>
              <h4>Severity Distribution</h4>
              <div className="sevBars">
                {(["Critical", "High", "Medium", "Low", "Informational"] as const).map((sev) => (
                  <div key={sev} className="sevRow">
                    <span>{sev}</span>
                    <b>{severityCounts[sev] || 0}</b>
                  </div>
                ))}
              </div>
              {scanId && (
                <div className="exportGroup">
                  <small>EXPORT REPORT ({scanId.slice(0, 8)})</small>
                  <div className="exports">
                    {EXPORT_FORMATS.map((fmt) => (
                      <button key={fmt} onClick={() => download(fmt)}>
                        {fmt.toUpperCase()}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </aside>
          </section>

          {results.map((r, i) => (
            <section className="panel targetSummary" key={i}>
              <div className="targetHead">
                <div>
                  <b>{r.target}</b>
                  <p>
                    {r.title || "Untitled"} · {r.tls_status} · {r.pages_visited.length} pages ·{" "}
                    {r.elapsed_seconds}s
                  </p>
                </div>
                <span className="http">{r.status_code ?? "ERR"}</span>
              </div>
              {r.errors.map((err, j) => (
                <p className="errorText" key={j}>
                  {err}
                </p>
              ))}
              {r.observations.slice(0, 8).map((obs, j) => (
                <p className="observation" key={j}>
                  ↳ {obs}
                </p>
              ))}
            </section>
          ))}
        </>
      )}

      {tab === "endpoints" && (
        <section className="panel">
          <div className="panelTitle">
            <div>
              <small>ENDPOINT EXPLORER</small>
              <h3>Discovered Endpoints ({allEndpoints.length})</h3>
            </div>
            {allEndpoints.length > 0 && (
              <input
                className="textInput"
                style={{ maxWidth: 280 }}
                placeholder="Filter endpoints, method, source..."
                value={endpointSearch}
                onChange={(e) => setEndpointSearch(e.target.value)}
              />
            )}
          </div>
          <div className="tableWrap">
            <table>
              <thead>
                <tr>
                  <th>Method</th>
                  <th>Endpoint URL</th>
                  <th>Content Type</th>
                  <th>Discovery Source</th>
                  <th>Query Params</th>
                  <th>Form Fields</th>
                </tr>
              </thead>
              <tbody>
                {filteredEndpoints.length === 0 ? (
                  <tr>
                    <td colSpan={6}>
                      {allEndpoints.length === 0
                        ? "No endpoints discovered yet. Run a scan or load one from Scan History."
                        : "No endpoints match your filter."}
                    </td>
                  </tr>
                ) : (
                  filteredEndpoints.map((ep, idx) => (
                    <tr key={idx}>
                      <td>
                        <code>{ep.method}</code>
                      </td>
                      <td>
                        <code>{ep.endpoint}</code>
                      </td>
                      <td>{ep.content_type || "—"}</td>
                      <td>{ep.source}</td>
                      <td>{ep.query_parameters.join(", ") || "—"}</td>
                      <td>{ep.form_fields.join(", ") || "—"}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {tab === "intelligence" && (
        <section className="panel">
          <div className="panelTitle">
            <div>
              <small>PARAMETER INTELLIGENCE ENGINE</small>
              <h3>Discovered Inputs & Behaviour Profiles ({allIntel.length})</h3>
            </div>
            <div className="actionRow">
              {allIntel.length > 0 && (
                <input
                  className="textInput"
                  style={{ maxWidth: 240 }}
                  placeholder="Filter parameter or risk..."
                  value={intelSearch}
                  onChange={(e) => setIntelSearch(e.target.value)}
                />
              )}
              {scanId && (
                <button className="secondaryBtn" onClick={runAiOnCurrentScan}>
                  REFRESH PARAMETER REASONING
                </button>
              )}
            </div>
          </div>
          <div className="tableWrap">
            <table>
              <thead>
                <tr>
                  <th>Parameter</th>
                  <th>Location</th>
                  <th>Type</th>
                  <th>Category (Hypothesis)</th>
                  <th>Sensitivity</th>
                  <th>Likely Purpose</th>
                  <th>Potential Risks</th>
                  <th>Confidence</th>
                  <th>Behaviour Observations</th>
                </tr>
              </thead>
              <tbody>
                {filteredIntel.length === 0 ? (
                  <tr>
                    <td colSpan={9}>
                      {allIntel.length === 0
                        ? "No parameters discovered on the scanned pages yet. Try scanning a URL with query parameters (e.g. ?q=test) or HTML forms."
                        : "No parameters match your filter."}
                    </td>
                  </tr>
                ) : (
                  filteredIntel.map((pi, idx) => (
                    <tr key={idx}>
                      <td>
                        <b>{pi.name}</b>
                      </td>
                      <td>
                        {pi.location} ({pi.method})
                      </td>
                      <td>
                        {pi.observed_value_type} / {pi.data_format}
                      </td>
                      <td>{pi.category}</td>
                      <td>{pi.sensitivity}</td>
                      <td>{pi.likely_purpose}</td>
                      <td>{pi.related_vulnerabilities.join(", ")}</td>
                      <td>
                        {pi.confidence} ({pi.confidence_score})
                      </td>
                      <td>{pi.observed_behaviour.join(" ") || "Passive discovery only"}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {allAi.length > 0 && (
            <div className="reasoningGrid">
              <h4>Parameter Reasoning & Validation Hypotheses</h4>
              {allAi.map((item, idx) => (
                <article className="reasonCard" key={idx}>
                  <div className="reasonHead">
                    <b>
                      {item.parameter} <small>({item.location})</small>
                    </b>
                    <span className="chip">{item.source.toUpperCase()}</span>
                  </div>
                  <p>{item.security_hypothesis}</p>
                  <p className="muted">
                    <strong>Observed facts:</strong> {item.observed_facts.join(" ")}
                  </p>
                  <p className="muted">
                    <strong>Safe validation:</strong> {item.recommended_safe_validation}
                  </p>
                </article>
              ))}
            </div>
          )}
        </section>
      )}

      {tab === "findings" && (
        <section className="panel">
          <div className="panelTitle">
            <div>
              <small>VULNERABILITY & CONFIGURATION ASSESSMENT</small>
              <h3>Evidence-Backed Findings ({allVulns.length})</h3>
            </div>
            {allVulns.length > 0 && (
              <input
                className="textInput"
                style={{ maxWidth: 260 }}
                placeholder="Filter findings or category..."
                value={findingSearch}
                onChange={(e) => setFindingSearch(e.target.value)}
              />
            )}
          </div>
          {filteredVulns.length === 0 ? (
            <p className="empty">
              {allVulns.length === 0
                ? "No findings recorded yet. Run a scan or load one from Scan History."
                : "No findings match your filter."}
            </p>
          ) : (
            <div className="findingsList">
              {filteredVulns.map((vf, idx) => (
                <article className="findingCard" key={idx}>
                  <div className="findingHead">
                    <div>
                      <span className={`sevBadge sev-${vf.severity.toLowerCase()}`}>{vf.severity}</span>
                      <span className="statusPill">{vf.validation_status}</span>
                      <b>{vf.finding_name}</b>
                    </div>
                    <small>{vf.category}</small>
                  </div>
                  <p>
                    <strong>Endpoint:</strong> <code>{vf.endpoint}</code>{" "}
                    {vf.parameter && (
                      <>
                        · <strong>Parameter:</strong> <code>{vf.parameter}</code>
                      </>
                    )}
                  </p>
                  <p>
                    <strong>Evidence:</strong> {vf.evidence}
                  </p>
                  {vf.risk_score.cvss_v4_vector && (
                    <p className="muted">
                      <strong>CVSS v4.0:</strong> {vf.risk_score.cvss_v4_score} (
                      <code>{vf.risk_score.cvss_v4_vector}</code>)
                    </p>
                  )}
                  <p className="muted">
                    <strong>Limitations:</strong> {vf.limitations}
                  </p>
                  <p className="remediation">
                    <strong>Remediation:</strong> {vf.remediation}
                  </p>
                </article>
              ))}
            </div>
          )}
        </section>
      )}

      {tab === "history" && (
        <section className="panel">
          <div className="panelTitle">
            <div>
              <small>SCAN HISTORY</small>
              <h3>Saved Assessments</h3>
            </div>
          </div>
          <div className="tableWrap">
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Target</th>
                  <th>Mode</th>
                  <th>Status</th>
                  <th>Params</th>
                  <th>Findings</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {history.length === 0 ? (
                  <tr>
                    <td colSpan={7}>No saved scans yet.</td>
                  </tr>
                ) : (
                  history.map((h, idx) => (
                    <tr key={h.scan_id + idx}>
                      <td>{h.created_at}</td>
                      <td>
                        <code>{h.target}</code>
                      </td>
                      <td>{h.scan_mode || "safe"}</td>
                      <td>{h.status_code ?? "—"}</td>
                      <td>{h.findings_count ?? "—"}</td>
                      <td>{h.vulnerabilities_count ?? "—"}</td>
                      <td>
                        <div className="actionRow">
                          <button className="secondaryBtn" onClick={() => openHtmlReport(h.scan_id)}>
                            OPEN
                          </button>
                          <button className="secondaryBtn" onClick={() => loadSavedScan(h.scan_id)}>
                            LOAD
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {tab === "settings" && (
        <section className="workspace">
          <div className="panel">
            <small>ENGINE CONFIGURATION & SAFE CONTROLS</small>
            <h3>Runtime Policy</h3>
            {config ? (
              <ul className="policyList">
                <li>
                  Public URL mode:{" "}
                  <b>{config.require_allowlist ? "Restricted to WASPA_ALLOWED_HOSTS" : "Enabled (with SSRF guard)"}</b>
                </li>
                <li>
                  TLS verification: <b>{config.verify_tls ? "Enabled" : "Disabled"}</b>
                </li>
                <li>
                  Rate limit / timeout: <b>{config.request_delay_seconds}s delay</b> ·{" "}
                  <b>{config.timeout_seconds}s timeout</b>
                </li>
                <li>
                  Crawl limits: <b>{config.max_pages} pages</b> · <b>depth {config.max_depth}</b> ·{" "}
                  <b>{config.max_concurrency} workers</b>
                </li>
                <li>
                  Static allowlisted hosts: <code>{config.allowed_hosts.join(", ") || "none"}</code>
                </li>
                <li>
                  Optional LLM layer: <b>{config.ai_configured ? "Configured" : "Deterministic fallback"}</b>
                </li>
              </ul>
            ) : (
              <p className="empty">Connect to the backend API to view settings.</p>
            )}
            <h4>Optional Authorized Test Header (Mode C / Authenticated Scans)</h4>
            <div className="headerInputs">
              <input
                className="textInput"
                placeholder="Header name (e.g. Authorization)"
                value={customHeaderName}
                onChange={(e) => setCustomHeaderName(e.target.value)}
              />
              <input
                className="textInput"
                type="password"
                placeholder="Header value (kept in memory only)"
                value={customHeaderValue}
                onChange={(e) => setCustomHeaderValue(e.target.value)}
              />
            </div>
            <label className="field" style={{ marginTop: 12 }}>
              Request Timeout (seconds)
              <input
                type="number"
                min={1}
                max={60}
                value={timeoutSeconds}
                onChange={(e) => setTimeoutSeconds(Number(e.target.value))}
              />
            </label>
          </div>

          <div className="panel">
            <small>AUTHORIZATION TRAIL</small>
            <h3>Audit Log</h3>
            <div className="tableWrap">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Action</th>
                    <th>Mode</th>
                    <th>Targets</th>
                    <th>Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {auditLogs.length === 0 ? (
                    <tr>
                      <td colSpan={5}>No audit entries yet.</td>
                    </tr>
                  ) : (
                    auditLogs.map((a, idx) => (
                      <tr key={idx}>
                        <td>{a.created_at}</td>
                        <td>{a.action}</td>
                        <td>{a.scan_mode}</td>
                        <td>{a.targets.join(", ")}</td>
                        <td>{a.outcome}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      )}
      </div>
        </div>
      )}

      <footer>
        <b>WASPA PRO</b> · Modular, evidence-driven web security assessment platform · Only assess systems you own or have permission to test. · <b>@bhattacharyaparnab</b>
      </footer>
    </main>
  );
}
