import { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { API_BASE, API_KEY, authHeaders, readJsonSafe } from "../api";
import type { DomainIntelligenceReport, EvidenceStatus } from "./types";

type SectionTab =
  | "overview"
  | "registration"
  | "registrant"
  | "whois"
  | "history"
  | "dns"
  | "hosting"
  | "certificates"
  | "subdomains"
  | "reputation"
  | "timeline"
  | "sources";

type JobSummary = {
  scan_id: string;
  domain: string;
  fqdn: string;
  status: string;
  created_at: string;
  registrar?: string | null;
  primary_ips?: string[];
  subdomain_count?: number;
  certificate_count?: number;
  malicious_indicators_count?: number;
};

function statusBadgeClass(status: EvidenceStatus): string {
  switch (status) {
    case "Verified":
      return "bg-emerald-950/70 text-emerald-300 border-emerald-700/60";
    case "Observed":
      return "bg-cyan-950/70 text-cyan-300 border-cyan-700/60";
    case "Historical":
      return "bg-indigo-950/70 text-indigo-300 border-indigo-700/60";
    case "Inferred":
      return "bg-amber-950/70 text-amber-300 border-amber-700/60";
    case "Redacted":
      return "bg-purple-950/70 text-purple-300 border-purple-700/60";
    case "Conflicting":
      return "bg-rose-950/70 text-rose-300 border-rose-700/60";
    default:
      return "bg-slate-900 text-slate-400 border-slate-700";
  }
}

function StatusBadge({ status }: { status: EvidenceStatus }) {
  return (
    <span
      className={`inline-block rounded-full border px-2 py-0.5 font-mono text-[10px] ${statusBadgeClass(status)}`}
    >
      {status}
    </span>
  );
}

export default function DomainIntelView() {
  const [targetInput, setTargetInput] = useState("https://example.com");
  const [resolveSubdomains, setResolveSubdomains] = useState(true);
  const [probeSubdomainHttp, setProbeSubdomainHttp] = useState(false);
  const [maxSubdomains, setMaxSubdomains] = useState(250);
  const [forceRefresh, setForceRefresh] = useState(false);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [report, setReport] = useState<DomainIntelligenceReport | null>(null);
  const [jobs, setJobs] = useState<JobSummary[]>([]);
  const [section, setSection] = useState<SectionTab>("overview");

  const [dnsFilter, setDnsFilter] = useState("ALL");
  const [dnsSearch, setDnsSearch] = useState("");
  const [subSearch, setSubSearch] = useState("");
  const [subOnlyResolved, setSubOnlyResolved] = useState(false);
  const [timelineFilter, setTimelineFilter] = useState("ALL");
  const [expandedSnap, setExpandedSnap] = useState<number | null>(null);

  async function loadJobs() {
    try {
      const res = await fetch(`${API_BASE}/api/domain/jobs?limit=50`, {
        headers: authHeaders(false),
      });
      if (res.ok) {
        const d = await res.json();
        setJobs(d.items || []);
      }
    } catch {
      // Top-level health badge handles offline state.
    }
  }

  useEffect(() => {
    loadJobs();
  }, []);

  async function runAnalysis() {
    setBusy(true);
    setError("");
    try {
      const res = await fetch(`${API_BASE}/api/domain/analyze`, {
        method: "POST",
        headers: authHeaders(true),
        body: JSON.stringify({
          target: targetInput.trim(),
          resolve_subdomains: resolveSubdomains,
          probe_subdomain_http: probeSubdomainHttp,
          max_subdomains: maxSubdomains,
          force_refresh: forceRefresh,
        }),
      });
      const data = await readJsonSafe<DomainIntelligenceReport>(res);
      setReport(data);
      setSection("overview");
      await loadJobs();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Domain intelligence analysis failed.");
    } finally {
      setBusy(false);
    }
  }

  async function loadScanById(scanId: string) {
    setBusy(true);
    setError("");
    try {
      const fullRes = await fetch(`${API_BASE}/api/domain/report/${scanId}?format=json`, {
        headers: API_KEY ? { "X-API-Key": API_KEY } : {},
      });
      const fullData = await readJsonSafe<DomainIntelligenceReport>(fullRes);
      setReport(fullData);
      setSection("overview");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not load saved domain report.");
    } finally {
      setBusy(false);
    }
  }

  async function loadByDomain(domain: string) {
    setBusy(true);
    setError("");
    try {
      const res = await fetch(`${API_BASE}/api/domain/${encodeURIComponent(domain)}/overview`, {
        headers: authHeaders(false),
      });
      const ovData = await readJsonSafe<{ scan_id: string }>(res);
      await loadScanById(ovData.scan_id);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not load saved domain report.");
      setBusy(false);
    }
  }

  async function openHtmlReport(targetScanId?: string) {
    const id = targetScanId || report?.scan_id;
    if (!id) return;
    setError("");
    const win = window.open("", "_blank");
    try {
      const res = await fetch(`${API_BASE}/api/domain/report/${id}?format=html`, {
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

  async function exportReport(fmt: "json" | "csv" | "html" | "pdf", targetScanId?: string, targetDomain?: string) {
    const id = targetScanId || report?.scan_id;
    const dom = targetDomain || report?.domain || "domain";
    if (!id) return;
    try {
      const res = await fetch(`${API_BASE}/api/domain/report/${id}?format=${fmt}`, {
        headers: API_KEY ? { "X-API-Key": API_KEY } : {},
      });
      if (!res.ok) throw new Error(`Export failed (HTTP ${res.status})`);
      const blob = await res.blob();
      const href = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = href;
      a.download = `waspa-domain-${dom}.${fmt}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(href);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Export failed");
    }
  }

  const dnsTypeChartData = report
    ? Object.entries(
        report.dns.records.reduce<Record<string, number>>((acc, rec) => {
          acc[rec.record_type] = (acc[rec.record_type] || 0) + 1;
          return acc;
        }, {})
      ).map(([type, count]) => ({ type, count }))
    : [];

  const certYearChartData = report
    ? Object.entries(
        report.certificates.historical_certificates.reduce<Record<string, number>>((acc, cert) => {
          const year = cert.valid_from.utc_display.slice(0, 4);
          if (/^\d{4}$/.test(year)) {
            acc[year] = (acc[year] || 0) + 1;
          }
          return acc;
        }, {})
      )
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([year, count]) => ({ year, count }))
    : [];

  const filteredDns = report
    ? report.dns.records.filter(
        (r) =>
          (dnsFilter === "ALL" || r.record_type === dnsFilter) &&
          (!dnsSearch.trim() ||
            r.value.toLowerCase().includes(dnsSearch.toLowerCase()) ||
            r.name.toLowerCase().includes(dnsSearch.toLowerCase()))
      )
    : [];

  const filteredSubdomains = report
    ? report.subdomains.subdomains.filter(
        (s) =>
          (!subOnlyResolved || s.resolved_ips.length > 0) &&
          (!subSearch.trim() ||
            s.subdomain.toLowerCase().includes(subSearch.toLowerCase()) ||
            s.resolved_ips.some((ip) => ip.includes(subSearch.trim())))
      )
    : [];

  const uniqueSubdomainIps = report
    ? Array.from(new Set(report.subdomains.subdomains.flatMap((s) => s.resolved_ips))).sort()
    : [];

  const filteredTimeline = report
    ? report.timeline.filter(
        (ev) => timelineFilter === "ALL" || ev.category === timelineFilter
      )
    : [];

  const navTabs: [SectionTab, string][] = [
    ["overview", "Domain Overview"],
    ["registration", "Registration Details"],
    ["registrant", "Owner Information"],
    ["whois", "WHOIS / RDAP Records"],
    ["history", "Historical WHOIS"],
    ["dns", "DNS Intelligence"],
    ["hosting", "IP & Hosting"],
    ["certificates", "SSL / TLS Certificates"],
    ["subdomains", "Subdomains"],
    ["reputation", "Reputation"],
    ["timeline", "Historical Timeline"],
    ["sources", "Evidence & Sources"],
  ];

  return (
    <div className="space-y-4">
      <section className="panel">
        <div className="panelTitle">
          <div>
            <small>OSINT & REGISTRATION FORENSICS</small>
            <h3>Domain Intelligence & Historical Registration Analyzer</h3>
          </div>
          {report && (
            <div className="exports">
              {(["json", "csv", "html", "pdf"] as const).map((fmt) => (
                <button key={fmt} onClick={() => exportReport(fmt)}>
                  EXPORT {fmt.toUpperCase()}
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="grid gap-3 md:grid-cols-[1fr_auto] items-end mt-2">
          <label className="field">
            Domain Name or Website URL
            <input
              type="text"
              value={targetInput}
              onChange={(e) => setTargetInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") runAnalysis();
              }}
              placeholder="https://example.com or sub.example.com"
            />
          </label>
          <button
            className="primary h-[40px]"
            disabled={busy || !targetInput.trim()}
            onClick={runAnalysis}
          >
            {busy ? "COLLECTING OSINT…" : "ANALYZE DOMAIN →"}
          </button>
        </div>

        <div className="options mt-3">
          <label className="toggle">
            <input
              type="checkbox"
              checked={resolveSubdomains}
              onChange={(e) => setResolveSubdomains(e.target.checked)}
            />
            Resolve discovered subdomains (DNS A/AAAA)
          </label>
          <label className="toggle">
            <input
              type="checkbox"
              checked={probeSubdomainHttp}
              onChange={(e) => setProbeSubdomainHttp(e.target.checked)}
            />
            Check subdomain HTTPS availability (passive HEAD/TLS only)
          </label>
          <label className="toggle">
            <input
              type="checkbox"
              checked={forceRefresh}
              onChange={(e) => setForceRefresh(e.target.checked)}
            />
            Bypass cache (fresh lookup & new snapshot)
          </label>
          <label className="pages">
            Max subdomains
            <select value={maxSubdomains} onChange={(e) => setMaxSubdomains(Number(e.target.value))}>
              {[100, 250, 500, 1000].map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
          </label>
        </div>

        {jobs.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 mt-2">
            <small>RECENT DOMAINS:</small>
            {jobs.slice(0, 6).map((j) => (
              <button
                key={j.scan_id}
                className="secondaryBtn"
                onClick={() => loadByDomain(j.domain)}
              >
                {j.domain}
              </button>
            ))}
          </div>
        )}
      </section>

      {error && <div className="errorBanner">{error}</div>}

      <section className="panel">
        <div className="panelTitle">
          <div>
            <small>DOMAIN ANALYSIS HISTORY</small>
            <h3>Saved Domain Intelligence Scans ({jobs.length})</h3>
          </div>
          <button className="secondaryBtn" onClick={loadJobs}>
            REFRESH
          </button>
        </div>
        <div className="tableWrap">
          <table>
            <thead>
              <tr>
                <th>Timestamp (UTC)</th>
                <th>Domain / FQDN</th>
                <th>Registrar</th>
                <th>Primary IPs</th>
                <th>Subdomains</th>
                <th>Certs</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {jobs.length === 0 ? (
                <tr>
                  <td colSpan={7}>No saved domain intelligence scans yet.</td>
                </tr>
              ) : (
                jobs.map((j) => (
                  <tr key={j.scan_id}>
                    <td>{j.created_at}</td>
                    <td>
                      <b>{j.domain}</b>
                      {j.fqdn !== j.domain && <small className="block">{j.fqdn}</small>}
                    </td>
                    <td>{j.registrar || "—"}</td>
                    <td><code>{(j.primary_ips || []).join(", ") || "—"}</code></td>
                    <td>{j.subdomain_count ?? 0}</td>
                    <td>{j.certificate_count ?? 0}</td>
                    <td>
                      <div className="actionRow">
                        <button className="secondaryBtn" onClick={() => openHtmlReport(j.scan_id)}>
                          VIEW
                        </button>
                        <button className="secondaryBtn" onClick={() => loadScanById(j.scan_id)}>
                          OPEN
                        </button>
                        {(["json", "csv", "html", "pdf"] as const).map((fmt) => (
                          <button
                            key={fmt}
                            className="secondaryBtn"
                            onClick={() => exportReport(fmt, j.scan_id, j.domain)}
                          >
                            {fmt.toUpperCase()}
                          </button>
                        ))}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {report && (
        <>
          <div className="tabs">
            {navTabs.map(([id, label]) => (
              <button
                key={id}
                className={section === id ? "tab active" : "tab"}
                onClick={() => setSection(id)}
              >
                {label}
              </button>
            ))}
          </div>

          <div key={section} className="viewTransition">
          {section === "overview" && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                <div className="panel">
                  <small>DOMAIN / REGISTRAR</small>
                  <div className="text-lg font-bold text-teal-300 mt-1">{report.overview.domain}</div>
                  <div className="text-xs text-slate-400 mt-1">
                    {report.overview.registrar || "Registrar Unavailable"}
                  </div>
                </div>
                <div className="panel">
                  <small>AGE & EXPIRY</small>
                  <div className="text-lg font-bold text-teal-300 mt-1">
                    {report.overview.domain_age_days != null
                      ? `${report.overview.domain_age_days} days old`
                      : "Age Unavailable"}
                  </div>
                  <div className="text-xs text-slate-400 mt-1">
                    {report.registration.remaining_period_display}
                  </div>
                </div>
                <div className="panel">
                  <small>INFRASTRUCTURE</small>
                  <div className="text-lg font-bold text-teal-300 mt-1">
                    {report.overview.primary_ips.length} IPs · {report.overview.subdomain_count} Subdomains
                  </div>
                  <div className="text-xs text-slate-400 mt-1">
                    DNSSEC: {report.overview.dnssec_status}
                  </div>
                </div>
                <div className="panel">
                  <small>TLS & REPUTATION</small>
                  <div className="text-lg font-bold text-teal-300 mt-1">
                    {report.overview.certificate_count} Certs Logged
                  </div>
                  <div className="text-xs text-slate-400 mt-1">
                    {report.overview.malicious_indicators_count} malicious feeds flagged
                  </div>
                </div>
              </div>

              <div className="grid md:grid-cols-2 gap-4">
                <div className="panel">
                  <small>DNS RECORD DISTRIBUTION</small>
                  <h4>Observed DNS Records by Type</h4>
                  <div style={{ width: "100%", height: 220 }}>
                    <ResponsiveContainer>
                      <BarChart data={dnsTypeChartData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e3445" />
                        <XAxis dataKey="type" stroke="#8da6b8" fontSize={11} />
                        <YAxis stroke="#8da6b8" fontSize={11} allowDecimals={false} />
                        <Tooltip
                          contentStyle={{ background: "#0b1926", border: "1px solid #2b4456" }}
                        />
                        <Bar dataKey="count" fill="#52e0c1" radius={[4, 4, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>
                <div className="panel">
                  <small>CERTIFICATE TRANSPARENCY ISSUANCE</small>
                  <h4>CT Certificates Logged per Year</h4>
                  {certYearChartData.length === 0 ? (
                    <p className="empty">No historical CT timestamps available for charting.</p>
                  ) : (
                    <div style={{ width: "100%", height: 220 }}>
                      <ResponsiveContainer>
                        <BarChart data={certYearChartData}>
                          <CartesianGrid strokeDasharray="3 3" stroke="#1e3445" />
                          <XAxis dataKey="year" stroke="#8da6b8" fontSize={11} />
                          <YAxis stroke="#8da6b8" fontSize={11} allowDecimals={false} />
                          <Tooltip
                            contentStyle={{ background: "#0b1926", border: "1px solid #2b4456" }}
                          />
                          <Bar dataKey="count" fill="#60a5fa" radius={[4, 4, 0, 0]} />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </div>
              </div>

              {report.limitations.length > 0 && (
                <div className="panel">
                  <small>ACCURACY & LIMITATION DISCLOSURES</small>
                  <ul className="policyList mt-2">
                    {report.limitations.map((lim, i) => (
                      <li key={i}>{lim}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}

          {section === "registration" && (
            <section className="panel">
              <small>SECTION 1 / AUTHORITATIVE REGISTRATION</small>
              <h3>Domain Registration Details</h3>
              {report.registration.conflicts.map((c, i) => (
                <div key={i} className="errorBanner">
                  Conflicting source data: {c}
                </div>
              ))}
              <div className="tableWrap">
                <table>
                  <thead>
                    <tr>
                      <th>Attribute</th>
                      <th>Value</th>
                      <th>UTC / Local Precision</th>
                      <th>Status</th>
                      <th>Source</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td>Domain / FQDN / TLD</td>
                      <td>
                        <code>{report.registration.domain}</code> · FQDN: <code>{report.registration.fqdn}</code> · TLD: <code>.{report.registration.tld}</code>
                      </td>
                      <td>Checked {report.registration.last_checked_utc}</td>
                      <td><StatusBadge status="Verified" /></td>
                      <td>{report.registration.data_source}</td>
                    </tr>
                    <tr>
                      <td>Creation Date</td>
                      <td>{report.registration.creation_date.utc_display}</td>
                      <td>
                        Local: {report.registration.creation_date.local_display} ({report.registration.creation_date.precision})
                      </td>
                      <td><StatusBadge status={report.registration.creation_date.status} /></td>
                      <td>{report.registration.creation_date.source || report.registration.data_source}</td>
                    </tr>
                    <tr>
                      <td>Last Updated</td>
                      <td>{report.registration.last_updated_date.utc_display}</td>
                      <td>Local: {report.registration.last_updated_date.local_display}</td>
                      <td><StatusBadge status={report.registration.last_updated_date.status} /></td>
                      <td>{report.registration.last_updated_date.source || report.registration.data_source}</td>
                    </tr>
                    <tr>
                      <td>Expiry Date & Remaining</td>
                      <td>
                        {report.registration.expiry_date.utc_display} · {report.registration.remaining_period_display}
                      </td>
                      <td>Local: {report.registration.expiry_date.local_display}</td>
                      <td><StatusBadge status={report.registration.expiry_date.status} /></td>
                      <td>{report.registration.expiry_date.source || report.registration.data_source}</td>
                    </tr>
                    {(
                      [
                        ["Registrar Name", report.registration.registrar_name],
                        ["Registrar IANA ID", report.registration.registrar_iana_id],
                        ["Registrar Website", report.registration.registrar_website],
                        ["Registrar Abuse Contact", report.registration.registrar_abuse_contact],
                        ["Registry Info", report.registration.registry_info],
                        ["Registration Country", report.registration.registration_country],
                        ["DNSSEC Status", report.registration.dnssec_status],
                      ] as const
                    ).map(([label, field]) => (
                      <tr key={label}>
                        <td>{label}</td>
                        <td>{String(field.value ?? "Unavailable")}</td>
                        <td>{field.notes || "—"}</td>
                        <td><StatusBadge status={field.status} /></td>
                        <td>{field.source}</td>
                      </tr>
                    ))}
                    <tr>
                      <td>Domain Status Codes</td>
                      <td colSpan={2}>{report.registration.status_codes.join(", ") || "None published"}</td>
                      <td><StatusBadge status="Observed" /></td>
                      <td>{report.registration.whois_rdap_server || report.registration.data_source}</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {section === "registrant" && (
            <section className="panel space-y-4">
              <div>
                <small>SECTION 2 / OWNERSHIP & PRIVACY</small>
                <h3>Domain Owner & Contact Records</h3>
                <p className="observation">{report.registrant.privacy_notice}</p>
                <p className="observation">{report.registrant.hosting_provider_distinction}</p>
              </div>
              <div className="grid md:grid-cols-2 gap-4">
                {(
                  [
                    report.registrant.registrant,
                    report.registrant.administrative,
                    report.registrant.technical,
                    report.registrant.billing,
                  ] as const
                ).map((contact) => (
                  <div key={contact.role} className="findingCard">
                    <h4 className="uppercase">{contact.role} Contact</h4>
                    <div className="tableWrap">
                      <table>
                        <tbody>
                          {(
                            [
                              ["Name", contact.name],
                              ["Organization", contact.organization],
                              ["Email", contact.email],
                              ["Phone", contact.phone],
                              ["Street", contact.street],
                              ["City", contact.city],
                              ["State/Province", contact.state_province],
                              ["Postal Code", contact.postal_code],
                              ["Country", contact.country],
                            ] as const
                          ).map(([label, f]) => (
                            <tr key={label}>
                              <td>{label}</td>
                              <td>{String(f.value ?? "Unavailable")}</td>
                              <td><StatusBadge status={f.status} /></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}

          {section === "whois" && (
            <section className="panel space-y-3">
              <small>SECTION 3 / ARCHIVED SNAPSHOTS</small>
              <h3>WHOIS / RDAP Snapshots ({report.whois_snapshots.length})</h3>
              {report.whois_snapshots.map((snap, idx) => (
                <div key={idx} className="findingCard">
                  <div className="findingHead">
                    <div>
                      <StatusBadge status={snap.evidence_status} />{" "}
                      <b>{snap.source}</b> · <small>{snap.retrieved_at_utc}</small>
                    </div>
                    <button
                      className="secondaryBtn"
                      onClick={() => setExpandedSnap(expandedSnap === idx ? null : idx)}
                    >
                      {expandedSnap === idx ? "HIDE RAW" : "INSPECT RAW"}
                    </button>
                  </div>
                  <p className="muted">
                    Registrar: {snap.registrar || "Unavailable"} · Org: {snap.registrant_org || "Unavailable"} · Nameservers:{" "}
                    {snap.nameservers.join(", ") || "None"}
                  </p>
                  {expandedSnap === idx && (
                    <pre className="mt-2 overflow-x-auto rounded bg-slate-950 p-3 text-[11px] text-teal-200">
                      {snap.raw_excerpt || "No raw snippet stored."}
                    </pre>
                  )}
                </div>
              ))}
            </section>
          )}

          {section === "history" && (
            <section className="panel space-y-3">
              <small>SECTION 3 / HISTORICAL REGISTRATION ANALYSIS</small>
              <h3>Historical WHOIS & Snapshot Changes</h3>
              {report.history.limitations.map((l, i) => (
                <p key={i} className="observation">↳ {l}</p>
              ))}
              <div className="tableWrap">
                <table>
                  <thead>
                    <tr>
                      <th>Event Date</th>
                      <th>Field Changed</th>
                      <th>Previous Value</th>
                      <th>New Value</th>
                      <th>Source</th>
                      <th>Confidence / Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.history.events.length === 0 ? (
                      <tr>
                        <td colSpan={6}>
                          No historical WHOIS changes recorded yet. Re-scan periodically or configure an external historical WHOIS API in .env.
                        </td>
                      </tr>
                    ) : (
                      report.history.events.map((ev, idx) => (
                        <tr key={idx}>
                          <td>{ev.event_date.utc_display}</td>
                          <td><b>{ev.field_changed}</b></td>
                          <td>{ev.previous_value || "—"}</td>
                          <td>{ev.new_value || "—"}</td>
                          <td>{ev.data_source}</td>
                          <td>
                            {ev.confidence} · <StatusBadge status={ev.verification_status} />
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {section === "dns" && (
            <section className="panel space-y-4">
              <small>SECTION 4 / DNS & EMAIL SECURITY</small>
              <h3>DNS Intelligence</h3>
              <p className="observation">{report.dns.ownership_disclaimer}</p>
              <div className="grid md:grid-cols-3 gap-3">
                <div className="findingCard">
                  <small>DNS / NS PROVIDER</small>
                  <p><b>{String(report.dns.nameserver_provider.value ?? "Unavailable")}</b></p>
                  <StatusBadge status={report.dns.nameserver_provider.status} />
                </div>
                <div className="findingCard">
                  <small>MAIL PROVIDER / SPF</small>
                  <p><b>{String(report.dns.mail_provider.value ?? "Unavailable")}</b></p>
                  <p className="muted">{String(report.dns.spf_summary.value ?? "No SPF record")}</p>
                </div>
                <div className="findingCard">
                  <small>DMARC / DNSSEC</small>
                  <p className="muted">{String(report.dns.dmarc_summary.value ?? "No DMARC record")}</p>
                  <p className="muted">{String(report.dns.dnssec_details.value ?? "")}</p>
                </div>
              </div>

              <div className="flex flex-wrap gap-2">
                <select
                  className="textInput max-w-[180px]"
                  value={dnsFilter}
                  onChange={(e) => setDnsFilter(e.target.value)}
                >
                  <option value="ALL">All Types</option>
                  {["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA", "DMARC", "DKIM", "DS", "DNSKEY"].map((t) => (
                    <option key={t} value={t}>{t}</option>
                  ))}
                </select>
                <input
                  className="textInput flex-1"
                  placeholder="Search DNS record name or value..."
                  value={dnsSearch}
                  onChange={(e) => setDnsSearch(e.target.value)}
                />
              </div>

              <div className="tableWrap">
                <table>
                  <thead>
                    <tr>
                      <th>Type</th>
                      <th>Name</th>
                      <th>Value</th>
                      <th>TTL</th>
                      <th>Provider Hint</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredDns.map((r, i) => (
                      <tr key={i}>
                        <td><code>{r.record_type}</code></td>
                        <td><code>{r.name}</code></td>
                        <td><code>{r.value}</code></td>
                        <td>{r.ttl ?? "—"}</td>
                        <td>{r.provider_hint || "—"}</td>
                        <td><StatusBadge status={r.status} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {section === "hosting" && (
            <section className="panel space-y-4">
              <small>SECTION 5 / INFRASTRUCTURE</small>
              <h3>IP & Hosting Intelligence</h3>
              <p className="observation">{report.hosting.separation_notice}</p>
              <div className="tableWrap">
                <table>
                  <thead>
                    <tr>
                      <th>IP Address</th>
                      <th>ASN</th>
                      <th>Hosting / Cloud</th>
                      <th>Organization / ISP</th>
                      <th>Geo</th>
                      <th>Reverse DNS</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {[...report.hosting.current_ips, ...report.hosting.historical_ips].map((ip, i) => (
                      <tr key={i}>
                        <td>
                          <code>{ip.ip_address}</code> {!ip.is_current && <small>(Historical)</small>}
                        </td>
                        <td>{ip.asn || "—"}</td>
                        <td>{ip.cloud_provider || ip.hosting_provider || "—"}</td>
                        <td>{ip.organization || ip.isp_operator || "—"}</td>
                        <td>{[ip.country, ip.region].filter(Boolean).join(", ") || "—"}</td>
                        <td><code>{ip.reverse_dns || "—"}</code></td>
                        <td><StatusBadge status={ip.status} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {section === "certificates" && (
            <section className="panel space-y-4">
              <small>SECTION 6 / TLS & CERTIFICATE TRANSPARENCY</small>
              <h3>SSL / TLS Certificates</h3>
              {report.certificates.live_certificate && (
                <div className="findingCard">
                  <div className="findingHead">
                    <b>Live TLS Certificate ({report.certificates.live_certificate.cert_status})</b>
                    <StatusBadge status={report.certificates.live_certificate.evidence_status} />
                  </div>
                  <p>Subject: <code>{report.certificates.live_certificate.subject}</code></p>
                  <p>Issuer: <code>{report.certificates.live_certificate.issuer}</code></p>
                  <p className="muted">
                    Valid: {report.certificates.live_certificate.valid_from.utc_display} → {report.certificates.live_certificate.valid_until.utc_display}
                  </p>
                  <p className="muted">
                    Key: {report.certificates.live_certificate.public_key_algorithm} ({report.certificates.live_certificate.public_key_bits || "?"} bits) · Sig: {report.certificates.live_certificate.signature_algorithm} · SHA-256: <code>{report.certificates.live_certificate.sha256_fingerprint}</code>
                  </p>
                  <p className="muted">
                    SANs: {report.certificates.live_certificate.sans.slice(0, 15).join(", ") || "None"}
                  </p>
                </div>
              )}

              <div className="tableWrap">
                <table>
                  <thead>
                    <tr>
                      <th>Subject</th>
                      <th>Issuer</th>
                      <th>Valid From (UTC)</th>
                      <th>Valid Until (UTC)</th>
                      <th>Serial</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.certificates.historical_certificates.map((c, idx) => (
                      <tr key={idx}>
                        <td><code>{c.subject}</code></td>
                        <td>{c.issuer}</td>
                        <td>{c.valid_from.utc_display}</td>
                        <td>{c.valid_until.utc_display}</td>
                        <td><code>{c.serial_number || "—"}</code></td>
                        <td><StatusBadge status={c.evidence_status} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {section === "subdomains" && (
            <section className="panel space-y-3">
              <small>SECTION 7 / PASSIVE SUBDOMAIN ENUMERATION</small>
              <h3>
                Discovered Subdomains ({report.subdomains.subdomains.length} shown / {report.subdomains.total_discovered} total) · {uniqueSubdomainIps.length} Unique IPs
              </h3>
              <p className="observation">{report.subdomains.scope_notice}</p>
              <div className="flex flex-wrap items-center gap-3">
                <input
                  className="textInput flex-1"
                  placeholder="Filter subdomains or resolved IP..."
                  value={subSearch}
                  onChange={(e) => setSubSearch(e.target.value)}
                />
                <label className="toggle">
                  <input
                    type="checkbox"
                    checked={subOnlyResolved}
                    onChange={(e) => setSubOnlyResolved(e.target.checked)}
                  />
                  Only subdomains with IP
                </label>
              </div>
              {uniqueSubdomainIps.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {uniqueSubdomainIps.slice(0, 40).map((ip) => (
                    <button
                      key={ip}
                      className="chip cursor-pointer"
                      onClick={() => setSubSearch(ip)}
                      title="Filter by this IP"
                    >
                      {ip}
                    </button>
                  ))}
                </div>
              )}
              <div className="tableWrap">
                <table>
                  <thead>
                    <tr>
                      <th>Subdomain</th>
                      <th>Resolved IPs</th>
                      <th>HTTPS</th>
                      <th>TLS Issuer</th>
                      <th>First / Last Seen</th>
                      <th>Source</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredSubdomains.map((s, i) => (
                      <tr key={i}>
                        <td><code>{s.subdomain}</code></td>
                        <td><code>{s.resolved_ips.join(", ") || "—"}</code></td>
                        <td>{s.https_status ?? "—"}</td>
                        <td>{s.tls_issuer || "—"}</td>
                        <td>{s.first_seen_utc || "—"} / {s.last_seen_utc || "—"}</td>
                        <td>{s.discovery_source}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {section === "reputation" && (
            <section className="panel space-y-3">
              <small>SECTION 8 / THREAT & POSTURE INTELLIGENCE</small>
              <h3>Reputation & Security Indicators</h3>
              <div className="findingCard">
                <b>{report.reputation.overall_assessment}</b>
                <p className="muted mt-1">{report.reputation.accuracy_notice}</p>
              </div>
              <div className="findingsList">
                {report.reputation.indicators.map((ind, i) => (
                  <div key={i} className="findingCard">
                    <div className="findingHead">
                      <div>
                        <span className={`sevBadge sev-${ind.severity.toLowerCase()}`}>{ind.severity}</span>
                        <b>{ind.source}</b> · {ind.category}
                      </div>
                      <StatusBadge status={ind.evidence_status} />
                    </div>
                    <p><b>Verdict:</b> {ind.verdict}</p>
                    <p className="muted">{ind.details} ({ind.observation_date_utc})</p>
                  </div>
                ))}
              </div>
            </section>
          )}

          {section === "timeline" && (
            <section className="panel space-y-3">
              <small>SECTION 9 / INTERACTIVE HISTORICAL TIMELINE</small>
              <div className="panelTitle">
                <h3>Chronological Domain Timeline ({filteredTimeline.length})</h3>
                <select
                  className="textInput max-w-[200px]"
                  value={timelineFilter}
                  onChange={(e) => setTimelineFilter(e.target.value)}
                >
                  <option value="ALL">All Categories</option>
                  {["registration", "registrar", "dns", "nameserver", "ip", "certificate", "registrant", "status", "expiry"].map((c) => (
                    <option key={c} value={c}>{c}</option>
                  ))}
                </select>
              </div>
              <div className="space-y-2 border-l-2 border-teal-700/60 pl-4 ml-2">
                {filteredTimeline.map((ev, i) => (
                  <div key={i} className="findingCard">
                    <div className="findingHead">
                      <div>
                        <span className="chip uppercase">{ev.category}</span>
                        <b>{ev.title}</b>
                      </div>
                      <StatusBadge status={ev.verification_status} />
                    </div>
                    <p className="muted">
                      UTC: {ev.timestamp.utc_display} · Local: {ev.timestamp.local_display} · Precision: <code>{ev.timestamp.precision}</code>
                    </p>
                    <p>{ev.description}</p>
                    {(ev.previous_value || ev.new_value) && (
                      <p className="muted">
                        {ev.previous_value ? `Prev: ${ev.previous_value} → ` : ""}
                        {ev.new_value ? `New: ${ev.new_value}` : ""}
                      </p>
                    )}
                    <small>Source: {ev.source} · Confidence: {ev.confidence}</small>
                  </div>
                ))}
              </div>
            </section>
          )}

          {section === "sources" && (
            <section className="panel">
              <small>SECTION 15 / AUDIT & PROVENANCE</small>
              <h3>Evidence Sources & Retrieval Metadata</h3>
              <div className="tableWrap">
                <table>
                  <thead>
                    <tr>
                      <th>Source Name</th>
                      <th>Status</th>
                      <th>HTTP</th>
                      <th>Retrieved (UTC)</th>
                      <th>URL</th>
                      <th>Notes</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.data_sources.map((src, i) => (
                      <tr key={i}>
                        <td><b>{src.source_name}</b></td>
                        <td><code>{src.status}</code></td>
                        <td>{src.http_status ?? "—"}</td>
                        <td>{src.retrieved_at_utc}</td>
                        <td><code>{src.url || "—"}</code></td>
                        <td>{src.notes || "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
          </div>
        </>
      )}
    </div>
  );
}
