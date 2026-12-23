"""Executive Domain Intelligence report exporters: JSON, CSV, HTML, and styled PDF."""

from collections import Counter
import csv
from html import escape
import io
import json
from ..pdf_builder import StyledPdfBuilder
from ..reporting import _REPORT_HTML_CSS, _REPORT_HTML_JS, _badge_cls
from .models import DomainIntelligenceReport

_BAR_COLORS = ("#2ef2c9", "#38bdf8", "#818cf8", "#fbbf24", "#fb7185", "#14b8a6", "#a78bfa", "#34d399")


def domain_json_report(report: DomainIntelligenceReport) -> bytes:
    """Export full DomainIntelligenceReport as formatted JSON (schema-compatible with dashboard)."""
    return json.dumps(report.model_dump(), indent=2, ensure_ascii=False).encode("utf-8")


def domain_csv_report(report: DomainIntelligenceReport) -> bytes:
    """Export comprehensive multi-section Domain Intelligence dataset as Excel-ready UTF-8 CSV."""
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow([
        "Section",
        "Key / Type",
        "Target / Name",
        "Value / Details",
        "Status",
        "Source",
        "Timestamp (UTC)",
    ])

    reg = report.registration
    writer.writerow(["Registration", "Domain", reg.domain, f"FQDN={reg.fqdn} | TLD=.{reg.tld}", "Verified", reg.data_source, reg.last_checked_utc])
    writer.writerow(["Registration", "Registrar", reg.domain, f"{reg.registrar_name.value or 'Unavailable'} (IANA: {reg.registrar_iana_id.value or 'N/A'})", reg.registrar_name.status, reg.registrar_name.source, reg.last_checked_utc])
    writer.writerow(["Registration", "Abuse Contact", reg.domain, reg.registrar_abuse_contact.value or "Unavailable", reg.registrar_abuse_contact.status, reg.registrar_abuse_contact.source, reg.last_checked_utc])
    writer.writerow(["Registration", "Creation Date", reg.domain, f"{reg.creation_date.utc_display} | Local={reg.creation_date.local_display} [{reg.creation_date.precision}]", reg.creation_date.status, reg.creation_date.source or reg.data_source, reg.creation_date.utc_display])
    writer.writerow(["Registration", "Last Updated", reg.domain, reg.last_updated_date.utc_display, reg.last_updated_date.status, reg.last_updated_date.source or reg.data_source, reg.last_updated_date.utc_display])
    writer.writerow(["Registration", "Expiry Date", reg.domain, f"{reg.expiry_date.utc_display} ({reg.remaining_period_display})", reg.expiry_date.status, reg.expiry_date.source or reg.data_source, reg.expiry_date.utc_display])
    writer.writerow(["Registration", "DNSSEC", reg.domain, reg.dnssec_status.value or "Unavailable", reg.dnssec_status.status, reg.dnssec_status.source, reg.last_checked_utc])
    writer.writerow(["Registration", "Status Codes", reg.domain, ", ".join(reg.status_codes) or "None", "Observed", reg.data_source, reg.last_checked_utc])

    for contact in (
        report.registrant.registrant,
        report.registrant.administrative,
        report.registrant.technical,
        report.registrant.billing,
    ):
        for fname, field in (
            ("Name", contact.name),
            ("Organization", contact.organization),
            ("Email", contact.email),
            ("Phone", contact.phone),
            ("Country", contact.country),
        ):
            if field.value is not None or field.status == "Redacted":
                writer.writerow(["Registrant", f"{contact.role.title()} {fname}", reg.domain, str(field.value or "Redacted"), field.status, field.source, field.retrieved_at or report.generated_at_utc])

    for rec in report.dns.records:
        writer.writerow(["DNS", rec.record_type, rec.name, f"{rec.value} (TTL={rec.ttl}, Provider={rec.provider_hint or '-'})", rec.status, rec.source, rec.last_seen_utc or report.generated_at_utc])

    for ip_rec in [*report.hosting.current_ips, *report.hosting.historical_ips]:
        scope_lbl = "Current" if ip_rec.is_current else "Historical"
        writer.writerow([
            "Hosting",
            f"IPv{ip_rec.ip_version} ({scope_lbl})",
            ip_rec.ip_address,
            f"ASN={ip_rec.asn or '-'} | Provider={ip_rec.cloud_provider or ip_rec.hosting_provider or '-'} | Org={ip_rec.organization or '-'} | Geo={ip_rec.country or ''} {ip_rec.region or ''} | rDNS={ip_rec.reverse_dns or '-'}",
            ip_rec.status,
            ip_rec.source,
            ip_rec.last_seen_utc or report.generated_at_utc,
        ])

    if report.certificates.live_certificate:
        lc = report.certificates.live_certificate
        writer.writerow([
            "Certificate",
            "Live TLS",
            lc.subject,
            f"Issuer={lc.issuer} | Status={lc.cert_status} | Key={lc.public_key_algorithm}({lc.public_key_bits}) | Serial={lc.serial_number or '-'} | Until={lc.valid_until.utc_display}",
            lc.evidence_status,
            lc.source,
            lc.valid_from.utc_display,
        ])
    for cert in report.certificates.historical_certificates[:60]:
        writer.writerow([
            "Certificate",
            "CT Logged",
            cert.subject,
            f"Issuer={cert.issuer} | Serial={cert.serial_number or '-'} | Until={cert.valid_until.utc_display}",
            cert.evidence_status,
            cert.source,
            cert.valid_from.utc_display,
        ])

    for sub in report.subdomains.subdomains:
        writer.writerow([
            "Subdomain",
            "Passive Discovery",
            sub.subdomain,
            f"IPs={', '.join(sub.resolved_ips) or 'Unresolved'} | HTTPS={sub.https_status or '-'} | Issuer={sub.tls_issuer or '-'}",
            sub.evidence_status,
            sub.discovery_source,
            sub.last_seen_utc or sub.first_seen_utc or "",
        ])

    for rep in report.reputation.indicators:
        writer.writerow(["Reputation", f"{rep.category} ({rep.severity})", rep.verdict, rep.details, rep.evidence_status, rep.source, rep.observation_date_utc])

    for ev in report.timeline:
        chg = f" | {ev.previous_value} -> {ev.new_value}" if (ev.previous_value or ev.new_value) else ""
        writer.writerow(["Timeline", ev.category, ev.title, f"{ev.description}{chg}", ev.verification_status, ev.source, ev.timestamp.utc_display])

    for src in report.data_sources:
        writer.writerow(["Data Source", src.source_name, src.url or "-", src.notes or f"HTTP {src.http_status or '-'}", src.status, src.source_name, src.retrieved_at_utc])

    return out.getvalue().encode("utf-8-sig")


def domain_html_report(report: DomainIntelligenceReport) -> bytes:
    """Export flagship dark glassmorphic HTML Domain Intelligence report with charts & print support."""
    reg = report.registration
    ov = report.overview

    dns_counts = Counter(r.record_type for r in report.dns.records)
    max_dns = max(dns_counts.values(), default=1) or 1
    dns_bars = "".join(
        f"<div class='barRow'><span>{escape(rtype)}</span>"
        f"<div class='barTrack'><div class='barFill' style='width:{(cnt / max_dns) * 100:.1f}%;background:{_BAR_COLORS[i % len(_BAR_COLORS)]}'></div></div>"
        f"<b>{cnt}</b></div>"
        for i, (rtype, cnt) in enumerate(dns_counts.most_common(10))
    ) or "<p class='subMeta'>No DNS records observed.</p>"

    cert_years: Counter[str] = Counter()
    for c in report.certificates.historical_certificates:
        yr = c.valid_from.utc_display[:4]
        if yr.isdigit() and len(yr) == 4:
            cert_years[yr] += 1
    max_cy = max(cert_years.values(), default=1) or 1
    cert_bars = "".join(
        f"<div class='barRow'><span>{escape(yr)}</span>"
        f"<div class='barTrack'><div class='barFill' style='width:{(cnt / max_cy) * 100:.1f}%;background:linear-gradient(90deg,#38bdf8,#818cf8)'></div></div>"
        f"<b>{cnt}</b></div>"
        for yr, cnt in sorted(cert_years.items())
    ) or "<p class='subMeta'>No historical CT certificate dates available.</p>"

    def _contact_rows(entity) -> str:
        items = (
            ("Name", entity.name),
            ("Organization", entity.organization),
            ("Email", entity.email),
            ("Phone", entity.phone),
            ("Street", entity.street),
            ("City / State", type("F", (), {"value": ", ".join(x for x in (str(entity.city.value or ""), str(entity.state_province.value or "")) if x) or None, "status": entity.city.status})()),
            ("Country", entity.country),
        )
        return "".join(
            f"<tr><td>{lbl}</td><td>{escape(str(f.value or 'Unavailable'))}</td>"
            f"<td><span class='badge {_badge_cls(f.status)}'>{escape(f.status)}</span></td></tr>"
            for lbl, f in items
        )

    dns_rows = "".join(
        f"<tr><td><span class='badge b-observed'>{escape(r.record_type)}</span></td>"
        f"<td><code>{escape(r.name)}</code></td><td><code>{escape(r.value)}</code></td>"
        f"<td>{r.ttl if r.ttl is not None else '-'}</td>"
        f"<td>{escape(r.provider_hint or '-')}</td>"
        f"<td><span class='badge {_badge_cls(r.status)}'>{escape(r.status)}</span></td></tr>"
        for r in report.dns.records
    ) or "<tr><td colspan='6'>No DNS records observed.</td></tr>"

    ip_rows = "".join(
        f"<tr><td><code>{escape(ip.ip_address)}</code> {'<span class=\"badge b-historical\">Historical</span>' if not ip.is_current else ''}</td>"
        f"<td>{escape(ip.asn or '-')}</td>"
        f"<td>{escape(ip.cloud_provider or ip.hosting_provider or '-')}</td>"
        f"<td>{escape(ip.organization or ip.isp_operator or '-')}</td>"
        f"<td>{escape(', '.join(x for x in (ip.country, ip.region) if x) or '-')}</td>"
        f"<td><code>{escape(ip.reverse_dns or '-')}</code></td>"
        f"<td><span class='badge {_badge_cls(ip.status)}'>{escape(ip.status)}</span></td></tr>"
        for ip in [*report.hosting.current_ips, *report.hosting.historical_ips]
    ) or "<tr><td colspan='7'>No IP/hosting records observed.</td></tr>"

    sub_rows = "".join(
        f"<tr><td><code>{escape(s.subdomain)}</code></td>"
        f"<td><code>{escape(', '.join(s.resolved_ips) or '-')}</code></td>"
        f"<td>{s.https_status if s.https_status is not None else '-'}</td>"
        f"<td>{escape(s.tls_issuer or '-')}</td>"
        f"<td>{escape(s.discovery_source)}</td>"
        f"<td>{escape(s.first_seen_utc or '-')} / {escape(s.last_seen_utc or '-')}</td></tr>"
        for s in report.subdomains.subdomains
    ) or "<tr><td colspan='6'>No subdomains discovered.</td></tr>"

    cert_rows = "".join(
        f"<tr><td><code>{escape(c.subject)}</code></td><td>{escape(c.issuer)}</td>"
        f"<td>{escape(c.valid_from.utc_display)}</td><td>{escape(c.valid_until.utc_display)}</td>"
        f"<td><code>{escape(c.serial_number or '-')}</code></td>"
        f"<td><span class='badge {_badge_cls(c.evidence_status)}'>{escape(c.evidence_status)}</span></td></tr>"
        for c in (
            ([report.certificates.live_certificate] if report.certificates.live_certificate else [])
            + report.certificates.historical_certificates[:50]
        )
    ) or "<tr><td colspan='6'>No certificates observed.</td></tr>"

    live_cert_html = ""
    if report.certificates.live_certificate:
        lc = report.certificates.live_certificate
        live_cert_html = f"""
        <div class="callout">
          <strong>Live TLS Certificate ({escape(lc.cert_status)})</strong><br>
          Subject: <code>{escape(lc.subject)}</code> &middot; Issuer: <code>{escape(lc.issuer)}</code><br>
          Valid: {escape(lc.valid_from.utc_display)} &rarr; {escape(lc.valid_until.utc_display)} &middot;
          Key: {escape(str(lc.public_key_algorithm or '-'))} ({lc.public_key_bits or '?'} bits) &middot; Sig: {escape(str(lc.signature_algorithm or '-'))}<br>
          SHA-256: <code>{escape(lc.sha256_fingerprint or '-')}</code>
        </div>"""

    snap_html = "".join(
        f"<details><summary>{escape(s.source)} &middot; {escape(s.retrieved_at_utc)} ({escape(s.evidence_status)}) — Registrar: {escape(s.registrar or 'Unavailable')}</summary>"
        f"<pre>{escape(s.raw_excerpt or 'No raw excerpt recorded.')}</pre></details>"
        for s in report.whois_snapshots[:12]
    ) or "<p class='subMeta'>No WHOIS/RDAP snapshots stored.</p>"

    timeline_rows = "".join(
        f"<tr><td>{escape(ev.timestamp.utc_display)}<br><small style='color:#7c95aa'>{escape(ev.timestamp.precision)}</small></td>"
        f"<td><span class='badge b-historical'>{escape(ev.category)}</span></td>"
        f"<td><b>{escape(ev.title)}</b></td><td>{escape(ev.description)}</td>"
        f"<td>{escape(ev.source)}</td>"
        f"<td><span class='badge {_badge_cls(ev.verification_status)}'>{escape(ev.verification_status)}</span></td></tr>"
        for ev in report.timeline
    ) or "<tr><td colspan='6'>No timeline events recorded.</td></tr>"

    rep_rows = "".join(
        f"<tr><td><span class='badge {_badge_cls(ind.severity)}'>{escape(ind.severity)}</span></td>"
        f"<td>{escape(ind.source)}</td><td>{escape(ind.category)}</td>"
        f"<td><b>{escape(ind.verdict)}</b></td><td>{escape(ind.details)}</td>"
        f"<td><span class='badge {_badge_cls(ind.evidence_status)}'>{escape(ind.evidence_status)}</span></td></tr>"
        for ind in report.reputation.indicators
    ) or "<tr><td colspan='6'>No reputation indicators recorded.</td></tr>"

    src_rows = "".join(
        f"<tr><td><b>{escape(src.source_name)}</b></td><td><code>{escape(src.status)}</code></td>"
        f"<td>{src.http_status if src.http_status is not None else '-'}</td>"
        f"<td>{escape(src.retrieved_at_utc)}</td><td><code>{escape(src.url or '-')}</code></td>"
        f"<td>{escape(src.notes or '-')}</td></tr>"
        for src in report.data_sources
    ) or "<tr><td colspan='6'>No data source metadata logged.</td></tr>"

    lim_items = "".join(f"<li>{escape(lim)}</li>" for lim in report.limitations) or "<li>None</li>"

    html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WASPA Pro — Domain Intelligence: {escape(report.domain)}</title>
<style>{_REPORT_HTML_CSS}</style></head>
<body><div class="wrap">
  <div class="toolbar">
    <div class="navpills">
      <a href="#overview">Overview</a><a href="#registration">Registration</a>
      <a href="#dns">DNS</a><a href="#hosting">Hosting</a>
      <a href="#certs">Certificates</a><a href="#subdomains">Subdomains</a>
      <a href="#reputation">Reputation</a><a href="#timeline">Timeline</a><a href="#sources">Sources</a>
    </div>
    <div class="toolRight">
      <input class="filterInput" type="search" placeholder="Search DNS, subdomains, IPs..." oninput="filterReportRows(this.value)">
      <button class="printBtn" onclick="window.print()">Print / Save PDF</button>
    </div>
  </div>
  <header class="hero" id="overview">
    <div class="brandRow">
      <div class="brandLeft"><div class="logo">W</div><div><div class="eyebrow">WASPA Pro &middot; Domain Intelligence &amp; OSINT</div><div style="font-size:12px;color:#b8cddc">Historical Registration, DNS, TLS, Subdomain &amp; Reputation Analyzer</div></div></div>
      <span class="metaChip">SCAN ID: {escape(report.scan_id[:20])}</span>
    </div>
    <h1>{escape(report.domain)} <span>Intelligence Report</span></h1>
    <div class="heroMeta">
      <span class="metaChip">FQDN: {escape(report.fqdn)}</span>
      <span class="metaChip">TLD: .{escape(reg.tld)}</span>
      <span class="metaChip">Generated: {escape(report.generated_at_utc)}</span>
      <span class="metaChip">Local: {escape(report.generated_at_local)}</span>
    </div>
  </header>

  <section class="kpiGrid">
    <div class="kpi" style="--accent:#14b8a6"><strong>{ov.domain_age_days if ov.domain_age_days is not None else 'N/A'}</strong><span>Domain Age (Days)</span></div>
    <div class="kpi" style="--accent:#0ea5e9"><strong>{len(ov.primary_ips)}</strong><span>Primary IPs</span></div>
    <div class="kpi" style="--accent:#6366f1"><strong>{ov.subdomain_count}</strong><span>Subdomains Found</span></div>
    <div class="kpi" style="--accent:#fbbf24"><strong>{ov.certificate_count}</strong><span>Certificates Logged</span></div>
    <div class="kpi" style="--accent:#fb7185"><strong>{ov.malicious_indicators_count}</strong><span>Malicious Feeds</span></div>
  </section>

  <section class="charts">
    <div class="card"><h3>DNS Record Distribution</h3>{dns_bars}</div>
    <div class="card"><h3>CT Certificates Logged by Year</h3>{cert_bars}</div>
  </section>

  <section class="card" id="registration">
    <h2>Registration &amp; Ownership Details</h2>
    <div class="kvGrid">
      <div class="kv"><b>Registrar</b>{escape(str(reg.registrar_name.value or 'Unavailable'))} <span class="badge {_badge_cls(reg.registrar_name.status)}">{escape(reg.registrar_name.status)}</span></div>
      <div class="kv"><b>Registrar IANA ID</b>{escape(str(reg.registrar_iana_id.value or 'Unavailable'))}</div>
      <div class="kv"><b>Creation Date (UTC)</b>{escape(reg.creation_date.utc_display)} <small style="color:#7c95aa">[{escape(reg.creation_date.precision)}]</small></div>
      <div class="kv"><b>Creation Date (Local)</b>{escape(reg.creation_date.local_display)}</div>
      <div class="kv"><b>Expiry Date</b>{escape(reg.expiry_date.utc_display)} ({escape(reg.remaining_period_display)})</div>
      <div class="kv"><b>Last Updated</b>{escape(reg.last_updated_date.utc_display)}</div>
      <div class="kv"><b>DNSSEC Status</b>{escape(str(reg.dnssec_status.value or 'Unavailable'))}</div>
      <div class="kv"><b>RDAP / WHOIS Server</b><code>{escape(reg.whois_rdap_server or 'Unavailable')}</code></div>
    </div>
    <div class="callout">{escape(report.registrant.privacy_notice)}</div>
    <div class="charts">
      <div><h3>Registrant Contact</h3><div class="tableWrap"><table><tbody>{_contact_rows(report.registrant.registrant)}</tbody></table></div></div>
      <div><h3>Administrative Contact</h3><div class="tableWrap"><table><tbody>{_contact_rows(report.registrant.administrative)}</tbody></table></div></div>
    </div>
    <h3>WHOIS / RDAP Snapshots ({len(report.whois_snapshots)})</h3>
    {snap_html}
  </section>

  <section class="card" id="dns">
    <h2>DNS Intelligence ({len(report.dns.records)} records)</h2>
    <div class="kvGrid">
      <div class="kv"><b>DNS / NS Provider</b>{escape(str(report.dns.nameserver_provider.value or 'Unavailable'))}</div>
      <div class="kv"><b>Mail Provider</b>{escape(str(report.dns.mail_provider.value or 'Unavailable'))}</div>
      <div class="kv"><b>SPF Record</b><code>{escape(str(report.dns.spf_summary.value or 'Unavailable'))}</code></div>
      <div class="kv"><b>DMARC Record</b><code>{escape(str(report.dns.dmarc_summary.value or 'Unavailable'))}</code></div>
    </div>
    <div class="tableWrap"><table class="filterable"><thead><tr><th>Type</th><th>Name</th><th>Value</th><th>TTL</th><th>Provider Hint</th><th>Status</th></tr></thead><tbody>{dns_rows}</tbody></table></div>
  </section>

  <section class="card" id="hosting">
    <h2>IP &amp; Hosting Infrastructure</h2>
    <p class="subMeta">{escape(report.hosting.separation_notice)}</p>
    <div class="tableWrap"><table class="filterable"><thead><tr><th>IP Address</th><th>ASN</th><th>Hosting / Cloud</th><th>Organization</th><th>Geo</th><th>Reverse DNS</th><th>Status</th></tr></thead><tbody>{ip_rows}</tbody></table></div>
  </section>

  <section class="card" id="certs">
    <h2>SSL / TLS Certificates ({ov.certificate_count} logged)</h2>
    {live_cert_html}
    <div class="tableWrap"><table class="filterable"><thead><tr><th>Subject</th><th>Issuer</th><th>Valid From (UTC)</th><th>Valid Until (UTC)</th><th>Serial</th><th>Status</th></tr></thead><tbody>{cert_rows}</tbody></table></div>
  </section>

  <section class="card" id="subdomains">
    <h2>Passive Subdomains ({len(report.subdomains.subdomains)} shown / {report.subdomains.total_discovered} total)</h2>
    <p class="subMeta">{escape(report.subdomains.scope_notice)}</p>
    <div class="tableWrap"><table class="filterable"><thead><tr><th>Subdomain</th><th>Resolved IPs</th><th>HTTPS</th><th>TLS Issuer</th><th>Discovery Source</th><th>First / Last Seen</th></tr></thead><tbody>{sub_rows}</tbody></table></div>
  </section>

  <section class="card" id="reputation">
    <h2>Reputation &amp; Security Indicators</h2>
    <div class="callout"><strong>Assessment:</strong> {escape(report.reputation.overall_assessment)}<br><small style="color:#8cb8b0">{escape(report.reputation.accuracy_notice)}</small></div>
    <div class="tableWrap"><table class="filterable"><thead><tr><th>Severity</th><th>Source</th><th>Category</th><th>Verdict</th><th>Details</th><th>Status</th></tr></thead><tbody>{rep_rows}</tbody></table></div>
  </section>

  <section class="card" id="timeline">
    <h2>Historical Timeline ({len(report.timeline)} events)</h2>
    <div class="tableWrap"><table class="filterable"><thead><tr><th>Time (UTC)</th><th>Category</th><th>Event</th><th>Description</th><th>Source</th><th>Status</th></tr></thead><tbody>{timeline_rows}</tbody></table></div>
  </section>

  <section class="card" id="sources">
    <h2>Data Sources &amp; Limitations</h2>
    <div class="tableWrap"><table class="filterable"><thead><tr><th>Source</th><th>Status</th><th>HTTP</th><th>Retrieved (UTC)</th><th>URL</th><th>Notes</th></tr></thead><tbody>{src_rows}</tbody></table></div>
    <h3>Limitations &amp; Evidence Notes</h3>
    <ul class="clean">{lim_items}</ul>
  </section>

  <footer>Generated by <strong>WASPA Pro v2.1</strong> &middot; Domain Intelligence &amp; Historical Registration Analyzer.</footer>
</div><script>{_REPORT_HTML_JS}</script></body></html>"""
    return html.encode("utf-8")


def domain_pdf_report(report: DomainIntelligenceReport) -> bytes:
    """Export executive styled vector PDF Domain Intelligence report."""
    reg = report.registration
    ov = report.overview
    pdf = StyledPdfBuilder(
        report_title=f"Domain Intelligence: {report.domain}",
        report_subtitle="Registration, WHOIS History, DNS, Hosting, TLS, Subdomain & Reputation Profile",
        target_label=report.fqdn,
        scan_id=report.scan_id,
    )
    pdf.add_cover_banner(
        meta_items=[
            ("Domain", report.domain),
            ("TLD", f".{reg.tld}"),
            ("DNSSEC", str(reg.dnssec_status.value or "N/A")[:20]),
            ("Privacy", "Protected" if report.registrant.privacy_protected else "Public"),
            ("Expiry", reg.expiry_date.utc_display[:10] if reg.expiry_date.raw_value else "N/A"),
        ],
        generated_text=f"Generated (UTC): {report.generated_at_utc}  |  Local: {report.generated_at_local}",
    )
    pdf.add_kpi_cards([
        ("Age (Days)", str(ov.domain_age_days if ov.domain_age_days is not None else "N/A"), "#14B8A6"),
        ("Primary IPs", str(len(ov.primary_ips)), "#0EA5E9"),
        ("Subdomains", str(ov.subdomain_count), "#6366F1"),
        ("Certificates", str(ov.certificate_count), "#F59E0B"),
        ("Malicious Feeds", str(ov.malicious_indicators_count), "#F43F5E"),
    ])

    dns_counts = Counter(r.record_type for r in report.dns.records)
    if dns_counts:
        pdf.add_bar_chart(
            "DNS Record Distribution",
            [(rt, cnt, _BAR_COLORS[i % len(_BAR_COLORS)]) for i, (rt, cnt) in enumerate(dns_counts.most_common(8))],
        )

    pdf.add_section("Registration & Ownership Details", tag="Section 1 & 2")
    pdf.add_kv_grid([
        ("Domain / FQDN", f"{reg.domain}  ({reg.fqdn})"),
        ("Registrar", str(reg.registrar_name.value or "Unavailable")),
        ("IANA ID", str(reg.registrar_iana_id.value or "Unavailable")),
        ("Abuse Contact", str(reg.registrar_abuse_contact.value or "Unavailable")),
        ("Creation (UTC)", f"{reg.creation_date.utc_display} [{reg.creation_date.precision}]"),
        ("Creation (Local)", reg.creation_date.local_display),
        ("Last Updated", reg.last_updated_date.utc_display),
        ("Expiry / Left", f"{reg.expiry_date.utc_display}  ({reg.remaining_period_display})"),
        ("DNSSEC", str(reg.dnssec_status.value or "Unavailable")),
        ("RDAP Server", reg.whois_rdap_server or "Unavailable"),
        ("Status Codes", ", ".join(reg.status_codes) or "None published"),
        ("Registrant Org", f"{report.registrant.registrant.organization.value or 'Unavailable'} [{report.registrant.registrant.organization.status}]"),
    ])
    pdf.add_callout("Privacy & Attribution Notice", report.registrant.privacy_notice, bg="#EFFBF8", accent="#14B8A6")

    pdf.add_section(f"DNS Intelligence ({len(report.dns.records)} records)", tag="Section 3")
    pdf.add_kv_grid([
        ("DNS / NS Provider", str(report.dns.nameserver_provider.value or "Unavailable")),
        ("Mail Provider", str(report.dns.mail_provider.value or "Unavailable")),
        ("SPF Policy", str(report.dns.spf_summary.value or "Unavailable")),
        ("DMARC Policy", str(report.dns.dmarc_summary.value or "Unavailable")),
    ])
    pdf.add_table(
        ["Type", "Name", "Value", "TTL", "Status"],
        [[r.record_type, r.name, r.value, str(r.ttl if r.ttl is not None else "-"), r.status] for r in report.dns.records[:35]],
        [0.85, 2.0, 3.6, 0.75, 1.1],
        badge_cols={4},
        mono_cols={0, 1, 2},
        empty_message="No DNS records observed.",
    )

    pdf.add_section("IP & Hosting Infrastructure", tag="Section 4")
    pdf.add_table(
        ["IP Address", "ASN", "Hosting / Cloud", "Geo", "Reverse DNS", "Status"],
        [
            [
                ip.ip_address,
                ip.asn or "-",
                ip.cloud_provider or ip.hosting_provider or "-",
                ", ".join(x for x in (ip.country, ip.region) if x) or "-",
                ip.reverse_dns or "-",
                ip.status,
            ]
            for ip in [*report.hosting.current_ips, *report.hosting.historical_ips][:20]
        ],
        [1.7, 0.9, 2.0, 1.0, 1.8, 1.0],
        badge_cols={5},
        mono_cols={0, 4},
        empty_message="No IP/hosting records observed.",
    )

    pdf.add_section("SSL / TLS Certificates & Transparency Logs", tag="Section 5")
    if report.certificates.live_certificate:
        lc = report.certificates.live_certificate
        pdf.add_kv_grid([
            ("Live Status", lc.cert_status),
            ("Key / Signature", f"{lc.public_key_algorithm} ({lc.public_key_bits or '?'}b) / {lc.signature_algorithm}"),
            ("Subject", lc.subject),
            ("Issuer", lc.issuer),
            ("Valid From", lc.valid_from.utc_display),
            ("Valid Until", lc.valid_until.utc_display),
            ("SHA-256", lc.sha256_fingerprint or "-"),
            ("CT Renewals", str(report.certificates.renewal_count)),
        ])
    pdf.add_table(
        ["Subject", "Issuer", "Valid From", "Valid Until", "Status"],
        [
            [
                c.subject,
                c.issuer,
                c.valid_from.utc_display[:10] if c.valid_from.raw_value else "N/A",
                c.valid_until.utc_display[:10] if c.valid_until.raw_value else "N/A",
                c.evidence_status,
            ]
            for c in report.certificates.historical_certificates[:25]
        ],
        [2.2, 2.7, 1.05, 1.05, 1.0],
        badge_cols={4},
        mono_cols={0},
        empty_message="No historical CT certificates recorded.",
    )

    pdf.add_section(f"Passive Subdomains ({len(report.subdomains.subdomains)} shown / {ov.subdomain_count} total)", tag="Section 6")
    pdf.add_table(
        ["Subdomain", "Resolved IPs", "HTTPS", "Discovery Source", "Status"],
        [
            [
                s.subdomain,
                ", ".join(s.resolved_ips) or "Unresolved",
                str(s.https_status) if s.https_status is not None else "-",
                s.discovery_source,
                s.evidence_status,
            ]
            for s in report.subdomains.subdomains[:50]
        ],
        [2.6, 2.2, 0.7, 2.1, 0.95],
        badge_cols={4},
        mono_cols={0, 1},
        empty_message="No subdomains discovered.",
    )

    pdf.add_section("Reputation & Security Posture", tag="Section 7")
    pdf.add_callout("Overall Assessment", f"{report.reputation.overall_assessment}  ({report.reputation.accuracy_notice})", bg="#F1F5F9", accent="#0EA5E9")
    pdf.add_table(
        ["Severity", "Source", "Category", "Verdict", "Details"],
        [
            [ind.severity, ind.source, ind.category, ind.verdict, ind.details]
            for ind in report.reputation.indicators
        ],
        [1.1, 1.5, 1.5, 1.6, 2.8],
        badge_cols={0},
        empty_message="No reputation indicators recorded.",
    )

    pdf.add_section(f"Historical Timeline ({len(report.timeline)} events)", tag="Section 8")
    pdf.add_table(
        ["Time (UTC)", "Category", "Event", "Description", "Source", "Status"],
        [
            [
                ev.timestamp.utc_display[:19] if ev.timestamp.raw_value else "N/A",
                ev.category,
                ev.title,
                ev.description,
                ev.source,
                ev.verification_status,
            ]
            for ev in report.timeline[:35]
        ],
        [1.25, 0.95, 1.5, 2.5, 1.3, 1.0],
        badge_cols={1, 5},
        empty_message="No timeline events recorded.",
    )

    if report.limitations:
        pdf.add_section("Limitations & Evidence Notes", tag="Section 9")
        pdf.add_bullets(report.limitations)

    return pdf.render()
