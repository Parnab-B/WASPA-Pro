"""Executive multi-format reporting engine: JSON, CSV, XLSX, HTML, and styled PDF."""

from collections import Counter
import csv
from datetime import datetime, timezone
from html import escape
import io
import json
from openpyxl import Workbook
from openpyxl.chart import BarChart, Reference
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from .models import ScanResult
from .pdf_builder import StyledPdfBuilder

# Palette constants shared across HTML and XLSX outputs
_SEV_ORDER = ("Critical", "High", "Medium", "Low", "Informational")
_SEV_HEX = {
    "Critical": "#f43f5e",
    "High": "#fb7185",
    "Medium": "#fbbf24",
    "Low": "#38bdf8",
    "Informational": "#14b8a6",
}
_XLSX_BADGE_FILLS = {
    "critical": ("FEE2E2", "B91C1C"),
    "high": ("FFE4E6", "BE123C"),
    "medium": ("FEF3C7", "B45309"),
    "low": ("E0F2FE", "0369A1"),
    "informational": ("CCFBF1", "0F766E"),
    "confirmed": ("DCFCE7", "15803D"),
    "likely": ("FEF3C7", "B45309"),
    "potential": ("E0F2FE", "0369A1"),
    "not tested": ("F1F5F9", "475569"),
    "not detected": ("F1F5F9", "475569"),
    "verified": ("DCFCE7", "15803D"),
    "observed": ("E0F2FE", "0369A1"),
    "historical": ("E0E7FF", "4338CA"),
    "inferred": ("FEF3C7", "B45309"),
    "redacted": ("F3E8FF", "7E22CE"),
    "conflicting": ("FFE4E6", "BE123C"),
    "unavailable": ("F1F5F9", "64748B"),
}


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _summary_stats(results: list[ScanResult]) -> dict[str, object]:
    sev_counts: Counter[str] = Counter()
    conf_counts: Counter[str] = Counter()
    total_endpoints = 0
    total_params = 0
    total_vulns = 0
    for r in results:
        total_endpoints += len(r.endpoints)
        total_params += len(r.findings)
        total_vulns += len(r.vulnerability_findings)
        for vf in r.vulnerability_findings:
            sev_counts[vf.severity] += 1
            conf_counts[vf.confidence] += 1
    return {
        "targets": len(results),
        "pages_visited": sum(len(r.pages_visited) for r in results),
        "endpoints": total_endpoints,
        "parameters": total_params,
        "findings": total_vulns,
        "severity_distribution": {k: sev_counts[k] for k in _SEV_ORDER if sev_counts[k] > 0} | {
            k: v for k, v in sev_counts.items() if k not in _SEV_ORDER
        },
        "confidence_distribution": dict(conf_counts),
    }


def json_report(results: list[ScanResult], scan_id: str = "") -> bytes:
    """Export complete structured assessment report as formatted JSON."""
    payload = {
        "report_metadata": {
            "generator": "WASPA Pro",
            "version": "2.1.0",
            "format_version": "2.1",
            "scan_id": scan_id or None,
            "generated_at_utc": _now_utc_iso(),
        },
        "executive_summary": _summary_stats(results),
        "false_positive_considerations": (
            "Parameter classifications and benign canary reflections are indicators requiring "
            "context review. Confirmed vulnerabilities require explicit validation evidence."
        ),
        "limitations": (
            "WASPA Pro does not submit state-changing forms, run destructive exploit payloads, "
            "or bypass authentication unless explicitly configured with authorized test credentials."
        ),
        "results": [r.model_dump() for r in results],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")


def csv_report(results: list[ScanResult]) -> bytes:
    """Export comprehensive UTF-8 CSV covering Parameters, Intelligence, Endpoints, and Findings."""
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow([
        "Section",
        "Target",
        "Status",
        "TLS",
        "Location / Source",
        "Method",
        "Parameter / Endpoint",
        "Value Type",
        "Field Type",
        "Category",
        "Severity",
        "Confidence",
        "Validation Status",
        "Form Action",
        "Endpoints Count",
        "Observations / Evidence",
        "Remediation",
        "Errors",
    ])
    for r in results:
        if not r.findings and not r.vulnerability_findings and not r.endpoints:
            writer.writerow([
                "Summary", r.target, r.status_code, r.tls_status, "", "", "", "", "", "",
                "", "", "", "", 0, "; ".join(r.observations), "", "; ".join(r.errors),
            ])
        for f in r.findings:
            obs = "; ".join(dict.fromkeys([*f.observations, *r.observations]))
            writer.writerow([
                "Parameter", r.target, r.status_code, r.tls_status, f.location, f.method,
                f.name, f.value_type, f.field_type or "", "", "", "", "",
                f.form_action or "", len(r.endpoints), obs, "", "; ".join(r.errors),
            ])
        for pi in r.intelligence:
            writer.writerow([
                "Intelligence", r.target, r.status_code, r.tls_status, pi.location, pi.method,
                pi.name, pi.observed_value_type, pi.data_format, pi.category,
                pi.sensitivity, f"{pi.confidence} ({pi.confidence_score})", "Hypothesis",
                pi.endpoint, len(r.endpoints), "; ".join(pi.supporting_evidence),
                ", ".join(pi.related_vulnerabilities), "",
            ])
        for ep in r.endpoints:
            writer.writerow([
                "Endpoint", r.target, ep.status_code or r.status_code, r.tls_status, ep.source,
                ep.method, ep.endpoint, ep.content_type or "", "", "",
                "", "", "", "", len(r.endpoints),
                f"Query: {', '.join(ep.query_parameters) or '-'} | Forms: {', '.join(ep.form_fields) or '-'}",
                "", "",
            ])
        for vf in r.vulnerability_findings:
            writer.writerow([
                "Finding", r.target, r.status_code, r.tls_status, vf.location or "", "",
                vf.parameter or vf.finding_name, "", "", vf.category,
                vf.severity, vf.confidence, vf.validation_status, vf.endpoint,
                len(r.endpoints), vf.evidence, vf.remediation, "",
            ])
    return out.getvalue().encode("utf-8-sig")


def _style_xlsx_sheet(
    ws,
    title: str,
    subtitle: str,
    headers: list[str],
    badge_cols: set[int] | None = None,
    max_col_w: int = 58,
) -> None:
    """Apply cohesive executive styling to an openpyxl data worksheet."""
    badge_set = badge_cols or set()
    ncols = max(1, len(headers))
    end_col = get_column_letter(ncols)

    thin_side = Side(style="thin", color="CBD5E1")
    teal_side = Side(style="medium", color="14B8A6")
    border_cell = Border(left=thin_side, right=thin_side, top=thin_side, bottom=thin_side)
    border_hdr = Border(left=thin_side, right=thin_side, top=thin_side, bottom=teal_side)

    # Banner rows inserted above data (caller writes headers on row 1, data on row 2+)
    ws.insert_rows(1, 2)
    ws.merge_cells(f"A1:{end_col}1")
    ws.merge_cells(f"A2:{end_col}2")

    title_cell = ws["A1"]
    title_cell.value = title
    title_cell.font = Font(name="Calibri", size=14, bold=True, color="FFFFFF")
    title_cell.fill = PatternFill("solid", fgColor="071426")
    title_cell.alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws.row_dimensions[1].height = 28

    sub_cell = ws["A2"]
    sub_cell.value = subtitle
    sub_cell.font = Font(name="Calibri", size=9.5, italic=True, color="70FFDF")
    sub_cell.fill = PatternFill("solid", fgColor="0E233A")
    sub_cell.alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws.row_dimensions[2].height = 18

    # Header row (row 3)
    ws.row_dimensions[3].height = 24
    for col_idx in range(1, ncols + 1):
        c = ws.cell(row=3, column=col_idx)
        c.font = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
        c.fill = PatternFill("solid", fgColor="102A43")
        c.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)
        c.border = border_hdr

    # Zebra rows + semantic badges
    zebra_fill = PatternFill("solid", fgColor="F4F8FB")
    white_fill = PatternFill("solid", fgColor="FFFFFF")
    for row_idx in range(4, ws.max_row + 1):
        base_fill = zebra_fill if (row_idx % 2 == 1) else white_fill
        longest_lines = 1
        for col_idx in range(1, ncols + 1):
            c = ws.cell(row=row_idx, column=col_idx)
            c.border = border_cell
            c.font = Font(name="Calibri", size=9.5, color="1E293B")
            c.alignment = Alignment(horizontal="left", vertical="top", wrap_text=True)
            c.fill = base_fill
            val_str = str(c.value or "")
            if col_idx in badge_set and val_str.strip().lower() in _XLSX_BADGE_FILLS:
                bg, fg = _XLSX_BADGE_FILLS[val_str.strip().lower()]
                c.fill = PatternFill("solid", fgColor=bg)
                c.font = Font(name="Calibri", size=9.5, bold=True, color=fg)
                c.alignment = Alignment(horizontal="center", vertical="center")
            if len(val_str) > 55:
                longest_lines = max(longest_lines, min(5, (len(val_str) // 52) + 1))
        ws.row_dimensions[row_idx].height = max(19, longest_lines * 13.5)

    # Column widths
    for col_idx in range(1, ncols + 1):
        col_letter = get_column_letter(col_idx)
        max_len = len(str(ws.cell(row=3, column=col_idx).value or ""))
        for row_idx in range(4, min(ws.max_row + 1, 200)):
            val = str(ws.cell(row=row_idx, column=col_idx).value or "")
            max_len = max(max_len, len(val))
        ws.column_dimensions[col_letter].width = min(max(max_len + 3, 13), max_col_w)

    ws.freeze_panes = "A4"
    ws.auto_filter.ref = f"A3:{end_col}{max(3, ws.max_row)}"
    ws.page_setup.orientation = ws.ORIENTATION_LANDSCAPE
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0
    ws.sheet_properties.pageSetUpPr.fitToPage = True


def xlsx_report(results: list[ScanResult]) -> bytes:
    """Export executive multi-sheet styled XLSX workbook with embedded Severity Chart."""
    wb = Workbook()
    stats = _summary_stats(results)
    generated_at = _now_utc_iso()

    # 1. Executive Summary Dashboard Sheet
    ws_sum = wb.active
    ws_sum.title = "Executive Summary"
    ws_sum.views.sheetView[0].showGridLines = False
    ws_sum.sheet_properties.tabColor = "14B8A6"

    thin = Side(style="thin", color="CBD5E1")
    teal_b = Side(style="medium", color="14B8A6")
    box_border = Border(left=thin, right=thin, top=thin, bottom=thin)

    ws_sum.merge_cells("A1:F1")
    ws_sum["A1"] = "WASPA Pro — Security Assessment Executive Summary"
    ws_sum["A1"].font = Font(name="Calibri", size=17, bold=True, color="FFFFFF")
    ws_sum["A1"].fill = PatternFill("solid", fgColor="071426")
    ws_sum["A1"].alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws_sum.row_dimensions[1].height = 36

    ws_sum.merge_cells("A2:F2")
    ws_sum["A2"] = f"Generated (UTC): {generated_at}  |  Platform: WASPA Pro v2.1  |  Evidence-Driven Parameter Analyzer"
    ws_sum["A2"].font = Font(name="Calibri", size=9.5, italic=True, color="70FFDF")
    ws_sum["A2"].fill = PatternFill("solid", fgColor="0E233A")
    ws_sum["A2"].alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws_sum.row_dimensions[2].height = 20

    # KPI Row
    kpis = [
        ("TARGETS", stats["targets"], "14B8A6"),
        ("PAGES VISITED", stats["pages_visited"], "0EA5E9"),
        ("ENDPOINTS", stats["endpoints"], "6366F1"),
        ("PARAMETERS", stats["parameters"], "F59E0B"),
        ("FINDINGS", stats["findings"], "F43F5E"),
        ("TARGETS OK", sum(1 for r in results if r.target_available), "10B981"),
    ]
    ws_sum.row_dimensions[4].height = 18
    ws_sum.row_dimensions[5].height = 32
    for idx, (lbl, val, accent) in enumerate(kpis, start=1):
        c_lbl = ws_sum.cell(row=4, column=idx, value=lbl)
        c_lbl.font = Font(name="Calibri", size=8.5, bold=True, color="FFFFFF")
        c_lbl.fill = PatternFill("solid", fgColor=accent)
        c_lbl.alignment = Alignment(horizontal="center", vertical="center")
        c_lbl.border = box_border

        c_val = ws_sum.cell(row=5, column=idx, value=val)
        c_val.font = Font(name="Calibri", size=18, bold=True, color="071426")
        c_val.fill = PatternFill("solid", fgColor="F1F7FA")
        c_val.alignment = Alignment(horizontal="center", vertical="center")
        c_val.border = box_border

    # Severity Distribution Table (A7:B12)
    ws_sum["A7"] = "Severity"
    ws_sum["B7"] = "Count"
    for col in (1, 2):
        cell = ws_sum.cell(row=7, column=col)
        cell.font = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="102A43")
        cell.border = Border(left=thin, right=thin, top=thin, bottom=teal_b)
        cell.alignment = Alignment(horizontal="center" if col == 2 else "left", vertical="center")
    ws_sum.row_dimensions[7].height = 22

    sev_dist = stats["severity_distribution"]
    for offset, sev in enumerate(_SEV_ORDER, start=8):
        bg, fg = _XLSX_BADGE_FILLS[sev.lower()]
        c1 = ws_sum.cell(row=offset, column=1, value=sev)
        c1.fill = PatternFill("solid", fgColor=bg)
        c1.font = Font(name="Calibri", size=10, bold=True, color=fg)
        c1.border = box_border
        c2 = ws_sum.cell(row=offset, column=2, value=int(sev_dist.get(sev, 0)))
        c2.fill = PatternFill("solid", fgColor="FFFFFF")
        c2.font = Font(name="Calibri", size=10, bold=True, color="0F172A")
        c2.alignment = Alignment(horizontal="center", vertical="center")
        c2.border = box_border
        ws_sum.row_dimensions[offset].height = 20

    # Embedded Native Excel Bar Chart
    chart = BarChart()
    chart.type = "col"
    chart.style = 10
    chart.title = "Findings by Severity"
    chart.y_axis.title = "Count"
    chart.legend = None
    data_ref = Reference(ws_sum, min_col=2, min_row=7, max_row=12)
    cats_ref = Reference(ws_sum, min_col=1, min_row=8, max_row=12)
    chart.add_data(data_ref, titles_from_data=True)
    chart.set_categories(cats_ref)
    chart.width = 14
    chart.height = 7.2
    ws_sum.add_chart(chart, "D7")

    # Confidence Distribution
    ws_sum["A14"] = "Confidence Level"
    ws_sum["B14"] = "Count"
    for col in (1, 2):
        cell = ws_sum.cell(row=14, column=col)
        cell.font = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="102A43")
        cell.border = Border(left=thin, right=thin, top=thin, bottom=teal_b)
    conf_dist = stats["confidence_distribution"]
    row_c = 15
    for conf_label, cnt in (conf_dist.items() or [("None recorded", 0)]):
        ws_sum.cell(row=row_c, column=1, value=conf_label).border = box_border
        ws_sum.cell(row=row_c, column=2, value=cnt).border = box_border
        ws_sum.cell(row=row_c, column=2).alignment = Alignment(horizontal="center")
        row_c += 1

    # Notice Box
    note_row = max(row_c + 1, 20)
    ws_sum.merge_cells(f"A{note_row}:F{note_row}")
    note_cell = ws_sum.cell(
        row=note_row,
        column=1,
        value=(
            "Safety & Accuracy Notice: Parameter classifications and benign canary reflections are hypotheses "
            "requiring manual validation. WASPA Pro does not submit state-changing forms or execute destructive payloads."
        ),
    )
    note_cell.fill = PatternFill("solid", fgColor="EFFBF8")
    note_cell.font = Font(name="Calibri", size=9.5, italic=True, color="0F766E")
    note_cell.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True, indent=1)
    note_cell.border = box_border
    ws_sum.row_dimensions[note_row].height = 30

    for col_letter, width in zip("ABCDEF", (20, 16, 16, 16, 16, 16)):
        ws_sum.column_dimensions[col_letter].width = width
    ws_sum.page_setup.orientation = ws_sum.ORIENTATION_LANDSCAPE
    ws_sum.page_setup.fitToWidth = 1

    # 2. Endpoints Sheet
    ws_ep = wb.create_sheet("Endpoints")
    ws_ep.sheet_properties.tabColor = "6366F1"
    ep_headers = ["Target", "Method", "Endpoint URL", "HTTP Status", "Content Type", "Discovery Source", "Query Parameters", "Form Fields"]
    ws_ep.append(ep_headers)
    for r in results:
        for ep in r.endpoints:
            ws_ep.append([
                r.target, ep.method, ep.endpoint, ep.status_code or "", ep.content_type or "",
                ep.source, ", ".join(ep.query_parameters), ", ".join(ep.form_fields),
            ])
    _style_xlsx_sheet(ws_ep, "WASPA Pro — Discovered Endpoints", f"Total Endpoints: {stats['endpoints']}  |  Generated {generated_at}", ep_headers)

    # 3. Parameters Sheet
    ws_params = wb.create_sheet("Parameters")
    ws_params.sheet_properties.tabColor = "0EA5E9"
    p_headers = [
        "Target", "Status", "Location", "Method", "Parameter", "Value",
        "Value Type", "Field Type", "Form Action", "Endpoint Count", "Observations", "Errors",
    ]
    ws_params.append(p_headers)
    for r in results:
        if not r.findings:
            ws_params.append([
                r.target, r.status_code, "", "", "", "", "", "", "",
                len(r.endpoints), "; ".join(r.observations), "; ".join(r.errors),
            ])
        for f in r.findings:
            obs = "; ".join(dict.fromkeys([*f.observations, *r.observations]))
            ws_params.append([
                r.target, r.status_code, f.location, f.method, f.name, f.value or "",
                f.value_type, f.field_type or "", f.form_action or "",
                len(r.endpoints), obs, "; ".join(r.errors),
            ])
    _style_xlsx_sheet(ws_params, "WASPA Pro — Parameter Inventory", f"Total Parameters: {stats['parameters']}  |  Generated {generated_at}", p_headers)

    # 4. Parameter Intelligence Sheet
    ws_intel = wb.create_sheet("Parameter Intelligence")
    ws_intel.sheet_properties.tabColor = "F59E0B"
    i_headers = [
        "Endpoint", "Parameter", "Location", "Method", "Category",
        "Sensitivity", "Likely Purpose", "Related Risks", "Confidence", "Evidence",
    ]
    ws_intel.append(i_headers)
    for r in results:
        for p in r.intelligence:
            ws_intel.append([
                p.endpoint, p.name, p.location, p.method, p.category,
                p.sensitivity, p.likely_purpose, "; ".join(p.related_vulnerabilities),
                f"{p.confidence} ({p.confidence_score})", "; ".join(p.supporting_evidence),
            ])
    _style_xlsx_sheet(ws_intel, "WASPA Pro — Parameter Intelligence Profiles", f"Generated {generated_at}", i_headers, badge_cols={6})

    # 5. Vulnerability Findings Sheet
    ws_vulns = wb.create_sheet("Vulnerability Findings")
    ws_vulns.sheet_properties.tabColor = "F43F5E"
    v_headers = [
        "Endpoint", "Parameter", "Category", "Finding", "Severity",
        "Confidence", "Validation Status", "CVSS v4.0", "Evidence", "Limitations", "Remediation",
    ]
    ws_vulns.append(v_headers)
    for r in results:
        for vf in r.vulnerability_findings:
            ws_vulns.append([
                vf.endpoint, vf.parameter or "", vf.category, vf.finding_name,
                vf.severity, vf.confidence, vf.validation_status,
                vf.risk_score.cvss_v4_score or "", vf.evidence, vf.limitations, vf.remediation,
            ])
    _style_xlsx_sheet(ws_vulns, "WASPA Pro — Security Findings & Observations", f"Total Findings: {stats['findings']}  |  Generated {generated_at}", v_headers, badge_cols={5, 6, 7})

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


_REPORT_HTML_CSS = """
@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Manrope:wght@400;500;600;700;800&display=swap');
:root{
  --bg:#040812;--panel:linear-gradient(155deg,rgba(16,31,52,.82),rgba(9,18,32,.9));
  --border:rgba(148,197,224,.15);--mint:#2ef2c9;--teal:#14d2b8;--cyan:#38bdf8;
  --indigo:#818cf8;--text:#f1f6fa;--muted:#88a1b5;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{
  margin:0;padding:28px 22px 60px;font-family:'Manrope',system-ui,Segoe UI,Arial,sans-serif;
  color:var(--text);background:#040812;line-height:1.5;
  background-image:
    radial-gradient(45% 35% at 15% 6%,rgba(46,242,201,.14),transparent 70%),
    radial-gradient(40% 32% at 88% 8%,rgba(56,189,248,.14),transparent 70%),
    radial-gradient(45% 38% at 50% 95%,rgba(129,140,248,.11),transparent 72%);
  background-attachment:fixed;
}
.wrap{max-width:1240px;margin:auto}
.toolbar{
  position:sticky;top:12px;z-index:20;display:flex;align-items:center;justify-content:space-between;
  gap:12px;flex-wrap:wrap;padding:10px 14px;margin-bottom:18px;border-radius:14px;
  background:rgba(7,15,28,.82);border:1px solid var(--border);backdrop-filter:blur(16px);
  box-shadow:0 12px 32px rgba(0,0,0,.45);
}
@keyframes pillGlow{
  0%,100%{box-shadow:0 0 14px rgba(46,242,201,.34),0 0 26px rgba(56,189,248,.18),inset 0 1px 0 rgba(255,255,255,.3)}
  50%{box-shadow:0 0 22px rgba(46,242,201,.58),0 0 36px rgba(56,189,248,.3),inset 0 1px 0 rgba(255,255,255,.45)}
}
header[id],section[id]{scroll-margin-top:86px}
.navpills{display:flex;flex-wrap:wrap;gap:6px}
.navpills a{
  text-decoration:none;color:#a9c1d4;font-size:11px;font-weight:600;padding:6px 12px;
  border-radius:8px;border:1px solid rgba(148,197,224,.12);background:rgba(13,27,45,.55);
  transition:color .22s ease,background .26s ease,border-color .26s ease,box-shadow .28s ease,transform .22s ease;
}
.navpills a:hover{
  color:#eafffa;border-color:rgba(46,242,201,.48);background:rgba(20,56,70,.72);
  transform:translateY(-1px);box-shadow:0 4px 14px rgba(0,0,0,.32),0 0 14px rgba(46,242,201,.18);
}
.navpills a.active{
  color:#031c1a;font-weight:800;
  background:linear-gradient(135deg,#2ef2c9 0%,#14d2b8 55%,#38bdf8 100%);
  border-color:rgba(112,255,223,.9);
  transform:translateY(-1px);
  animation:pillGlow 2.6s ease-in-out infinite;
}
.toolRight{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.filterInput{
  background:rgba(5,12,23,.9);color:var(--text);border:1px solid rgba(148,197,224,.22);
  border-radius:8px;padding:7px 11px;font:11.5px 'DM Mono',monospace;outline:none;width:220px;
}
.filterInput:focus{border-color:var(--mint);box-shadow:0 0 0 3px rgba(46,242,201,.16)}
.printBtn{
  background:linear-gradient(135deg,#2ef2c9,#14d2b8 55%,#38bdf8);color:#031c1a;border:0;
  border-radius:8px;padding:7px 14px;font-size:11px;font-weight:800;cursor:pointer;
  box-shadow:0 4px 16px rgba(46,242,201,.32);transition:.22s ease;
}
.printBtn:hover{transform:translateY(-1.5px);box-shadow:0 8px 24px rgba(46,242,201,.45)}
.hero{
  position:relative;overflow:hidden;border-radius:20px;padding:30px 32px;margin-bottom:20px;
  background:linear-gradient(140deg,#08182d 0%,#0b213b 55%,#071526 100%);
  border:1px solid rgba(46,242,201,.28);
  box-shadow:0 24px 60px rgba(0,0,0,.5),inset 0 1px 0 rgba(255,255,255,.1);
}
.hero::after{
  content:'';position:absolute;left:0;right:0;bottom:0;height:4px;
  background:linear-gradient(90deg,#2ef2c9,#14d2b8,#38bdf8,#818cf8);
}
.brandRow{display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap;margin-bottom:14px}
.brandLeft{display:flex;align-items:center;gap:12px}
.logo{
  width:42px;height:42px;border-radius:12px;display:grid;place-items:center;font-weight:900;
  font-size:22px;color:#031b18;background:linear-gradient(135deg,#2ef2c9,#38bdf8);
  box-shadow:0 0 24px rgba(46,242,201,.38);
}
.eyebrow{font:10px 'DM Mono',monospace;letter-spacing:1.2px;color:var(--mint);text-transform:uppercase}
.hero h1{margin:6px 0 8px;font-size:28px;letter-spacing:-.5px;color:#fff}
.hero h1 span{background:linear-gradient(90deg,#2ef2c9,#38bdf8);-webkit-background-clip:text;background-clip:text;color:transparent}
.heroMeta{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
.metaChip{
  font:11px 'DM Mono',monospace;padding:5px 11px;border-radius:999px;
  background:rgba(9,24,42,.82);border:1px solid rgba(148,197,224,.22);color:#cfe0ed;
}
.kpiGrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:20px}
.kpi{
  background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:16px 18px;
  box-shadow:0 12px 30px rgba(0,0,0,.35),inset 0 1px 0 rgba(255,255,255,.06);
  position:relative;overflow:hidden;transition:.25s ease;
}
.kpi:hover{transform:translateY(-2px);border-color:rgba(46,242,201,.38)}
.kpi::before{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:var(--accent,linear-gradient(90deg,#2ef2c9,#38bdf8))}
.kpi strong{display:block;font-size:26px;font-weight:800;background:linear-gradient(120deg,#6efce8,#38bdf8);-webkit-background-clip:text;background-clip:text;color:transparent}
.kpi span{font:10.5px 'DM Mono',monospace;color:var(--muted);text-transform:uppercase;letter-spacing:.6px}
.card{
  background:var(--panel);border:1px solid var(--border);border-radius:16px;
  padding:22px 24px;margin-bottom:18px;
  box-shadow:0 16px 40px rgba(0,0,0,.38),inset 0 1px 0 rgba(255,255,255,.06);
}
.card h2{margin:0 0 6px;font-size:19px;color:#f5f9fc;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.card h2::before{content:'';width:4px;height:20px;border-radius:4px;background:linear-gradient(180deg,#2ef2c9,#38bdf8)}
.card h3{margin:20px 0 10px;font-size:13px;color:#70ffdf;letter-spacing:.2px;text-transform:uppercase;font-family:'DM Mono',monospace}
.subMeta{font-size:12px;color:var(--muted);margin:0 0 14px}
.charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px;margin-bottom:18px}
.barRow{display:grid;grid-template-columns:125px 1fr 38px;align-items:center;gap:10px;margin:8px 0;font-size:12px}
.barTrack{height:10px;border-radius:999px;background:rgba(148,197,224,.12);overflow:hidden}
.barFill{height:100%;border-radius:999px;box-shadow:0 0 10px rgba(46,242,201,.28)}
.callout{
  margin:12px 0;padding:12px 15px;border-radius:10px;font-size:12px;color:#cfe7e2;
  background:rgba(15,48,50,.48);border:1px solid rgba(46,242,201,.28);border-left:3.5px solid #2ef2c9;
}
.kvGrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px;margin:12px 0}
.kv{background:rgba(7,16,29,.72);border:1px solid rgba(148,197,224,.1);border-radius:10px;padding:10px 13px}
.kv b{display:block;font:10px 'DM Mono',monospace;color:var(--muted);text-transform:uppercase;letter-spacing:.5px;margin-bottom:3px}
.tableWrap{overflow-x:auto;border-radius:12px;border:1px solid rgba(148,197,224,.12);background:rgba(5,12,23,.5)}
table{width:100%;border-collapse:collapse;font-size:12.2px}
th,td{text-align:left;padding:10px 11px;border-bottom:1px solid rgba(148,197,224,.09);vertical-align:top}
thead tr{background:rgba(11,25,44,.9)}
th{font:10px 'DM Mono',monospace;color:#89a5bb;text-transform:uppercase;letter-spacing:.6px;white-space:nowrap}
tbody tr{transition:background .18s ease}
tbody tr:nth-child(even){background:rgba(255,255,255,.018)}
tbody tr:hover{background:rgba(46,242,201,.07);box-shadow:inset 3px 0 0 #2ef2c9}
tbody tr:last-child td{border-bottom:none}
code{
  font:11px 'DM Mono',monospace;color:#93f0dc;background:rgba(16,46,56,.5);
  border:1px solid rgba(46,242,201,.14);border-radius:5px;padding:1px 5px;word-break:break-word;
}
.badge{
  display:inline-block;padding:3px 9px;border-radius:999px;font:10px 'DM Mono',monospace;
  font-weight:700;letter-spacing:.25px;white-space:nowrap;
}
.b-critical,.b-high,.b-conflicting,.b-expired{background:rgba(94,24,42,.75);color:#fda4af;border:1px solid rgba(251,113,133,.42)}
.b-medium,.b-likely,.b-inferred{background:rgba(84,58,16,.75);color:#fde68a;border:1px solid rgba(251,191,36,.42)}
.b-low,.b-potential,.b-observed{background:rgba(12,52,78,.75);color:#7dd3fc;border:1px solid rgba(56,189,248,.42)}
.b-informational,.b-verified,.b-confirmed,.b-valid{background:rgba(13,60,54,.75);color:#70ffdf;border:1px solid rgba(46,242,201,.4)}
.b-historical{background:rgba(42,38,94,.75);color:#c7d2fe;border:1px solid rgba(129,140,248,.45)}
.b-redacted{background:rgba(66,28,92,.75);color:#e9d5ff;border:1px solid rgba(192,132,252,.4)}
.b-unavailable,.b-not-tested,.b-not-detected{background:rgba(30,41,59,.75);color:#cbd5e1;border:1px solid rgba(148,163,184,.3)}
details{background:rgba(7,16,29,.65);border:1px solid var(--border);border-radius:10px;padding:10px 14px;margin:8px 0}
summary{cursor:pointer;font-weight:700;color:#70ffdf;font-size:12px}
pre{background:#040a14;border:1px solid rgba(148,197,224,.12);border-radius:8px;padding:12px;overflow-x:auto;font:11px 'DM Mono',monospace;color:#a7f3d0}
ul.clean{padding-left:18px;margin:8px 0;font-size:12px;color:#c3d4e2}
ul.clean li{margin:5px 0}
footer{text-align:center;color:#6c8599;font-size:11px;margin-top:28px;padding-top:18px;border-top:1px solid rgba(148,197,224,.1)}
@media print{
  body{background:#fff;color:#0f172a;padding:0;font-size:10.5pt}
  .toolbar,.printBtn,.filterInput{display:none!important}
  .hero{background:#071426!important;color:#fff!important;-webkit-print-color-adjust:exact;print-color-adjust:exact;border-radius:0;box-shadow:none}
  .card,.kpi,.kv,.callout,.tableWrap{background:#fff!important;color:#0f172a!important;border-color:#cbd5e1!important;box-shadow:none!important;break-inside:avoid}
  .kpi strong,.hero h1 span{color:#0f766e!important;-webkit-text-fill-color:#0f766e}
  .card h2,.card h3{color:#0b213b!important}
  thead tr{background:#0e233a!important;color:#fff!important;-webkit-print-color-adjust:exact;print-color-adjust:exact}
  th{color:#fff!important}
  code{background:#f1f5f9!important;color:#0e233a!important;border-color:#cbd5e1!important}
  .badge{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  .subMeta,.kv b,footer{color:#475569!important}
}
"""

_REPORT_HTML_JS = """
function filterReportRows(q){
  var term=(q||'').toLowerCase().trim();
  var rows=document.querySelectorAll('table.filterable tbody tr');
  for(var i=0;i<rows.length;i++){
    var txt=rows[i].innerText.toLowerCase();
    rows[i].style.display=(!term||txt.indexOf(term)!==-1)?'':'none';
  }
}
(function(){
  var links=Array.prototype.slice.call(document.querySelectorAll('.navpills a[href^="#"]'));
  if(!links.length)return;
  var targets=links.map(function(a){
    var id=a.getAttribute('href').slice(1);
    return {link:a,el:document.getElementById(id),id:id};
  }).filter(function(item){return !!item.el;});
  if(!targets.length)return;

  function setActive(id){
    for(var i=0;i<links.length;i++){
      var isMatch=links[i].getAttribute('href')==='#'+id;
      links[i].classList.toggle('active',isMatch);
    }
  }

  var lockUntil=0;
  for(var i=0;i<links.length;i++){
    links[i].addEventListener('click',function(){
      var id=this.getAttribute('href').slice(1);
      setActive(id);
      lockUntil=Date.now()+650;
    });
  }

  function updateOnScroll(){
    if(Date.now()<lockUntil)return;
    var scrollPos=window.scrollY+120;
    var atBottom=(window.innerHeight+window.scrollY)>=(document.documentElement.scrollHeight-24);
    if(atBottom){
      setActive(targets[targets.length-1].id);
      return;
    }
    var current=targets[0].id;
    for(var j=0;j<targets.length;j++){
      if(targets[j].el.offsetTop<=scrollPos){
        current=targets[j].id;
      }
    }
    setActive(current);
  }

  window.addEventListener('scroll',updateOnScroll,{passive:true});
  window.addEventListener('hashchange',function(){
    var h=(location.hash||'').slice(1);
    if(h)setActive(h);
  });

  var initial=(location.hash||'').slice(1);
  if(initial && document.getElementById(initial)){
    setActive(initial);
  }else{
    setActive(targets[0].id);
  }
})();
"""


def _badge_cls(label: str) -> str:
    return "b-" + label.strip().lower().replace(" ", "-")


def html_report(results: list[ScanResult], scan_id: str = "") -> bytes:
    """Export flagship self-contained dark glassmorphic HTML report with print & search support."""
    stats = _summary_stats(results)
    generated = _now_utc_iso()
    sev_dist = stats["severity_distribution"]
    conf_dist = stats["confidence_distribution"]
    max_sev = max(sev_dist.values(), default=1) or 1
    max_conf = max(conf_dist.values(), default=1) or 1

    sev_bars = "".join(
        f"<div class='barRow'><span>{escape(s)}</span>"
        f"<div class='barTrack'><div class='barFill' style='width:{(sev_dist.get(s, 0) / max_sev) * 100:.1f}%;background:{_SEV_HEX[s]}'></div></div>"
        f"<b>{sev_dist.get(s, 0)}</b></div>"
        for s in _SEV_ORDER
    )
    conf_bars = "".join(
        f"<div class='barRow'><span>{escape(k)}</span>"
        f"<div class='barTrack'><div class='barFill' style='width:{(v / max_conf) * 100:.1f}%;background:linear-gradient(90deg,#2ef2c9,#38bdf8)'></div></div>"
        f"<b>{v}</b></div>"
        for k, v in (conf_dist.items() or [("None", 0)])
    )

    sections: list[str] = []
    for idx, r in enumerate(results, start=1):
        ep_rows = "".join(
            f"<tr><td><span class='badge b-observed'>{escape(ep.method)}</span></td>"
            f"<td><code>{escape(ep.endpoint)}</code></td>"
            f"<td>{escape(ep.source)}</td>"
            f"<td>{escape(', '.join(ep.query_parameters) or '-')}</td>"
            f"<td>{escape(', '.join(ep.form_fields) or '-')}</td></tr>"
            for ep in r.endpoints
        ) or "<tr><td colspan='5'>No endpoints discovered.</td></tr>"

        param_rows = "".join(
            f"<tr><td><b>{escape(p.name)}</b></td><td>{escape(p.location)}</td>"
            f"<td><span class='badge b-observed'>{escape(p.method)}</span></td>"
            f"<td>{escape(p.value_type)} ({escape(p.data_format)})</td>"
            f"<td><code>{escape(p.value or '-')}</code></td></tr>"
            for p in r.findings
        ) or "<tr><td colspan='5'>No parameters discovered.</td></tr>"

        intel_rows = "".join(
            f"<tr><td><b>{escape(pi.name)}</b></td><td>{escape(pi.category)}</td>"
            f"<td><span class='badge {_badge_cls(pi.sensitivity)}'>{escape(pi.sensitivity)}</span></td>"
            f"<td>{escape(pi.likely_purpose)}</td>"
            f"<td>{escape(', '.join(pi.related_vulnerabilities))}</td>"
            f"<td>{escape(pi.confidence)} ({pi.confidence_score})</td></tr>"
            for pi in r.intelligence
        ) or "<tr><td colspan='6'>No parameter intelligence profiles generated.</td></tr>"

        vuln_rows = "".join(
            f"<tr><td><span class='badge {_badge_cls(vf.severity)}'>{escape(vf.severity)}</span></td>"
            f"<td><span class='badge {_badge_cls(vf.validation_status)}'>{escape(vf.validation_status)}</span></td>"
            f"<td>{escape(vf.category)}</td>"
            f"<td><b>{escape(vf.finding_name)}</b><br><code>{escape(vf.parameter or '-')}</code></td>"
            f"<td>{escape(vf.evidence)}</td><td>{escape(vf.remediation)}</td></tr>"
            for vf in r.vulnerability_findings
        ) or "<tr><td colspan='6'>No findings recorded.</td></tr>"

        obs_list = "".join(f"<li>{escape(o)}</li>" for o in r.observations) or "<li>None</li>"
        err_html = "".join(
            f"<div class='callout' style='border-left-color:#fb7185;background:rgba(72,22,36,.45)'>{escape(er)}</div>"
            for er in r.errors
        )

        sections.append(
            f"""
            <section class="card" id="target-{idx}">
              <h2>Target {idx}: {escape(r.target)}</h2>
              <div class="kvGrid">
                <div class="kv"><b>HTTP Status</b>{r.status_code or 'ERR'}</div>
                <div class="kv"><b>TLS Status</b>{escape(r.tls_status)}</div>
                <div class="kv"><b>Scan Mode</b>{escape(r.scan_mode.upper())}</div>
                <div class="kv"><b>Pages Visited / Elapsed</b>{len(r.pages_visited)} pages &middot; {r.elapsed_seconds}s</div>
              </div>
              {err_html}
              <h3>Discovered Endpoints ({len(r.endpoints)})</h3>
              <div class="tableWrap"><table class="filterable"><thead><tr><th>Method</th><th>Endpoint</th><th>Source</th><th>Query Params</th><th>Form Fields</th></tr></thead><tbody>{ep_rows}</tbody></table></div>
              <h3>Discovered Parameters ({len(r.findings)})</h3>
              <div class="tableWrap"><table class="filterable"><thead><tr><th>Name</th><th>Location</th><th>Method</th><th>Type</th><th>Observed Value</th></tr></thead><tbody>{param_rows}</tbody></table></div>
              <h3>Parameter Intelligence Profiles ({len(r.intelligence)})</h3>
              <div class="tableWrap"><table class="filterable"><thead><tr><th>Parameter</th><th>Category</th><th>Sensitivity</th><th>Likely Purpose</th><th>Potential Risks</th><th>Confidence</th></tr></thead><tbody>{intel_rows}</tbody></table></div>
              <h3>Vulnerability &amp; Configuration Findings ({len(r.vulnerability_findings)})</h3>
              <div class="tableWrap"><table class="filterable"><thead><tr><th>Severity</th><th>Status</th><th>Category</th><th>Finding</th><th>Evidence</th><th>Remediation</th></tr></thead><tbody>{vuln_rows}</tbody></table></div>
              <details open><summary>Passive Observations &amp; Notes ({len(r.observations)})</summary><ul class="clean">{obs_list}</ul></details>
            </section>
            """
        )

    jump_links = "".join(f"<a href='#target-{i}'>Target {i}</a>" for i in range(1, len(results) + 1))
    html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WASPA Pro — Security Assessment Report</title>
<style>{_REPORT_HTML_CSS}</style></head>
<body><div class="wrap">
  <div class="toolbar">
    <div class="navpills"><a href="#summary">Summary</a>{jump_links}</div>
    <div class="toolRight">
      <input class="filterInput" type="search" placeholder="Filter all tables..." oninput="filterReportRows(this.value)">
      <button class="printBtn" onclick="window.print()">Print / Save PDF</button>
    </div>
  </div>
  <header class="hero" id="summary">
    <div class="brandRow">
      <div class="brandLeft"><div class="logo">W</div><div><div class="eyebrow">WASPA Pro &middot; v2.1</div><div style="font-size:12px;color:#b8cddc">Evidence-Driven Web Application Security Parameter Analyzer</div></div></div>
      <span class="metaChip">SCAN ID: {escape(scan_id or 'CLI / Direct')}</span>
    </div>
    <h1>Security Assessment <span>Report</span></h1>
    <div class="heroMeta">
      <span class="metaChip">Generated: {escape(generated)}</span>
      <span class="metaChip">Targets: {stats['targets']}</span>
      <span class="metaChip">Pages Visited: {stats['pages_visited']}</span>
      <span class="metaChip">Endpoints: {stats['endpoints']}</span>
      <span class="metaChip">Parameters: {stats['parameters']}</span>
    </div>
  </header>
  <section class="kpiGrid">
    <div class="kpi" style="--accent:#14b8a6"><strong>{stats['targets']}</strong><span>Targets Assessed</span></div>
    <div class="kpi" style="--accent:#0ea5e9"><strong>{stats['pages_visited']}</strong><span>Pages Visited</span></div>
    <div class="kpi" style="--accent:#6366f1"><strong>{stats['endpoints']}</strong><span>Endpoints Mapped</span></div>
    <div class="kpi" style="--accent:#fbbf24"><strong>{stats['parameters']}</strong><span>Parameters Found</span></div>
    <div class="kpi" style="--accent:#fb7185"><strong>{stats['findings']}</strong><span>Findings Logged</span></div>
  </section>
  <section class="charts">
    <div class="card"><h3>Severity Distribution</h3>{sev_bars}</div>
    <div class="card"><h3>Confidence Distribution</h3>{conf_bars}</div>
  </section>
  <div class="callout"><strong>False-Positive &amp; Safety Notice:</strong> Parameter classifications and benign canary reflections are hypotheses/observations requiring manual context validation. WASPA Pro does not submit state-changing forms or execute destructive exploit payloads.</div>
  {"".join(sections)}
  <footer>Generated by <strong>WASPA Pro v2.1</strong> &middot; Handle assessment reports as confidential security artifacts.</footer>
</div><script>{_REPORT_HTML_JS}</script></body></html>"""
    return html.encode("utf-8")


def _build_pdf_bytes(lines: list[str]) -> bytes:
    """Backward-compatible wrapper rendering free-form text lines via StyledPdfBuilder."""
    pdf = StyledPdfBuilder("WASPA Pro Report", "Automated Security & Intelligence Export", "Report")
    pdf.add_cover_banner([("Generator", "WASPA Pro v2.1"), ("Generated", _now_utc_iso())], _now_utc_iso())
    pdf.add_bullets([ln for ln in lines if ln.strip()])
    return pdf.render()


def pdf_report(results: list[ScanResult], scan_id: str = "") -> bytes:
    """Export executive styled vector PDF security assessment report."""
    stats = _summary_stats(results)
    generated = _now_utc_iso()
    primary_target = results[0].target if results else "Assessment"
    pdf = StyledPdfBuilder(
        report_title="Security Assessment Report",
        report_subtitle="Web Application Security Parameter Analyzer — Evidence-Driven Findings",
        target_label=primary_target,
        scan_id=scan_id or "CLI / Direct",
    )
    pdf.add_cover_banner(
        meta_items=[
            ("Targets", str(stats["targets"])),
            ("Pages Visited", str(stats["pages_visited"])),
            ("Endpoints", str(stats["endpoints"])),
            ("Parameters", str(stats["parameters"])),
            ("Findings", str(stats["findings"])),
        ],
        generated_text=f"Generated (UTC): {generated}  |  Primary Target: {primary_target}",
    )
    pdf.add_kpi_cards([
        ("Targets", str(stats["targets"]), "#14B8A6"),
        ("Pages", str(stats["pages_visited"]), "#0EA5E9"),
        ("Endpoints", str(stats["endpoints"]), "#6366F1"),
        ("Parameters", str(stats["parameters"]), "#F59E0B"),
        ("Findings", str(stats["findings"]), "#F43F5E"),
    ])

    sev_dist = stats["severity_distribution"]
    pdf.add_bar_chart(
        "Severity Distribution",
        [(sev, int(sev_dist.get(sev, 0)), _SEV_HEX[sev]) for sev in _SEV_ORDER],
    )
    pdf.add_callout(
        "False-Positive & Safety Notice",
        "Parameter classifications and benign canary reflections are hypotheses/observations requiring manual "
        "validation. WASPA Pro does not submit state-changing forms or execute destructive exploit payloads.",
        bg="#EFFBF8",
        accent="#14B8A6",
    )

    for idx, r in enumerate(results, start=1):
        pdf.add_section(r.target, tag=f"Target {idx}")
        pdf.add_kv_grid([
            ("HTTP Status", str(r.status_code if r.status_code is not None else "ERR")),
            ("TLS Status", r.tls_status),
            ("Scan Mode", r.scan_mode.upper()),
            ("Pages / Time", f"{len(r.pages_visited)} pages  |  {r.elapsed_seconds}s"),
            ("Page Title", r.title or "N/A"),
            ("Content-Type", r.content_type or "N/A"),
        ])

        pdf.add_section(f"Discovered Endpoints ({len(r.endpoints)})")
        pdf.add_table(
            ["Method", "Endpoint URL", "Source", "Query Params"],
            [[ep.method, ep.endpoint, ep.source, ", ".join(ep.query_parameters) or "-"] for ep in r.endpoints[:45]],
            [0.9, 4.4, 1.5, 1.6],
            badge_cols={0},
            mono_cols={1},
            empty_message="No endpoints discovered.",
        )

        pdf.add_section(f"Parameter Intelligence ({len(r.intelligence)})")
        pdf.add_table(
            ["Parameter", "Loc / Method", "Category (Hypothesis)", "Sensitivity", "Confidence", "Likely Purpose"],
            [
                [
                    pi.name,
                    f"{pi.location} / {pi.method}",
                    pi.category,
                    pi.sensitivity,
                    f"{pi.confidence} ({pi.confidence_score})",
                    pi.likely_purpose,
                ]
                for pi in r.intelligence[:50]
            ],
            [1.2, 1.2, 1.7, 0.9, 1.1, 2.5],
            badge_cols={3},
            mono_cols={0},
            empty_message="No parameters profiled.",
        )

        pdf.add_section(f"Security Findings & Observations ({len(r.vulnerability_findings)})")
        pdf.add_table(
            ["Severity", "Status", "Category / Finding", "Evidence", "Remediation"],
            [
                [
                    vf.severity,
                    vf.validation_status,
                    f"{vf.category}: {vf.finding_name} ({vf.parameter or 'endpoint'})",
                    vf.evidence,
                    vf.remediation,
                ]
                for vf in r.vulnerability_findings
            ],
            [1.0, 1.0, 2.2, 2.3, 2.1],
            badge_cols={0, 1},
            empty_message="No findings recorded.",
        )

        if r.observations:
            pdf.add_section(f"Passive Observations ({len(r.observations)})")
            pdf.add_bullets(r.observations[:25])

    return pdf.render()
