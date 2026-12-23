from waspa.behaviour import compare_responses
from waspa.http_client import FetchResponse
from waspa.models import ParameterFinding, ParameterIntelligence, RiskScore, ScanResult, VulnerabilityFinding
from waspa.reporting import csv_report, html_report, json_report, pdf_report, xlsx_report


def sample():
    return [
        ScanResult(
            target="http://localhost/",
            target_available=True,
            status_code=200,
            tls_status="HTTP (unencrypted)",
            findings=[
                ParameterFinding(
                    url="http://localhost/",
                    location="query",
                    method="GET",
                    name="q",
                    value="demo",
                    values=["demo"],
                )
            ],
            intelligence=[
                ParameterIntelligence(
                    name="q",
                    location="query",
                    method="GET",
                    endpoint="http://localhost/",
                    category="Search parameter",
                    likely_purpose="Search filtering",
                    application_function="Search",
                )
            ],
            vulnerability_findings=[
                VulnerabilityFinding(
                    finding_name="Security headers not observed",
                    endpoint="http://localhost/",
                    category="Security Headers & Configuration",
                    severity="Informational",
                    confidence="High",
                    validation_status="Informational",
                    detection_method="Passive header check",
                    evidence="CSP missing",
                    risk_score=RiskScore(
                        severity="Informational",
                        confidence="High",
                        exploitability_evidence="Observation",
                        business_impact="Defense in depth",
                        evidence_quality="Observation-only",
                    ),
                    limitations="Passive observation",
                    remediation="Add CSP",
                )
            ],
        )
    ]


def test_response_comparison_handles_stability_and_differences():
    base = FetchResponse(
        url="http://localhost/?q=a",
        final_url="http://localhost/?q=a",
        status_code=200,
        headers={"Content-Type": "text/html"},
        raw_headers=None,
        content=b"<html><title>Home</title><body><p>ok</p></body></html>",
        text="<html><title>Home</title><body><p>ok</p></body></html>",
        elapsed_ms=10.0,
        tls_status="HTTP",
        redirect_chain=[],
    )
    probe = FetchResponse(
        url="http://localhost/?q=waspa",
        final_url="http://localhost/?q=waspa",
        status_code=500,
        headers={"Content-Type": "text/html"},
        raw_headers=None,
        content=b"<html><title>Error</title><body>sqlite error near syntax</body></html>",
        text="<html><title>Error</title><body>sqlite error near syntax</body></html>",
        elapsed_ms=14.0,
        tls_status="HTTP",
        redirect_chain=[],
    )
    diff = compare_responses(base, probe, "q", "query", "a", "waspa", baseline_stable=True)
    assert diff.meaningful_difference is True
    assert "sqlite" in diff.error_indicators

    # Dynamic size noise should not mark meaningful_difference when baseline_stable=False
    noisy_probe = FetchResponse(
        url="http://localhost/?q=waspa",
        final_url="http://localhost/?q=waspa",
        status_code=200,
        headers={"Content-Type": "text/html"},
        raw_headers=None,
        content=base.content + b"x" * 200,
        text=base.text + "x" * 200,
        elapsed_ms=12.0,
        tls_status="HTTP",
        redirect_chain=[],
    )
    noisy_diff = compare_responses(base, noisy_probe, "q", "query", "a", "waspa", baseline_stable=False)
    assert noisy_diff.meaningful_difference is False


def test_report_formats():
    data = sample()
    assert b'"target"' in json_report(data)
    assert b"Parameter" in csv_report(data)
    assert xlsx_report(data).startswith(b"PK")
    html = html_report(data, scan_id="test-scan")
    assert b"WASPA Pro" in html and b"Search parameter" in html
    pdf = pdf_report(data, scan_id="test-scan")
    assert pdf.startswith(b"%PDF-1.4") and b"%%EOF" in pdf
