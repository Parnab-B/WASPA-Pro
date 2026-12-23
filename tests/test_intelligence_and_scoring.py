from waspa.evidence import build_evidence_package, redact_headers, redact_text, redact_url
from waspa.intelligence import classify_parameters
from waspa.models import ParameterFinding
from waspa.scoring import score_finding


def test_parameter_classification_and_hypothesis_boundary():
    sample = [
        ParameterFinding(url="https://app.test/u", location="query", method="GET", name="user_id", value="42", value_type="integer"),
        ParameterFinding(url="https://app.test/u", location="query", method="GET", name="q", value="hello"),
        ParameterFinding(url="https://app.test/u", location="query", method="GET", name="next", value="/home"),
        ParameterFinding(url="https://app.test/u", location="form", method="POST", name="price", value="19.99"),
        ParameterFinding(url="https://app.test/u", location="form", method="POST", name="file", field_type="file"),
        ParameterFinding(url="https://app.test/u", location="query", method="GET", name="webhook", value="https://a.test"),
        ParameterFinding(url="https://app.test/u", location="query", method="GET", name="role", value="user"),
        ParameterFinding(url="https://app.test/u", location="query", method="GET", name="page", value="1"),
        ParameterFinding(url="https://app.test/u", location="query", method="GET", name="sort", value="asc"),
        ParameterFinding(url="https://app.test/u", location="query", method="GET", name="token", value="abc"),
    ]
    profiles = classify_parameters(sample)
    by_name = {p.name: p for p in profiles}
    assert by_name["user_id"].category == "Identification parameter"
    assert by_name["q"].category == "Search parameter"
    assert by_name["next"].category == "Redirect parameter"
    assert by_name["price"].category == "Financial parameter"
    assert by_name["file"].category == "File handling parameter"
    assert by_name["webhook"].category == "URL parameter"
    assert by_name["role"].category == "Authorization parameter"
    assert by_name["page"].category == "Pagination parameter"
    assert by_name["sort"].category == "Sorting parameter"
    assert by_name["token"].category == "Authentication parameter"


def test_evidence_redaction_strips_secrets():
    url = redact_url("https://app.test/auth?token=supersecret&q=normal")
    assert "supersecret" not in url
    assert "normal" in url

    hdrs = redact_headers({"Authorization": "Bearer abc123xyz", "X-API-Key": "k123", "Content-Type": "text/html"})
    assert hdrs["Authorization"] == "[REDACTED]"
    assert hdrs["X-API-Key"] == "[REDACTED]"
    assert hdrs["Content-Type"] == "text/html"

    txt = redact_text("token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature_here ok")
    assert "signature_here" not in txt

    pkg = build_evidence_package(
        scan_id="s1",
        endpoint="https://app.test/?password=pw1",
        method="GET",
        parameter_name="password",
        parameter_location="query",
        request_headers={"Cookie": "session=xyz"},
        detection_logic="unit test",
        observed_behaviour="observed",
        confidence="Medium",
        validation_status="Potential",
    )
    assert "pw1" not in pkg.endpoint
    assert pkg.redacted_request["headers"]["Cookie"] == "[REDACTED]"


def test_risk_scoring_never_inflates_weak_evidence():
    weak = score_finding(
        category="SQL Injection",
        validation_status="Potential",
        confidence="Low",
        exploitability_evidence="Name looks suspicious only.",
        business_impact="Critical if exploitable.",
        has_behaviour_evidence=False,
    )
    assert weak.severity == "Informational"
    assert weak.evidence_quality == "Observation-only"

    confirmed = score_finding(
        category="Open Redirect",
        validation_status="Confirmed",
        confidence="High",
        exploitability_evidence="Verified Location header echo.",
        business_impact="Phishing relay.",
        has_behaviour_evidence=True,
        cvss_v4_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
        cvss_v4_score=5.1,
    )
    assert confirmed.severity == "Medium"
    assert confirmed.evidence_quality == "Strong"
