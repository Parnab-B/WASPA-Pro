"""Modular, non-destructive vulnerability assessment engine."""

from html import escape
import re
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse
from bs4 import BeautifulSoup
from .audit import inspect_response_headers_and_cookies
from .evidence import build_evidence_package
from .http_client import FetchResponse, SafeHttpClient
from .models import (
    BehaviourDiff,
    ParameterFinding,
    ParameterIntelligence,
    ScanMode,
    VulnerabilityFinding,
)
from .scope import ScopeError
from .scoring import score_finding

SQL_ERROR_RE = re.compile(
    r"(sql syntax|you have an error in your sql|sqlite.*error|postgresql.*error|psycopg|mysql_fetch|ora-\d{4,5}|odbc.*driver)",
    re.IGNORECASE,
)


def _reflection_contexts(html_text: str, canary: str) -> list[str]:
    """Identify HTML/attribute/script/URL output contexts where an unencoded canary appears."""
    contexts: list[str] = []
    soup = BeautifulSoup(html_text, "html.parser")
    for script in soup.find_all("script"):
        if canary in (script.string or script.get_text() or ""):
            contexts.append("JavaScript context")
            break
    for tag in soup.find_all(True):
        for attr, val in tag.attrs.items():
            joined = " ".join(val) if isinstance(val, list) else str(val)
            if canary in joined:
                if attr.lower() in {"href", "src", "action", "formaction"}:
                    contexts.append(f"URL attribute ({tag.name}[{attr}])")
                else:
                    contexts.append(f"HTML attribute ({tag.name}[{attr}])")
                break
    for text_node in soup.find_all(string=True):
        if text_node.parent and text_node.parent.name in {"script", "style"}:
            continue
        if canary in str(text_node):
            contexts.append("HTML text node")
            break
    if not contexts and canary in html_text:
        contexts.append("Raw response body")
    return sorted(set(contexts))


def assess_xss(
    *,
    scan_id: str,
    probe_results: list[tuple[ParameterFinding, FetchResponse, str, BehaviourDiff]],
    scan_mode: ScanMode,
) -> list[VulnerabilityFinding]:
    """Assess reflected input contexts safely without executing attack payloads."""
    findings: list[VulnerabilityFinding] = []
    if scan_mode == "passive":
        return findings

    for param, probe_resp, canary, diff in probe_results:
        body = probe_resp.text or ""
        if canary not in body and escape(canary) not in body:
            continue
        contexts = _reflection_contexts(body, canary)
        high_risk_ctx = any("JavaScript" in c or "attribute" in c for c in contexts)
        status = "Potential" if not high_risk_ctx else "Likely"
        ev = (
            f"Harmless canary '{canary}' appeared in response contexts: {', '.join(contexts)}. "
            "Reflection alone does not prove executable XSS; output encoding for special characters was not actively fuzzed."
        )
        pkg = build_evidence_package(
            scan_id=scan_id,
            endpoint=param.url,
            method=param.method,
            parameter_name=param.name,
            parameter_location=param.location,
            response_status=probe_resp.status_code,
            response_headers=probe_resp.headers,
            response_excerpt=ev,
            detection_logic="Benign unique canary reflection and HTML DOM context parsing.",
            baseline_comparison=f"Status {diff.status_baseline}->{diff.status_probe}; contexts: {', '.join(contexts)}",
            observed_behaviour=ev,
            confidence="Medium" if high_risk_ctx else "Low",
            validation_status=status,
        )
        findings.append(
            VulnerabilityFinding(
                finding_name="Reflected input observed in response context",
                endpoint=param.url,
                parameter=param.name,
                location=param.location,
                category="Cross-Site Scripting (XSS)",
                severity="Medium" if high_risk_ctx else "Low",
                confidence="Medium" if high_risk_ctx else "Low",
                validation_status=status,
                detection_method="Harmless canary reflection + HTML context analyzer",
                evidence=ev,
                evidence_package=pkg,
                risk_score=score_finding(
                    category="XSS",
                    validation_status=status,
                    confidence="Medium" if high_risk_ctx else "Low",
                    exploitability_evidence="Canary reflected in DOM/script/attribute context; encoding of <, >, \", ' requires manual verification.",
                    business_impact="Potential client-side script execution if context-appropriate escaping is absent.",
                    has_behaviour_evidence=True,
                    cvss_v4_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N" if high_risk_ctx else None,
                    cvss_v4_score=5.1 if high_risk_ctx else None,
                ),
                limitations="No exploit payloads were sent; context encoding characters (<, >, quotes) were not probed.",
                remediation="Apply context-aware output encoding (HTML body, attribute, JS, URL) and enforce Content-Security-Policy.",
            )
        )
    return findings


def assess_sqli(
    *,
    scan_id: str,
    baseline: FetchResponse,
    probe_results: list[tuple[ParameterFinding, FetchResponse, str, BehaviourDiff]],
    scan_mode: ScanMode,
) -> list[VulnerabilityFinding]:
    """Assess non-destructive database error indicators without treating generic 500s as SQLi."""
    findings: list[VulnerabilityFinding] = []
    if scan_mode == "passive":
        return findings

    base_match = SQL_ERROR_RE.search(baseline.text or "")
    for param, probe_resp, canary, diff in probe_results:
        probe_match = SQL_ERROR_RE.search(probe_resp.text or "")
        if probe_match and not base_match:
            ev = f"Database error pattern ('{probe_match.group(0)}') appeared after changing '{param.name}' to benign value '{canary}'."
            pkg = build_evidence_package(
                scan_id=scan_id,
                endpoint=param.url,
                method=param.method,
                parameter_name=param.name,
                parameter_location=param.location,
                response_status=probe_resp.status_code,
                response_headers=probe_resp.headers,
                response_excerpt=probe_match.group(0),
                detection_logic="Database error signature differential against baseline.",
                baseline_comparison=f"Baseline had no SQL error pattern; probe returned status {probe_resp.status_code}.",
                observed_behaviour=ev,
                confidence="Medium",
                validation_status="Likely",
            )
            findings.append(
                VulnerabilityFinding(
                    finding_name="Database error message disclosed during parameter comparison",
                    endpoint=param.url,
                    parameter=param.name,
                    location=param.location,
                    category="SQL Injection",
                    severity="Medium",
                    confidence="Medium",
                    validation_status="Likely",
                    detection_method="Non-destructive baseline vs benign-value error signature comparison",
                    evidence=ev,
                    evidence_package=pkg,
                    risk_score=score_finding(
                        category="SQL Injection",
                        validation_status="Likely",
                        confidence="Medium",
                        exploitability_evidence="Database engine error leaked when parameter value changed; query parameterization needs review.",
                        business_impact="Potential unauthorized query manipulation or schema disclosure if unparameterized.",
                        has_behaviour_evidence=True,
                        cvss_v4_vector="CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
                        cvss_v4_score=6.3,
                    ),
                    limitations="No SQL injection payloads or data-extraction probes were sent; requires code/parameterization inspection.",
                    remediation="Use parameterized queries / prepared statements and disable verbose database error messages in production.",
                )
            )
    return findings


def assess_open_redirect(
    *,
    scan_id: str,
    client: SafeHttpClient,
    target_url: str,
    profiles: list[ParameterIntelligence],
    scan_mode: ScanMode,
) -> list[VulnerabilityFinding]:
    """Safely check Location headers on redirect-classified query parameters without navigating externally."""
    findings: list[VulnerabilityFinding] = []
    if scan_mode == "passive":
        return findings

    seen_probes: set[tuple[str, str]] = set()
    for prof in profiles:
        if prof.category != "Redirect parameter" or prof.location != "query":
            continue
        candidate_url = prof.endpoint or target_url
        parsed = urlparse(candidate_url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        if prof.name not in params or (candidate_url, prof.name) in seen_probes:
            continue
        seen_probes.add((candidate_url, prof.name))
        test_dest = "https://invalid.waspa.test/check"
        mutated = {k: list(v) for k, v in params.items()}
        mutated[prof.name] = [test_dest]
        probe_url = urlunparse(parsed._replace(query=urlencode(mutated, doseq=True)))
        try:
            resp = client.get(probe_url)
        except (ValueError, ScopeError):
            continue
        loc = resp.headers.get("Location") or resp.headers.get("location") or ""
        if 300 <= resp.status_code < 400 and "invalid.waspa.test" in loc.lower():
            ev = f"Parameter '{prof.name}' caused HTTP {resp.status_code} with Location header '{loc}' (WASPA did not follow it)."
            pkg = build_evidence_package(
                scan_id=scan_id,
                endpoint=candidate_url,
                method="GET",
                parameter_name=prof.name,
                parameter_location="query",
                response_status=resp.status_code,
                response_headers=resp.headers,
                response_excerpt=f"Location: {loc}",
                detection_logic="Benign non-routable destination check with allow_redirects=False.",
                baseline_comparison=f"Probe destination '{test_dest}' reflected into Location header.",
                observed_behaviour=ev,
                confidence="High",
                validation_status="Confirmed",
            )
            findings.append(
                VulnerabilityFinding(
                    finding_name="Unvalidated external redirect destination in Location header",
                    endpoint=candidate_url,
                    parameter=prof.name,
                    location="query",
                    category="Open Redirect",
                    severity="Medium",
                    confidence="High",
                    validation_status="Confirmed",
                    detection_method="Non-navigating Location header validation check",
                    evidence=ev,
                    evidence_package=pkg,
                    risk_score=score_finding(
                        category="Open Redirect",
                        validation_status="Confirmed",
                        confidence="High",
                        exploitability_evidence="Arbitrary external test host accepted directly into HTTP 3xx Location header.",
                        business_impact="May facilitate phishing or OAuth token redirection attacks.",
                        has_behaviour_evidence=True,
                        cvss_v4_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
                        cvss_v4_score=5.1,
                    ),
                    limitations="Browser navigation was not executed.",
                    remediation="Enforce a strict relative-path or exact host allowlist for redirect destinations.",
                )
            )
    return findings


def assess_auth_headers_and_cookies(
    *,
    scan_id: str,
    response: FetchResponse,
    params: list[ParameterFinding],
) -> list[VulnerabilityFinding]:
    """Assess security headers, cookie flags, and sensitive tokens exposed in GET URLs."""
    findings: list[VulnerabilityFinding] = []
    details = inspect_response_headers_and_cookies(response.final_url, response.headers, response.raw_headers)

    if details["missing_headers"]:
        missing_str = ", ".join(details["missing_headers"])
        ev = f"Response omitted security headers: {missing_str}."
        pkg = build_evidence_package(
            scan_id=scan_id,
            endpoint=response.final_url,
            method="GET",
            parameter_name=None,
            parameter_location="header",
            response_status=response.status_code,
            response_headers=response.headers,
            detection_logic="Passive HTTP response header inspection.",
            observed_behaviour=ev,
            confidence="High",
            validation_status="Informational",
        )
        findings.append(
            VulnerabilityFinding(
                finding_name="Security headers not observed",
                endpoint=response.final_url,
                parameter=None,
                location="header",
                category="Security Headers & Configuration",
                severity="Informational",
                confidence="High",
                validation_status="Informational",
                detection_method="Passive HTTP header inspection",
                evidence=ev,
                evidence_package=pkg,
                risk_score=score_finding(
                    category="Security Headers",
                    validation_status="Informational",
                    confidence="High",
                    exploitability_evidence="Defense-in-depth headers absent; applicability depends on endpoint purpose.",
                    business_impact="Reduced browser-side defense against clickjacking, MIME sniffing, or XSS.",
                ),
                limitations="Missing headers are passive observations and not automatic vulnerabilities.",
                remediation="Configure CSP, HSTS (on HTTPS), X-Content-Type-Options: nosniff, Referrer-Policy, and Permissions-Policy where applicable.",
            )
        )

    for issue in details["cookie_issues"]:
        pkg = build_evidence_package(
            scan_id=scan_id,
            endpoint=response.final_url,
            method="GET",
            parameter_name="Set-Cookie",
            parameter_location="cookie",
            response_status=response.status_code,
            response_headers=response.headers,
            detection_logic="Passive Set-Cookie attribute analysis.",
            observed_behaviour=issue,
            confidence="High",
            validation_status="Informational",
        )
        findings.append(
            VulnerabilityFinding(
                finding_name="Cookie missing recommended security attributes",
                endpoint=response.final_url,
                parameter="Set-Cookie",
                location="cookie",
                category="Authentication and Session Security",
                severity="Low",
                confidence="High",
                validation_status="Informational",
                detection_method="Passive Set-Cookie header analysis",
                evidence=issue,
                evidence_package=pkg,
                risk_score=score_finding(
                    category="Session Security",
                    validation_status="Informational",
                    confidence="High",
                    exploitability_evidence="Cookie attribute missing on Set-Cookie header.",
                    business_impact="Increases exposure to client-side script access or unencrypted transport if cookie carries session state.",
                ),
                limitations="Cookie sensitivity depends on whether the cookie holds session or preference data.",
                remediation="Set Secure, HttpOnly, and SameSite=Lax/Strict attributes on session and authentication cookies.",
            )
        )

    for p in params:
        if p.location == "query" and p.sensitive_hint:
            ev = f"Sensitive-named query parameter '{p.name}' observed in GET URL (values redacted)."
            pkg = build_evidence_package(
                scan_id=scan_id,
                endpoint=p.url,
                method="GET",
                parameter_name=p.name,
                parameter_location="query",
                response_status=response.status_code,
                response_headers=response.headers,
                detection_logic="URL query parameter sensitivity check.",
                observed_behaviour=ev,
                confidence="Medium",
                validation_status="Potential",
            )
            findings.append(
                VulnerabilityFinding(
                    finding_name="Sensitive parameter transmitted in URL query string",
                    endpoint=p.url,
                    parameter=p.name,
                    location="query",
                    category="Authentication and Session Security",
                    severity="Low",
                    confidence="Medium",
                    validation_status="Potential",
                    detection_method="Passive query parameter inspection",
                    evidence=ev,
                    evidence_package=pkg,
                    risk_score=score_finding(
                        category="Session Security",
                        validation_status="Potential",
                        confidence="Medium",
                        exploitability_evidence="Query parameters appear in browser history, server logs, and Referer headers.",
                        business_impact="Potential token or credential exposure if parameter holds real secrets.",
                        has_behaviour_evidence=True,
                    ),
                    limitations="Verified parameter placement only; token validity was not tested.",
                    remediation="Transmit tokens and credentials in Authorization headers or POST request bodies rather than URL query strings.",
                )
            )
    return findings


def assess_hypotheses_requiring_manual_or_authorized_checks(
    *,
    scan_id: str,
    profiles: list[ParameterIntelligence],
    scan_mode: ScanMode,
) -> list[VulnerabilityFinding]:
    """Record clear Not tested / Informational records for IDOR, Path Traversal, SSRF, and Business Logic."""
    findings: list[VulnerabilityFinding] = []
    category_map = {
        "Identification parameter": (
            "IDOR / BOLA",
            "Object identifier parameter requires multi-account ownership validation.",
            "Enforce server-side object ownership and authorization checks for every resource ID.",
        ),
        "File handling parameter": (
            "Path Traversal",
            "File-handling parameter requires containment & canonical-path verification against synthetic test files.",
            "Map file IDs via an allowlist or verify canonicalized paths remain inside the intended directory.",
        ),
        "URL parameter": (
            "SSRF",
            "URL-fetching parameter requires isolated callback and network-egress validation.",
            "Allowlist permitted destinations, enforce HTTPS, block private/metadata IP ranges, and disable unsafe redirects.",
        ),
        "Financial parameter": (
            "Business Logic",
            "Monetary or quantity parameter requires server-side recalculation and state-machine validation.",
            "Compute prices, discounts, and totals authoritatively on the server and validate positive quantities.",
        ),
        "Authorization parameter": (
            "Business Logic",
            "Role or permission parameter requires server-side privilege enforcement verification.",
            "Derive roles and permissions strictly from verified server-side session state, never client parameters.",
        ),
    }
    seen: set[tuple[str, str, str]] = set()
    for prof in profiles:
        if prof.category not in category_map:
            continue
        key = (prof.endpoint, prof.name, prof.category)
        if key in seen:
            continue
        seen.add(key)
        vuln_cat, limitation, remediation = category_map[prof.category]
        ev = f"Classified '{prof.name}' ({prof.location}) as {prof.category}. {prof.likely_purpose}"
        pkg = build_evidence_package(
            scan_id=scan_id,
            endpoint=prof.endpoint,
            method=prof.method,
            parameter_name=prof.name,
            parameter_location=prof.location,
            detection_logic="Parameter intelligence taxonomy hypothesis (no active exploitation).",
            observed_behaviour=ev,
            confidence="Low",
            validation_status="Not tested",
        )
        findings.append(
            VulnerabilityFinding(
                finding_name=f"Manual/authorized validation recommended ({vuln_cat})",
                endpoint=prof.endpoint,
                parameter=prof.name,
                location=prof.location,
                category=vuln_cat,
                severity="Informational",
                confidence="Low",
                validation_status="Not tested",
                detection_method="Parameter intelligence classification (safe boundary respected)",
                evidence=ev,
                evidence_package=pkg,
                risk_score=score_finding(
                    category=vuln_cat,
                    validation_status="Not tested",
                    confidence="Low",
                    exploitability_evidence="Hypothesis only; no destructive, cross-account, file-read, or internal-network probes were run.",
                    business_impact=f"High potential impact if {vuln_cat} controls are missing; requires authorized validation.",
                ),
                limitations=f"{limitation} (Scan mode: {scan_mode}).",
                remediation=remediation,
            )
        )
    return findings


def run_vulnerability_assessments(
    *,
    scan_id: str,
    client: SafeHttpClient,
    target_url: str,
    baseline: FetchResponse,
    params: list[ParameterFinding],
    profiles: list[ParameterIntelligence],
    probe_results: list[tuple[ParameterFinding, FetchResponse, str, BehaviourDiff]],
    scan_mode: ScanMode,
    pages: list | None = None,
) -> list[VulnerabilityFinding]:
    """Run all modular vulnerability assessment modules and aggregate structured findings."""
    findings: list[VulnerabilityFinding] = []
    findings.extend(assess_auth_headers_and_cookies(scan_id=scan_id, response=baseline, params=params))
    seen_cookies = {f.evidence for f in findings if f.category == "Authentication and Session Security"}
    for page in pages or []:
        resp = page.response
        if resp.final_url == baseline.final_url:
            continue
        extra = assess_auth_headers_and_cookies(scan_id=scan_id, response=resp, params=[])
        for item in extra:
            if item.category == "Authentication and Session Security" and item.evidence not in seen_cookies:
                seen_cookies.add(item.evidence)
                findings.append(item)
    findings.extend(assess_xss(scan_id=scan_id, probe_results=probe_results, scan_mode=scan_mode))
    findings.extend(assess_sqli(scan_id=scan_id, baseline=baseline, probe_results=probe_results, scan_mode=scan_mode))
    findings.extend(
        assess_open_redirect(
            scan_id=scan_id,
            client=client,
            target_url=target_url,
            profiles=profiles,
            scan_mode=scan_mode,
        )
    )
    findings.extend(
        assess_hypotheses_requiring_manual_or_authorized_checks(
            scan_id=scan_id,
            profiles=profiles,
            scan_mode=scan_mode,
        )
    )
    return findings
