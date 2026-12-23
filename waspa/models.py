"""Structured Pydantic models shared across WASPA Pro subsystems."""

from typing import Literal
from pydantic import BaseModel, Field

ScanMode = Literal["passive", "safe", "authorized"]
ParameterLocation = Literal["query", "form", "json", "cookie", "header", "path", "multipart"]
EndpointSource = Literal[
    "link",
    "form_action",
    "script_reference",
    "javascript_string",
    "openapi",
    "sitemap",
    "robots",
    "json_link",
    "pagination",
    "browser_network",
]
SeverityLevel = Literal["Critical", "High", "Medium", "Low", "Informational"]
ConfidenceLevel = Literal["High", "Medium", "Low"]
ValidationStatus = Literal[
    "Confirmed",
    "Likely",
    "Potential",
    "Informational",
    "Not detected",
    "Not tested",
]


class ParameterFinding(BaseModel):
    """Discovered parameter metadata (kept compatible with v2.0 dashboard & reports)."""

    url: str
    location: ParameterLocation
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "UNKNOWN"]
    name: str
    value: str | None = None
    values: list[str] = Field(default_factory=list)
    value_type: str = "string"
    data_format: str = "text"
    field_type: str | None = None
    form_action: str | None = None
    form_enctype: str | None = None
    required: bool = False
    label: str | None = None
    sensitive_hint: bool = False
    inferred: bool = False
    observations: list[str] = Field(default_factory=list)


class EndpointFinding(BaseModel):
    """Discovered endpoint reference."""

    source_url: str
    endpoint: str
    method: str = "GET"
    content_type: str | None = None
    source: EndpointSource
    auth_required: bool | None = None
    query_parameters: list[str] = Field(default_factory=list)
    form_fields: list[str] = Field(default_factory=list)
    status_code: int | None = None
    last_observed_at: str | None = None
    observations: list[str] = Field(default_factory=list)


class ParameterIntelligence(BaseModel):
    """Classification, inferred purpose, and evidence profile for a parameter."""

    name: str
    location: ParameterLocation
    method: str
    endpoint: str
    observed_value_type: str = "string"
    data_format: str = "text"
    category: str = "General input"
    likely_purpose: str
    application_function: str
    sensitivity: Literal["High", "Medium", "Low"] = "Low"
    validation_indicators: list[str] = Field(default_factory=list)
    observed_behaviour: list[str] = Field(default_factory=list)
    related_vulnerabilities: list[str] = Field(default_factory=list)
    confidence: ConfidenceLevel = "Medium"
    confidence_score: float = Field(default=0.5, ge=0.0, le=1.0)
    supporting_evidence: list[str] = Field(default_factory=list)


class BehaviourDiff(BaseModel):
    """Controlled baseline-vs-probe response comparison record."""

    parameter: str
    endpoint: str
    location: str
    original_value: str | None = None
    probe_value: str
    status_baseline: int | None = None
    status_probe: int | None = None
    size_baseline: int = 0
    size_probe: int = 0
    content_type_baseline: str | None = None
    content_type_probe: str | None = None
    redirect_location: str | None = None
    response_time_ms_baseline: float = 0.0
    response_time_ms_probe: float = 0.0
    dom_changed: bool = False
    json_keys_changed: bool = False
    error_indicators: list[str] = Field(default_factory=list)
    meaningful_difference: bool = False
    notes: list[str] = Field(default_factory=list)


class EvidencePackage(BaseModel):
    """Redacted technical evidence associated with a security finding."""

    scan_id: str = ""
    timestamp: str
    endpoint: str
    method: str
    parameter_name: str | None = None
    parameter_location: str | None = None
    redacted_request: dict[str, object] = Field(default_factory=dict)
    redacted_response: dict[str, object] = Field(default_factory=dict)
    response_status: int | None = None
    relevant_headers: dict[str, str] = Field(default_factory=dict)
    detection_logic: str
    baseline_comparison: str | None = None
    observed_behaviour: str
    confidence: ConfidenceLevel
    validation_status: ValidationStatus


class RiskScore(BaseModel):
    """Evidence-weighted risk scoring and optional CVSS v4.0 metrics."""

    cvss_v4_vector: str | None = None
    cvss_v4_score: float | None = Field(default=None, ge=0.0, le=10.0)
    severity: SeverityLevel
    confidence: ConfidenceLevel
    exploitability_evidence: str
    business_impact: str
    evidence_quality: Literal["Strong", "Moderate", "Weak", "Observation-only"]


class VulnerabilityFinding(BaseModel):
    """Structured security assessment finding or observation."""

    finding_name: str
    endpoint: str
    parameter: str | None = None
    location: str | None = None
    category: str
    severity: SeverityLevel
    confidence: ConfidenceLevel
    validation_status: ValidationStatus
    detection_method: str
    evidence: str
    evidence_package: EvidencePackage | None = None
    risk_score: RiskScore
    limitations: str
    remediation: str


class AIParameterAnalysis(BaseModel):
    """Pydantic-validated AI or deterministic reasoning output for one parameter."""

    parameter: str
    endpoint: str
    location: str
    likely_control: str
    application_purpose: str
    appears_in: list[str] = Field(default_factory=list)
    affected_functionality: str
    relevant_categories: list[str] = Field(default_factory=list)
    observed_facts: list[str] = Field(default_factory=list)
    inferences: list[str] = Field(default_factory=list)
    security_hypothesis: str
    unverified_suspicion: str | None = None
    confirmed_finding: str | None = None
    recommended_safe_validation: str
    remediation: str
    source: Literal["llm", "deterministic"] = "deterministic"


class ScopeConfig(BaseModel):
    """Explicit target, authorization, and safety configuration for a scan."""

    urls: list[str] = Field(min_length=1, max_length=25)
    authorized: bool = False
    authorization_note: str = ""
    scan_mode: ScanMode = "safe"
    include_subdomains: bool = False
    crawl: bool = True
    max_depth: int = Field(default=2, ge=1, le=5)
    max_pages: int = Field(default=10, ge=1, le=50)
    request_delay_seconds: float | None = Field(default=None, ge=0.0, le=30.0)
    timeout_seconds: float | None = Field(default=None, ge=1.0, le=60.0)
    max_concurrency: int = Field(default=2, ge=1, le=5)
    follow_in_scope_redirects: bool = False
    respect_robots: bool = True
    reflection_check: bool = False
    browser: bool = False
    custom_headers: dict[str, str] = Field(default_factory=dict)


class ScanResult(BaseModel):
    """Complete assessment output for a single submitted target URL."""

    target: str
    final_url: str | None = None
    target_available: bool = False
    status_code: int | None = None
    tls_status: str = "Not applicable (HTTP)"
    content_type: str | None = None
    title: str | None = None
    scan_mode: ScanMode = "safe"
    pages_visited: list[str] = Field(default_factory=list)
    requested_urls: list[str] = Field(default_factory=list)
    findings: list[ParameterFinding] = Field(default_factory=list)
    endpoints: list[EndpointFinding] = Field(default_factory=list)
    intelligence: list[ParameterIntelligence] = Field(default_factory=list)
    behaviour_diffs: list[BehaviourDiff] = Field(default_factory=list)
    vulnerability_findings: list[VulnerabilityFinding] = Field(default_factory=list)
    ai_analyses: list[AIParameterAnalysis] = Field(default_factory=list)
    observations: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    cancelled: bool = False
    elapsed_seconds: float = 0.0


class ScanRequest(BaseModel):
    """API request payload supporting both legacy and advanced WASPA Pro options."""

    urls: list[str] = Field(min_length=1, max_length=25)
    authorized: bool = True
    authorization_note: str = ""
    scan_mode: ScanMode = "safe"
    include_subdomains: bool = False
    crawl: bool = False
    max_depth: int = Field(default=2, ge=1, le=5)
    max_pages: int = Field(default=10, ge=1, le=50)
    request_delay_seconds: float | None = Field(default=None, ge=0.0, le=30.0)
    timeout_seconds: float | None = Field(default=None, ge=1.0, le=60.0)
    max_concurrency: int = Field(default=2, ge=1, le=5)
    follow_in_scope_redirects: bool = False
    respect_robots: bool = True
    reflection_check: bool = False
    browser: bool = False
    custom_headers: dict[str, str] = Field(default_factory=dict)
    run_ai_analysis: bool = False


class AuditLogEntry(BaseModel):
    """Authorization and scope audit record."""

    id: int | None = None
    created_at: str = ""
    scan_id: str | None = None
    action: str
    targets: list[str] = Field(default_factory=list)
    authorized: bool
    authorization_note: str = ""
    scan_mode: str = "safe"
    outcome: str = "accepted"
