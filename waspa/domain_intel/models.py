"""Structured Pydantic v2 data models for WASPA Pro Domain Intelligence."""

from typing import Any, Literal
from pydantic import BaseModel, Field

EvidenceStatus = Literal[
    "Verified",
    "Observed",
    "Historical",
    "Inferred",
    "Unavailable",
    "Redacted",
    "Conflicting",
]
PrecisionLevel = Literal["exact_timestamp", "date_only", "year_month", "unknown"]
ConfidenceLevel = Literal["High", "Medium", "Low"]
TimelineCategory = Literal[
    "registration",
    "registrar",
    "dns",
    "nameserver",
    "ip",
    "certificate",
    "registrant",
    "expiry",
    "status",
    "reputation",
]


class EvidencedField(BaseModel):
    """Any individual attribute annotated with verification status and source attribution."""

    value: Any = None
    status: EvidenceStatus = "Unavailable"
    source: str = "Not queried"
    source_url: str | None = None
    retrieved_at: str | None = None
    confidence: ConfidenceLevel = "Low"
    notes: str | None = None


class FormattedTimestamp(BaseModel):
    """Timestamp preserving date-only vs exact-timestamp precision in UTC and local time."""

    raw_value: str | None = None
    utc_display: str = "Unavailable"
    local_display: str = "Unavailable"
    local_timezone: str = "Local"
    precision: PrecisionLevel = "unknown"
    status: EvidenceStatus = "Unavailable"
    source: str | None = None


class DomainRegistrationInfo(BaseModel):
    """Section 1: Authoritative domain registration metadata."""

    domain: str
    fqdn: str
    tld: str
    creation_date: FormattedTimestamp = Field(default_factory=FormattedTimestamp)
    last_updated_date: FormattedTimestamp = Field(default_factory=FormattedTimestamp)
    expiry_date: FormattedTimestamp = Field(default_factory=FormattedTimestamp)
    remaining_days: int | None = None
    remaining_period_display: str = "Unavailable"
    status_codes: list[str] = Field(default_factory=list)
    registrar_name: EvidencedField = Field(default_factory=EvidencedField)
    registrar_iana_id: EvidencedField = Field(default_factory=EvidencedField)
    registrar_website: EvidencedField = Field(default_factory=EvidencedField)
    registrar_abuse_contact: EvidencedField = Field(default_factory=EvidencedField)
    registry_info: EvidencedField = Field(default_factory=EvidencedField)
    registration_country: EvidencedField = Field(default_factory=EvidencedField)
    dnssec_status: EvidencedField = Field(default_factory=EvidencedField)
    whois_rdap_server: str | None = None
    data_source: str = "RDAP"
    last_checked_utc: str
    last_checked_local: str
    conflicts: list[str] = Field(default_factory=list)


class ContactEntity(BaseModel):
    """Privacy-respecting contact block with per-field redaction/source labels."""

    role: str
    name: EvidencedField = Field(default_factory=EvidencedField)
    organization: EvidencedField = Field(default_factory=EvidencedField)
    email: EvidencedField = Field(default_factory=EvidencedField)
    phone: EvidencedField = Field(default_factory=EvidencedField)
    street: EvidencedField = Field(default_factory=EvidencedField)
    city: EvidencedField = Field(default_factory=EvidencedField)
    state_province: EvidencedField = Field(default_factory=EvidencedField)
    postal_code: EvidencedField = Field(default_factory=EvidencedField)
    country: EvidencedField = Field(default_factory=EvidencedField)


class DomainRegistrantInfo(BaseModel):
    """Section 2: Registrant and contact records respecting WHOIS privacy/redaction."""

    registrant: ContactEntity = Field(default_factory=lambda: ContactEntity(role="registrant"))
    administrative: ContactEntity = Field(default_factory=lambda: ContactEntity(role="administrative"))
    technical: ContactEntity = Field(default_factory=lambda: ContactEntity(role="technical"))
    billing: ContactEntity = Field(default_factory=lambda: ContactEntity(role="billing"))
    privacy_protected: bool = False
    privacy_notice: str = "Public registration records only; privacy protection is respected."
    registrar_entity: str | None = None
    reseller_entity: EvidencedField = Field(default_factory=EvidencedField)
    hosting_provider_distinction: str = (
        "Registrar, reseller, DNS provider, and IP hosting operator are distinct from the domain registrant."
    )


class WhoisSnapshot(BaseModel):
    """Archived raw & normalized WHOIS/RDAP snapshot."""

    snapshot_id: str | None = None
    retrieved_at_utc: str
    source: str
    source_url: str | None = None
    registrar: str | None = None
    nameservers: list[str] = Field(default_factory=list)
    status_codes: list[str] = Field(default_factory=list)
    registrant_org: str | None = None
    creation_date_raw: str | None = None
    expiry_date_raw: str | None = None
    updated_date_raw: str | None = None
    raw_excerpt: str = ""
    evidence_status: EvidenceStatus = "Observed"


class HistoricalWhoisChange(BaseModel):
    """Section 3: Single historical registration or snapshot differential event."""

    event_date: FormattedTimestamp
    field_changed: str
    previous_value: str | None = None
    new_value: str | None = None
    data_source: str
    confidence: ConfidenceLevel = "Medium"
    verification_status: EvidenceStatus = "Historical"
    notes: str | None = None


class HistoricalWhoisReport(BaseModel):
    """Section 3: Historical WHOIS timeline and recorded snapshots."""

    historical_provider_configured: bool = False
    earliest_recorded_date: FormattedTimestamp = Field(default_factory=FormattedTimestamp)
    first_observation_utc: str | None = None
    latest_observation_utc: str | None = None
    snapshot_count: int = 0
    events: list[HistoricalWhoisChange] = Field(default_factory=list)
    snapshots: list[WhoisSnapshot] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class DnsRecordEntry(BaseModel):
    """Single current or historical DNS record observation."""

    record_type: str
    name: str
    value: str
    ttl: int | None = None
    priority: int | None = None
    provider_hint: str | None = None
    first_seen_utc: str | None = None
    last_seen_utc: str | None = None
    status: EvidenceStatus = "Verified"
    source: str = "DNS"


class DnsChangeEvent(BaseModel):
    """Observed DNS, nameserver, IP, or mail-provider change across snapshots."""

    detected_at_utc: str
    change_type: Literal["nameserver", "ip_address", "mail_provider", "dns_record"]
    record_type: str
    previous_values: list[str] = Field(default_factory=list)
    new_values: list[str] = Field(default_factory=list)
    source: str
    status: EvidenceStatus = "Historical"


class DnsIntelligenceReport(BaseModel):
    """Section 4: Complete DNS, email authentication, DNSSEC, and DNS history data."""

    records: list[DnsRecordEntry] = Field(default_factory=list)
    dns_provider: EvidencedField = Field(default_factory=EvidencedField)
    nameserver_provider: EvidencedField = Field(default_factory=EvidencedField)
    mail_provider: EvidencedField = Field(default_factory=EvidencedField)
    spf_summary: EvidencedField = Field(default_factory=EvidencedField)
    dmarc_summary: EvidencedField = Field(default_factory=EvidencedField)
    dkim_records: list[DnsRecordEntry] = Field(default_factory=list)
    dnssec_details: EvidencedField = Field(default_factory=EvidencedField)
    changes: list[DnsChangeEvent] = Field(default_factory=list)
    ownership_disclaimer: str = (
        "DNS and IP records describe technical routing and hosting only; they are not proof of legal domain ownership."
    )


class IpHostingRecord(BaseModel):
    """Section 5: IP, ASN, operator, geolocation, rDNS, and cloud identification."""

    ip_address: str
    ip_version: Literal[4, 6]
    is_current: bool = True
    asn: str | None = None
    isp_operator: str | None = None
    organization: str | None = None
    hosting_provider: str | None = None
    cloud_provider: str | None = None
    country: str | None = None
    region: str | None = None
    reverse_dns: str | None = None
    first_seen_utc: str | None = None
    last_seen_utc: str | None = None
    source: str = "IP RDAP"
    source_url: str | None = None
    status: EvidenceStatus = "Observed"


class HostingIntelligenceReport(BaseModel):
    """Section 5: Current and historical IP/hosting infrastructure separated from registrant data."""

    current_ips: list[IpHostingRecord] = Field(default_factory=list)
    historical_ips: list[IpHostingRecord] = Field(default_factory=list)
    separation_notice: str = (
        "Hosting infrastructure reflects network operators/CDNs and is independent from domain registrant identity."
    )


class CertificateRecord(BaseModel):
    """Section 6: Live TLS or Certificate Transparency certificate metadata."""

    subject: str
    issuer: str
    sans: list[str] = Field(default_factory=list)
    serial_number: str | None = None
    valid_from: FormattedTimestamp = Field(default_factory=FormattedTimestamp)
    valid_until: FormattedTimestamp = Field(default_factory=FormattedTimestamp)
    sha256_fingerprint: str | None = None
    public_key_algorithm: str | None = None
    public_key_bits: int | None = None
    signature_algorithm: str | None = None
    cert_status: str = "Observed"
    source: str = "TLS / CT"
    source_url: str | None = None
    evidence_status: EvidenceStatus = "Observed"
    ct_log_id: str | None = None


class CertificateIntelligenceReport(BaseModel):
    """Section 6: Live certificate + Certificate Transparency issuance/renewal history."""

    live_certificate: CertificateRecord | None = None
    first_observed_certificate: CertificateRecord | None = None
    historical_certificates: list[CertificateRecord] = Field(default_factory=list)
    renewal_count: int = 0
    limitations: list[str] = Field(default_factory=list)


class SubdomainRecord(BaseModel):
    """Section 7: Passively discovered subdomain record."""

    subdomain: str
    discovery_source: str
    first_seen_utc: str | None = None
    last_seen_utc: str | None = None
    resolved_ips: list[str] = Field(default_factory=list)
    http_status: int | None = None
    https_status: int | None = None
    tls_issuer: str | None = None
    tls_valid_until: str | None = None
    evidence_status: EvidenceStatus = "Observed"


class SubdomainIntelligenceReport(BaseModel):
    """Section 7: Passive subdomain inventory respecting authorization boundaries."""

    total_discovered: int = 0
    subdomains: list[SubdomainRecord] = Field(default_factory=list)
    scope_notice: str = "Passively indexed sources only; no active brute-forcing or exploitation performed."


class ReputationIndicator(BaseModel):
    """Section 8: Individual reputation or posture observation."""

    source: str
    source_url: str | None = None
    category: str
    verdict: str
    severity: Literal["High", "Medium", "Low", "Informational"] = "Informational"
    details: str
    observation_date_utc: str
    evidence_status: EvidenceStatus = "Observed"


class ReputationIntelligenceReport(BaseModel):
    """Section 8: Multi-source domain reputation & security indicator summary."""

    domain_age_days: int | None = None
    overall_assessment: str = "No verified malicious indicators observed in queried public sources."
    malicious_indicators_count: int = 0
    phishing_reports: list[str] = Field(default_factory=list)
    malware_associations: list[str] = Field(default_factory=list)
    suspicious_dns_changes: list[str] = Field(default_factory=list)
    certificate_anomalies: list[str] = Field(default_factory=list)
    indicators: list[ReputationIndicator] = Field(default_factory=list)
    accuracy_notice: str = (
        "Domain age, registrar, hosting provider, or a single uncorroborated indicator never classifies a domain as malicious."
    )


class TimelineEvent(BaseModel):
    """Section 9: Unified historical timeline entry with source & precision metadata."""

    timestamp: FormattedTimestamp
    sort_key: str
    category: TimelineCategory
    title: str
    description: str
    previous_value: str | None = None
    new_value: str | None = None
    source: str
    source_url: str | None = None
    verification_status: EvidenceStatus = "Observed"
    confidence: ConfidenceLevel = "Medium"


class DataSourceMetadata(BaseModel):
    """Section 15: Audit metadata for each queried external source."""

    source_name: str
    url: str | None = None
    retrieved_at_utc: str
    status: Literal["ok", "unavailable", "rate_limited", "skipped", "error", "cached"]
    http_status: int | None = None
    cached: bool = False
    notes: str | None = None


class DomainOverview(BaseModel):
    """High-level summary metrics for the Domain Overview dashboard."""

    domain: str
    fqdn: str
    tld: str
    registrar: str | None = None
    creation_date_utc: str = "Unavailable"
    expiry_date_utc: str = "Unavailable"
    domain_age_days: int | None = None
    remaining_days: int | None = None
    dnssec_status: str = "Unavailable"
    primary_ips: list[str] = Field(default_factory=list)
    nameservers: list[str] = Field(default_factory=list)
    tls_status: str = "Unavailable"
    subdomain_count: int = 0
    certificate_count: int = 0
    timeline_event_count: int = 0
    malicious_indicators_count: int = 0
    privacy_protected: bool = False
    historical_whois_available: bool = False


class DomainAnalysisRequest(BaseModel):
    """POST /api/domain/analyze request schema."""

    target: str = Field(min_length=1, max_length=512)
    dkim_selectors: list[str] = Field(default_factory=list, max_length=10)
    resolve_subdomains: bool = True
    probe_subdomain_http: bool = False
    max_subdomains: int = Field(default=250, ge=1, le=1000)
    force_refresh: bool = False


class DomainIntelligenceReport(BaseModel):
    """Complete multi-module domain intelligence report."""

    scan_id: str
    domain: str
    fqdn: str
    generated_at_utc: str
    generated_at_local: str
    cached: bool = False
    overview: DomainOverview
    registration: DomainRegistrationInfo
    registrant: DomainRegistrantInfo
    whois_snapshots: list[WhoisSnapshot] = Field(default_factory=list)
    history: HistoricalWhoisReport = Field(default_factory=HistoricalWhoisReport)
    dns: DnsIntelligenceReport = Field(default_factory=DnsIntelligenceReport)
    hosting: HostingIntelligenceReport = Field(default_factory=HostingIntelligenceReport)
    certificates: CertificateIntelligenceReport = Field(default_factory=CertificateIntelligenceReport)
    subdomains: SubdomainIntelligenceReport = Field(default_factory=SubdomainIntelligenceReport)
    reputation: ReputationIntelligenceReport = Field(default_factory=ReputationIntelligenceReport)
    timeline: list[TimelineEvent] = Field(default_factory=list)
    data_sources: list[DataSourceMetadata] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
