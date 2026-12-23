"""Domain reputation and security posture intelligence (URLhaus, VirusTotal, structural checks)."""

from datetime import datetime, timezone
from ...config import Settings
from ..models import (
    CertificateIntelligenceReport,
    DataSourceMetadata,
    DnsChangeEvent,
    DomainRegistrationInfo,
    ReputationIndicator,
    ReputationIntelligenceReport,
)
from ..validation import timestamp_to_datetime_utc
from .base import ProviderHttpClient


def collect_reputation_intelligence(
    domain: str,
    registration: DomainRegistrationInfo,
    certificates: CertificateIntelligenceReport,
    dns_changes: list[DnsChangeEvent],
    settings: Settings,
    http: ProviderHttpClient,
    sources: list[DataSourceMetadata],
) -> ReputationIntelligenceReport:
    """Query supported public reputation feeds and compile non-speculative security indicators."""
    utc_now = ProviderHttpClient.now_utc()
    indicators: list[ReputationIndicator] = []
    phishing_reports: list[str] = []
    malware_associations: list[str] = []
    cert_anomalies: list[str] = []
    suspicious_dns: list[str] = []

    domain_age_days: int | None = None
    created_dt = timestamp_to_datetime_utc(registration.creation_date)
    if created_dt is not None:
        domain_age_days = max(0, (datetime.now(timezone.utc) - created_dt).days)
        if domain_age_days < 30:
            indicators.append(
                ReputationIndicator(
                    source="Registration Age Observation",
                    category="Domain Age",
                    verdict="Recently Registered (< 30 days)",
                    severity="Informational",
                    details=f"Domain appears {domain_age_days} days old. Young domains warrant context review, not automatic distrust.",
                    observation_date_utc=utc_now,
                    evidence_status="Observed",
                )
            )

    # Check certificate validity anomalies
    if certificates.live_certificate and certificates.live_certificate.cert_status in {"Expired", "Not Yet Valid"}:
        msg = f"Live TLS certificate status is '{certificates.live_certificate.cert_status}'."
        cert_anomalies.append(msg)
        indicators.append(
            ReputationIndicator(
                source="Live TLS Inspection",
                source_url=certificates.live_certificate.source_url,
                category="Certificate Anomaly",
                verdict=certificates.live_certificate.cert_status,
                severity="Medium",
                details=msg,
                observation_date_utc=utc_now,
                evidence_status="Verified",
            )
        )

    for chg in dns_changes:
        if chg.change_type in {"nameserver", "ip_address"}:
            msg = f"{chg.record_type} records changed from {chg.previous_values} to {chg.new_values}."
            suspicious_dns.append(msg)
            indicators.append(
                ReputationIndicator(
                    source=chg.source,
                    category="DNS Infrastructure Change",
                    verdict="Changed Between Snapshots",
                    severity="Informational",
                    details=msg,
                    observation_date_utc=chg.detected_at_utc,
                    evidence_status="Historical",
                )
            )

    # URLhaus public lookup (requires optional Auth-Key on newer abuse.ch endpoints if enforced)
    uh_url = "https://urlhaus-api.abuse.ch/v1/host/"
    uh_headers = {"Auth-Key": settings.urlhaus_auth_key} if settings.urlhaus_auth_key else None
    uh_data, uh_meta = http.post_json("URLhaus (abuse.ch)", uh_url, data={"host": domain}, headers=uh_headers, host_key="urlhaus")
    sources.append(uh_meta)
    malicious_count = 0
    if isinstance(uh_data, dict):
        qstatus = str(uh_data.get("query_status") or "")
        if qstatus == "ok":
            url_count = int(uh_data.get("url_count") or len(uh_data.get("urls") or []))
            if url_count > 0:
                malicious_count += 1
                msg = f"URLhaus lists {url_count} malware-associated URL entries for '{domain}'."
                malware_associations.append(msg)
                indicators.append(
                    ReputationIndicator(
                        source="URLhaus (abuse.ch)",
                        source_url=f"https://urlhaus.abuse.ch/host/{domain}/",
                        category="Malware Association",
                        verdict=f"Listed ({url_count} URLs)",
                        severity="High",
                        details=msg,
                        observation_date_utc=utc_now,
                        evidence_status="Observed",
                    )
                )
        elif qstatus == "no_results":
            indicators.append(
                ReputationIndicator(
                    source="URLhaus (abuse.ch)",
                    source_url=uh_url,
                    category="Malware Association",
                    verdict="No entries found",
                    severity="Informational",
                    details="Domain was not listed in URLhaus host feed at query time.",
                    observation_date_utc=utc_now,
                    evidence_status="Observed",
                )
            )

    # Optional VirusTotal API v3 integration
    if settings.virustotal_api_key:
        vt_url = f"https://www.virustotal.com/api/v3/domains/{domain}"
        vt_data, vt_meta = http.get_json(
            "VirusTotal v3",
            vt_url,
            headers={"x-apikey": settings.virustotal_api_key},
            host_key="virustotal.com",
        )
        sources.append(vt_meta)
        if isinstance(vt_data, dict):
            attrs = ((vt_data.get("data") or {}).get("attributes") or {})
            stats = attrs.get("last_analysis_stats") or {}
            mal = int(stats.get("malicious") or 0)
            susp = int(stats.get("suspicious") or 0)
            if mal > 0:
                malicious_count += 1
                msg = f"VirusTotal reported {mal} malicious and {susp} suspicious engine verdicts."
                if any("phish" in str(k).lower() for k in (attrs.get("categories") or {}).values()):
                    phishing_reports.append(msg)
                malware_associations.append(msg)
            indicators.append(
                ReputationIndicator(
                    source="VirusTotal v3",
                    source_url=f"https://www.virustotal.com/gui/domain/{domain}",
                    category="Multi-Engine Reputation",
                    verdict=f"{mal} malicious / {susp} suspicious",
                    severity="High" if mal >= 3 else ("Medium" if mal > 0 else "Informational"),
                    details=f"Analysis stats: {stats}",
                    observation_date_utc=utc_now,
                    evidence_status="Verified" if mal >= 3 else "Observed",
                )
            )

    if malicious_count >= 2:
        assessment = f"Multiple threat feeds ({malicious_count}) reported malicious indicators for '{domain}'."
    elif malicious_count == 1:
        assessment = "One threat feed reported indicators; corroborate independently before making a block/malicious determination."
    else:
        assessment = "No malicious indicators observed across queried public threat feeds."

    return ReputationIntelligenceReport(
        domain_age_days=domain_age_days,
        overall_assessment=assessment,
        malicious_indicators_count=malicious_count,
        phishing_reports=phishing_reports,
        malware_associations=malware_associations,
        suspicious_dns_changes=suspicious_dns,
        certificate_anomalies=cert_anomalies,
        indicators=indicators,
    )
