"""Orchestration service for Domain Intelligence & Historical Registration Analysis."""

from uuid import uuid4
from ..config import Settings
from .models import (
    DataSourceMetadata,
    DomainAnalysisRequest,
    DomainIntelligenceReport,
    DomainOverview,
    HistoricalWhoisReport,
    WhoisSnapshot,
)
from .providers.base import ProviderHttpClient
from .providers.certificates import collect_certificate_intelligence
from .providers.dns_intel import collect_dns_intelligence
from .providers.ip_hosting import collect_ip_hosting_intelligence
from .providers.rdap_whois import collect_registration_and_whois
from .providers.reputation import collect_reputation_intelligence
from .providers.subdomains import collect_subdomains
from .storage import DomainIntelRepository
from .timeline import build_timeline
from .validation import current_utc_and_local, extract_domain_input


class DomainIntelligenceService:
    """Coordinates validation, caching, provider queries, diffs, persistence, and timeline building."""

    def __init__(self, settings: Settings, repository: DomainIntelRepository | None = None):
        self.settings = settings
        self.repo = repository or DomainIntelRepository(settings.database_path, settings.database_url)

    def analyze(self, request: DomainAnalysisRequest) -> DomainIntelligenceReport:
        """Analyze a domain or URL using public OSINT/RDAP/DNS/CT sources and append snapshots."""
        parsed = extract_domain_input(request.target)
        domain = parsed.registered_domain

        if not request.force_refresh:
            cached = self.repo.get_cached_report(domain, self.settings.domain_cache_seconds)
            if cached is not None:
                return cached

        utc_now, local_now = current_utc_and_local()
        scan_id = str(uuid4())
        sources: list[DataSourceMetadata] = []
        limitations: list[str] = []
        http = ProviderHttpClient(self.settings)

        try:
            # 1 & 2. Registration, Registrant & WHOIS/RDAP
            (
                registration,
                registrant,
                current_snapshot,
                rdap_ns,
                ext_hist_configured,
                ext_hist_events,
                ext_hist_snaps,
            ) = collect_registration_and_whois(parsed, self.settings, http, sources)

            # 4. DNS Intelligence
            dns_report, dns_map = collect_dns_intelligence(
                parsed,
                self.settings,
                http,
                sources,
                dkim_selectors=request.dkim_selectors,
            )

            # 3. Longitudinal local snapshot diffs + external historical WHOIS
            prev_snaps = self.repo.get_previous_whois_snapshots(domain)
            local_hw_events, dns_changes, historical_ips = self.repo.compute_local_history_diffs(
                domain=domain,
                current_snapshot=current_snapshot,
                current_dns_map=dns_map,
            )
            dns_report.changes = dns_changes

            all_snapshots: list[WhoisSnapshot] = []
            all_snapshots.extend(ext_hist_snaps)
            all_snapshots.extend(prev_snaps)
            if current_snapshot is not None:
                all_snapshots.append(current_snapshot)

            all_hw_events = [*ext_hist_events, *local_hw_events]
            hist_limitations: list[str] = []
            if not ext_hist_configured:
                hist_limitations.append(
                    "External historical WHOIS API is not configured; historical timeline reflects current authoritative RDAP plus locally archived WASPA snapshots."
                )
            if not all_hw_events:
                hist_limitations.append(
                    "No longitudinal WHOIS field changes recorded across available snapshots yet."
                )
            if registrant.privacy_protected:
                limitations.append(
                    "Registrant contact details are redacted or privacy-protected by registry/registrar policy."
                )

            first_obs = all_snapshots[0].retrieved_at_utc if all_snapshots else utc_now
            latest_obs = all_snapshots[-1].retrieved_at_utc if all_snapshots else utc_now
            history_report = HistoricalWhoisReport(
                historical_provider_configured=ext_hist_configured or len(prev_snaps) > 0,
                earliest_recorded_date=registration.creation_date,
                first_observation_utc=first_obs,
                latest_observation_utc=latest_obs,
                snapshot_count=len(all_snapshots),
                events=all_hw_events,
                snapshots=all_snapshots,
                limitations=hist_limitations,
            )

            # 5. IP & Hosting Intelligence
            ip_candidates = list(dict.fromkeys([*dns_map.get("A", []), *dns_map.get("AAAA", [])]))
            hosting_report = collect_ip_hosting_intelligence(
                ip_candidates,
                self.settings,
                http,
                sources,
                historical_ips=historical_ips,
            )

            # 6. SSL/TLS Certificate & CT History
            cert_report, raw_ct_entries = collect_certificate_intelligence(parsed, self.settings, http, sources)

            # 7. Passive Subdomain Intelligence
            sub_report = collect_subdomains(
                parsed,
                raw_ct_entries,
                self.settings,
                http,
                sources,
                resolve_dns=request.resolve_subdomains,
                probe_http=request.probe_subdomain_http,
                max_subdomains=request.max_subdomains,
            )

            # 8. Reputation & Posture Intelligence
            rep_report = collect_reputation_intelligence(
                domain=domain,
                registration=registration,
                certificates=cert_report,
                dns_changes=dns_changes,
                settings=self.settings,
                http=http,
                sources=sources,
            )

            # 9. Unified Timeline
            timeline = build_timeline(registration, history_report, dns_changes, cert_report)

            ns_display = dns_map.get("NS") or rdap_ns
            tls_status = (
                f"{cert_report.live_certificate.cert_status} (expires {cert_report.live_certificate.valid_until.utc_display})"
                if cert_report.live_certificate
                else "Unavailable"
            )
            overview = DomainOverview(
                domain=domain,
                fqdn=parsed.fqdn,
                tld=parsed.tld,
                registrar=str(registration.registrar_name.value) if registration.registrar_name.value else None,
                creation_date_utc=registration.creation_date.utc_display,
                expiry_date_utc=registration.expiry_date.utc_display,
                domain_age_days=rep_report.domain_age_days,
                remaining_days=registration.remaining_days,
                dnssec_status=str(registration.dnssec_status.value or "Unavailable"),
                primary_ips=ip_candidates,
                nameservers=ns_display,
                tls_status=tls_status,
                subdomain_count=sub_report.total_discovered,
                certificate_count=len(cert_report.historical_certificates) + (1 if cert_report.live_certificate else 0),
                timeline_event_count=len(timeline),
                malicious_indicators_count=rep_report.malicious_indicators_count,
                privacy_protected=registrant.privacy_protected,
                historical_whois_available=history_report.historical_provider_configured,
            )

            combined_limitations = list(dict.fromkeys([*limitations, *hist_limitations, *cert_report.limitations]))
            report = DomainIntelligenceReport(
                scan_id=scan_id,
                domain=domain,
                fqdn=parsed.fqdn,
                generated_at_utc=utc_now,
                generated_at_local=local_now,
                cached=False,
                overview=overview,
                registration=registration,
                registrant=registrant,
                whois_snapshots=all_snapshots,
                history=history_report,
                dns=dns_report,
                hosting=hosting_report,
                certificates=cert_report,
                subdomains=sub_report,
                reputation=rep_report,
                timeline=timeline,
                data_sources=sources,
                limitations=combined_limitations,
            )
            self.repo.save_report(report)
            return report
        finally:
            http.close()

    def get_or_analyze(self, raw_domain: str) -> DomainIntelligenceReport:
        """Return latest stored report for domain or perform a fresh analysis."""
        parsed = extract_domain_input(raw_domain)
        existing = self.repo.get_latest_report(parsed.registered_domain)
        if existing is not None:
            return existing
        return self.analyze(DomainAnalysisRequest(target=raw_domain))
