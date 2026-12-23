from sqlalchemy import inspect
from waspa.domain_intel.models import (
    CertificateIntelligenceReport,
    DnsIntelligenceReport,
    DomainIntelligenceReport,
    DomainOverview,
    DomainRegistrantInfo,
    DomainRegistrationInfo,
    HostingIntelligenceReport,
    HistoricalWhoisReport,
    IpHostingRecord,
    ReputationIntelligenceReport,
    SubdomainIntelligenceReport,
    WhoisSnapshot,
)
from waspa.domain_intel.storage import DomainIntelRepository
from waspa.domain_intel.timeline import build_timeline
from waspa.domain_intel.validation import parse_timestamp_honestly


def _make_sample_report(scan_id: str, registrar: str, ns: list[str], ip: str) -> DomainIntelligenceReport:
    reg = DomainRegistrationInfo(
        domain="example.org",
        fqdn="example.org",
        tld="org",
        creation_date=parse_timestamp_honestly("1995-08-14T04:00:00Z", source="RDAP", status="Verified"),
        expiry_date=parse_timestamp_honestly("2028-08-13T04:00:00Z", source="RDAP", status="Verified"),
        last_checked_utc="2026-01-01T00:00:00Z",
        last_checked_local="2026-01-01 00:00:00 UTC",
    )
    reg.registrar_name.value = registrar
    reg.registrar_name.status = "Verified"
    snap = WhoisSnapshot(
        snapshot_id=None,
        retrieved_at_utc="2026-01-01T00:00:00Z",
        source="Registry RDAP",
        registrar=registrar,
        nameservers=ns,
        status_codes=["clientTransferProhibited"],
        registrant_org="Example Foundation",
    )
    hosting = HostingIntelligenceReport(
        current_ips=[
            IpHostingRecord(
                ip_address=ip,
                ip_version=4,
                asn="AS15133",
                organization="Edgecast",
                hosting_provider="Edgecast",
                country="US",
            )
        ]
    )
    return DomainIntelligenceReport(
        scan_id=scan_id,
        domain="example.org",
        fqdn="example.org",
        generated_at_utc="2026-01-01T00:00:00Z",
        generated_at_local="2026-01-01 00:00:00 UTC",
        overview=DomainOverview(domain="example.org", fqdn="example.org", tld="org"),
        registration=reg,
        registrant=DomainRegistrantInfo(),
        whois_snapshots=[snap],
        history=HistoricalWhoisReport(),
        dns=DnsIntelligenceReport(),
        hosting=hosting,
        certificates=CertificateIntelligenceReport(),
        subdomains=SubdomainIntelligenceReport(),
        reputation=ReputationIntelligenceReport(),
        timeline=[],
        data_sources=[],
        limitations=[],
    )


def test_sqlalchemy_13_tables_created_and_append_only_diffs(tmp_path):
    db_path = str(tmp_path / "domain_intel.db")
    repo = DomainIntelRepository(db_path)

    inspector = inspect(repo.engine)
    tables = set(inspector.get_table_names())
    expected = {
        "domains",
        "registration_records",
        "registrant_records",
        "whois_snapshots",
        "historical_dns_records",
        "nameserver_history",
        "ip_history",
        "certificate_records",
        "subdomain_records",
        "reputation_records",
        "timeline_events",
        "data_sources",
        "analysis_jobs",
    }
    assert expected.issubset(tables)

    first = _make_sample_report("scan-a", "Registrar Alpha", ["ns1.alpha.net"], "93.184.216.34")
    repo.save_report(first)

    # Second observation with registrar + nameserver change
    second_snap = WhoisSnapshot(
        snapshot_id=None,
        retrieved_at_utc="2026-02-01T00:00:00Z",
        source="Registry RDAP",
        registrar="Registrar Beta",
        nameservers=["ns1.beta.net"],
        status_codes=["clientTransferProhibited"],
        registrant_org="Example Foundation",
    )
    hw_events, dns_changes, hist_ips = repo.compute_local_history_diffs(
        "example.org",
        second_snap,
        {"NS": ["ns1.beta.net"], "A": ["198.51.100.10"]},
    )
    changed_fields = {e.field_changed for e in hw_events}
    assert {"registrar", "nameservers"}.issubset(changed_fields)
    assert any(h.ip_address == "93.184.216.34" for h in hist_ips)

    second_report = _make_sample_report("scan-b", "Registrar Beta", ["ns1.beta.net"], "198.51.100.10")
    second_report.history.events = hw_events
    timeline = build_timeline(second_report.registration, second_report.history, dns_changes, second_report.certificates)
    assert len(timeline) >= 3
    assert any(ev.category == "registrar" for ev in timeline)
    assert any(ev.category == "registration" for ev in timeline)
    assert any(ev.category == "expiry" for ev in timeline)
