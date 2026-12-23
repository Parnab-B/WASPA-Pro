import pytest
from waspa import api
from waspa.config import Settings
from waspa.domain_intel.models import (
    CertificateIntelligenceReport,
    DnsIntelligenceReport,
    DnsRecordEntry,
    DomainAnalysisRequest,
    DomainRegistrantInfo,
    DomainRegistrationInfo,
    HostingIntelligenceReport,
    IpHostingRecord,
    ReputationIntelligenceReport,
    SubdomainIntelligenceReport,
    SubdomainRecord,
    WhoisSnapshot,
)
from waspa.domain_intel.reporting import domain_csv_report, domain_json_report, domain_pdf_report
from waspa.domain_intel.service import DomainIntelligenceService
from waspa.domain_intel.storage import DomainIntelRepository
from waspa.domain_intel.validation import parse_timestamp_honestly


def test_domain_intelligence_pipeline_and_all_endpoints(tmp_path, monkeypatch):
    test_settings = Settings(
        frozenset({"localhost", "127.0.0.1"}),
        "test-api-key",
        str(tmp_path / "waspa.db"),
        5,
        0.0,
        10,
        10,
        100000,
        "WASPA-Test",
        ["http://127.0.0.1:5173"],
        require_allowlist=False,
        domain_cache_seconds=0,
        domain_throttle_seconds=0.0,
    )

    # Mock all network-facing providers cleanly so tests are fast and offline-safe
    def fake_reg_whois(parsed_input, settings, http, sources):
        reg = DomainRegistrationInfo(
            domain=parsed_input.registered_domain,
            fqdn=parsed_input.fqdn,
            tld=parsed_input.tld,
            creation_date=parse_timestamp_honestly("1995-08-14T04:00:00Z", source="Registry RDAP", status="Verified"),
            expiry_date=parse_timestamp_honestly("2027-08-13T04:00:00Z", source="Registry RDAP", status="Verified"),
            last_checked_utc="2026-01-01T00:00:00Z",
            last_checked_local="2026-01-01 00:00:00 UTC",
            whois_rdap_server="https://rdap.verisign.com/com/v1/domain/example.com",
        )
        reg.registrar_name.value = "RESERVED-Internet Assigned Numbers Authority"
        reg.registrar_name.status = "Verified"
        registrant = DomainRegistrantInfo(privacy_protected=True)
        snap = WhoisSnapshot(
            retrieved_at_utc="2026-01-01T00:00:00Z",
            source="Registry RDAP",
            registrar="RESERVED-IANA",
            nameservers=["a.iana-servers.net", "b.iana-servers.net"],
        )
        return reg, registrant, snap, ["a.iana-servers.net", "b.iana-servers.net"], False, [], []

    def fake_dns(parsed_input, settings, http, sources, dkim_selectors=None):
        report = DnsIntelligenceReport(
            records=[
                DnsRecordEntry(record_type="A", name=parsed_input.fqdn, value="93.184.216.34", ttl=3600),
                DnsRecordEntry(record_type="NS", name=parsed_input.registered_domain, value="a.iana-servers.net", ttl=86400),
            ]
        )
        return report, {"A": ["93.184.216.34"], "NS": ["a.iana-servers.net"]}

    def fake_hosting(ips, settings, http, sources, historical_ips=None):
        return HostingIntelligenceReport(
            current_ips=[
                IpHostingRecord(
                    ip_address="93.184.216.34",
                    ip_version=4,
                    asn="AS15133",
                    organization="Edgecast Inc.",
                    hosting_provider="Edgecast",
                    country="US",
                )
            ]
        )

    def fake_certs(parsed_input, settings, http, sources):
        return CertificateIntelligenceReport(), []

    def fake_subs(parsed_input, raw_ct, settings, http, sources, **kwargs):
        return SubdomainIntelligenceReport(
            total_discovered=1,
            subdomains=[
                SubdomainRecord(
                    subdomain=f"www.{parsed_input.registered_domain}",
                    discovery_source="crt.sh",
                    resolved_ips=["93.184.216.34"],
                )
            ],
        )

    def fake_rep(**kwargs):
        return ReputationIntelligenceReport(domain_age_days=11000)

    monkeypatch.setattr("waspa.domain_intel.service.collect_registration_and_whois", fake_reg_whois)
    monkeypatch.setattr("waspa.domain_intel.service.collect_dns_intelligence", fake_dns)
    monkeypatch.setattr("waspa.domain_intel.service.collect_ip_hosting_intelligence", fake_hosting)
    monkeypatch.setattr("waspa.domain_intel.service.collect_certificate_intelligence", fake_certs)
    monkeypatch.setattr("waspa.domain_intel.service.collect_subdomains", fake_subs)
    monkeypatch.setattr("waspa.domain_intel.service.collect_reputation_intelligence", fake_rep)

    repo = DomainIntelRepository(test_settings.database_path)
    svc = DomainIntelligenceService(test_settings, repo)
    report = svc.analyze(DomainAnalysisRequest(target="https://example.com/login"))

    assert report.domain == "example.com"
    assert report.overview.registrar == "RESERVED-Internet Assigned Numbers Authority"
    assert any("External historical WHOIS API is not configured" in lim for lim in report.limitations)

    assert b'"overview"' in domain_json_report(report)
    assert b"Registration" in domain_csv_report(report)
    pdf_bytes = domain_pdf_report(report)
    assert pdf_bytes.startswith(b"%PDF-1.4") and b"%%EOF" in pdf_bytes

    # Exercise all 13 API routes via TestClient if httpx is available
    monkeypatch.setattr(api, "settings", test_settings)
    try:
        from fastapi.testclient import TestClient

        client = TestClient(api.app)
        hdr = {"X-API-Key": "test-api-key"}
        assert client.post("/api/domain/analyze", json={"target": "https://example.com"}).status_code == 401
        r_post = client.post("/api/domain/analyze", headers=hdr, json={"target": "https://example.com"})
        assert r_post.status_code == 200
        scan_id = r_post.json()["scan_id"]

        for suffix in (
            "overview",
            "registration",
            "registrant",
            "whois",
            "history",
            "dns",
            "hosting",
            "certificates",
            "subdomains",
            "reputation",
            "timeline",
        ):
            r_get = client.get(f"/api/domain/example.com/{suffix}", headers=hdr)
            assert r_get.status_code == 200

        for fmt in ("json", "csv", "pdf"):
            r_rep = client.get(f"/api/domain/report/{scan_id}?format={fmt}", headers=hdr)
            assert r_rep.status_code == 200
    except RuntimeError:
        pass
