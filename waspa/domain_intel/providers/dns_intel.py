"""DNS Intelligence provider: A/AAAA/MX/NS/TXT/CNAME/SOA/CAA/SPF/DMARC/DKIM/DNSSEC."""

from ...config import Settings
from ..models import DataSourceMetadata, DnsIntelligenceReport, DnsRecordEntry, EvidencedField
from ..validation import ParsedDomainInput
from .base import ProviderHttpClient

DEFAULT_DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "mail")

NS_PROVIDER_PATTERNS = (
    ("cloudflare.com", "Cloudflare"),
    ("awsdns-", "Amazon Route 53"),
    ("googledomains.com", "Google Cloud / Squarespace DNS"),
    ("ns-cloud-", "Google Cloud DNS"),
    ("azure-dns.", "Microsoft Azure DNS"),
    ("digitalocean.com", "DigitalOcean DNS"),
    ("akam.net", "Akamai Edge DNS"),
    ("dynect.net", "Oracle Dyn"),
    ("nsone.net", "NS1"),
    ("fastly.net", "Fastly"),
    ("domaincontrol.com", "GoDaddy DNS"),
    ("registrar-servers.com", "Namecheap BasicDNS"),
    ("dnsimple.com", "DNSimple"),
)

MAIL_PROVIDER_PATTERNS = (
    ("google.com", "Google Workspace"),
    ("googlemail.com", "Google Workspace"),
    ("outlook.com", "Microsoft 365"),
    ("protection.outlook.com", "Microsoft 365"),
    ("protonmail.ch", "Proton Mail"),
    ("zoho.", "Zoho Mail"),
    ("pphosted.com", "Proofpoint"),
    ("mimecast.com", "Mimecast"),
    ("messagelabs.com", "Broadcom Email Security"),
    ("secureserver.net", "GoDaddy Workspace Email"),
    ("mxroute.com", "MXroute"),
)


def _match_provider(values: list[str], patterns: tuple[tuple[str, str], ...]) -> str | None:
    for val in values:
        low = val.lower()
        for pat, name in patterns:
            if pat in low:
                return name
    return None


def _parse_spf(txt_values: list[str]) -> str | None:
    for txt in txt_values:
        if txt.lower().startswith("v=spf1"):
            return txt
    return None


def _parse_dmarc(txt_values: list[str]) -> str | None:
    for txt in txt_values:
        if txt.lower().startswith("v=dmarc1"):
            return txt
    return None


def collect_dns_intelligence(
    parsed_input: ParsedDomainInput,
    settings: Settings,
    http: ProviderHttpClient,
    sources: list[DataSourceMetadata],
    *,
    dkim_selectors: list[str] | None = None,
) -> tuple[DnsIntelligenceReport, dict[str, list[str]]]:
    """Query authoritative/recursive DNS records and email security controls via dnspython."""
    retrieved = ProviderHttpClient.now_utc()
    fqdn = parsed_input.fqdn
    apex = parsed_input.registered_domain

    try:
        import dns.exception
        import dns.resolver
    except ImportError as exc:
        sources.append(
            DataSourceMetadata(
                source_name="DNS Resolver (dnspython)",
                retrieved_at_utc=retrieved,
                status="unavailable",
                notes=f"dnspython missing: {exc}",
            )
        )
        return DnsIntelligenceReport(), {}

    resolver = dns.resolver.Resolver()
    resolver.lifetime = min(6.0, settings.timeout_seconds)
    resolver.timeout = min(3.0, settings.timeout_seconds)

    records: list[DnsRecordEntry] = []
    by_type: dict[str, list[str]] = {}

    def _query(qname: str, rtype: str) -> None:
        try:
            ans = resolver.resolve(qname, rtype)
            ttl = getattr(ans.rrset, "ttl", None)
            for rdata in ans:
                priority = getattr(rdata, "preference", None)
                val = rdata.to_text().strip().strip('"')
                if rtype in {"NS", "CNAME", "MX"}:
                    val = val.rstrip(".")
                provider_hint = _match_provider([val], NS_PROVIDER_PATTERNS) if rtype == "NS" else (
                    _match_provider([val], MAIL_PROVIDER_PATTERNS) if rtype == "MX" else None
                )
                records.append(
                    DnsRecordEntry(
                        record_type=rtype,
                        name=qname,
                        value=val,
                        ttl=ttl,
                        priority=int(priority) if priority is not None else None,
                        provider_hint=provider_hint,
                        first_seen_utc=retrieved,
                        last_seen_utc=retrieved,
                        status="Verified",
                        source="dnspython",
                    )
                )
                by_type.setdefault(rtype, []).append(val)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
            pass
        except Exception:
            pass

    for rtype in ("A", "AAAA", "CNAME", "MX", "TXT", "CAA"):
        _query(fqdn, rtype)
    if fqdn != apex:
        for rtype in ("NS", "SOA", "MX", "TXT", "CAA", "DS", "DNSKEY"):
            _query(apex, rtype)
    else:
        for rtype in ("NS", "SOA", "DS", "DNSKEY"):
            _query(apex, rtype)

    # DMARC on _dmarc.<apex>
    dmarc_txts: list[str] = []
    try:
        ans = resolver.resolve(f"_dmarc.{apex}", "TXT")
        ttl = getattr(ans.rrset, "ttl", None)
        for rdata in ans:
            txt_val = rdata.to_text().strip().strip('"')
            dmarc_txts.append(txt_val)
            records.append(
                DnsRecordEntry(
                    record_type="DMARC",
                    name=f"_dmarc.{apex}",
                    value=txt_val,
                    ttl=ttl,
                    first_seen_utc=retrieved,
                    last_seen_utc=retrieved,
                    status="Verified",
                    source="dnspython",
                )
            )
    except Exception:
        pass

    # DKIM selectors (default + supplied)
    selectors = list(dict.fromkeys([*DEFAULT_DKIM_SELECTORS, *(dkim_selectors or [])]))
    dkim_records: list[DnsRecordEntry] = []
    for sel in selectors:
        clean_sel = sel.strip().lower()
        if not clean_sel:
            continue
        qname = f"{clean_sel}._domainkey.{apex}"
        try:
            ans = resolver.resolve(qname, "TXT")
            ttl = getattr(ans.rrset, "ttl", None)
            for rdata in ans:
                val = rdata.to_text().strip().strip('"')
                entry = DnsRecordEntry(
                    record_type="DKIM",
                    name=qname,
                    value=val[:260],
                    ttl=ttl,
                    first_seen_utc=retrieved,
                    last_seen_utc=retrieved,
                    status="Verified",
                    source="dnspython",
                )
                dkim_records.append(entry)
                records.append(entry)
        except Exception:
            pass

    sources.append(
        DataSourceMetadata(
            source_name="DNS Resolver (dnspython)",
            retrieved_at_utc=retrieved,
            status="ok",
            notes=f"Queried A, AAAA, MX, NS, TXT, CNAME, SOA, CAA, DS, DNSKEY, DMARC, and {len(selectors)} DKIM selectors.",
        )
    )

    # Optional external Passive DNS API integration
    if settings.passive_dns_api_url and settings.passive_dns_api_key:
        pdns_data, pdns_meta = http.get_json(
            "Passive DNS API",
            settings.passive_dns_api_url,
            headers={"Authorization": f"Bearer {settings.passive_dns_api_key}", "APIKEY": settings.passive_dns_api_key},
            params={"domain": apex},
            host_key="passive_dns",
        )
        sources.append(pdns_meta)
        if isinstance(pdns_data, dict):
            hist_rows = pdns_data.get("records") or pdns_data.get("results") or []
            if isinstance(hist_rows, list):
                for item in hist_rows[:50]:
                    if isinstance(item, dict) and item.get("value"):
                        records.append(
                            DnsRecordEntry(
                                record_type=str(item.get("type") or "A").upper(),
                                name=str(item.get("rrname") or apex),
                                value=str(item["value"]),
                                first_seen_utc=str(item.get("first_seen") or "") or None,
                                last_seen_utc=str(item.get("last_seen") or "") or None,
                                status="Historical",
                                source="Passive DNS API",
                            )
                        )

    ns_vals = by_type.get("NS", [])
    mx_vals = by_type.get("MX", [])
    txt_vals = by_type.get("TXT", [])
    ns_provider = _match_provider(ns_vals, NS_PROVIDER_PATTERNS)
    mail_provider = _match_provider(mx_vals, MAIL_PROVIDER_PATTERNS)
    spf_val = _parse_spf(txt_vals)
    dmarc_val = _parse_dmarc(dmarc_txts)
    has_ds = bool(by_type.get("DS"))
    has_dnskey = bool(by_type.get("DNSKEY"))
    dnssec_text = (
        f"DS ({len(by_type.get('DS', []))}) and DNSKEY ({len(by_type.get('DNSKEY', []))}) records observed."
        if (has_ds or has_dnskey)
        else "No DS or DNSKEY records observed (DNSSEC unsigned or delegated externally)."
    )

    report = DnsIntelligenceReport(
        records=records,
        dns_provider=EvidencedField(
            value=ns_provider,
            status="Inferred" if ns_provider else "Unavailable",
            source="NS Pattern Attribution",
            retrieved_at=retrieved,
            confidence="High" if ns_provider else "Low",
        ),
        nameserver_provider=EvidencedField(
            value=ns_provider or (", ".join(ns_vals[:2]) if ns_vals else None),
            status="Inferred" if ns_provider else ("Observed" if ns_vals else "Unavailable"),
            source="DNS NS Records",
            retrieved_at=retrieved,
            confidence="High" if ns_provider else "Medium",
        ),
        mail_provider=EvidencedField(
            value=mail_provider,
            status="Inferred" if mail_provider else ("Observed" if mx_vals else "Unavailable"),
            source="DNS MX Records",
            retrieved_at=retrieved,
            confidence="High" if mail_provider else "Low",
        ),
        spf_summary=EvidencedField(
            value=spf_val,
            status="Verified" if spf_val else "Unavailable",
            source="DNS TXT (SPF)",
            retrieved_at=retrieved,
            confidence="High" if spf_val else "Low",
            notes="Softfail (~all) vs hardfail (-all) affects spoofing posture." if spf_val else "No v=spf1 record observed.",
        ),
        dmarc_summary=EvidencedField(
            value=dmarc_val,
            status="Verified" if dmarc_val else "Unavailable",
            source=f"DNS TXT (_dmarc.{apex})",
            retrieved_at=retrieved,
            confidence="High" if dmarc_val else "Low",
            notes="DMARC policy active." if dmarc_val else "No _dmarc TXT record observed.",
        ),
        dkim_records=dkim_records,
        dnssec_details=EvidencedField(
            value=dnssec_text,
            status="Verified" if (has_ds or has_dnskey) else "Observed",
            source="DNS DS / DNSKEY",
            retrieved_at=retrieved,
            confidence="High",
        ),
    )
    return report, by_type
