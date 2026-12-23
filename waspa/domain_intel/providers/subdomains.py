"""Passive subdomain discovery from Certificate Transparency and passive DNS, with concurrent IP resolution."""

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import socket
import ssl
from ...config import Settings
from ...scope import _is_public_address
from ..models import DataSourceMetadata, SubdomainIntelligenceReport, SubdomainRecord
from ..validation import ParsedDomainInput
from .base import ProviderHttpClient


def _record_subdomain(
    sub_map: dict[str, dict[str, object]],
    apex: str,
    candidate: str,
    source: str,
    *,
    first_seen: str | None = None,
    last_seen: str | None = None,
    ip_hint: str | None = None,
) -> None:
    cand = candidate.strip().lower().rstrip(".")
    if not cand or cand.startswith("*.") or "*" in cand:
        return
    if cand != apex and not cand.endswith("." + apex):
        return
    entry = sub_map.setdefault(
        cand,
        {
            "first_seen": first_seen,
            "last_seen": last_seen,
            "sources": set(),
            "ip_hints": set(),
        },
    )
    entry["sources"].add(source)
    if ip_hint:
        try:
            ipaddress.ip_address(ip_hint.strip())
            entry["ip_hints"].add(ip_hint.strip())
        except ValueError:
            pass
    if first_seen:
        if not entry["first_seen"] or first_seen < str(entry["first_seen"]):
            entry["first_seen"] = first_seen
    if last_seen:
        if not entry["last_seen"] or last_seen > str(entry["last_seen"]):
            entry["last_seen"] = last_seen


def _resolve_ips_for_host(sub: str, timeout_sec: float) -> list[str]:
    ips: set[str] = set()
    try:
        import dns.resolver

        resolver = dns.resolver.Resolver()
        resolver.lifetime = min(3.0, timeout_sec)
        resolver.timeout = min(2.0, timeout_sec)
        for rtype in ("A", "AAAA"):
            try:
                ans = resolver.resolve(sub, rtype)
                for r in ans:
                    ips.add(r.to_text().strip())
            except Exception:
                pass
    except ImportError:
        pass

    if not ips:
        try:
            for info in socket.getaddrinfo(sub, None, type=socket.SOCK_STREAM):
                ip_str = info[4][0].split("%", 1)[0]
                ips.add(ip_str)
        except Exception:
            pass
    return sorted(ips)


def collect_subdomains(
    parsed_input: ParsedDomainInput,
    raw_ct_entries: list[dict[str, object]],
    settings: Settings,
    http: ProviderHttpClient,
    sources: list[DataSourceMetadata],
    *,
    resolve_dns: bool = True,
    probe_http: bool = False,
    max_subdomains: int = 250,
) -> SubdomainIntelligenceReport:
    """Aggregate passively indexed subdomains from CT logs & passive DNS and resolve all IPs."""
    apex = parsed_input.registered_domain
    sub_map: dict[str, dict[str, object]] = {}

    # 1. Certificate Transparency (crt.sh)
    for entry in raw_ct_entries:
        name_blob = str(entry.get("name_value") or "")
        entry_ts = str(entry.get("entry_timestamp") or entry.get("not_before") or "") or None
        for line in name_blob.splitlines():
            _record_subdomain(
                sub_map,
                apex,
                line,
                "Certificate Transparency (crt.sh)",
                first_seen=entry_ts,
                last_seen=entry_ts,
            )

    # 2. CertSpotter public CT issuances
    cs_url = f"https://api.certspotter.com/v1/issuances?domain={apex}&include_subdomains=true&expand=dns_names"
    cs_data, cs_meta = http.get_json("CertSpotter CT API", cs_url, host_key="api.certspotter.com")
    sources.append(cs_meta)
    if isinstance(cs_data, list):
        for item in cs_data:
            if not isinstance(item, dict):
                continue
            nb = str(item.get("not_before") or "") or None
            for dns_name in item.get("dns_names") or []:
                _record_subdomain(
                    sub_map,
                    apex,
                    str(dns_name),
                    "CertSpotter CT",
                    first_seen=nb,
                    last_seen=nb,
                )

    # 3. HackerTarget passive hostsearch (returns "sub.domain,1.2.3.4" lines)
    ht_url = f"https://api.hackertarget.com/hostsearch/?q={apex}"
    ht_text, ht_meta = http.get_text("HackerTarget HostSearch", ht_url, host_key="api.hackertarget.com")
    sources.append(ht_meta)
    if ht_text and "error" not in ht_text.lower()[:40] and "api count exceeded" not in ht_text.lower():
        for line in ht_text.splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 2:
                _record_subdomain(
                    sub_map,
                    apex,
                    parts[0],
                    "HackerTarget Passive DNS",
                    ip_hint=parts[1],
                )

    # 4. AlienVault OTX passive DNS
    otx_url = f"https://otx.alienvault.com/api/v1/indicators/domain/{apex}/passive_dns"
    otx_data, otx_meta = http.get_json("AlienVault OTX Passive DNS", otx_url, host_key="otx.alienvault.com")
    sources.append(otx_meta)
    if isinstance(otx_data, dict):
        for rec in otx_data.get("passive_dns") or []:
            if not isinstance(rec, dict):
                continue
            hostname = str(rec.get("hostname") or "")
            addr = str(rec.get("address") or "") or None
            first = str(rec.get("first") or "") or None
            last = str(rec.get("last") or "") or None
            _record_subdomain(
                sub_map,
                apex,
                hostname,
                "AlienVault OTX",
                first_seen=first,
                last_seen=last,
                ip_hint=addr,
            )

    sorted_names = sorted(sub_map.keys())[:max_subdomains]

    # Resolve live DNS IPs concurrently for all discovered subdomains
    resolved_map: dict[str, list[str]] = {}
    if resolve_dns and sorted_names:
        with ThreadPoolExecutor(max_workers=10) as pool:
            futures = {
                sub: pool.submit(_resolve_ips_for_host, sub, settings.timeout_seconds)
                for sub in sorted_names
            }
            for sub, fut in futures.items():
                try:
                    resolved_map[sub] = fut.result()
                except Exception:
                    resolved_map[sub] = []

    records: list[SubdomainRecord] = []
    for idx, sub in enumerate(sorted_names):
        meta_info = sub_map[sub]
        live_ips = resolved_map.get(sub, [])
        hint_ips = sorted(meta_info["ip_hints"]) if meta_info["ip_hints"] else []
        combined_ips = sorted(set([*live_ips, *hint_ips])) if resolve_dns else hint_ips

        http_status = None
        https_status = None
        tls_issuer = None
        tls_until = None
        if probe_http and idx < 20 and combined_ips:
            all_public = True
            for ip_s in combined_ips:
                try:
                    if not _is_public_address(ipaddress.ip_address(ip_s)):
                        all_public = False
                        break
                except ValueError:
                    all_public = False
                    break
            if all_public:
                try:
                    r_https = http.client.head(f"https://{sub}", timeout=3.0, follow_redirects=False)
                    https_status = r_https.status_code
                except Exception:
                    pass
                try:
                    ctx = ssl.create_default_context()
                    with socket.create_connection((sub, 443), timeout=3.0) as sock:
                        with ctx.wrap_socket(sock, server_hostname=sub) as ssock:
                            cert = ssock.getpeercert() or {}
                            issuer_parts = []
                            for rdn in cert.get("issuer") or ():
                                for k, v in rdn:
                                    issuer_parts.append(f"{k}={v}")
                            tls_issuer = ", ".join(issuer_parts) or None
                            tls_until = str(cert.get("notAfter") or "") or None
                except Exception:
                    pass

        src_label = ", ".join(sorted(meta_info["sources"]))
        records.append(
            SubdomainRecord(
                subdomain=sub,
                discovery_source=src_label,
                first_seen_utc=str(meta_info["first_seen"]) if meta_info["first_seen"] else None,
                last_seen_utc=str(meta_info["last_seen"]) if meta_info["last_seen"] else None,
                resolved_ips=combined_ips,
                http_status=http_status,
                https_status=https_status,
                tls_issuer=tls_issuer,
                tls_valid_until=tls_until,
                evidence_status="Verified" if live_ips else "Observed",
            )
        )

    return SubdomainIntelligenceReport(total_discovered=len(sub_map), subdomains=records)
