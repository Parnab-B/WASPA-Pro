"""IP, ASN, geolocation, reverse DNS, and hosting/cloud provider intelligence."""

import ipaddress
import socket
from ...config import Settings
from ...scope import _is_public_address
from ..models import DataSourceMetadata, HostingIntelligenceReport, IpHostingRecord
from .base import ProviderHttpClient

CLOUD_HINTS = (
    ("cloudflare", "Cloudflare"),
    ("amazon", "Amazon Web Services (AWS)"),
    ("amazonaws", "Amazon Web Services (AWS)"),
    ("google", "Google Cloud Platform"),
    ("microsoft", "Microsoft Azure"),
    ("azure", "Microsoft Azure"),
    ("fastly", "Fastly"),
    ("akamai", "Akamai"),
    ("digitalocean", "DigitalOcean"),
    ("hetzner", "Hetzner"),
    ("ovh", "OVHcloud"),
    ("linode", "Akamai / Linode"),
    ("vultr", "Vultr"),
    ("oracle", "Oracle Cloud"),
)


def _infer_cloud_provider(*parts: str | None) -> str | None:
    joined = " ".join(p for p in parts if p).lower()
    for needle, label in CLOUD_HINTS:
        if needle in joined:
            return label
    return None


def _reverse_dns(ip: str) -> str | None:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host.rstrip(".")
    except Exception:
        return None


def _extract_ip_rdap_fields(payload: object) -> dict[str, str | None]:
    if not isinstance(payload, dict):
        return {}
    org = None
    name = payload.get("name")
    country = payload.get("country")
    asn = None
    for key in ("arin_originas0_originautnums", "originAutnums"):
        vals = payload.get(key)
        if isinstance(vals, list) and vals:
            asn = f"AS{vals[0]}"
            break

    for ent in payload.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        vcard = ent.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and str(prop[0]).lower() == "fn":
                    org = org or str(prop[3]).strip()
    return {
        "organization": org or (str(name) if name else None),
        "isp_operator": str(name) if name else org,
        "country": str(country) if country else None,
        "asn": asn,
    }


def collect_ip_hosting_intelligence(
    ip_addresses: list[str],
    settings: Settings,
    http: ProviderHttpClient,
    sources: list[DataSourceMetadata],
    historical_ips: list[IpHostingRecord] | None = None,
) -> HostingIntelligenceReport:
    """Enrich unique public IPv4/IPv6 addresses with RDAP, optional IPInfo, rDNS, and cloud hints."""
    retrieved = ProviderHttpClient.now_utc()
    current_records: list[IpHostingRecord] = []
    seen: set[str] = set()

    for raw_ip in ip_addresses[:8]:
        ip_str = raw_ip.strip()
        if not ip_str or ip_str in seen:
            continue
        seen.add(ip_str)
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        ip_ver = 4 if addr.version == 4 else 6
        if not _is_public_address(addr):
            current_records.append(
                IpHostingRecord(
                    ip_address=ip_str,
                    ip_version=ip_ver,
                    is_current=True,
                    organization="Non-public / Reserved IP",
                    hosting_provider="Private or Local Network",
                    first_seen_utc=retrieved,
                    last_seen_utc=retrieved,
                    source="Local IP Validation",
                    status="Observed",
                )
            )
            continue

        rdns = _reverse_dns(ip_str)
        rdap_url = f"https://rdap.org/ip/{ip_str}"
        rdap_payload, rdap_meta = http.get_json("IP RDAP", rdap_url, host_key="rdap.org")
        sources.append(rdap_meta)
        info = _extract_ip_rdap_fields(rdap_payload)

        region = None
        if settings.ipinfo_token or not info.get("asn"):
            ipinfo_url = f"https://ipinfo.io/{ip_str}/json"
            headers = {"Authorization": f"Bearer {settings.ipinfo_token}"} if settings.ipinfo_token else None
            ipinfo_payload, ipinfo_meta = http.get_json("IPInfo Public", ipinfo_url, headers=headers, host_key="ipinfo.io")
            sources.append(ipinfo_meta)
            if isinstance(ipinfo_payload, dict):
                org_field = str(ipinfo_payload.get("org") or "")
                if org_field and not info.get("asn") and org_field.upper().startswith("AS"):
                    parts = org_field.split(" ", 1)
                    info["asn"] = parts[0]
                    if len(parts) > 1 and not info.get("organization"):
                        info["organization"] = parts[1]
                info["country"] = info.get("country") or (str(ipinfo_payload.get("country")) if ipinfo_payload.get("country") else None)
                region = str(ipinfo_payload.get("region") or ipinfo_payload.get("city") or "") or None

        cloud = _infer_cloud_provider(info.get("organization"), info.get("isp_operator"), rdns)
        current_records.append(
            IpHostingRecord(
                ip_address=ip_str,
                ip_version=ip_ver,
                is_current=True,
                asn=info.get("asn"),
                isp_operator=info.get("isp_operator"),
                organization=info.get("organization"),
                hosting_provider=cloud or info.get("organization") or info.get("isp_operator"),
                cloud_provider=cloud,
                country=info.get("country"),
                region=region,
                reverse_dns=rdns,
                first_seen_utc=retrieved,
                last_seen_utc=retrieved,
                source="IP RDAP / IPInfo" if rdap_payload else "DNS / rDNS",
                source_url=rdap_url if rdap_payload else None,
                status="Verified" if rdap_payload else "Observed",
            )
        )

    current_set = {r.ip_address for r in current_records}
    hist_only = [h for h in (historical_ips or []) if h.ip_address not in current_set]
    return HostingIntelligenceReport(current_ips=current_records, historical_ips=hist_only)
