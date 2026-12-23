"""Live SSL/TLS inspection (cryptography) and Certificate Transparency log intelligence."""

from datetime import datetime, timezone
import ipaddress
import socket
import ssl
from ...config import Settings
from ...scope import _is_public_address
from ..models import CertificateIntelligenceReport, CertificateRecord, DataSourceMetadata
from ..validation import ParsedDomainInput, parse_timestamp_honestly
from .base import ProviderHttpClient


def inspect_live_tls_certificate(
    fqdn: str,
    settings: Settings,
    sources: list[DataSourceMetadata],
    port: int = 443,
) -> CertificateRecord | None:
    """Connect safely to public port 443 and inspect the leaf X.509 certificate."""
    retrieved = ProviderHttpClient.now_utc()
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa
    except ImportError as exc:
        sources.append(
            DataSourceMetadata(
                source_name="Live TLS Inspection",
                retrieved_at_utc=retrieved,
                status="unavailable",
                notes=f"cryptography package missing: {exc}",
            )
        )
        return None

    try:
        infos = socket.getaddrinfo(fqdn, port, type=socket.SOCK_STREAM)
        for info in infos:
            ip_str = info[4][0].split("%", 1)[0]
            addr = ipaddress.ip_address(ip_str)
            if not _is_public_address(addr):
                sources.append(
                    DataSourceMetadata(
                        source_name="Live TLS Inspection",
                        retrieved_at_utc=retrieved,
                        status="skipped",
                        notes=f"Skipped TLS handshake to non-public IP {ip_str}.",
                    )
                )
                return None
    except Exception as exc:
        sources.append(
            DataSourceMetadata(
                source_name="Live TLS Inspection",
                retrieved_at_utc=retrieved,
                status="unavailable",
                notes=f"Could not resolve {fqdn} for TLS check: {exc}",
            )
        )
        return None

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((fqdn, port), timeout=min(6.0, settings.timeout_seconds)) as sock:
            with ctx.wrap_socket(sock, server_hostname=fqdn) as ssock:
                der = ssock.getpeercert(binary_form=True)
    except Exception as exc:
        sources.append(
            DataSourceMetadata(
                source_name="Live TLS Inspection",
                url=f"https://{fqdn}:{port}",
                retrieved_at_utc=retrieved,
                status="error",
                notes=f"TLS handshake error: {exc}",
            )
        )
        return None

    cert = x509.load_der_x509_certificate(der)
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    now_dt = datetime.now(timezone.utc)
    if now_dt < not_before:
        status_label = "Not Yet Valid"
    elif now_dt > not_after:
        status_label = "Expired"
    else:
        status_label = "Valid"

    sans: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = [str(x) for x in san_ext.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        pass

    pub = cert.public_key()
    key_bits = getattr(pub, "key_size", None)
    if isinstance(pub, rsa.RSAPublicKey):
        key_algo = "RSA"
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key_algo = f"ECDSA ({pub.curve.name})"
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        key_algo = "Ed25519"
    elif isinstance(pub, ed448.Ed448PublicKey):
        key_algo = "Ed448"
    elif isinstance(pub, dsa.DSAPublicKey):
        key_algo = "DSA"
    else:
        key_algo = type(pub).__name__

    sig_algo = cert.signature_hash_algorithm.name.upper() if cert.signature_hash_algorithm else "Unknown"
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    serial_hex = format(cert.serial_number, "x")

    sources.append(
        DataSourceMetadata(
            source_name="Live TLS Inspection",
            url=f"https://{fqdn}:{port}",
            retrieved_at_utc=retrieved,
            status="ok",
            notes=f"Inspected live X.509 certificate ({status_label}).",
        )
    )
    return CertificateRecord(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        sans=sans,
        serial_number=serial_hex,
        valid_from=parse_timestamp_honestly(not_before, source="Live TLS Certificate", status="Verified"),
        valid_until=parse_timestamp_honestly(not_after, source="Live TLS Certificate", status="Verified"),
        sha256_fingerprint=fingerprint,
        public_key_algorithm=key_algo,
        public_key_bits=key_bits,
        signature_algorithm=sig_algo,
        cert_status=status_label,
        source="Live TLS Inspection",
        source_url=f"https://{fqdn}:{port}",
        evidence_status="Verified",
    )


def collect_certificate_intelligence(
    parsed_input: ParsedDomainInput,
    settings: Settings,
    http: ProviderHttpClient,
    sources: list[DataSourceMetadata],
) -> tuple[CertificateIntelligenceReport, list[dict[str, object]]]:
    """Combine live TLS certificate inspection with crt.sh Certificate Transparency history."""
    live_cert = inspect_live_tls_certificate(parsed_input.fqdn, settings, sources)

    ct_url = f"https://crt.sh/?q={parsed_input.registered_domain}&output=json"
    ct_payload, ct_meta = http.get_json("Certificate Transparency (crt.sh)", ct_url, host_key="crt.sh")
    sources.append(ct_meta)

    historical: list[CertificateRecord] = []
    raw_ct_entries: list[dict[str, object]] = []
    seen_serials: set[tuple[str, str]] = set()
    limitations: list[str] = []

    if isinstance(ct_payload, list):
        # Keep unique entries sorted chronologically by not_before
        for item in ct_payload:
            if not isinstance(item, dict):
                continue
            raw_ct_entries.append(item)
            serial = str(item.get("serial_number") or "")
            nb = str(item.get("not_before") or "")
            key = (serial, nb)
            if key in seen_serials:
                continue
            seen_serials.add(key)

            names_raw = str(item.get("name_value") or "")
            sans = [n.strip() for n in names_raw.splitlines() if n.strip()]
            historical.append(
                CertificateRecord(
                    subject=str(item.get("common_name") or parsed_input.registered_domain),
                    issuer=str(item.get("issuer_name") or "Unknown CA"),
                    sans=sans[:30],
                    serial_number=serial or None,
                    valid_from=parse_timestamp_honestly(nb, source="crt.sh CT Log", status="Historical"),
                    valid_until=parse_timestamp_honestly(item.get("not_after"), source="crt.sh CT Log", status="Historical"),
                    cert_status="Logged in CT",
                    source="Certificate Transparency (crt.sh)",
                    source_url=ct_url,
                    evidence_status="Historical",
                    ct_log_id=str(item.get("id") or "") or None,
                )
            )
        historical.sort(key=lambda c: c.valid_from.utc_display)
    elif ct_meta.status != "ok":
        limitations.append("Certificate Transparency log query (crt.sh) was unavailable or rate-limited.")

    earliest = historical[0] if historical else None
    recent_capped = list(reversed(historical))[:60]

    return (
        CertificateIntelligenceReport(
            live_certificate=live_cert,
            first_observed_certificate=earliest,
            historical_certificates=recent_capped,
            renewal_count=max(0, len(historical) - 1) if historical else 0,
            limitations=limitations,
        ),
        raw_ct_entries,
    )
