"""Chronological historical timeline synthesis engine."""

from .models import (
    CertificateIntelligenceReport,
    DnsChangeEvent,
    DomainRegistrationInfo,
    HistoricalWhoisReport,
    TimelineEvent,
)
from .validation import parse_timestamp_honestly


def _sort_key_for(ts) -> str:
    if ts.raw_value and ts.precision in {"exact_timestamp", "date_only", "year_month"}:
        return ts.utc_display[:19]
    return "9999-99-99T99:99:99"


def build_timeline(
    registration: DomainRegistrationInfo,
    history: HistoricalWhoisReport,
    dns_changes: list[DnsChangeEvent],
    certificates: CertificateIntelligenceReport,
) -> list[TimelineEvent]:
    """Assemble chronological, source-attributed timeline from all observed artifacts."""
    events: list[TimelineEvent] = []

    if registration.creation_date.status != "Unavailable":
        events.append(
            TimelineEvent(
                timestamp=registration.creation_date,
                sort_key=_sort_key_for(registration.creation_date),
                category="registration",
                title="Domain Initial Registration",
                description=f"Registered '{registration.domain}' (Registrar: {registration.registrar_name.value or 'Unavailable'}).",
                new_value=str(registration.registrar_name.value or registration.domain),
                source=registration.creation_date.source or registration.data_source,
                source_url=registration.whois_rdap_server,
                verification_status=registration.creation_date.status,
                confidence="High",
            )
        )

    if registration.last_updated_date.status != "Unavailable":
        events.append(
            TimelineEvent(
                timestamp=registration.last_updated_date,
                sort_key=_sort_key_for(registration.last_updated_date),
                category="status",
                title="Registration Record Last Updated",
                description="Most recent registration record update timestamp published by registry/RDAP.",
                source=registration.last_updated_date.source or registration.data_source,
                source_url=registration.whois_rdap_server,
                verification_status=registration.last_updated_date.status,
                confidence="High",
            )
        )

    for hw in history.events:
        cat = "registrar" if hw.field_changed == "registrar" else (
            "nameserver" if hw.field_changed == "nameservers" else (
                "registrant" if "registrant" in hw.field_changed else "status"
            )
        )
        events.append(
            TimelineEvent(
                timestamp=hw.event_date,
                sort_key=_sort_key_for(hw.event_date),
                category=cat,  # type: ignore[arg-type]
                title=f"WHOIS {hw.field_changed.replace('_', ' ').title()} Change",
                description=hw.notes or f"{hw.field_changed} updated across snapshots.",
                previous_value=hw.previous_value,
                new_value=hw.new_value,
                source=hw.data_source,
                verification_status=hw.verification_status,
                confidence=hw.confidence,
            )
        )

    for dc in dns_changes:
        ts = parse_timestamp_honestly(dc.detected_at_utc, source=dc.source, status="Historical")
        cat = "nameserver" if dc.change_type == "nameserver" else (
            "ip" if dc.change_type == "ip_address" else "dns"
        )
        events.append(
            TimelineEvent(
                timestamp=ts,
                sort_key=_sort_key_for(ts),
                category=cat,  # type: ignore[arg-type]
                title=f"DNS {dc.record_type} Record Change",
                description=f"{dc.record_type} values changed between observed snapshots.",
                previous_value=", ".join(dc.previous_values),
                new_value=", ".join(dc.new_values),
                source=dc.source,
                verification_status=dc.status,
                confidence="High",
            )
        )

    seen_certs: set[str] = set()
    all_certs = list(certificates.historical_certificates[:25])
    if certificates.live_certificate:
        all_certs.append(certificates.live_certificate)
    for cert in all_certs:
        key = f"{cert.serial_number or ''}:{cert.valid_from.utc_display}"
        if key in seen_certs or cert.valid_from.status == "Unavailable":
            continue
        seen_certs.add(key)
        events.append(
            TimelineEvent(
                timestamp=cert.valid_from,
                sort_key=_sort_key_for(cert.valid_from),
                category="certificate",
                title="TLS Certificate Issued",
                description=f"Issued for {cert.subject} by {cert.issuer}.",
                new_value=cert.serial_number,
                source=cert.source,
                source_url=cert.source_url,
                verification_status=cert.evidence_status,
                confidence="High",
            )
        )

    if registration.expiry_date.status != "Unavailable":
        events.append(
            TimelineEvent(
                timestamp=registration.expiry_date,
                sort_key=_sort_key_for(registration.expiry_date),
                category="expiry",
                title="Current Registration Expiry Date",
                description=f"Scheduled expiration ({registration.remaining_period_display}).",
                source=registration.expiry_date.source or registration.data_source,
                source_url=registration.whois_rdap_server,
                verification_status=registration.expiry_date.status,
                confidence="High",
            )
        )

    events.sort(key=lambda ev: ev.sort_key)
    return events
