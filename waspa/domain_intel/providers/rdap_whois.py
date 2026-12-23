"""Authoritative RDAP, supplementary WHOIS, privacy-respecting contact, and history providers."""

from datetime import datetime, timezone
import json
import threading
import time
from ...config import Settings
from ..models import (
    ContactEntity,
    DataSourceMetadata,
    DomainRegistrantInfo,
    DomainRegistrationInfo,
    EvidencedField,
    FormattedTimestamp,
    HistoricalWhoisChange,
    WhoisSnapshot,
)
from ..validation import (
    ParsedDomainInput,
    current_utc_and_local,
    is_redacted_text,
    parse_timestamp_honestly,
    timestamp_to_datetime_utc,
)
from .base import ProviderHttpClient

_BOOTSTRAP_LOCK = threading.Lock()
_RDAP_BOOTSTRAP_CACHE: dict[str, object] = {"expires": 0.0, "services": []}


def _lookup_iana_rdap_base(tld: str, http: ProviderHttpClient, sources: list[DataSourceMetadata]) -> str | None:
    now = time.monotonic()
    with _BOOTSTRAP_LOCK:
        services = _RDAP_BOOTSTRAP_CACHE.get("services") if now < float(_RDAP_BOOTSTRAP_CACHE.get("expires", 0.0)) else None

    if not services:
        payload, meta = http.get_json(
            "IANA RDAP Bootstrap",
            "https://data.iana.org/rdap/dns.json",
            host_key="data.iana.org",
        )
        sources.append(meta)
        if isinstance(payload, dict) and isinstance(payload.get("services"), list):
            services = payload["services"]
            with _BOOTSTRAP_LOCK:
                _RDAP_BOOTSTRAP_CACHE["services"] = services
                _RDAP_BOOTSTRAP_CACHE["expires"] = now + 86400.0

    if not services:
        return None

    tld_lower = tld.split(".")[-1].lower()
    for entry in services:
        if not isinstance(entry, list) or len(entry) < 2:
            continue
        tlds, urls = entry[0], entry[1]
        if isinstance(tlds, list) and tld_lower in [str(x).lower() for x in tlds] and isinstance(urls, list) and urls:
            base = str(urls[0]).rstrip("/")
            return base
    return None


def _parse_vcard(vcard_array: object) -> dict[str, object]:
    """Parse jCard/vCard array cleanly without fabricating absent values."""
    out: dict[str, object] = {}
    if not isinstance(vcard_array, list) or len(vcard_array) < 2 or not isinstance(vcard_array[1], list):
        return out
    for prop in vcard_array[1]:
        if not isinstance(prop, list) or len(prop) < 4:
            continue
        pname = str(prop[0]).lower()
        val = prop[3]
        if pname == "fn" and isinstance(val, str):
            out["name"] = val.strip()
        elif pname == "org":
            if isinstance(val, list):
                out["organization"] = ", ".join(str(x).strip() for x in val if str(x).strip())
            elif isinstance(val, str):
                out["organization"] = val.strip()
        elif pname == "email" and isinstance(val, str):
            out["email"] = val.strip()
        elif pname == "tel" and isinstance(val, str):
            out["phone"] = val.replace("tel:", "").strip()
        elif pname == "adr":
            # jCard adr: [pobox, ext, street, locality(city), region(state), postal, country]
            if isinstance(val, list):
                parts = [str(x).strip() if x is not None else "" for x in val]
                while len(parts) < 7:
                    parts.append("")
                out["street"] = parts[2] or None
                out["city"] = parts[3] or None
                out["state_province"] = parts[4] or None
                out["postal_code"] = parts[5] or None
                out["country"] = parts[6] or None
            meta_params = prop[1] if isinstance(prop[1], dict) else {}
            label = meta_params.get("label")
            if isinstance(label, str) and not out.get("street"):
                out["street"] = label.replace("\n", ", ").strip()
    return out


def _contact_field(raw: object, source: str, source_url: str | None, retrieved_at: str, redacted_hint: bool = False) -> EvidencedField:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        if redacted_hint:
            return EvidencedField(
                value="Redacted for privacy",
                status="Redacted",
                source=source,
                source_url=source_url,
                retrieved_at=retrieved_at,
                confidence="High",
                notes="Hidden by registry/registrar privacy redaction.",
            )
        return EvidencedField(value=None, status="Unavailable", source=source, source_url=source_url, retrieved_at=retrieved_at)
    text = str(raw).strip()
    if is_redacted_text(text):
        return EvidencedField(
            value=text,
            status="Redacted",
            source=source,
            source_url=source_url,
            retrieved_at=retrieved_at,
            confidence="High",
            notes="WHOIS/RDAP privacy protection or redaction marker observed.",
        )
    return EvidencedField(
        value=text,
        status="Verified",
        source=source,
        source_url=source_url,
        retrieved_at=retrieved_at,
        confidence="High",
    )


def _build_contact(role: str, raw_dict: dict[str, object], source: str, source_url: str | None, retrieved_at: str, redacted_hint: bool) -> ContactEntity:
    return ContactEntity(
        role=role,
        name=_contact_field(raw_dict.get("name"), source, source_url, retrieved_at, redacted_hint),
        organization=_contact_field(raw_dict.get("organization"), source, source_url, retrieved_at, redacted_hint),
        email=_contact_field(raw_dict.get("email"), source, source_url, retrieved_at, redacted_hint),
        phone=_contact_field(raw_dict.get("phone"), source, source_url, retrieved_at, redacted_hint),
        street=_contact_field(raw_dict.get("street"), source, source_url, retrieved_at, redacted_hint),
        city=_contact_field(raw_dict.get("city"), source, source_url, retrieved_at, redacted_hint),
        state_province=_contact_field(raw_dict.get("state_province"), source, source_url, retrieved_at, redacted_hint),
        postal_code=_contact_field(raw_dict.get("postal_code"), source, source_url, retrieved_at, redacted_hint),
        country=_contact_field(raw_dict.get("country"), source, source_url, retrieved_at, False),
    )


def _supplementary_whois(domain: str, retrieved_at: str, sources: list[DataSourceMetadata]) -> dict[str, object] | None:
    """Query legacy WHOIS strictly as a supplementary cross-check (never primary authoritative)."""
    try:
        import whois as python_whois  # type: ignore
    except ImportError:
        sources.append(
            DataSourceMetadata(
                source_name="WHOIS (supplementary python-whois)",
                retrieved_at_utc=retrieved_at,
                status="unavailable",
                notes="python-whois library not installed.",
            )
        )
        return None

    try:
        data = python_whois.whois(domain)
        sources.append(
            DataSourceMetadata(
                source_name="WHOIS (supplementary python-whois)",
                retrieved_at_utc=retrieved_at,
                status="ok",
                notes="Supplementary WHOIS query completed; cross-checked against authoritative RDAP.",
            )
        )
        if not data:
            return None

        def _first(v):
            return v[0] if isinstance(v, list) and v else v

        return {
            "registrar": _first(data.get("registrar")),
            "creation_date": _first(data.get("creation_date")),
            "expiration_date": _first(data.get("expiration_date")),
            "updated_date": _first(data.get("updated_date")),
            "name_servers": [str(ns).lower().rstrip(".") for ns in (data.get("name_servers") or []) if ns],
            "status": [str(s) for s in (data.get("status") or [])] if isinstance(data.get("status"), list) else ([str(data.get("status"))] if data.get("status") else []),
            "org": _first(data.get("org")),
            "country": _first(data.get("country")),
            "whois_server": _first(data.get("whois_server")),
            "raw": str(getattr(data, "text", "") or "")[:1200],
        }
    except Exception as exc:
        sources.append(
            DataSourceMetadata(
                source_name="WHOIS (supplementary python-whois)",
                retrieved_at_utc=retrieved_at,
                status="error",
                notes=f"Supplementary WHOIS lookup failed: {exc}",
            )
        )
        return None


def _external_whois_history(
    domain: str,
    settings: Settings,
    http: ProviderHttpClient,
    sources: list[DataSourceMetadata],
) -> tuple[bool, list[HistoricalWhoisChange], list[WhoisSnapshot]]:
    """Query configured licensed/external historical WHOIS API if env vars are provided."""
    if not settings.whois_history_api_url or not settings.whois_history_api_key:
        return False, [], []

    payload, meta = http.get_json(
        "External Historical WHOIS API",
        settings.whois_history_api_url,
        headers={"Authorization": f"Bearer {settings.whois_history_api_key}", "X-API-Key": settings.whois_history_api_key},
        params={"domainName": domain, "domain": domain},
        host_key="whois_history",
    )
    sources.append(meta)
    if not isinstance(payload, dict):
        return True, [], []

    records = payload.get("records") or payload.get("history") or payload.get("results") or []
    if not isinstance(records, list):
        return True, [], []

    snapshots: list[WhoisSnapshot] = []
    events: list[HistoricalWhoisChange] = []
    prev_rec: dict[str, object] | None = None
    for idx, rec in enumerate(records[:40]):
        if not isinstance(rec, dict):
            continue
        obs_raw = rec.get("auditDate") or rec.get("updatedDate") or rec.get("date") or rec.get("observed_at")
        ts = parse_timestamp_honestly(obs_raw, source="External Historical WHOIS API", status="Historical")
        registrar = rec.get("registrarName") or rec.get("registrar")
        org = rec.get("registrantOrganization") or rec.get("org")
        ns_raw = rec.get("nameServers") or rec.get("nameservers") or []
        ns_list = [str(n).lower().rstrip(".") for n in ns_raw] if isinstance(ns_raw, list) else []
        snapshots.append(
            WhoisSnapshot(
                snapshot_id=f"ext-{idx}",
                retrieved_at_utc=ts.utc_display,
                source="External Historical WHOIS API",
                source_url=meta.url,
                registrar=str(registrar) if registrar else None,
                registrant_org=str(org) if org else None,
                nameservers=ns_list,
                creation_date_raw=str(rec.get("createdDate") or "") or None,
                expiry_date_raw=str(rec.get("expiresDate") or "") or None,
                raw_excerpt=json.dumps(rec)[:500],
                evidence_status="Historical",
            )
        )
        if prev_rec is not None:
            prev_reg = prev_rec.get("registrarName") or prev_rec.get("registrar")
            if registrar and prev_reg and str(registrar) != str(prev_reg):
                events.append(
                    HistoricalWhoisChange(
                        event_date=ts,
                        field_changed="registrar",
                        previous_value=str(prev_reg),
                        new_value=str(registrar),
                        data_source="External Historical WHOIS API",
                        confidence="High",
                        verification_status="Historical",
                        notes="Registrar change recorded; does not independently confirm ownership transfer.",
                    )
                )
        prev_rec = rec
    return True, events, snapshots


def collect_registration_and_whois(
    parsed_input: ParsedDomainInput,
    settings: Settings,
    http: ProviderHttpClient,
    sources: list[DataSourceMetadata],
) -> tuple[
    DomainRegistrationInfo,
    DomainRegistrantInfo,
    WhoisSnapshot | None,
    list[str],
    bool,
    list[HistoricalWhoisChange],
    list[WhoisSnapshot],
]:
    """Fetch authoritative RDAP + supplementary WHOIS and assemble registration & registrant models."""
    utc_now, local_now = current_utc_and_local()
    domain = parsed_input.registered_domain

    rdap_base = _lookup_iana_rdap_base(parsed_input.tld, http, sources)
    rdap_url = f"{rdap_base}/domain/{domain}" if rdap_base else f"https://rdap.org/domain/{domain}"
    rdap_data, rdap_meta = http.get_json("Registry RDAP", rdap_url, host_key="rdap")
    sources.append(rdap_meta)

    if rdap_data is None and rdap_base is not None:
        fallback_url = f"https://rdap.org/domain/{domain}"
        rdap_data, fb_meta = http.get_json("RDAP.org Fallback", fallback_url, host_key="rdap.org")
        sources.append(fb_meta)
        if rdap_data is not None:
            rdap_url = fallback_url

    whois_supp = _supplementary_whois(domain, utc_now, sources)
    hist_configured, ext_hist_events, ext_hist_snaps = _external_whois_history(domain, settings, http, sources)

    # Parse RDAP payload if present
    creation_ts = FormattedTimestamp(status="Unavailable")
    updated_ts = FormattedTimestamp(status="Unavailable")
    expiry_ts = FormattedTimestamp(status="Unavailable")
    status_codes: list[str] = []
    rdap_nameservers: list[str] = []
    registrar_name: str | None = None
    registrar_iana: str | None = None
    registrar_web: str | None = None
    registrar_abuse: str | None = None
    reseller_name: str | None = None
    registry_name: str | None = rdap_base or "Registry RDAP"
    dnssec_val: str = "Unavailable"
    dnssec_status_label = "Unavailable"
    rdap_redacted = False
    contacts: dict[str, dict[str, object]] = {}

    if isinstance(rdap_data, dict):
        for ev in rdap_data.get("events") or []:
            if not isinstance(ev, dict):
                continue
            action = str(ev.get("eventAction") or "").lower()
            dt_val = ev.get("eventDate")
            if action == "registration":
                creation_ts = parse_timestamp_honestly(dt_val, source="Registry RDAP", status="Verified")
            elif action in {"last changed", "last update of rdap database"} and updated_ts.status == "Unavailable":
                updated_ts = parse_timestamp_honestly(dt_val, source="Registry RDAP", status="Verified")
            elif action == "expiration":
                expiry_ts = parse_timestamp_honestly(dt_val, source="Registry RDAP", status="Verified")

        status_codes = [str(s) for s in (rdap_data.get("status") or [])]
        for ns in rdap_data.get("nameservers") or []:
            if isinstance(ns, dict) and ns.get("ldhName"):
                rdap_nameservers.append(str(ns["ldhName"]).lower().rstrip("."))

        sec_dns = rdap_data.get("secureDNS")
        if isinstance(sec_dns, dict):
            signed = sec_dns.get("delegationSigned")
            if signed is True:
                dnssec_val = "Signed (delegationSigned=true)"
                dnssec_status_label = "Verified"
            elif signed is False:
                dnssec_val = "Unsigned (delegationSigned=false)"
                dnssec_status_label = "Verified"

        for rem in rdap_data.get("remarks") or []:
            if isinstance(rem, dict):
                title_txt = str(rem.get("title") or "") + " " + " ".join(str(d) for d in (rem.get("description") or []))
                if is_redacted_text(title_txt):
                    rdap_redacted = True

        for ent in rdap_data.get("entities") or []:
            if not isinstance(ent, dict):
                continue
            roles = [str(r).lower() for r in (ent.get("roles") or [])]
            vcard = _parse_vcard(ent.get("vcardArray"))
            for rem in ent.get("remarks") or []:
                if isinstance(rem, dict):
                    desc = " ".join(str(d) for d in (rem.get("description") or []))
                    if is_redacted_text(str(rem.get("title") or "") + " " + desc):
                        rdap_redacted = True

            if "registrar" in roles:
                registrar_name = str(vcard.get("name") or vcard.get("organization") or "") or registrar_name
                for pub_id in ent.get("publicIds") or []:
                    if isinstance(pub_id, dict) and "iana" in str(pub_id.get("type") or "").lower():
                        registrar_iana = str(pub_id.get("identifier") or "")
                for link in ent.get("links") or []:
                    if isinstance(link, dict) and link.get("href"):
                        registrar_web = str(link["href"])
                for sub_ent in ent.get("entities") or []:
                    if isinstance(sub_ent, dict) and "abuse" in [str(r).lower() for r in (sub_ent.get("roles") or [])]:
                        abuse_v = _parse_vcard(sub_ent.get("vcardArray"))
                        registrar_abuse = str(abuse_v.get("email") or abuse_v.get("phone") or "") or registrar_abuse
            if "reseller" in roles:
                reseller_name = str(vcard.get("name") or vcard.get("organization") or "") or reseller_name
            for role_name in ("registrant", "administrative", "technical", "billing"):
                if role_name in roles:
                    contacts[role_name] = vcard

    # Supplement missing fields from legacy WHOIS (marking Observed) and detect conflicts
    conflicts: list[str] = []
    primary_source = "Registry RDAP" if rdap_data else ("Supplementary WHOIS" if whois_supp else "Unavailable")
    if whois_supp:
        w_reg = whois_supp.get("registrar")
        if w_reg and registrar_name and str(w_reg).strip().lower() != registrar_name.strip().lower():
            conflicts.append(f"Registrar differs between RDAP ('{registrar_name}') and WHOIS ('{w_reg}').")
        elif not registrar_name and w_reg:
            registrar_name = str(w_reg)
        if creation_ts.status == "Unavailable" and whois_supp.get("creation_date"):
            creation_ts = parse_timestamp_honestly(whois_supp["creation_date"], source="Supplementary WHOIS", status="Observed")
        if expiry_ts.status == "Unavailable" and whois_supp.get("expiration_date"):
            expiry_ts = parse_timestamp_honestly(whois_supp["expiration_date"], source="Supplementary WHOIS", status="Observed")
        if updated_ts.status == "Unavailable" and whois_supp.get("updated_date"):
            updated_ts = parse_timestamp_honestly(whois_supp["updated_date"], source="Supplementary WHOIS", status="Observed")
        if not status_codes and whois_supp.get("status"):
            status_codes = list(whois_supp["status"])
        if not rdap_nameservers and whois_supp.get("name_servers"):
            rdap_nameservers = sorted(set(whois_supp["name_servers"]))

    # Calculate remaining registration period carefully
    remaining_days: int | None = None
    remaining_display = "Unavailable"
    exp_dt = timestamp_to_datetime_utc(expiry_ts)
    if exp_dt is not None:
        delta = exp_dt - datetime.now(timezone.utc)
        remaining_days = delta.days
        if remaining_days >= 0:
            years, rem = divmod(remaining_days, 365)
            remaining_display = f"{remaining_days} days ({years}y {rem}d remaining)" if years else f"{remaining_days} days remaining"
        else:
            remaining_display = f"Expired {abs(remaining_days)} days ago"

    reg_country = (contacts.get("registrant") or {}).get("country") or (whois_supp.get("country") if whois_supp else None)

    registration = DomainRegistrationInfo(
        domain=domain,
        fqdn=parsed_input.fqdn,
        tld=parsed_input.tld,
        creation_date=creation_ts,
        last_updated_date=updated_ts,
        expiry_date=expiry_ts,
        remaining_days=remaining_days,
        remaining_period_display=remaining_display,
        status_codes=status_codes,
        registrar_name=EvidencedField(
            value=registrar_name,
            status="Conflicting" if any("Registrar" in c for c in conflicts) else ("Verified" if rdap_data and registrar_name else ("Observed" if registrar_name else "Unavailable")),
            source=primary_source,
            source_url=rdap_url if rdap_data else None,
            retrieved_at=utc_now,
            confidence="High" if rdap_data and registrar_name else "Low",
        ),
        registrar_iana_id=EvidencedField(
            value=registrar_iana,
            status="Verified" if registrar_iana else "Unavailable",
            source="Registry RDAP" if registrar_iana else primary_source,
            source_url=rdap_url if registrar_iana else None,
            retrieved_at=utc_now,
            confidence="High" if registrar_iana else "Low",
        ),
        registrar_website=EvidencedField(
            value=registrar_web,
            status="Observed" if registrar_web else "Unavailable",
            source="Registry RDAP",
            source_url=rdap_url if registrar_web else None,
            retrieved_at=utc_now,
            confidence="Medium" if registrar_web else "Low",
        ),
        registrar_abuse_contact=EvidencedField(
            value=registrar_abuse,
            status="Verified" if registrar_abuse else "Unavailable",
            source="Registry RDAP",
            source_url=rdap_url if registrar_abuse else None,
            retrieved_at=utc_now,
            confidence="High" if registrar_abuse else "Low",
        ),
        registry_info=EvidencedField(
            value=registry_name,
            status="Verified" if rdap_data else "Unavailable",
            source="IANA RDAP Bootstrap",
            source_url=rdap_url if rdap_data else None,
            retrieved_at=utc_now,
            confidence="High" if rdap_data else "Low",
        ),
        registration_country=EvidencedField(
            value=reg_country,
            status="Redacted" if is_redacted_text(str(reg_country or "")) else ("Observed" if reg_country else ("Redacted" if rdap_redacted else "Unavailable")),
            source=primary_source,
            source_url=rdap_url if rdap_data else None,
            retrieved_at=utc_now,
            confidence="Medium" if reg_country else "Low",
        ),
        dnssec_status=EvidencedField(
            value=dnssec_val,
            status=dnssec_status_label,  # type: ignore[arg-type]
            source="Registry RDAP",
            source_url=rdap_url if rdap_data else None,
            retrieved_at=utc_now,
            confidence="High" if dnssec_status_label == "Verified" else "Low",
        ),
        whois_rdap_server=rdap_url if rdap_data else (whois_supp.get("whois_server") if whois_supp else None),
        data_source=primary_source,
        last_checked_utc=utc_now,
        last_checked_local=local_now,
        conflicts=conflicts,
    )

    reg_contact_dict = dict(contacts.get("registrant") or {})
    if not reg_contact_dict.get("organization") and whois_supp and whois_supp.get("org"):
        reg_contact_dict["organization"] = whois_supp["org"]

    privacy_flag = rdap_redacted or (
        not reg_contact_dict.get("name")
        and not reg_contact_dict.get("email")
        and bool(rdap_data)
    ) or is_redacted_text(str(reg_contact_dict.get("organization") or ""))

    registrant = DomainRegistrantInfo(
        registrant=_build_contact("registrant", reg_contact_dict, primary_source, rdap_url if rdap_data else None, utc_now, privacy_flag),
        administrative=_build_contact("administrative", contacts.get("administrative") or {}, primary_source, rdap_url if rdap_data else None, utc_now, privacy_flag),
        technical=_build_contact("technical", contacts.get("technical") or {}, primary_source, rdap_url if rdap_data else None, utc_now, privacy_flag),
        billing=_build_contact("billing", contacts.get("billing") or {}, primary_source, rdap_url if rdap_data else None, utc_now, privacy_flag),
        privacy_protected=privacy_flag,
        privacy_notice=(
            "WHOIS/RDAP contact fields are redacted or privacy-protected by registry/registrar policy; WASPA never bypasses privacy controls."
            if privacy_flag
            else "Public registration contact fields attributed directly from RDAP/WHOIS response."
        ),
        registrar_entity=registrar_name,
        reseller_entity=EvidencedField(
            value=reseller_name,
            status="Observed" if reseller_name else "Unavailable",
            source=primary_source,
            retrieved_at=utc_now,
            confidence="Medium" if reseller_name else "Low",
        ),
    )

    raw_excerpt = ""
    if rdap_data is not None:
        raw_excerpt = json.dumps(rdap_data)[:1500]
    elif whois_supp and whois_supp.get("raw"):
        raw_excerpt = str(whois_supp["raw"])[:1500]

    snapshot = (
        WhoisSnapshot(
            snapshot_id=None,
            retrieved_at_utc=utc_now,
            source=primary_source,
            source_url=rdap_url if rdap_data else None,
            registrar=registrar_name,
            nameservers=rdap_nameservers,
            status_codes=status_codes,
            registrant_org=str(reg_contact_dict.get("organization") or "") or None,
            creation_date_raw=creation_ts.raw_value,
            expiry_date_raw=expiry_ts.raw_value,
            updated_date_raw=updated_ts.raw_value,
            raw_excerpt=raw_excerpt,
            evidence_status="Verified" if rdap_data else "Observed",
        )
        if (rdap_data is not None or whois_supp is not None)
        else None
    )

    return registration, registrant, snapshot, rdap_nameservers, hist_configured, ext_hist_events, ext_hist_snaps
