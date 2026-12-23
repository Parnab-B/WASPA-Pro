"""Domain sanitization, registered-domain extraction, and honest timestamp formatting."""

from dataclasses import dataclass
from datetime import date, datetime, timezone
import ipaddress
import re
from urllib.parse import urlparse
from .models import EvidenceStatus, FormattedTimestamp

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".arpa", ".invalid", ".test", ".example")
MULTI_PART_TLDS = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.in", "org.in", "net.in", "gov.in", "ac.in", "edu.in",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
        "com.br", "org.br", "net.br", "gov.br",
        "co.nz", "org.nz", "co.za", "com.sg", "com.mx", "com.cn",
    }
)
REDACTION_MARKERS = (
    "redacted for privacy",
    "data redacted",
    "statutory masking",
    "gdpr",
    "whoisguard",
    "domains by proxy",
    "privacy protect",
    "contact privacy",
    "withheld for privacy",
    "identity protect",
    "private by design",
    "not disclosed",
    "please query the rdr",
)


class DomainValidationError(ValueError):
    """Raised when user input cannot be normalized to a valid public domain."""


@dataclass(frozen=True)
class ParsedDomainInput:
    """Normalized FQDN, apex/registrable domain guess, and TLD."""

    fqdn: str
    registered_domain: str
    tld: str


def extract_domain_input(raw_target: str) -> ParsedDomainInput:
    """Extract and validate a public FQDN and registered apex domain from a URL or hostname."""
    text = raw_target.strip()
    if not text:
        raise DomainValidationError("Enter a domain name or HTTP/HTTPS URL.")
    if any(ch.isspace() for ch in text):
        raise DomainValidationError("Domain input must not contain whitespace.")

    if "://" in text:
        parsed = urlparse(text)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise DomainValidationError("Only HTTP and HTTPS URLs or bare domain names are accepted.")
        if parsed.username or parsed.password:
            raise DomainValidationError("Credentials embedded in URLs are not accepted.")
        host = parsed.hostname or ""
    else:
        # Strip accidental path/query or port when user types example.com/path
        host_part = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in host_part:
            raise DomainValidationError("Credentials embedded in domain input are not accepted.")
        host = host_part.split(":", 1)[0]

    fqdn = host.strip().lower().rstrip(".")
    try:
        fqdn_ascii = fqdn.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise DomainValidationError(f"Invalid IDN domain '{fqdn}'.") from exc

    if "*" in fqdn_ascii:
        raise DomainValidationError("Wildcards are not allowed; enter a specific domain name.")
    if not fqdn_ascii:
        raise DomainValidationError("Domain name cannot be empty.")

    try:
        ipaddress.ip_address(fqdn_ascii)
    except ValueError:
        pass
    else:
        raise DomainValidationError("Enter a domain name rather than an IP address.")

    if fqdn_ascii == "localhost" or fqdn_ascii.endswith(LOCAL_SUFFIXES):
        raise DomainValidationError(f"'{fqdn_ascii}' is a local or reserved domain.")
    if not HOSTNAME_RE.match(fqdn_ascii):
        raise DomainValidationError(f"'{fqdn_ascii}' is not a valid domain name.")

    labels = fqdn_ascii.split(".")
    last_two = ".".join(labels[-2:])
    if len(labels) >= 3 and last_two in MULTI_PART_TLDS:
        tld = last_two
        registered_domain = ".".join(labels[-3:])
    else:
        tld = labels[-1]
        registered_domain = ".".join(labels[-2:])

    return ParsedDomainInput(fqdn=fqdn_ascii, registered_domain=registered_domain, tld=tld)


def local_tz_name() -> str:
    return datetime.now().astimezone().tzname() or "Local"


def current_utc_and_local() -> tuple[str, str]:
    now_utc = datetime.now(timezone.utc)
    now_local = now_utc.astimezone()
    return (
        now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        now_local.strftime("%Y-%m-%d %H:%M:%S %Z"),
    )


def is_redacted_text(value: str | None) -> bool:
    if not value:
        return False
    lowered = value.strip().lower()
    return any(marker in lowered for marker in REDACTION_MARKERS)


def parse_timestamp_honestly(
    raw: str | datetime | date | None,
    *,
    source: str | None = None,
    status: EvidenceStatus = "Observed",
) -> FormattedTimestamp:
    """Parse date/time without ever inventing an hour/minute for date-only inputs."""
    tz_label = local_tz_name()
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return FormattedTimestamp(local_timezone=tz_label, status="Unavailable", source=source)

    if isinstance(raw, datetime):
        dt = raw if raw.tzinfo is not None else raw.replace(tzinfo=timezone.utc)
        dt_utc = dt.astimezone(timezone.utc)
        dt_local = dt.astimezone()
        raw_str = dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        return FormattedTimestamp(
            raw_value=raw_str,
            utc_display=raw_str,
            local_display=dt_local.strftime("%Y-%m-%d %H:%M:%S %Z"),
            local_timezone=dt_local.tzname() or tz_label,
            precision="exact_timestamp",
            status=status,
            source=source,
        )

    if isinstance(raw, date):
        d_str = raw.isoformat()
        return FormattedTimestamp(
            raw_value=d_str,
            utc_display=f"{d_str} (date only)",
            local_display=f"{d_str} (date only; exact time unavailable)",
            local_timezone=tz_label,
            precision="date_only",
            status=status,
            source=source,
        )

    text = str(raw).strip()
    # Year-month only e.g. 2024-05
    if re.fullmatch(r"\d{4}-\d{2}", text):
        return FormattedTimestamp(
            raw_value=text,
            utc_display=f"{text} (month only)",
            local_display=f"{text} (month only; exact day/time unavailable)",
            local_timezone=tz_label,
            precision="year_month",
            status=status,
            source=source,
        )

    # Pure date strings without time component
    for date_fmt in ("%Y-%m-%d", "%Y.%m.%d", "%d-%b-%Y", "%Y/%m/%d"):
        try:
            parsed_date = datetime.strptime(text, date_fmt).date()
            iso_d = parsed_date.isoformat()
            return FormattedTimestamp(
                raw_value=text,
                utc_display=f"{iso_d} (date only)",
                local_display=f"{iso_d} (date only; exact time unavailable)",
                local_timezone=tz_label,
                precision="date_only",
                status=status,
                source=source,
            )
        except ValueError:
            pass

    # Full ISO-8601 timestamps
    iso_candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt_utc = dt.astimezone(timezone.utc)
        dt_local = dt.astimezone()
        return FormattedTimestamp(
            raw_value=text,
            utc_display=dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            local_display=dt_local.strftime("%Y-%m-%d %H:%M:%S %Z"),
            local_timezone=dt_local.tzname() or tz_label,
            precision="exact_timestamp",
            status=status,
            source=source,
        )
    except ValueError:
        pass

    # Common RDAP/WHOIS timestamp strings
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S %Z", "%d-%b-%Y %H:%M:%S"):
        try:
            dt = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
            dt_local = dt.astimezone()
            return FormattedTimestamp(
                raw_value=text,
                utc_display=dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                local_display=dt_local.strftime("%Y-%m-%d %H:%M:%S %Z"),
                local_timezone=dt_local.tzname() or tz_label,
                precision="exact_timestamp",
                status=status,
                source=source,
            )
        except ValueError:
            pass

    return FormattedTimestamp(
        raw_value=text,
        utc_display=text,
        local_display=f"{text} (unparsed format)",
        local_timezone=tz_label,
        precision="unknown",
        status=status,
        source=source,
    )


def timestamp_to_datetime_utc(ts: FormattedTimestamp) -> datetime | None:
    """Convert FormattedTimestamp into a UTC datetime for age/remaining calculations when parseable."""
    if not ts.raw_value:
        return None
    if ts.precision == "exact_timestamp":
        try:
            return datetime.fromisoformat(ts.utc_display.replace("Z", "+00:00")).astimezone(timezone.utc)
        except ValueError:
            return None
    if ts.precision == "date_only":
        try:
            iso_part = ts.utc_display.split(" ", 1)[0]
            return datetime.strptime(iso_part, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None
