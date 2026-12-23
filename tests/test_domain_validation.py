from datetime import date, datetime, timezone
import pytest
from waspa.domain_intel.validation import (
    DomainValidationError,
    extract_domain_input,
    is_redacted_text,
    parse_timestamp_honestly,
)


def test_extract_domain_input_from_urls_and_subdomains():
    parsed = extract_domain_input("https://app.example.com/login?next=/home")
    assert parsed.fqdn == "app.example.com"
    assert parsed.registered_domain == "example.com"
    assert parsed.tld == "com"

    uk = extract_domain_input("http://portal.bbc.co.uk:8443/news")
    assert uk.fqdn == "portal.bbc.co.uk"
    assert uk.registered_domain == "bbc.co.uk"
    assert uk.tld == "co.uk"


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "localhost",
        "127.0.0.1",
        "https://192.168.1.1/",
        "*.example.com",
        "ftp://example.com",
        "https://user:pass@example.com",
        "printer.local",
        "invalid domain",
    ],
)
def test_extract_domain_input_rejects_invalid_or_local(bad):
    with pytest.raises(DomainValidationError):
        extract_domain_input(bad)


def test_timestamp_precision_never_invents_time_for_date_only():
    d_only = parse_timestamp_honestly("2024-05-15", source="RDAP", status="Verified")
    assert d_only.precision == "date_only"
    assert "date only" in d_only.utc_display
    assert "date only" in d_only.local_display

    d_obj = parse_timestamp_honestly(date(2024, 5, 15), source="WHOIS")
    assert d_obj.precision == "date_only"

    exact = parse_timestamp_honestly("1995-08-14T04:00:00Z", source="RDAP", status="Verified")
    assert exact.precision == "exact_timestamp"
    assert exact.utc_display == "1995-08-14T04:00:00Z"

    dt_obj = parse_timestamp_honestly(datetime(2024, 1, 2, 15, 30, 0, tzinfo=timezone.utc), source="TLS")
    assert dt_obj.precision == "exact_timestamp"
    assert dt_obj.utc_display == "2024-01-02T15:30:00Z"


def test_redaction_marker_detection():
    assert is_redacted_text("REDACTED FOR PRIVACY") is True
    assert is_redacted_text("Domains By Proxy, LLC") is True
    assert is_redacted_text("Example Organization Inc.") is False
