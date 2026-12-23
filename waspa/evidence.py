"""Evidence collection and secret redaction engine for WASPA Pro."""

from datetime import datetime, timezone
import re
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse
from .models import ConfidenceLevel, EvidencePackage, ValidationStatus

SENSITIVE_KEY_RE = re.compile(
    r"(pass(word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|auth|session|sid|jwt|cookie|bearer|credential|ssn|cvv|card)",
    re.IGNORECASE,
)
SENSITIVE_HEADERS = frozenset(
    {"authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "proxy-authorization", "x-csrf-token"}
)
BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")


def utc_timestamp() -> str:
    """Return an ISO-8601 UTC timestamp."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def redact_text(value: str, limit: int = 500) -> str:
    """Redact tokens, JWTs, and truncate long text for safe evidence storage."""
    cleaned = BEARER_RE.sub(r"\1[REDACTED]", value)
    cleaned = JWT_RE.sub("[REDACTED_JWT]", cleaned)
    if len(cleaned) > limit:
        return cleaned[:limit] + "... [truncated]"
    return cleaned


def redact_url(url: str) -> str:
    """Redact values of sensitive query parameters in a URL."""
    parsed = urlparse(url)
    if not parsed.query:
        return url
    params = parse_qs(parsed.query, keep_blank_values=True)
    redacted: dict[str, list[str]] = {}
    for k, vals in params.items():
        if SENSITIVE_KEY_RE.search(k):
            redacted[k] = ["[REDACTED]" for _ in vals]
        else:
            redacted[k] = [redact_text(v, limit=120) for v in vals]
    return urlunparse(parsed._replace(query=urlencode(redacted, doseq=True)))


def redact_headers(headers: dict[str, str], allow_names: set[str] | None = None) -> dict[str, str]:
    """Redact sensitive header values while preserving non-sensitive security headers."""
    safe: dict[str, str] = {}
    for key, val in headers.items():
        lowered = key.lower()
        if allow_names is not None and lowered not in allow_names:
            continue
        if lowered in SENSITIVE_HEADERS or SENSITIVE_KEY_RE.search(lowered):
            safe[key] = "[REDACTED]"
        else:
            safe[key] = redact_text(str(val), limit=240)
    return safe


def build_evidence_package(
    *,
    scan_id: str,
    endpoint: str,
    method: str,
    parameter_name: str | None,
    parameter_location: str | None,
    request_headers: dict[str, str] | None = None,
    response_status: int | None = None,
    response_headers: dict[str, str] | None = None,
    response_excerpt: str = "",
    detection_logic: str,
    baseline_comparison: str | None = None,
    observed_behaviour: str,
    confidence: ConfidenceLevel,
    validation_status: ValidationStatus,
) -> EvidencePackage:
    """Construct a redacted EvidencePackage for a finding."""
    relevant_names = {
        "content-security-policy",
        "strict-transport-security",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "cache-control",
        "content-type",
        "location",
        "server",
        "x-powered-by",
    }
    return EvidencePackage(
        scan_id=scan_id,
        timestamp=utc_timestamp(),
        endpoint=redact_url(endpoint),
        method=method,
        parameter_name=parameter_name,
        parameter_location=parameter_location,
        redacted_request={
            "url": redact_url(endpoint),
            "method": method,
            "headers": redact_headers(request_headers or {}),
        },
        redacted_response={
            "status": response_status,
            "excerpt": redact_text(response_excerpt, limit=400),
        },
        response_status=response_status,
        relevant_headers=redact_headers(response_headers or {}, allow_names=relevant_names),
        detection_logic=detection_logic,
        baseline_comparison=baseline_comparison,
        observed_behaviour=redact_text(observed_behaviour, limit=500),
        confidence=confidence,
        validation_status=validation_status,
    )
