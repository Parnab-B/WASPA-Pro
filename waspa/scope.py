"""Target validation, scope enforcement, and SSRF protection."""

import ipaddress
import socket
from urllib.parse import urldefrag, urljoin, urlparse
from .config import Settings

class ScopeError(ValueError):
    """Raised when a URL violates authorization scope or network safety policies."""


LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".arpa", ".invalid")


def normalize_url(url: str) -> str:
    """Validate URL syntax, scheme, embedded credentials, and port."""
    clean, _ = urldefrag(url.strip())
    parsed = urlparse(clean)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ScopeError("Only HTTP and HTTPS targets are supported.")
    if not parsed.hostname:
        raise ScopeError("Target URL must contain a hostname.")
    if parsed.username or parsed.password:
        raise ScopeError("Credentials embedded in URLs are not accepted.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ScopeError("Invalid target port.") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ScopeError("Invalid target port.")
    return clean


def effective_port(parsed) -> int:
    """Return explicit port or default protocol port (80/443)."""
    return parsed.port if parsed.port is not None else (443 if parsed.scheme.lower() == "https" else 80)


def _normalize_host(hostname: str | None) -> str:
    return (hostname or "").strip().lower().rstrip(".")


def _is_public_address(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return (
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def assert_public_host(host: str, port: int) -> list[str]:
    """Ensure a hostname resolves solely to public global IP addresses (SSRF guard)."""
    normalized = _normalize_host(host)
    if not normalized or normalized == "localhost" or normalized.endswith(LOCAL_SUFFIXES):
        raise ScopeError(
            f"Host '{normalized}' is local or reserved and blocked unless explicitly allowlisted in WASPA_ALLOWED_HOSTS."
        )
    try:
        addr = ipaddress.ip_address(normalized)
    except ValueError:
        addr = None
    if addr is not None:
        if not _is_public_address(addr):
            raise ScopeError(f"Non-public IP target '{normalized}' blocked by SSRF policy.")
        return [str(addr)]

    try:
        infos = socket.getaddrinfo(normalized, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScopeError(f"DNS resolution failed for '{normalized}': {exc}") from exc
    if not infos:
        raise ScopeError(f"DNS resolution returned no addresses for '{normalized}'.")

    resolved_ips: list[str] = []
    for info in infos:
        ip_str = info[4][0].split("%", 1)[0]
        try:
            resolved_addr = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise ScopeError(f"Invalid IP resolved for '{normalized}'.") from exc
        if not _is_public_address(resolved_addr):
            raise ScopeError(
                f"Host '{normalized}' resolved to non-public IP {resolved_addr}; blocked by SSRF protection."
            )
        resolved_ips.append(str(resolved_addr))
    return resolved_ips


def _host_matches_scope(candidate_host: str, scope_hosts: frozenset[str], include_subdomains: bool) -> bool:
    if candidate_host in scope_hosts:
        return True
    if not include_subdomains:
        return False
    return any(
        candidate_host.endswith("." + root)
        for root in scope_hosts
        if "." in root
    )


def validate_target(
    url: str,
    settings: Settings,
    scope_hosts: frozenset[str] | None = None,
    include_subdomains: bool = False,
    check_dns: bool = True,
) -> str:
    """Validate URL syntax, allowlist/scope membership, and SSRF safety."""
    clean = normalize_url(url)
    parsed = urlparse(clean)
    host = _normalize_host(parsed.hostname)

    # Operator allowlist explicitly permits local labs/approved hosts when listed.
    if host in settings.allowed_hosts:
        return clean

    if settings.require_allowlist and scope_hosts is None:
        raise ScopeError(f"Host '{host}' is not explicitly allowlisted in WASPA_ALLOWED_HOSTS.")

    if scope_hosts is not None and not _host_matches_scope(host, scope_hosts, include_subdomains):
        raise ScopeError(f"Host '{host}' is outside the authorized target scope.")

    if check_dns and not settings.allow_private_targets:
        assert_public_host(host, effective_port(parsed))

    return clean


def in_same_origin(candidate: str, base: str, include_subdomains: bool = False) -> bool:
    """Check whether candidate matches base origin (or authorized subdomain when enabled)."""
    a, b = urlparse(candidate), urlparse(base)
    ha, hb = _normalize_host(a.hostname), _normalize_host(b.hostname)
    if not ha or not hb:
        return False
    if (a.scheme.lower(), effective_port(a)) != (b.scheme.lower(), effective_port(b)):
        return False
    if ha == hb:
        return True
    if include_subdomains and "." in hb:
        return ha.endswith("." + hb)
    return False


def resolve_scoped(
    candidate: str,
    base: str,
    settings: Settings,
    scope_hosts: frozenset[str] | None = None,
    include_subdomains: bool = False,
    check_dns: bool = False,
) -> str | None:
    """Resolve relative/absolute URL and return it only if within authorized scope."""
    raw = candidate.strip()
    if not raw or raw.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
        return None
    absolute = urljoin(base, raw)
    try:
        validated = validate_target(
            absolute,
            settings,
            scope_hosts=scope_hosts,
            include_subdomains=include_subdomains,
            check_dns=check_dns,
        )
    except ScopeError:
        return None
    return validated if in_same_origin(validated, base, include_subdomains=include_subdomains) else None


def validate_redirect_destination(
    location: str,
    current_url: str,
    settings: Settings,
    scope_hosts: frozenset[str],
    include_subdomains: bool = False,
) -> str:
    """Validate a 3xx redirect Location header against authorized scope and SSRF rules."""
    resolved = urljoin(current_url, location.strip())
    validated = validate_target(
        resolved,
        settings,
        scope_hosts=scope_hosts,
        include_subdomains=include_subdomains,
        check_dns=True,
    )
    if not in_same_origin(validated, current_url, include_subdomains=include_subdomains):
        raise ScopeError(f"Redirect destination '{validated}' leaves authorized origin.")
    return validated
