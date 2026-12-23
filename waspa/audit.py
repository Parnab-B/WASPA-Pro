"""Passive HTTP security-header and cookie attribute inspection."""

from http.cookies import SimpleCookie

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "Content-Security-Policy",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}


def inspect_response_headers_and_cookies(url: str, headers_dict: dict[str, str], raw_headers: object) -> dict[str, object]:
    """Return structured header/cookie observation details alongside readable notes."""
    notes: list[str] = []
    missing_headers: list[str] = []
    present_headers: list[str] = []
    exposed_headers: list[str] = []
    cookie_issues: list[str] = []

    headers = {k.lower(): v for k, v in headers_dict.items()}
    for key, label in SECURITY_HEADERS.items():
        if key in headers:
            present_headers.append(label)
            notes.append(f"Security header present: {label}.")
        else:
            missing_headers.append(label)
            notes.append(f"Security header not observed: {label}; verify whether it applies.")

    if url.lower().startswith("https://") and "strict-transport-security" not in headers:
        notes.append("HTTPS response did not include HSTS.")
    if "cache-control" not in headers:
        notes.append("Cache-Control header not observed; verify caching rules for sensitive responses.")
    if "server" in headers:
        exposed_headers.append(f"Server: {headers['server']}")
        notes.append("Server header is exposed; consider whether version/product disclosure is necessary.")
    if "x-powered-by" in headers:
        exposed_headers.append(f"X-Powered-By: {headers['x-powered-by']}")
        notes.append("X-Powered-By header is exposed; consider reducing technology disclosure.")

    for raw_cookie in raw_headers.getlist("Set-Cookie") if hasattr(raw_headers, "getlist") else []:
        cookie = SimpleCookie()
        try:
            cookie.load(raw_cookie)
            for name, morsel in cookie.items():
                missing: list[str] = []
                if not morsel["secure"]:
                    missing.append("Secure")
                if not morsel["httponly"]:
                    missing.append("HttpOnly")
                if not morsel["samesite"]:
                    missing.append("SameSite")
                if missing:
                    msg = f"Cookie '{name}' missing observed attributes: {', '.join(missing)}."
                    cookie_issues.append(msg)
                    notes.append(msg)
        except Exception:
            msg = "A Set-Cookie header could not be parsed for passive attribute review."
            cookie_issues.append(msg)
            notes.append(msg)

    return {
        "notes": notes,
        "missing_headers": missing_headers,
        "present_headers": present_headers,
        "exposed_headers": exposed_headers,
        "cookie_issues": cookie_issues,
    }


def passive_response_observations(response) -> list[str]:
    """Return passive security-header and cookie observation notes from a response."""
    raw_headers = getattr(response, "raw_headers", None)
    if raw_headers is None:
        raw_headers = getattr(getattr(response, "raw", None), "headers", None)
    url = getattr(response, "final_url", None) or getattr(response, "url", "")
    details = inspect_response_headers_and_cookies(url, dict(response.headers), raw_headers)
    return list(details["notes"])
