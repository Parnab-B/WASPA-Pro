"""Optional Playwright DOM rendering and same-origin browser network observer."""

from urllib.parse import urlparse
from .config import Settings
from .scope import ScopeError, assert_public_host, effective_port, in_same_origin, validate_target


class BrowserUnavailable(RuntimeError):
    """Raised when Playwright browser rendering cannot run."""


def render_page_with_network(
    url: str,
    settings: Settings,
    *,
    scope_hosts: frozenset[str] | None = None,
    include_subdomains: bool = False,
) -> tuple[str, list[tuple[str, str]]]:
    """Render JS content with Playwright while enforcing same-scope routing and capturing requests."""
    validate_target(url, settings, scope_hosts=scope_hosts, include_subdomains=include_subdomains)
    target_host = (urlparse(url).hostname or "").lower().rstrip(".")
    check_public = target_host not in settings.allowed_hosts and not settings.allow_private_targets

    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise BrowserUnavailable(
            "Browser rendering requires the optional dependency: pip install playwright "
            "and then playwright install chromium."
        ) from exc

    observed_requests: list[tuple[str, str]] = []
    seen_req: set[tuple[str, str]] = set()

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(
                user_agent=settings.user_agent,
                ignore_https_errors=not settings.verify_tls,
            )
            page = context.new_page()

            def guard(route) -> None:
                req_url = route.request.url
                if not in_same_origin(req_url, url, include_subdomains=include_subdomains):
                    route.abort()
                    return
                if check_public:
                    parsed = urlparse(req_url)
                    try:
                        assert_public_host(parsed.hostname or "", effective_port(parsed))
                    except ScopeError:
                        route.abort()
                        return
                pair = (route.request.method.upper(), req_url)
                if pair not in seen_req:
                    seen_req.add(pair)
                    observed_requests.append(pair)
                route.continue_()

            page.route("**/*", guard)
            try:
                page.goto(url, wait_until="domcontentloaded", timeout=int(settings.timeout_seconds * 1000))
                if not in_same_origin(page.url, url, include_subdomains=include_subdomains):
                    raise BrowserUnavailable("Browser navigation left the authorized origin; content discarded.")
                page.wait_for_timeout(750)
                return page.content(), observed_requests
            finally:
                context.close()
                browser.close()
    except BrowserUnavailable:
        raise
    except Exception as exc:
        raise BrowserUnavailable(f"Browser rendering failed: {exc}") from exc


def render_page(url: str, settings: Settings) -> str:
    """Backwards-compatible wrapper returning rendered HTML only."""
    html_text, _ = render_page_with_network(url, settings)
    return html_text
