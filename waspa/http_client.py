"""Rate-limited, SSRF-safe, TLS-verifying HTTP client for WASPA Pro."""

from dataclasses import dataclass
import threading
import time
from urllib.parse import urlparse
import requests
from requests.exceptions import RequestException, SSLError, Timeout
from .config import Settings
from .scope import ScopeError, assert_public_host, effective_port, validate_redirect_destination


@dataclass
class FetchResponse:
    """Normalized HTTP fetch output including timing and TLS status."""

    url: str
    final_url: str
    status_code: int
    headers: dict[str, str]
    raw_headers: object
    content: bytes
    text: str
    elapsed_ms: float
    tls_status: str
    redirect_chain: list[str]


class SafeHttpClient:
    """Thread-safe rate-limited HTTP client enforcing scope, TLS, size limits, and cancellation."""

    def __init__(
        self,
        settings: Settings,
        scope_hosts: frozenset[str],
        include_subdomains: bool = False,
        request_delay_seconds: float | None = None,
        timeout_seconds: float | None = None,
        follow_in_scope_redirects: bool = False,
        custom_headers: dict[str, str] | None = None,
        cancel_event: threading.Event | None = None,
    ):
        self.settings = settings
        self.scope_hosts = scope_hosts
        self.include_subdomains = include_subdomains
        self.delay = settings.request_delay_seconds if request_delay_seconds is None else max(0.0, request_delay_seconds)
        self.timeout = settings.timeout_seconds if timeout_seconds is None else max(1.0, timeout_seconds)
        self.follow_in_scope_redirects = follow_in_scope_redirects
        self.cancel_event = cancel_event or threading.Event()

        self._lock = threading.Lock()
        self._last_request = 0.0
        self.requested_urls: list[str] = []

        self._local_session = requests.Session()
        self._public_session = requests.Session()
        self._public_session.trust_env = False
        base_headers = {"User-Agent": settings.user_agent}
        if custom_headers:
            for k, v in custom_headers.items():
                if k.strip():
                    base_headers[k.strip()] = str(v)
        self._local_session.headers.update(base_headers)
        self._public_session.headers.update(base_headers)

    def _wait_rate_limit(self, url: str) -> None:
        with self._lock:
            wait = self.delay - (time.monotonic() - self._last_request)
            if wait > 0:
                # Sleep in small slices so cancellation responds promptly.
                deadline = time.monotonic() + wait
                while time.monotonic() < deadline:
                    if self.cancel_event.is_set():
                        raise ScopeError("Scan cancelled by operator.")
                    time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
            if self.cancel_event.is_set():
                raise ScopeError("Scan cancelled by operator.")
            self._last_request = time.monotonic()
            self.requested_urls.append(url)

    def _select_session(self, url: str) -> requests.Session:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        if host in self.settings.allowed_hosts:
            return self._local_session
        if not self.settings.allow_private_targets:
            assert_public_host(host, effective_port(parsed))
        return self._public_session

    def get(self, url: str) -> FetchResponse:
        """Perform a single SSRF-checked GET request (with optional validated in-scope redirects)."""
        current = url
        redirect_chain: list[str] = []
        max_hops = 3 if self.follow_in_scope_redirects else 0

        for hop in range(max_hops + 1):
            self._wait_rate_limit(current)
            session = self._select_session(current)
            started = time.monotonic()
            try:
                response = session.get(
                    current,
                    timeout=self.timeout,
                    allow_redirects=False,
                    stream=True,
                    verify=self.settings.verify_tls,
                )
            except SSLError as exc:
                raise ValueError(f"TLS certificate verification failed for {current}: {exc}") from exc
            except Timeout as exc:
                raise ValueError(f"Request timed out after {self.timeout}s for {current}.") from exc
            except RequestException as exc:
                raise ValueError(f"Network error requesting {current}: {exc}") from exc

            elapsed_ms = round((time.monotonic() - started) * 1000, 2)
            try:
                chunks: list[bytes] = []
                total = 0
                for chunk in response.iter_content(65536):
                    if self.cancel_event.is_set():
                        raise ScopeError("Scan cancelled by operator.")
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > self.settings.max_response_bytes:
                        raise ValueError("Response exceeded WASPA_MAX_RESPONSE_BYTES.")
                    chunks.append(chunk)
                raw_bytes = b"".join(chunks)
                response._content = raw_bytes
                headers_dict = dict(response.headers)
                raw_headers = getattr(getattr(response, "raw", None), "headers", None)
                status = response.status_code
                text = response.text if self._looks_textual(headers_dict.get("Content-Type", "")) else ""
            finally:
                response.close()

            if 300 <= status < 400 and self.follow_in_scope_redirects and hop < max_hops:
                location = headers_dict.get("Location") or headers_dict.get("location")
                if location:
                    next_url = validate_redirect_destination(
                        location,
                        current,
                        self.settings,
                        scope_hosts=self.scope_hosts,
                        include_subdomains=self.include_subdomains,
                    )
                    redirect_chain.append(current)
                    current = next_url
                    continue

            tls_status = (
                "HTTPS verified"
                if current.lower().startswith("https://") and self.settings.verify_tls
                else ("HTTPS (TLS verification disabled)" if current.lower().startswith("https://") else "HTTP (unencrypted)")
            )
            return FetchResponse(
                url=url,
                final_url=current,
                status_code=status,
                headers=headers_dict,
                raw_headers=raw_headers,
                content=raw_bytes,
                text=text,
                elapsed_ms=elapsed_ms,
                tls_status=tls_status,
                redirect_chain=redirect_chain,
            )

        raise ValueError(f"Exceeded maximum in-scope redirects ({max_hops}) at {current}.")

    @staticmethod
    def _looks_textual(content_type: str) -> bool:
        lowered = content_type.lower()
        return any(
            token in lowered
            for token in ("text/", "html", "json", "xml", "javascript", "ecmascript", "x-www-form-urlencoded")
        ) or not lowered

    def close(self) -> None:
        self._local_session.close()
        self._public_session.close()
