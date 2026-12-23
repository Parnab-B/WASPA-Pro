"""Shared throttled HTTP client and metadata helpers for domain intelligence providers."""

from datetime import datetime, timezone
import threading
import time
import httpx
from ...config import Settings
from ..models import DataSourceMetadata


class ProviderHttpClient:
    """Rate-limited synchronous HTTPX client for public OSINT/RDAP/CT APIs."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self.throttle = max(0.0, settings.domain_throttle_seconds)
        self._lock = threading.Lock()
        self._last_by_host: dict[str, float] = {}
        self.client = httpx.Client(
            timeout=httpx.Timeout(min(15.0, max(5.0, settings.timeout_seconds))),
            headers={"User-Agent": settings.user_agent, "Accept": "application/json"},
            follow_redirects=True,
            verify=settings.verify_tls,
        )

    @staticmethod
    def now_utc() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _pace(self, host_key: str) -> None:
        if self.throttle <= 0:
            return
        with self._lock:
            now = time.monotonic()
            prev = self._last_by_host.get(host_key, 0.0)
            wait = self.throttle - (now - prev)
            if wait > 0:
                time.sleep(wait)
            self._last_by_host[host_key] = time.monotonic()

    def get_json(
        self,
        source_name: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        host_key: str | None = None,
    ) -> tuple[object | None, DataSourceMetadata]:
        key = host_key or source_name
        self._pace(key)
        retrieved = self.now_utc()
        try:
            resp = self.client.get(url, headers=headers, params=params)
            if resp.status_code == 429:
                return None, DataSourceMetadata(
                    source_name=source_name,
                    url=str(resp.url),
                    retrieved_at_utc=retrieved,
                    status="rate_limited",
                    http_status=429,
                    notes="Provider returned HTTP 429 rate limit.",
                )
            if resp.status_code == 404:
                return None, DataSourceMetadata(
                    source_name=source_name,
                    url=str(resp.url),
                    retrieved_at_utc=retrieved,
                    status="unavailable",
                    http_status=404,
                    notes="Record not found at provider.",
                )
            if not resp.is_success:
                return None, DataSourceMetadata(
                    source_name=source_name,
                    url=str(resp.url),
                    retrieved_at_utc=retrieved,
                    status="error",
                    http_status=resp.status_code,
                    notes=f"Provider returned HTTP {resp.status_code}.",
                )
            return resp.json(), DataSourceMetadata(
                source_name=source_name,
                url=str(resp.url),
                retrieved_at_utc=retrieved,
                status="ok",
                http_status=resp.status_code,
            )
        except Exception as exc:
            return None, DataSourceMetadata(
                source_name=source_name,
                url=url,
                retrieved_at_utc=retrieved,
                status="error",
                notes=str(exc),
            )

    def get_text(
        self,
        source_name: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        host_key: str | None = None,
    ) -> tuple[str | None, DataSourceMetadata]:
        key = host_key or source_name
        self._pace(key)
        retrieved = self.now_utc()
        try:
            resp = self.client.get(url, headers=headers, params=params)
            if resp.status_code == 429:
                return None, DataSourceMetadata(
                    source_name=source_name,
                    url=str(resp.url),
                    retrieved_at_utc=retrieved,
                    status="rate_limited",
                    http_status=429,
                )
            if not resp.is_success:
                return None, DataSourceMetadata(
                    source_name=source_name,
                    url=str(resp.url),
                    retrieved_at_utc=retrieved,
                    status="error",
                    http_status=resp.status_code,
                    notes=f"HTTP {resp.status_code}",
                )
            return resp.text, DataSourceMetadata(
                source_name=source_name,
                url=str(resp.url),
                retrieved_at_utc=retrieved,
                status="ok",
                http_status=resp.status_code,
            )
        except Exception as exc:
            return None, DataSourceMetadata(
                source_name=source_name,
                url=url,
                retrieved_at_utc=retrieved,
                status="error",
                notes=str(exc),
            )

    def post_json(
        self,
        source_name: str,
        url: str,
        *,
        data: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        host_key: str | None = None,
    ) -> tuple[object | None, DataSourceMetadata]:
        key = host_key or source_name
        self._pace(key)
        retrieved = self.now_utc()
        try:
            resp = self.client.post(url, data=data, headers=headers)
            if resp.status_code == 429:
                return None, DataSourceMetadata(
                    source_name=source_name,
                    url=url,
                    retrieved_at_utc=retrieved,
                    status="rate_limited",
                    http_status=429,
                )
            if not resp.is_success:
                return None, DataSourceMetadata(
                    source_name=source_name,
                    url=url,
                    retrieved_at_utc=retrieved,
                    status="error",
                    http_status=resp.status_code,
                    notes=f"HTTP {resp.status_code}",
                )
            return resp.json(), DataSourceMetadata(
                source_name=source_name,
                url=url,
                retrieved_at_utc=retrieved,
                status="ok",
                http_status=resp.status_code,
            )
        except Exception as exc:
            return None, DataSourceMetadata(
                source_name=source_name,
                url=url,
                retrieved_at_utc=retrieved,
                status="error",
                notes=str(exc),
            )

    def close(self) -> None:
        self.client.close()
