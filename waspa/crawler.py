"""Bounded, depth-aware, concurrency-controlled web crawler."""

from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import threading
from urllib.parse import urlparse, urlunparse
from .config import Settings
from .discovery import (
    discover_endpoints,
    discover_json_links,
    parse_openapi_document,
    parse_robots_and_sitemap,
)
from .evidence import utc_timestamp
from .http_client import FetchResponse, SafeHttpClient
from .models import EndpointFinding, ParameterFinding
from .scope import ScopeError, resolve_scoped


@dataclass
class CrawledPage:
    """Fetched page paired with crawl depth and discovered artifacts."""

    url: str
    depth: int
    response: FetchResponse


def _fetch_disallowed_paths(robots_text: str) -> list[str]:
    disallowed: list[str] = []
    in_wildcard = False
    for raw_line in robots_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        k, v = [x.strip() for x in line.split(":", 1)]
        if k.lower() == "user-agent":
            in_wildcard = v == "*"
        elif in_wildcard and k.lower() == "disallow" and v:
            disallowed.append(v.split("*", 1)[0])
    return disallowed


def crawl_target(
    *,
    start_url: str,
    client: SafeHttpClient,
    settings: Settings,
    scope_hosts: frozenset[str],
    include_subdomains: bool = False,
    crawl: bool = True,
    max_depth: int = 2,
    max_pages: int = 10,
    max_concurrency: int = 2,
    respect_robots: bool = True,
    cancel_event: threading.Event | None = None,
) -> tuple[list[CrawledPage], list[EndpointFinding], list[ParameterFinding], list[str], list[str], bool]:
    """Perform depth-limited, duplicate-free same-scope crawling with optional OpenAPI/robots/sitemap checks."""
    cancel = cancel_event or threading.Event()
    page_limit = max(1, min(max_pages, settings.max_pages)) if crawl else 1
    depth_limit = max(1, min(max_depth, settings.max_depth))
    workers = max(1, min(max_concurrency, settings.max_concurrency))

    pages: list[CrawledPage] = []
    discovered_endpoints: list[EndpointFinding] = []
    openapi_params: list[ParameterFinding] = []
    observations: list[str] = []
    errors: list[str] = []
    disallowed_prefixes: list[str] = []

    parsed_start = urlparse(start_url)
    origin_root = urlunparse((parsed_start.scheme, parsed_start.netloc, "", "", "", ""))
    queued: set[str] = {start_url}
    visited: set[str] = set()
    queue: deque[tuple[str, int]] = deque([(start_url, 0)])

    # Fetch well-known metadata documents gently when crawling is enabled.
    if crawl:
        for suffix, kind in (("/robots.txt", "robots"), ("/sitemap.xml", "sitemap"), ("/openapi.json", "openapi")):
            if cancel.is_set():
                break
            meta_url = origin_root + suffix
            try:
                meta_resp = client.get(meta_url)
            except (ValueError, ScopeError):
                continue
            if meta_resp.status_code != 200 or not meta_resp.text:
                continue
            if kind == "robots":
                if respect_robots:
                    disallowed_prefixes = _fetch_disallowed_paths(meta_resp.text)
                    if disallowed_prefixes:
                        observations.append(
                            f"robots.txt parsed; respecting {len(disallowed_prefixes)} Disallow rules during crawl."
                        )
                discovered_endpoints.extend(
                    parse_robots_and_sitemap(
                        meta_url, meta_resp.text, "robots", settings, scope_hosts, include_subdomains
                    )
                )
            elif kind == "sitemap":
                discovered_endpoints.extend(
                    parse_robots_and_sitemap(
                        meta_url, meta_resp.text, "sitemap", settings, scope_hosts, include_subdomains
                    )
                )
            elif kind == "openapi":
                ep_list, p_list = parse_openapi_document(
                    origin_root, meta_resp.text, settings, scope_hosts, include_subdomains
                )
                discovered_endpoints.extend(ep_list)
                openapi_params.extend(p_list)
                if ep_list:
                    observations.append(f"OpenAPI document discovered at {meta_url} ({len(ep_list)} routes).")

        # Seed crawl queue gently with sitemap/openapi GET endpoints if within limit.
        for ep in discovered_endpoints:
            if ep.method == "GET" and ep.source in {"sitemap", "openapi"} and ep.endpoint not in queued:
                if len(queued) < page_limit * 2:
                    queued.add(ep.endpoint)
                    queue.append((ep.endpoint, 1))

    def _is_disallowed(url: str) -> bool:
        if not respect_robots or not disallowed_prefixes or url == start_url:
            return False
        path = urlparse(url).path or "/"
        return any(path.startswith(pref) for pref in disallowed_prefixes)

    while queue and len(visited) < page_limit and not cancel.is_set():
        batch: list[tuple[str, int]] = []
        while queue and len(visited) + len(batch) < page_limit and len(batch) < workers:
            candidate_url, depth = queue.popleft()
            if candidate_url in visited:
                continue
            if _is_disallowed(candidate_url):
                observations.append(f"Skipped {candidate_url} per robots.txt Disallow directive.")
                continue
            visited.add(candidate_url)
            batch.append((candidate_url, depth))

        if not batch:
            break

        def _fetch_item(item: tuple[str, int]) -> tuple[str, int, FetchResponse | None, str | None]:
            u, d = item
            try:
                return u, d, client.get(u), None
            except (ValueError, ScopeError) as exc:
                return u, d, None, f"{u}: {exc}"

        if workers == 1 or len(batch) == 1:
            results_batch = [_fetch_item(it) for it in batch]
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                results_batch = list(pool.map(_fetch_item, batch))

        for cur_url, depth, resp, err in results_batch:
            if err:
                errors.append(err)
                continue
            assert resp is not None
            pages.append(CrawledPage(url=cur_url, depth=depth, response=resp))
            if 300 <= resp.status_code < 400:
                observations.append(f"Redirect observed at {cur_url} (HTTP {resp.status_code}); not automatically followed.")
                continue

            ctype = (resp.headers.get("Content-Type") or "").lower()
            new_endpoints: list[EndpointFinding] = []
            if "html" in ctype and resp.text:
                new_endpoints = discover_endpoints(
                    cur_url, resp.text, settings, scope_hosts=scope_hosts, include_subdomains=include_subdomains
                )
            elif "json" in ctype and resp.text:
                new_endpoints = discover_json_links(
                    cur_url, resp.text, settings, scope_hosts=scope_hosts, include_subdomains=include_subdomains
                )

            now = utc_timestamp()
            for ep in new_endpoints:
                ep.last_observed_at = ep.last_observed_at or now
            discovered_endpoints.extend(new_endpoints)

            if crawl and depth + 1 < depth_limit:
                for ep in new_endpoints:
                    if ep.source in {"link", "pagination"} and ep.endpoint not in visited and ep.endpoint not in queued:
                        scoped = resolve_scoped(
                            ep.endpoint,
                            cur_url,
                            settings,
                            scope_hosts=scope_hosts,
                            include_subdomains=include_subdomains,
                            check_dns=False,
                        )
                        if scoped:
                            queued.add(scoped)
                            queue.append((scoped, depth + 1))

    if queue and len(visited) >= page_limit and crawl:
        observations.append(f"Crawl stopped at configured page limit ({page_limit}).")
    if cancel.is_set():
        observations.append("Assessment was cancelled before completion.")

    return pages, discovered_endpoints, openapi_params, observations, errors, cancel.is_set()
