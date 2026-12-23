"""Main assessment orchestrator connecting all WASPA Pro analysis modules."""

import threading
import time
from urllib.parse import urlparse
from .ai_analyzer import analyze_parameters
from .assessment import run_vulnerability_assessments
from .audit import passive_response_observations
from .behaviour import analyze_query_parameter_behaviour
from .browser import BrowserUnavailable, render_page_with_network
from .config import Settings
from .crawler import crawl_target
from .discovery import (
    discover_endpoints,
    discover_forms,
    discover_header_and_cookie_inputs,
    discover_json_parameters,
    discover_path_parameters,
    discover_query_parameters,
    page_metadata,
)
from .evidence import utc_timestamp
from .http_client import SafeHttpClient
from .intelligence import classify_parameters
from .models import EndpointFinding, ParameterFinding, ScanMode, ScanResult
from .scope import validate_target


class Scanner:
    """Evidence-driven web application security parameter analyzer."""

    def __init__(self, settings: Settings):
        self.settings = settings

    def scan(
        self,
        target: str,
        *,
        crawl: bool = False,
        max_pages: int = 10,
        max_depth: int = 2,
        reflection_check: bool = False,
        browser: bool = False,
        scan_mode: ScanMode | None = None,
        include_subdomains: bool = False,
        request_delay_seconds: float | None = None,
        timeout_seconds: float | None = None,
        max_concurrency: int = 2,
        follow_in_scope_redirects: bool = False,
        respect_robots: bool = True,
        custom_headers: dict[str, str] | None = None,
        run_ai_analysis: bool = False,
        scan_id: str = "",
        cancel_event: threading.Event | None = None,
    ) -> ScanResult:
        """Execute a controlled, scoped security parameter assessment on target."""
        started = time.monotonic()
        parsed_target = urlparse(target.strip())
        target_host = (parsed_target.hostname or "").lower().rstrip(".")
        scope_hosts = frozenset({target_host}) if target_host else frozenset()

        clean_target = validate_target(
            target,
            self.settings,
            scope_hosts=scope_hosts,
            include_subdomains=include_subdomains,
            check_dns=True,
        )
        effective_mode: ScanMode = scan_mode or ("safe" if reflection_check else "passive")
        result = ScanResult(target=clean_target, scan_mode=effective_mode)

        client = SafeHttpClient(
            self.settings,
            scope_hosts=scope_hosts,
            include_subdomains=include_subdomains,
            request_delay_seconds=request_delay_seconds,
            timeout_seconds=timeout_seconds,
            follow_in_scope_redirects=follow_in_scope_redirects,
            custom_headers=custom_headers,
            cancel_event=cancel_event,
        )

        try:
            pages, crawled_endpoints, openapi_params, crawl_obs, crawl_errors, cancelled = crawl_target(
                start_url=clean_target,
                client=client,
                settings=self.settings,
                scope_hosts=scope_hosts,
                include_subdomains=include_subdomains,
                crawl=crawl,
                max_depth=max_depth,
                max_pages=max_pages,
                max_concurrency=max_concurrency,
                respect_robots=respect_robots,
                cancel_event=cancel_event,
            )
            result.observations.extend(crawl_obs)
            result.errors.extend(crawl_errors)
            result.cancelled = cancelled

            all_params: list[ParameterFinding] = list(openapi_params)
            all_endpoints: list[EndpointFinding] = list(crawled_endpoints)
            baseline_page = next((p for p in pages if p.url == clean_target), pages[0] if pages else None)

            for page in pages:
                resp = page.response
                result.pages_visited.append(page.url)
                if page.url == clean_target:
                    result.target_available = True
                    result.final_url = resp.final_url
                    result.status_code = resp.status_code
                    result.tls_status = resp.tls_status
                    result.content_type = resp.headers.get("Content-Type")

                result.observations.extend(passive_response_observations(resp))

                body = resp.text
                if browser and page.url == clean_target and not (300 <= resp.status_code < 400):
                    try:
                        rendered_html, net_requests = render_page_with_network(
                            page.url,
                            self.settings,
                            scope_hosts=scope_hosts,
                            include_subdomains=include_subdomains,
                        )
                        body = rendered_html
                        result.observations.append(
                            f"JavaScript-rendered DOM inspected via isolated Playwright routing ({len(net_requests)} same-scope requests observed)."
                        )
                        now = utc_timestamp()
                        for req_method, req_url in net_requests:
                            all_endpoints.append(
                                EndpointFinding(
                                    source_url=page.url,
                                    endpoint=req_url,
                                    method=req_method,
                                    source="browser_network",
                                    last_observed_at=now,
                                )
                            )
                            all_params.extend(discover_query_parameters(req_url))
                    except BrowserUnavailable as exc:
                        result.errors.append(str(exc))

                ctype = (resp.headers.get("Content-Type") or "").lower()
                if page.url == clean_target and body and ("html" in ctype or browser):
                    result.title = page_metadata(body)

                all_params.extend(discover_query_parameters(page.url))
                all_params.extend(discover_path_parameters(page.url))
                all_params.extend(
                    discover_header_and_cookie_inputs(page.url, resp.headers, resp.raw_headers)
                )

                if ("html" in ctype or (browser and page.url == clean_target)) and body:
                    all_params.extend(discover_forms(page.url, body))
                    if browser and page.url == clean_target:
                        all_endpoints.extend(
                            discover_endpoints(
                                page.url,
                                body,
                                self.settings,
                                scope_hosts=scope_hosts,
                                include_subdomains=include_subdomains,
                            )
                        )
                elif "json" in ctype and body:
                    all_params.extend(discover_json_parameters(page.url, body))

            page_map = {p.url: p.response for p in pages}

            # Deduplicate endpoints cleanly while preserving method/query variations.
            dedup_ep: dict[tuple[str, str], EndpointFinding] = {}
            for ep in all_endpoints:
                key = (ep.method.upper(), ep.endpoint)
                if key not in dedup_ep:
                    visited_resp = page_map.get(ep.endpoint)
                    if visited_resp is not None and ep.method.upper() == "GET":
                        ep.status_code = visited_resp.status_code
                        ep.content_type = (visited_resp.headers.get("Content-Type") or "").split(";")[0].strip() or None
                        ep.auth_required = visited_resp.status_code in {401, 403}
                    dedup_ep[key] = ep
            result.endpoints = sorted(dedup_ep.values(), key=lambda e: (e.endpoint, e.method))

            # Also extract query parameters observed on discovered same-scope endpoints.
            for ep in result.endpoints:
                if ep.query_parameters:
                    all_params.extend(discover_query_parameters(ep.endpoint))

            # Deduplicate parameters cleanly while preserving repeated values.
            dedup_param: dict[tuple[str, str, str, str], ParameterFinding] = {}
            for pf in all_params:
                key = (pf.location, pf.method, pf.form_action or pf.url, pf.name)
                if key not in dedup_param:
                    dedup_param[key] = pf
                else:
                    existing = dedup_param[key]
                    for val in pf.values:
                        if val not in existing.values:
                            existing.values.append(val)
                    if existing.values and not existing.sensitive_hint:
                        existing.value = ", ".join(existing.values)
            result.findings = sorted(dedup_param.values(), key=lambda f: (f.location, f.name, f.url))

            # Behaviour comparison for eligible query params in Mode B/C (or reflection_check).
            probe_results = []
            all_diffs = []
            if baseline_page is not None and (effective_mode in {"safe", "authorized"} or reflection_check):
                by_url: dict[str, list[ParameterFinding]] = {}
                for f in result.findings:
                    if f.location == "query" and f.url in page_map:
                        by_url.setdefault(f.url, []).append(f)
                remaining_budget = 10
                for page_url, qparams in by_url.items():
                    if remaining_budget <= 0:
                        break
                    diffs, p_res = analyze_query_parameter_behaviour(
                        client=client,
                        target_url=page_url,
                        baseline=page_map[page_url],
                        query_params=qparams,
                        max_probes=remaining_budget,
                    )
                    all_diffs.extend(diffs)
                    probe_results.extend(p_res)
                    remaining_budget -= len(qparams[:remaining_budget])
                result.behaviour_diffs = all_diffs

            # Parameter intelligence profiles.
            result.intelligence = classify_parameters(result.findings, result.behaviour_diffs)

            # Modular vulnerability & configuration assessment.
            if baseline_page is not None:
                result.vulnerability_findings = run_vulnerability_assessments(
                    scan_id=scan_id,
                    client=client,
                    target_url=clean_target,
                    baseline=baseline_page.response,
                    pages=pages,
                    params=result.findings,
                    profiles=result.intelligence,
                    probe_results=probe_results,
                    scan_mode=effective_mode,
                )

            # Optional AI / deterministic reasoning layer.
            result.ai_analyses = analyze_parameters(
                self.settings,
                result.intelligence,
                result.behaviour_diffs,
                result.vulnerability_findings,
                use_llm=run_ai_analysis,
            )

            # Deduplicate top-level passive observations while preserving order.
            result.observations = list(dict.fromkeys(result.observations))
            result.requested_urls = list(dict.fromkeys(client.requested_urls))
        finally:
            client.close()

        result.elapsed_seconds = round(time.monotonic() - started, 3)
        return result
