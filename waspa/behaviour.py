"""Controlled, non-destructive input behaviour analyzer."""

import json
import secrets
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse
from bs4 import BeautifulSoup
from .http_client import FetchResponse, SafeHttpClient
from .models import BehaviourDiff, ParameterFinding
from .scope import ScopeError

ERROR_PATTERNS = (
    "sql syntax",
    "sqlite",
    "postgresql",
    "psycopg",
    "mysql",
    "ora-",
    "syntax error",
    "unhandled exception",
    "traceback",
    "stack trace",
    "validation error",
)


def _dom_signature(html_text: str) -> tuple[int, str | None, int]:
    soup = BeautifulSoup(html_text, "html.parser")
    title = soup.title.get_text(" ", strip=True) if soup.title else None
    tag_count = len(soup.find_all(True))
    text_len = len(soup.get_text(" ", strip=True))
    return tag_count, title, text_len


def _json_key_set(text: str) -> set[str] | None:
    try:
        obj = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return None
    if isinstance(obj, dict):
        return set(obj.keys())
    return set()


def _error_hits(text: str) -> list[str]:
    lowered = text.lower()
    return [pat for pat in ERROR_PATTERNS if pat in lowered]


def compare_responses(
    baseline: FetchResponse,
    probe: FetchResponse,
    parameter: str,
    location: str,
    original_value: str | None,
    probe_value: str,
    baseline_stable: bool = True,
) -> BehaviourDiff:
    """Compare baseline and controlled-probe responses without assuming vulnerability."""
    notes: list[str] = []
    meaningful = False

    if baseline.status_code != probe.status_code:
        meaningful = True
        notes.append(f"HTTP status changed from {baseline.status_code} to {probe.status_code}.")

    base_ct = (baseline.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    probe_ct = (probe.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    ct_changed = base_ct != probe_ct
    if ct_changed:
        meaningful = True
        notes.append(f"Content-Type changed from '{base_ct}' to '{probe_ct}'.")

    redirect_loc = probe.headers.get("Location") or probe.headers.get("location")
    base_loc = baseline.headers.get("Location") or baseline.headers.get("location")
    if redirect_loc and redirect_loc != base_loc:
        meaningful = True
        notes.append(f"Redirect Location changed to '{redirect_loc}'.")

    dom_changed = False
    if "html" in base_ct or "html" in probe_ct:
        b_tags, b_title, _ = _dom_signature(baseline.text)
        p_tags, p_title, _ = _dom_signature(probe.text)
        if b_title != p_title or abs(b_tags - p_tags) >= 3:
            dom_changed = True
            meaningful = True
            notes.append(f"HTML DOM structure changed (tags {b_tags} -> {p_tags}).")

    json_changed = False
    b_keys = _json_key_set(baseline.text)
    p_keys = _json_key_set(probe.text)
    if b_keys is not None and p_keys is not None and b_keys != p_keys:
        json_changed = True
        meaningful = True
        notes.append("Top-level JSON keys differed between baseline and probe.")

    base_errs = set(_error_hits(baseline.text))
    probe_errs = set(_error_hits(probe.text))
    new_errs = sorted(probe_errs - base_errs)
    if new_errs:
        meaningful = True
        notes.append(f"New error text patterns observed: {', '.join(new_errs)}.")

    size_delta = abs(len(probe.content) - len(baseline.content))
    if size_delta > max(80, int(len(baseline.content) * 0.12)) and baseline_stable:
        meaningful = True
        notes.append(f"Response size shifted from {len(baseline.content)} to {len(probe.content)} bytes.")
    elif not baseline_stable and not notes:
        notes.append("Baseline showed dynamic variance across repeated reads; size delta ignored.")

    if not notes:
        notes.append("Controlled input produced no significant response difference from baseline.")

    return BehaviourDiff(
        parameter=parameter,
        endpoint=baseline.url,
        location=location,
        original_value=original_value,
        probe_value=probe_value,
        status_baseline=baseline.status_code,
        status_probe=probe.status_code,
        size_baseline=len(baseline.content),
        size_probe=len(probe.content),
        content_type_baseline=base_ct or None,
        content_type_probe=probe_ct or None,
        redirect_location=redirect_loc,
        response_time_ms_baseline=baseline.elapsed_ms,
        response_time_ms_probe=probe.elapsed_ms,
        dom_changed=dom_changed,
        json_keys_changed=json_changed,
        error_indicators=new_errs,
        meaningful_difference=meaningful,
        notes=notes,
    )


def analyze_query_parameter_behaviour(
    client: SafeHttpClient,
    target_url: str,
    baseline: FetchResponse,
    query_params: list[ParameterFinding],
    max_probes: int = 8,
) -> tuple[list[BehaviourDiff], list[tuple[ParameterFinding, FetchResponse, str, BehaviourDiff]]]:
    """Probe eligible GET query parameters one at a time with harmless unique canary tokens."""
    if not query_params:
        return [], []

    parsed = urlparse(target_url)
    raw_params = parse_qs(parsed.query, keep_blank_values=True)
    diffs: list[BehaviourDiff] = []
    probe_results: list[tuple[ParameterFinding, FetchResponse, str, BehaviourDiff]] = []

    # Check baseline stability once if we actually have parameters to compare.
    baseline_stable = True
    try:
        second_baseline = client.get(target_url)
        if abs(len(second_baseline.content) - len(baseline.content)) > 64:
            baseline_stable = False
    except (ValueError, ScopeError):
        pass

    for param in query_params[:max_probes]:
        if param.name not in raw_params:
            continue
        canary = f"waspa_{secrets.token_hex(6)}"
        mutated = {k: list(v) for k, v in raw_params.items()}
        mutated[param.name] = [canary]
        probe_url = urlunparse(parsed._replace(query=urlencode(mutated, doseq=True)))
        try:
            probe_resp = client.get(probe_url)
        except (ValueError, ScopeError):
            continue
        diff = compare_responses(
            baseline=baseline,
            probe=probe_resp,
            parameter=param.name,
            location=param.location,
            original_value=param.value,
            probe_value=canary,
            baseline_stable=baseline_stable,
        )
        diffs.append(diff)
        probe_results.append((param, probe_resp, canary, diff))
    return diffs, probe_results
