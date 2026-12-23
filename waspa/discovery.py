"""Advanced endpoint and multi-source parameter discovery engine."""

import json
import re
from urllib.parse import parse_qs, urljoin, urlparse, urlunparse
from bs4 import BeautifulSoup
from .config import Settings
from .evidence import SENSITIVE_KEY_RE, utc_timestamp
from .models import EndpointFinding, EndpointSource, ParameterFinding
from .scope import resolve_scoped

JS_ENDPOINT_RE = re.compile(
    r"""(?:"|')((?:/|\./|\.\./)[^"'\\\s<>]{1,240})(?:"|')"""
)
FETCH_CALL_RE = re.compile(
    r"""(?:fetch|axios\.(get|post|put|patch|delete))\(\s*(?:"|')([^"'\\\s<>]{1,240})(?:"|')""",
    re.IGNORECASE,
)
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
JWT_VALUE_RE = re.compile(r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")


def infer_value_shape(raw: str | None) -> tuple[str, str]:
    """Infer observed primitive value type and format from a sample value."""
    if raw is None or raw == "":
        return "empty", "blank"
    val = raw.strip()
    if val.lower() in {"true", "false"}:
        return "boolean", "boolean"
    if re.fullmatch(r"-?\d+", val):
        return "integer", "numeric"
    if re.fullmatch(r"-?\d+\.\d+", val):
        return "number", "decimal"
    if UUID_RE.match(val):
        return "string", "uuid"
    if JWT_VALUE_RE.match(val):
        return "string", "jwt"
    if EMAIL_RE.match(val):
        return "string", "email"
    if val.startswith(("http://", "https://", "/")):
        return "string", "url_or_path"
    if val.startswith("{") or val.startswith("["):
        return "json", "json_string"
    return "string", "text"


def discover_query_parameters(url: str) -> list[ParameterFinding]:
    """Discover URL query parameters while preserving repeated parameter values."""
    params = parse_qs(urlparse(url).query, keep_blank_values=True)
    findings: list[ParameterFinding] = []
    for name, values in params.items():
        first = values[0] if values else None
        vtype, dformat = infer_value_shape(first)
        obs = ["Found in URL query string."]
        if len(values) > 1:
            obs.append(f"Repeated parameter observed ({len(values)} values preserved).")
        findings.append(
            ParameterFinding(
                url=url,
                location="query",
                method="GET",
                name=name,
                value=", ".join(values),
                values=list(values),
                value_type=vtype,
                data_format=dformat,
                sensitive_hint=bool(SENSITIVE_KEY_RE.search(name)),
                inferred=False,
                observations=obs,
            )
        )
    return findings


def discover_path_parameters(url: str) -> list[ParameterFinding]:
    """Infer numeric or UUID path segments cleanly marked as inferred inputs."""
    parsed = urlparse(url)
    segments = [seg for seg in parsed.path.split("/") if seg]
    findings: list[ParameterFinding] = []
    for idx, seg in enumerate(segments):
        if re.fullmatch(r"\d+", seg) or UUID_RE.match(seg):
            vtype, dformat = infer_value_shape(seg)
            prev = segments[idx - 1] if idx > 0 else "resource"
            findings.append(
                ParameterFinding(
                    url=url,
                    location="path",
                    method="GET",
                    name=f"{prev}_id",
                    value=seg,
                    values=[seg],
                    value_type=vtype,
                    data_format=dformat,
                    sensitive_hint=False,
                    inferred=True,
                    observations=[f"Inferred from path segment '{seg}' at position {idx + 1}."],
                )
            )
    return findings


def _extract_label(soup: BeautifulSoup, field) -> str | None:
    field_id = field.get("id")
    if field_id:
        lbl = soup.find("label", attrs={"for": field_id})
        if lbl:
            return lbl.get_text(" ", strip=True) or None
    parent_label = field.find_parent("label")
    if parent_label:
        return parent_label.get_text(" ", strip=True) or None
    return field.get("aria-label") or field.get("placeholder") or None


def discover_forms(page_url: str, html_text: str) -> list[ParameterFinding]:
    """Discover HTML form fields and metadata without submitting forms."""
    soup = BeautifulSoup(html_text, "html.parser")
    found: list[ParameterFinding] = []
    for form in soup.find_all("form"):
        method = str(form.get("method") or "GET").strip().upper()
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            method = "UNKNOWN"
        action = urljoin(page_url, str(form.get("action") or page_url))
        enctype = str(form.get("enctype") or "application/x-www-form-urlencoded").lower()
        location = "multipart" if "multipart/form-data" in enctype else "form"

        for field in form.find_all(["input", "textarea", "select", "button"]):
            name = field.get("name")
            if not name:
                continue
            kind = str(field.get("type") or ("text" if field.name == "input" else field.name)).lower()
            default_val = field.get("value")
            if field.name == "textarea":
                default_val = field.get_text(strip=True) or default_val
            elif field.name == "select":
                selected = field.find("option", selected=True) or field.find("option")
                if selected is not None:
                    default_val = selected.get("value") or selected.get_text(strip=True)

            vtype, dformat = infer_value_shape(str(default_val) if default_val is not None else None)
            if kind in {"number", "range"} and vtype == "empty":
                vtype = "number"
            elif kind == "email":
                dformat = "email"
            elif kind == "url":
                dformat = "url_or_path"
            elif kind == "file":
                vtype, dformat = "file", "multipart_file"

            is_sensitive = kind == "password" or bool(SENSITIVE_KEY_RE.search(str(name)))
            val_str = None if is_sensitive else (str(default_val) if default_val is not None else None)
            found.append(
                ParameterFinding(
                    url=page_url,
                    location=location,
                    method=method,
                    name=str(name),
                    value=val_str,
                    values=[val_str] if val_str is not None else [],
                    value_type=vtype,
                    data_format=dformat,
                    field_type=kind,
                    form_action=action,
                    form_enctype=enctype,
                    required=field.has_attr("required"),
                    label=_extract_label(soup, field),
                    sensitive_hint=is_sensitive,
                    inferred=False,
                    observations=["Field metadata discovered; form was not submitted."],
                )
            )
    return found


def discover_json_parameters(page_url: str, json_text: str, method: str = "GET") -> list[ParameterFinding]:
    """Recursively extract JSON parameter paths and observed data types."""
    try:
        payload = json.loads(json_text)
    except (json.JSONDecodeError, TypeError):
        return []

    findings: list[ParameterFinding] = []
    seen: set[str] = set()

    def walk(node, prefix: str) -> None:
        if isinstance(node, dict):
            for key, val in node.items():
                path = f"{prefix}.{key}" if prefix else str(key)
                if path in seen:
                    continue
                if isinstance(val, (dict, list)):
                    kind = "object" if isinstance(val, dict) else "array"
                    seen.add(path)
                    findings.append(
                        ParameterFinding(
                            url=page_url,
                            location="json",
                            method=method,
                            name=path,
                            value=None,
                            value_type=kind,
                            data_format="json",
                            sensitive_hint=bool(SENSITIVE_KEY_RE.search(path)),
                            inferred=True,
                            observations=[f"Observed JSON {kind} key '{path}'."],
                        )
                    )
                    walk(val, path)
                else:
                    seen.add(path)
                    raw_str = None if val is None else str(val)
                    vtype = (
                        "null"
                        if val is None
                        else "boolean"
                        if isinstance(val, bool)
                        else "integer"
                        if isinstance(val, int)
                        else "number"
                        if isinstance(val, float)
                        else "string"
                    )
                    _, dformat = infer_value_shape(raw_str)
                    is_sens = bool(SENSITIVE_KEY_RE.search(path))
                    findings.append(
                        ParameterFinding(
                            url=page_url,
                            location="json",
                            method=method,
                            name=path,
                            value=None if is_sens else raw_str,
                            values=[] if (is_sens or raw_str is None) else [raw_str],
                            value_type=vtype,
                            data_format=dformat,
                            sensitive_hint=is_sens,
                            inferred=True,
                            observations=[f"Observed JSON scalar key '{path}' ({vtype})."],
                        )
                    )
        elif isinstance(node, list) and node:
            walk(node[0], f"{prefix}[]" if prefix else "[]")

    walk(payload, "")
    return findings


def discover_header_and_cookie_inputs(
    page_url: str,
    response_headers: dict[str, str],
    raw_headers: object,
) -> list[ParameterFinding]:
    """Identify cookie names and observable auth/custom header inputs without storing secrets."""
    findings: list[ParameterFinding] = []
    seen_cookies: set[str] = set()
    cookies = raw_headers.getlist("Set-Cookie") if hasattr(raw_headers, "getlist") else []
    for raw_cookie in cookies:
        cookie_name = raw_cookie.split("=", 1)[0].strip()
        if cookie_name and cookie_name not in seen_cookies:
            seen_cookies.add(cookie_name)
            findings.append(
                ParameterFinding(
                    url=page_url,
                    location="cookie",
                    method="GET",
                    name=cookie_name,
                    value="[REDACTED]",
                    value_type="string",
                    data_format="cookie",
                    sensitive_hint=True,
                    inferred=False,
                    observations=["Cookie observed in Set-Cookie response header."],
                )
            )
    www_auth = response_headers.get("WWW-Authenticate") or response_headers.get("www-authenticate")
    if www_auth:
        findings.append(
            ParameterFinding(
                url=page_url,
                location="header",
                method="GET",
                name="Authorization",
                value=None,
                value_type="string",
                data_format="auth_header",
                sensitive_hint=True,
                inferred=True,
                observations=[f"WWW-Authenticate observed ({www_auth.split(' ', 1)[0]})."],
            )
        )
    return findings


def _endpoint_dedup_key(url: str, method: str) -> tuple[str, str, tuple[str, ...]]:
    parsed = urlparse(url)
    base = urlunparse((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/", "", "", ""))
    qkeys = tuple(sorted(parse_qs(parsed.query, keep_blank_values=True).keys()))
    return (method.upper(), base, qkeys)


def discover_endpoints(
    page_url: str,
    html_text: str,
    settings: Settings,
    scope_hosts: frozenset[str] | None = None,
    include_subdomains: bool = False,
) -> list[EndpointFinding]:
    """Discover same-scope endpoints from HTML links, forms, scripts, pagination, and JS strings."""
    soup = BeautifulSoup(html_text, "html.parser")
    endpoints: list[EndpointFinding] = []
    seen: set[tuple[str, str, tuple[str, ...]]] = set()
    now = utc_timestamp()

    def add(raw: str, source: EndpointSource, method: str = "GET", form_fields: list[str] | None = None) -> None:
        resolved = resolve_scoped(
            str(raw),
            page_url,
            settings,
            scope_hosts=scope_hosts,
            include_subdomains=include_subdomains,
            check_dns=False,
        )
        if not resolved:
            return
        key = _endpoint_dedup_key(resolved, method)
        if key in seen:
            return
        seen.add(key)
        qparams = list(parse_qs(urlparse(resolved).query, keep_blank_values=True).keys())
        endpoints.append(
            EndpointFinding(
                source_url=page_url,
                endpoint=resolved,
                method=method.upper(),
                source=source,
                query_parameters=qparams,
                form_fields=form_fields or [],
                last_observed_at=now,
            )
        )

    for tag in soup.find_all("a", href=True):
        rels = [r.lower() for r in (tag.get("rel") or [])]
        href = str(tag["href"])
        is_pag = "next" in rels or "prev" in rels or bool(re.search(r"[?&](page|offset|cursor|limit)=", href, re.I))
        add(href, "pagination" if is_pag else "link")

    for tag in soup.find_all("link", href=True):
        rels = [r.lower() for r in (tag.get("rel") or [])]
        if "next" in rels or "prev" in rels:
            add(str(tag["href"]), "pagination")

    for form in soup.find_all("form"):
        method = str(form.get("method") or "GET").strip().upper()
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            method = "POST" if method else "GET"
        fields = [str(f.get("name")) for f in form.find_all(["input", "textarea", "select"]) if f.get("name")]
        add(str(form.get("action") or page_url), "form_action", method=method, form_fields=fields)

    for tag in soup.find_all("script", src=True):
        add(str(tag["src"]), "script_reference")

    for script in soup.find_all("script"):
        content = script.string or script.get_text() or ""
        for match in FETCH_CALL_RE.finditer(content):
            method = (match.group(1) or "GET").upper()
            add(match.group(2), "javascript_string", method=method)
        for match in JS_ENDPOINT_RE.finditer(content):
            add(match.group(1), "javascript_string")

    return endpoints


def discover_json_links(
    page_url: str,
    json_text: str,
    settings: Settings,
    scope_hosts: frozenset[str] | None = None,
    include_subdomains: bool = False,
) -> list[EndpointFinding]:
    """Discover URL references inside JSON responses."""
    try:
        payload = json.loads(json_text)
    except (json.JSONDecodeError, TypeError):
        return []
    found: list[EndpointFinding] = []
    seen: set[str] = set()
    now = utc_timestamp()

    def walk(node) -> None:
        if isinstance(node, dict):
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node[:50]:
                walk(v)
        elif isinstance(node, str) and (node.startswith(("http://", "https://", "/"))):
            resolved = resolve_scoped(
                node, page_url, settings, scope_hosts=scope_hosts, include_subdomains=include_subdomains, check_dns=False
            )
            if resolved and resolved not in seen:
                seen.add(resolved)
                found.append(
                    EndpointFinding(
                        source_url=page_url,
                        endpoint=resolved,
                        method="GET",
                        source="json_link",
                        query_parameters=list(parse_qs(urlparse(resolved).query).keys()),
                        last_observed_at=now,
                    )
                )

    walk(payload)
    return found


def parse_robots_and_sitemap(
    base_url: str,
    text: str,
    kind: str,
    settings: Settings,
    scope_hosts: frozenset[str] | None = None,
    include_subdomains: bool = False,
) -> list[EndpointFinding]:
    """Extract same-scope endpoints from robots.txt or sitemap.xml."""
    endpoints: list[EndpointFinding] = []
    seen: set[str] = set()
    now = utc_timestamp()

    if kind == "robots":
        candidates = []
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if ":" not in line:
                continue
            directive, val = line.split(":", 1)
            if directive.strip().lower() in {"allow", "disallow", "sitemap"} and val.strip():
                path_val = val.strip().split("*", 1)[0]
                if path_val:
                    candidates.append(path_val)
        source = "robots"
    else:
        candidates = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", text, re.IGNORECASE)
        source = "sitemap"

    for cand in candidates:
        resolved = resolve_scoped(
            cand, base_url, settings, scope_hosts=scope_hosts, include_subdomains=include_subdomains, check_dns=False
        )
        if resolved and resolved not in seen:
            seen.add(resolved)
            endpoints.append(
                EndpointFinding(
                    source_url=base_url,
                    endpoint=resolved,
                    method="GET",
                    source=source,
                    query_parameters=list(parse_qs(urlparse(resolved).query).keys()),
                    last_observed_at=now,
                )
            )
    return endpoints


def parse_openapi_document(
    base_url: str,
    json_text: str,
    settings: Settings,
    scope_hosts: frozenset[str] | None = None,
    include_subdomains: bool = False,
) -> tuple[list[EndpointFinding], list[ParameterFinding]]:
    """Extract endpoints and documented parameters from an OpenAPI/Swagger JSON spec."""
    try:
        spec = json.loads(json_text)
    except (json.JSONDecodeError, TypeError):
        return [], []
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        return [], []

    endpoints: list[EndpointFinding] = []
    params: list[ParameterFinding] = []
    now = utc_timestamp()

    for path, path_item in spec["paths"].items():
        if not isinstance(path_item, dict):
            continue
        resolved = resolve_scoped(
            str(path), base_url, settings, scope_hosts=scope_hosts, include_subdomains=include_subdomains, check_dns=False
        )
        if not resolved:
            continue
        shared_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
        for method_key, op in path_item.items():
            if method_key.lower() not in {"get", "post", "put", "patch", "delete"} or not isinstance(op, dict):
                continue
            method = method_key.upper()
            op_params = list(shared_params) + (op.get("parameters") if isinstance(op.get("parameters"), list) else [])
            qnames: list[str] = []
            for p in op_params:
                if not isinstance(p, dict) or not p.get("name"):
                    continue
                loc = str(p.get("in") or "query").lower()
                mapped_loc = loc if loc in {"query", "header", "cookie", "path"} else "query"
                pname = str(p["name"])
                if mapped_loc == "query":
                    qnames.append(pname)
                schema_type = str((p.get("schema") or {}).get("type") or "string")
                params.append(
                    ParameterFinding(
                        url=resolved,
                        location=mapped_loc,
                        method=method,
                        name=pname,
                        value_type=schema_type,
                        data_format="openapi_schema",
                        required=bool(p.get("required", False)),
                        sensitive_hint=bool(SENSITIVE_KEY_RE.search(pname)),
                        inferred=False,
                        observations=["Declared in OpenAPI/Swagger specification."],
                    )
                )
            endpoints.append(
                EndpointFinding(
                    source_url=base_url,
                    endpoint=resolved,
                    method=method,
                    source="openapi",
                    query_parameters=qnames,
                    last_observed_at=now,
                    observations=["Discovered via OpenAPI/Swagger schema."],
                )
            )
            req_body = op.get("requestBody")
            if isinstance(req_body, dict):
                content = req_body.get("content")
                json_schema = ((content or {}).get("application/json") or {}).get("schema") if isinstance(content, dict) else None
                if isinstance(json_schema, dict) and isinstance(json_schema.get("properties"), dict):
                    req_fields = set(json_schema.get("required") or [])
                    for prop_name, prop_spec in json_schema["properties"].items():
                        prop_type = str((prop_spec or {}).get("type") or "string") if isinstance(prop_spec, dict) else "string"
                        params.append(
                            ParameterFinding(
                                url=resolved,
                                location="json",
                                method=method,
                                name=str(prop_name),
                                value_type=prop_type,
                                data_format="openapi_schema",
                                required=str(prop_name) in req_fields,
                                sensitive_hint=bool(SENSITIVE_KEY_RE.search(str(prop_name))),
                                inferred=False,
                                observations=["Declared in OpenAPI/Swagger requestBody schema."],
                            )
                        )
    return endpoints, params


def page_metadata(html_text: str) -> str | None:
    """Return HTML <title> text if present."""
    soup = BeautifulSoup(html_text, "html.parser")
    return soup.title.get_text(" ", strip=True) if soup.title else None
