"""Parameter intelligence engine: classification, purpose hypothesis, and evidence profiling."""

from dataclasses import dataclass
import re
from urllib.parse import urlparse
from .models import BehaviourDiff, ParameterFinding, ParameterIntelligence


@dataclass(frozen=True)
class ClassificationRule:
    """Taxonomy rule mapping parameter traits to likely purpose and risk hypotheses."""

    category: str
    patterns: tuple[str, ...]
    likely_purpose: str
    application_function: str
    sensitivity: str
    related_vulnerabilities: tuple[str, ...]


TAXONOMY: tuple[ClassificationRule, ...] = (
    ClassificationRule(
        category="Authentication parameter",
        patterns=("token", "access_token", "refresh_token", "session", "sid", "auth", "api_key", "apikey", "jwt", "password", "passwd", "secret", "csrf"),
        likely_purpose="Carries session state, bearer credentials, API key, or CSRF/auth material.",
        application_function="Authentication & session management",
        sensitivity="High",
        related_vulnerabilities=("Sensitive information exposure", "Weak token validation", "Insecure session handling"),
    ),
    ClassificationRule(
        category="Authorization parameter",
        patterns=("role", "permission", "perms", "access_level", "group", "privilege", "scope", "is_admin", "admin", "tier"),
        likely_purpose="Represents user privilege tier, group membership, or authorization scope.",
        application_function="Access control & authorization",
        sensitivity="High",
        related_vulnerabilities=("Broken access control", "Privilege escalation"),
    ),
    ClassificationRule(
        category="Financial parameter",
        patterns=("price", "amount", "quantity", "qty", "discount", "total", "subtotal", "tax", "fee", "balance", "currency", "coupon"),
        likely_purpose="Specifies monetary value, item quantity, discount, or transaction state.",
        application_function="Commerce & billing logic",
        sensitivity="High",
        related_vulnerabilities=("Business logic manipulation", "Missing server-side validation"),
    ),
    ClassificationRule(
        category="Identification parameter",
        patterns=("id", "user_id", "userid", "account_id", "order_id", "document_id", "doc_id", "item_id", "record_id", "profile_id", "uid", "uuid"),
        likely_purpose="Identifies a specific backend database record, account, or resource object.",
        application_function="Object retrieval & resource routing",
        sensitivity="Medium",
        related_vulnerabilities=("Broken Object Level Authorization (BOLA / IDOR)",),
    ),
    ClassificationRule(
        category="Redirect parameter",
        patterns=("redirect", "redirect_url", "redirect_uri", "return", "return_url", "next", "callback", "continue", "goto", "dest", "target_url"),
        likely_purpose="Controls post-action browser navigation or OAuth/login callback target.",
        application_function="Navigation & flow control",
        sensitivity="Medium",
        related_vulnerabilities=("Open redirect",),
    ),
    ClassificationRule(
        category="URL parameter",
        patterns=("url", "uri", "endpoint", "webhook", "feed", "src", "link", "remote", "proxy", "fetch"),
        likely_purpose="Supplies a remote URL or webhook endpoint that the server or client may fetch.",
        application_function="External integration & resource fetching",
        sensitivity="High",
        related_vulnerabilities=("Server-Side Request Forgery (SSRF)", "Unsafe URL fetching"),
    ),
    ClassificationRule(
        category="File handling parameter",
        patterns=("file", "filename", "filepath", "path", "document", "download", "template", "view", "include", "attachment", "upload"),
        likely_purpose="Selects a server-side file, download artifact, template, or upload target.",
        application_function="File storage & document delivery",
        sensitivity="High",
        related_vulnerabilities=("Path traversal", "Unauthorized file access", "Unsafe file handling"),
    ),
    ClassificationRule(
        category="Search parameter",
        patterns=("q", "query", "search", "keyword", "keywords", "term", "filter", "find", "lookup"),
        likely_purpose="Filters or searches server-side records and often renders back into UI results.",
        application_function="Search & filtering",
        sensitivity="Medium",
        related_vulnerabilities=("Cross-Site Scripting (XSS)", "SQL injection", "Search-filter logic weaknesses"),
    ),
    ClassificationRule(
        category="Pagination parameter",
        patterns=("page", "limit", "offset", "size", "per_page", "pagesize", "cursor", "count", "start"),
        likely_purpose="Controls result windowing, batch size, or cursor pagination.",
        application_function="Result pagination & resource throttling",
        sensitivity="Low",
        related_vulnerabilities=("Excessive resource consumption", "Improper input validation"),
    ),
    ClassificationRule(
        category="Sorting parameter",
        patterns=("sort", "sort_by", "order", "order_by", "orderby", "direction", "dir", "column", "col", "field"),
        likely_purpose="Selects sort column or sort direction for query ordering.",
        application_function="Result ordering & query construction",
        sensitivity="Medium",
        related_vulnerabilities=("Unsafe database query construction", "SQL injection"),
    ),
)


def _match_rule(param: ParameterFinding) -> tuple[ClassificationRule | None, list[str]]:
    name_lower = param.name.lower().split(".")[-1].replace("[]", "")
    tokens = [t for t in re.split(r"[^a-z0-9]+", name_lower) if t]
    evidence: list[str] = []

    for rule in TAXONOMY:
        if name_lower in rule.patterns:
            evidence.append(f"Exact name match '{param.name}' aligns with {rule.category.lower()}.")
            return rule, evidence
        for pat in rule.patterns:
            if pat in tokens or (len(pat) >= 4 and pat in name_lower):
                evidence.append(f"Name token '{pat}' in '{param.name}' suggests {rule.category.lower()}.")
                return rule, evidence

    # Secondary contextual inference using field type or observed value format
    if param.field_type == "password" or param.data_format == "jwt":
        evidence.append("Password field type or JWT value structure indicates authentication context.")
        return TAXONOMY[0], evidence
    if param.field_type == "file":
        evidence.append("HTML file input indicates file handling.")
        return TAXONOMY[6], evidence
    if param.data_format == "uuid" or (param.value_type == "integer" and param.location == "path"):
        evidence.append(f"Observed {param.data_format} value in {param.location} suggests object identifier.")
        return TAXONOMY[3], evidence
    if param.data_format == "url_or_path" and param.value and param.value.startswith(("http://", "https://")):
        evidence.append("Absolute URL sample value suggests redirect or remote URL handling.")
        return TAXONOMY[4], evidence
    return None, []


def classify_parameters(
    params: list[ParameterFinding],
    behaviour_diffs: list[BehaviourDiff] | None = None,
) -> list[ParameterIntelligence]:
    """Generate evidence-backed parameter intelligence profiles (hypotheses, not verdicts)."""
    diff_map: dict[tuple[str, str, str], BehaviourDiff] = {}
    for diff in behaviour_diffs or []:
        diff_map[(diff.endpoint, diff.location, diff.parameter)] = diff

    profiles: list[ParameterIntelligence] = []
    seen_keys: set[tuple[str, str, str, str]] = set()

    for p in params:
        endpoint = p.form_action or p.url
        dedup = (endpoint, p.method, p.location, p.name)
        if dedup in seen_keys:
            continue
        seen_keys.add(dedup)

        rule, match_evidence = _match_rule(p)
        validation_indicators: list[str] = []
        if p.required:
            validation_indicators.append("HTML 'required' attribute present (client-side only; verify server-side).")
        if p.field_type in {"number", "email", "url", "hidden"}:
            validation_indicators.append(f"HTML input type='{p.field_type}' constrains client UI input.")
        if p.value_type in {"integer", "number", "boolean"}:
            validation_indicators.append(f"Observed sample conforms to {p.value_type} format.")

        supporting = list(match_evidence) + list(p.observations)
        if p.label:
            supporting.append(f"Associated UI label: '{p.label}'.")

        observed_behaviour: list[str] = []
        diff = diff_map.get((p.url, p.location, p.name)) or diff_map.get((endpoint, p.location, p.name))
        if diff:
            observed_behaviour.extend(diff.notes)
            if diff.meaningful_difference:
                supporting.append(
                    f"Controlled comparison changed response (status {diff.status_baseline}->{diff.status_probe}, size {diff.size_baseline}->{diff.size_probe})."
                )
            else:
                supporting.append("Controlled comparison produced baseline-equivalent response.")

        if rule is not None:
            conf_score = 0.65 if match_evidence else 0.5
            if diff and diff.meaningful_difference:
                conf_score = min(0.9, conf_score + 0.15)
            elif p.inferred:
                conf_score = max(0.35, conf_score - 0.1)
            conf_label = "High" if conf_score >= 0.75 else ("Medium" if conf_score >= 0.5 else "Low")
            profiles.append(
                ParameterIntelligence(
                    name=p.name,
                    location=p.location,
                    method=p.method,
                    endpoint=endpoint,
                    observed_value_type=p.value_type,
                    data_format=p.data_format,
                    category=rule.category,
                    likely_purpose=rule.likely_purpose,
                    application_function=rule.application_function,
                    sensitivity=rule.sensitivity,
                    validation_indicators=validation_indicators,
                    observed_behaviour=observed_behaviour,
                    related_vulnerabilities=list(rule.related_vulnerabilities),
                    confidence=conf_label,
                    confidence_score=round(conf_score, 2),
                    supporting_evidence=supporting + [
                        "Note: Classification is a hypothesis based on parameter traits, not confirmation of a vulnerability."
                    ],
                )
            )
        else:
            path_hint = urlparse(endpoint).path or "/"
            profiles.append(
                ParameterIntelligence(
                    name=p.name,
                    location=p.location,
                    method=p.method,
                    endpoint=endpoint,
                    observed_value_type=p.value_type,
                    data_format=p.data_format,
                    category="Application-specific input",
                    likely_purpose=f"Supplies application input '{p.name}' to '{path_hint}'.",
                    application_function="General endpoint input",
                    sensitivity="Medium" if p.sensitive_hint else "Low",
                    validation_indicators=validation_indicators,
                    observed_behaviour=observed_behaviour,
                    related_vulnerabilities=["Input validation & output encoding review"],
                    confidence="Low",
                    confidence_score=0.4,
                    supporting_evidence=supporting + [
                        "Note: Generic parameter; behaviour analysis or manual context review required."
                    ],
                )
            )
    return profiles
