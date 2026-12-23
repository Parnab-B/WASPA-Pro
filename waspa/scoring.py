"""Evidence-weighted risk scoring engine with CVSS v4.0 metric support."""

from .models import ConfidenceLevel, RiskScore, SeverityLevel, ValidationStatus


def score_finding(
    *,
    category: str,
    validation_status: ValidationStatus,
    confidence: ConfidenceLevel,
    exploitability_evidence: str,
    business_impact: str,
    has_behaviour_evidence: bool = False,
    cvss_v4_vector: str | None = None,
    cvss_v4_score: float | None = None,
) -> RiskScore:
    """Calculate risk score strictly gated by evidence quality and validation status.

    Never assigns Critical or High severity solely from parameter names or weak evidence.
    """
    if validation_status in {"Informational", "Not tested", "Not detected"}:
        return RiskScore(
            cvss_v4_vector=None,
            cvss_v4_score=None,
            severity="Informational",
            confidence=confidence if validation_status != "Not tested" else "Low",
            exploitability_evidence=exploitability_evidence,
            business_impact=business_impact,
            evidence_quality="Observation-only",
        )

    if validation_status == "Potential" or confidence == "Low" or not has_behaviour_evidence:
        severity: SeverityLevel = "Low" if has_behaviour_evidence else "Informational"
        return RiskScore(
            cvss_v4_vector=None,
            cvss_v4_score=None,
            severity=severity,
            confidence="Low" if not has_behaviour_evidence else confidence,
            exploitability_evidence=exploitability_evidence,
            business_impact=business_impact,
            evidence_quality="Weak" if has_behaviour_evidence else "Observation-only",
        )

    if validation_status == "Likely":
        severity = "Medium"
        return RiskScore(
            cvss_v4_vector=cvss_v4_vector,
            cvss_v4_score=min(cvss_v4_score, 6.9) if cvss_v4_score is not None else 5.3,
            severity=severity,
            confidence=confidence,
            exploitability_evidence=exploitability_evidence,
            business_impact=business_impact,
            evidence_quality="Moderate",
        )

    # Confirmed finding with verified evidence
    score = cvss_v4_score if cvss_v4_score is not None else 6.5
    if score >= 9.0:
        sev: SeverityLevel = "Critical"
    elif score >= 7.0:
        sev = "High"
    elif score >= 4.0:
        sev = "Medium"
    else:
        sev = "Low"
    return RiskScore(
        cvss_v4_vector=cvss_v4_vector,
        cvss_v4_score=round(score, 1),
        severity=sev,
        confidence=confidence,
        exploitability_evidence=exploitability_evidence,
        business_impact=business_impact,
        evidence_quality="Strong",
    )
