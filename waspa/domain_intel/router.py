"""FastAPI router exposing all Domain Intelligence & Historical Registration endpoints."""

from typing import Callable
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from ..config import Settings
from .models import DomainAnalysisRequest
from .reporting import domain_csv_report, domain_html_report, domain_json_report, domain_pdf_report
from .service import DomainIntelligenceService
from .storage import DomainIntelRepository
from .validation import DomainValidationError


def create_domain_router(
    get_settings_fn: Callable[[], Settings],
    auth_dependency,
) -> APIRouter:
    """Create the modular FastAPI router for Domain Intelligence."""
    router = APIRouter(prefix="/api/domain", tags=["Domain Intelligence"])

    def _service() -> DomainIntelligenceService:
        cfg = get_settings_fn()
        return DomainIntelligenceService(cfg, DomainIntelRepository(cfg.database_path, cfg.database_url))

    @router.post("/analyze", dependencies=[Depends(auth_dependency)])
    def analyze_domain(request: DomainAnalysisRequest):
        svc = _service()
        try:
            report = svc.analyze(request)
        except DomainValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return report.model_dump()

    @router.get("/jobs", dependencies=[Depends(auth_dependency)])
    def list_domain_jobs(limit: int = 25):
        svc = _service()
        return {"items": svc.repo.list_recent_jobs(max(1, min(limit, 100)))}

    @router.get("/report/{scan_id}", dependencies=[Depends(auth_dependency)])
    def get_domain_report(scan_id: str, format: str = "json"):
        svc = _service()
        report = svc.repo.get_report_by_scan_id(scan_id)
        if report is None:
            raise HTTPException(status_code=404, detail="Domain intelligence scan not found.")
        exporters = {
            "json": (domain_json_report, "application/json", f"waspa-domain-{report.domain}.json"),
            "csv": (domain_csv_report, "text/csv", f"waspa-domain-{report.domain}.csv"),
            "html": (domain_html_report, "text/html; charset=utf-8", f"waspa-domain-{report.domain}.html"),
            "pdf": (domain_pdf_report, "application/pdf", f"waspa-domain-{report.domain}.pdf"),
        }
        if format not in exporters:
            raise HTTPException(status_code=400, detail="Supported formats: json, csv, html, pdf.")
        builder, media, filename = exporters[format]
        return Response(
            builder(report),
            media_type=media,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    def _load(domain: str):
        svc = _service()
        try:
            return svc.get_or_analyze(domain)
        except DomainValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/{domain}/overview", dependencies=[Depends(auth_dependency)])
    def domain_overview(domain: str):
        rep = _load(domain)
        return {"scan_id": rep.scan_id, "overview": rep.overview.model_dump(), "data_sources": [s.model_dump() for s in rep.data_sources], "limitations": rep.limitations}

    @router.get("/{domain}/registration", dependencies=[Depends(auth_dependency)])
    def domain_registration(domain: str):
        rep = _load(domain)
        return {"scan_id": rep.scan_id, "registration": rep.registration.model_dump()}

    @router.get("/{domain}/registrant", dependencies=[Depends(auth_dependency)])
    def domain_registrant(domain: str):
        rep = _load(domain)
        return {"scan_id": rep.scan_id, "registrant": rep.registrant.model_dump()}

    @router.get("/{domain}/whois", dependencies=[Depends(auth_dependency)])
    def domain_whois(domain: str):
        rep = _load(domain)
        return {"scan_id": rep.scan_id, "whois_snapshots": [s.model_dump() for s in rep.whois_snapshots]}

    @router.get("/{domain}/history", dependencies=[Depends(auth_dependency)])
    def domain_history(domain: str):
        rep = _load(domain)
        return {"scan_id": rep.scan_id, "history": rep.history.model_dump()}

    @router.get("/{domain}/dns", dependencies=[Depends(auth_dependency)])
    def domain_dns(domain: str):
        rep = _load(domain)
        return {"scan_id": rep.scan_id, "dns": rep.dns.model_dump()}

    @router.get("/{domain}/hosting", dependencies=[Depends(auth_dependency)])
    def domain_hosting(domain: str):
        rep = _load(domain)
        return {"scan_id": rep.scan_id, "hosting": rep.hosting.model_dump()}

    @router.get("/{domain}/certificates", dependencies=[Depends(auth_dependency)])
    def domain_certificates(domain: str):
        rep = _load(domain)
        return {"scan_id": rep.scan_id, "certificates": rep.certificates.model_dump()}

    @router.get("/{domain}/subdomains", dependencies=[Depends(auth_dependency)])
    def domain_subdomains(domain: str):
        rep = _load(domain)
        return {"scan_id": rep.scan_id, "subdomains": rep.subdomains.model_dump()}

    @router.get("/{domain}/reputation", dependencies=[Depends(auth_dependency)])
    def domain_reputation(domain: str):
        rep = _load(domain)
        return {"scan_id": rep.scan_id, "reputation": rep.reputation.model_dump()}

    @router.get("/{domain}/timeline", dependencies=[Depends(auth_dependency)])
    def domain_timeline(domain: str):
        rep = _load(domain)
        return {"scan_id": rep.scan_id, "timeline": [e.model_dump() for e in rep.timeline]}

    return router
