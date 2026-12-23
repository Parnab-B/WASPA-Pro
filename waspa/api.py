"""FastAPI application exposing WASPA Pro scanning, analysis, audit logs, and reports."""

from concurrent.futures import ThreadPoolExecutor
import logging
import secrets
import threading
from uuid import uuid4
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from .ai_analyzer import analyze_parameters
from .config import get_settings
from .database import ScanDatabase
from .domain_intel.router import create_domain_router
from .models import ScanRequest, ScanResult
from .reporting import csv_report, html_report, json_report, pdf_report, xlsx_report
from .scanner import Scanner
from .scope import ScopeError, validate_target

settings = get_settings()
logger = logging.getLogger("waspa.api")
database = ScanDatabase(settings.database_path)

app = FastAPI(
    title="WASPA Pro API",
    version="2.1.0",
    description="Evidence-driven web application security parameter analyzer.",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-API-Key"],
)

_JOBS_LOCK = threading.Lock()
_SCAN_JOBS: dict[str, dict[str, object]] = {}
_EXECUTOR = ThreadPoolExecutor(max_workers=2)


def _prune_old_jobs(max_jobs: int = 200) -> None:
    if len(_SCAN_JOBS) <= max_jobs:
        return
    removable = [
        sid
        for sid, info in _SCAN_JOBS.items()
        if info.get("status") in {"completed", "cancelled", "failed"}
    ]
    for sid in removable[: max(0, len(_SCAN_JOBS) - max_jobs)]:
        _SCAN_JOBS.pop(sid, None)


def require_api_key(x_api_key: str | None = Header(default=None)) -> None:
    """Enforce optional API key via constant-time comparison."""
    if settings.api_key and not secrets.compare_digest(x_api_key or "", settings.api_key):
        raise HTTPException(status_code=401, detail="Invalid or missing API key.")


app.include_router(create_domain_router(lambda: settings, require_api_key))


def _validate_authorization_and_scope(request: ScanRequest) -> None:
    if len(request.urls) > settings.max_urls:
        raise HTTPException(400, f"Maximum URLs per scan is {settings.max_urls}.")
    if not request.authorized:
        database.log_audit(
            action="scan_request",
            targets=request.urls,
            authorized=False,
            authorization_note=request.authorization_note,
            scan_mode=request.scan_mode,
            outcome="rejected: missing authorization confirmation",
        )
        raise HTTPException(400, "Explicit authorization confirmation is required before running an assessment.")
    if request.scan_mode == "authorized" and not request.authorization_note.strip():
        database.log_audit(
            action="scan_request",
            targets=request.urls,
            authorized=True,
            authorization_note="",
            scan_mode=request.scan_mode,
            outcome="rejected: Mode C requires authorization_note",
        )
        raise HTTPException(
            400,
            "Mode C (Authorized Validation) requires an authorization note describing the permitted test scope.",
        )

    for url in request.urls:
        try:
            validate_target(url, settings, check_dns=True)
        except ScopeError as exc:
            database.log_audit(
                action="scan_request",
                targets=request.urls,
                authorized=request.authorized,
                authorization_note=request.authorization_note,
                scan_mode=request.scan_mode,
                outcome=f"rejected: {exc}",
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc


def _execute_scan(scan_id: str, request: ScanRequest, cancel_event: threading.Event) -> list[ScanResult]:
    scanner = Scanner(settings)
    results: list[ScanResult] = []
    for idx, url in enumerate(request.urls, start=1):
        if cancel_event.is_set():
            break
        res = scanner.scan(
            url,
            crawl=request.crawl,
            max_pages=request.max_pages,
            max_depth=request.max_depth,
            reflection_check=request.reflection_check,
            browser=request.browser,
            scan_mode=request.scan_mode,
            include_subdomains=request.include_subdomains,
            request_delay_seconds=request.request_delay_seconds,
            timeout_seconds=request.timeout_seconds,
            max_concurrency=request.max_concurrency,
            follow_in_scope_redirects=request.follow_in_scope_redirects,
            respect_robots=request.respect_robots,
            custom_headers=request.custom_headers,
            run_ai_analysis=request.run_ai_analysis,
            scan_id=scan_id,
            cancel_event=cancel_event,
        )
        results.append(res)
        with _JOBS_LOCK:
            if scan_id in _SCAN_JOBS:
                _SCAN_JOBS[scan_id]["completed_targets"] = idx
    database.save_many(scan_id, results)
    outcome = "cancelled" if cancel_event.is_set() else "completed"
    database.log_audit(
        scan_id=scan_id,
        action="scan_complete",
        targets=request.urls,
        authorized=request.authorized,
        authorization_note=request.authorization_note,
        scan_mode=request.scan_mode,
        outcome=outcome,
    )
    return results


@app.get("/health")
def health():
    return {"status": "ok", "service": "WASPA Pro", "version": "2.1.0"}


@app.get("/api/config", dependencies=[Depends(require_api_key)])
def config_info():
    return {
        "max_urls": settings.max_urls,
        "max_pages": settings.max_pages,
        "max_depth": settings.max_depth,
        "max_concurrency": settings.max_concurrency,
        "timeout_seconds": settings.timeout_seconds,
        "request_delay_seconds": settings.request_delay_seconds,
        "verify_tls": settings.verify_tls,
        "require_allowlist": settings.require_allowlist,
        "allow_private_targets": settings.allow_private_targets,
        "allowed_hosts": sorted(settings.allowed_hosts),
        "allowed_hosts_count": len(settings.allowed_hosts),
        "ai_configured": bool(settings.ai_api_url and settings.ai_api_key and settings.ai_model),
        "api_key_required": bool(settings.api_key),
    }


@app.get("/api/audit", dependencies=[Depends(require_api_key)])
def audit_logs(limit: int = 50):
    items = database.list_audit_logs(max(1, min(limit, 200)))
    return {"items": [item.model_dump() for item in items]}


@app.post("/api/scans", dependencies=[Depends(require_api_key)])
def create_scan(request: ScanRequest, async_mode: bool = False):
    _validate_authorization_and_scope(request)
    scan_id = str(uuid4())
    cancel_event = threading.Event()
    database.log_audit(
        scan_id=scan_id,
        action="scan_start",
        targets=request.urls,
        authorized=request.authorized,
        authorization_note=request.authorization_note,
        scan_mode=request.scan_mode,
        outcome="started",
    )
    logger.info("Starting scan", extra={"scan_id": scan_id, "event": "scan_start"})

    with _JOBS_LOCK:
        _prune_old_jobs()
        _SCAN_JOBS[scan_id] = {
            "status": "running",
            "completed_targets": 0,
            "total_targets": len(request.urls),
            "cancel_event": cancel_event,
            "error": None,
        }

    if async_mode:
        def _bg() -> None:
            try:
                _execute_scan(scan_id, request, cancel_event)
                with _JOBS_LOCK:
                    _SCAN_JOBS[scan_id]["status"] = "cancelled" if cancel_event.is_set() else "completed"
            except Exception as exc:
                logger.error("Background scan failed", extra={"scan_id": scan_id, "event": "scan_error"})
                with _JOBS_LOCK:
                    _SCAN_JOBS[scan_id]["status"] = "failed"
                    _SCAN_JOBS[scan_id]["error"] = str(exc)

        _EXECUTOR.submit(_bg)
        return {"scan_id": scan_id, "status": "running", "results": []}

    try:
        results = _execute_scan(scan_id, request, cancel_event)
        with _JOBS_LOCK:
            _SCAN_JOBS[scan_id]["status"] = "cancelled" if cancel_event.is_set() else "completed"
        return {"scan_id": scan_id, "status": "completed", "results": [r.model_dump() for r in results]}
    except ScopeError as exc:
        with _JOBS_LOCK:
            _SCAN_JOBS[scan_id]["status"] = "failed"
            _SCAN_JOBS[scan_id]["error"] = str(exc)
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/scans/{scan_id}/status", dependencies=[Depends(require_api_key)])
def scan_status(scan_id: str):
    with _JOBS_LOCK:
        job = _SCAN_JOBS.get(scan_id)
        snapshot = (
            {
                "scan_id": scan_id,
                "status": job["status"],
                "completed_targets": job["completed_targets"],
                "total_targets": job["total_targets"],
                "error": job["error"],
            }
            if job
            else None
        )
    if snapshot is None:
        stored = database.get_many(scan_id)
        if not stored:
            raise HTTPException(404, "Scan not found.")
        return {
            "scan_id": scan_id,
            "status": "completed",
            "completed_targets": len(stored),
            "total_targets": len(stored),
            "error": None,
            "results": [r.model_dump() for r in stored],
        }
    if snapshot["status"] in {"completed", "cancelled"}:
        snapshot["results"] = [r.model_dump() for r in database.get_many(scan_id)]
    else:
        snapshot["results"] = []
    return snapshot


@app.post("/api/scans/{scan_id}/cancel", dependencies=[Depends(require_api_key)])
def cancel_scan(scan_id: str):
    with _JOBS_LOCK:
        job = _SCAN_JOBS.get(scan_id)
        if not job:
            raise HTTPException(404, "Active scan job not found.")
        job["cancel_event"].set()
        if job["status"] == "running":
            job["status"] = "cancelling"
    return {"scan_id": scan_id, "status": "cancelling"}


@app.get("/api/scans", dependencies=[Depends(require_api_key)])
def list_scans(limit: int = 50):
    return {"items": database.history(max(1, min(limit, 200)))}


@app.get("/api/scans/{scan_id}", dependencies=[Depends(require_api_key)])
def get_scan(scan_id: str):
    results = database.get_many(scan_id)
    if not results:
        raise HTTPException(404, "Scan not found.")
    return {"scan_id": scan_id, "results": [r.model_dump() for r in results]}


@app.post("/api/scans/{scan_id}/analyze", dependencies=[Depends(require_api_key)])
def analyze_scan_parameters(scan_id: str, use_llm: bool = False):
    results = database.get_many(scan_id)
    if not results:
        raise HTTPException(404, "Scan not found.")
    for r in results:
        r.ai_analyses = analyze_parameters(
            settings,
            r.intelligence,
            r.behaviour_diffs,
            r.vulnerability_findings,
            use_llm=use_llm,
        )
    database.replace_many(scan_id, results)
    return {"scan_id": scan_id, "results": [r.model_dump() for r in results]}


@app.get("/api/scans/{scan_id}/report", dependencies=[Depends(require_api_key)])
def get_report(scan_id: str, format: str = "json"):
    results = database.get_many(scan_id)
    if not results:
        raise HTTPException(404, "Scan not found.")
    exporters = {
        "json": (lambda rs: json_report(rs, scan_id), "application/json", "waspa-report.json"),
        "csv": (lambda rs: csv_report(rs), "text/csv", "waspa-report.csv"),
        "xlsx": (
            lambda rs: xlsx_report(rs),
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "waspa-report.xlsx",
        ),
        "html": (lambda rs: html_report(rs, scan_id), "text/html; charset=utf-8", "waspa-report.html"),
        "pdf": (lambda rs: pdf_report(rs, scan_id), "application/pdf", "waspa-report.pdf"),
    }
    if format not in exporters:
        raise HTTPException(400, "Supported formats: json, csv, xlsx, html, pdf.")
    builder, media, filename = exporters[format]
    return Response(
        builder(results),
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
