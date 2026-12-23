"""Command-line interface for WASPA Pro."""

import argparse
import json
from pathlib import Path
from uuid import uuid4
from .ai_analyzer import analyze_parameters
from .config import get_settings
from .database import ScanDatabase
from .models import ScopeConfig
from .reporting import csv_report, html_report, json_report, pdf_report, xlsx_report
from .scanner import Scanner
from .scope import ScopeError


def _load_scope_file(path: str) -> ScopeConfig:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return ScopeConfig.model_validate(data)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="WASPA Pro authorized web security parameter analyzer")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Run a scoped assessment")
    scan.add_argument("positional_url", nargs="?", help="Optional single target URL")
    scan.add_argument("--target", help="Target URL")
    scan.add_argument("--file", help="Path to newline-separated target URLs")
    scan.add_argument("--scope", help="Path to JSON ScopeConfig file")
    scan.add_argument("--authorized", action="store_true", help="Confirm ownership or explicit authorization")
    scan.add_argument("--auth-note", default="", help="Authorization reference / test scope note")
    scan.add_argument("--mode", choices=["passive", "safe", "authorized"], default="safe")
    scan.add_argument("--subdomains", action="store_true", help="Include subdomains of target host")
    scan.add_argument("--crawl", action="store_true")
    scan.add_argument("--max-pages", type=int, default=10)
    scan.add_argument("--max-depth", type=int, default=2)
    scan.add_argument("--reflection-check", action="store_true")
    scan.add_argument("--browser", action="store_true")
    scan.add_argument("--ai", action="store_true", help="Enable LLM reasoning if configured")
    scan.add_argument("--format", choices=["json", "csv", "xlsx", "html", "pdf"], default="json")
    scan.add_argument("--output", default="waspa-report.json")

    discover = sub.add_parser("discover", help="Run Mode A passive discovery")
    discover.add_argument("--target", required=True)
    discover.add_argument("--authorized", action="store_true")
    discover.add_argument("--subdomains", action="store_true")
    discover.add_argument("--max-pages", type=int, default=10)
    discover.add_argument("--max-depth", type=int, default=2)

    params_cmd = sub.add_parser("parameters", help="Inspect parameter intelligence for a saved scan")
    params_cmd.add_argument("--scan-id", required=True)

    analyze_cmd = sub.add_parser("analyze", help="Generate AI/deterministic parameter reasoning for a saved scan")
    analyze_cmd.add_argument("--scan-id", required=True)
    analyze_cmd.add_argument("--llm", action="store_true")

    report_cmd = sub.add_parser("report", help="Export a report for a saved scan")
    report_cmd.add_argument("--scan-id", required=True)
    report_cmd.add_argument("--format", choices=["json", "csv", "xlsx", "html", "pdf"], default="html")
    report_cmd.add_argument("--output")

    sub.add_parser("history", help="List saved scan history")
    sub.add_parser("config", help="Show active WASPA Pro configuration")

    args = parser.parse_args(argv)
    settings = get_settings()
    database = ScanDatabase(settings.database_path)

    if args.command == "config":
        print(json.dumps({
            "require_allowlist": settings.require_allowlist,
            "allow_private_targets": settings.allow_private_targets,
            "allowed_hosts": sorted(settings.allowed_hosts),
            "max_urls": settings.max_urls,
            "max_pages": settings.max_pages,
            "max_depth": settings.max_depth,
            "max_concurrency": settings.max_concurrency,
            "timeout_seconds": settings.timeout_seconds,
            "request_delay_seconds": settings.request_delay_seconds,
            "verify_tls": settings.verify_tls,
            "ai_configured": bool(settings.ai_api_url and settings.ai_api_key and settings.ai_model),
        }, indent=2))
        return

    if args.command == "history":
        for item in database.history():
            print(f"{item['created_at']}  {item['scan_id']}  [{item['scan_mode']}]  {item['target']}")
        return

    if args.command == "parameters":
        results = database.get_many(args.scan_id)
        if not results:
            parser.error(f"Scan '{args.scan_id}' not found.")
        for r in results:
            print(f"Target: {r.target} (params={len(r.findings)}, endpoints={len(r.endpoints)})")
            for pi in r.intelligence:
                print(f"  - {pi.name} [{pi.location}/{pi.method}] -> {pi.category} ({pi.confidence})")
                print(f"    Purpose: {pi.likely_purpose}")
        return

    if args.command == "analyze":
        results = database.get_many(args.scan_id)
        if not results:
            parser.error(f"Scan '{args.scan_id}' not found.")
        for r in results:
            r.ai_analyses = analyze_parameters(
                settings, r.intelligence, r.behaviour_diffs, r.vulnerability_findings, use_llm=args.llm
            )
            for item in r.ai_analyses:
                print(f"[{item.source}] {item.parameter} ({item.location}): {item.security_hypothesis}")
        database.replace_many(args.scan_id, results)
        return

    if args.command == "report":
        results = database.get_many(args.scan_id)
        if not results:
            parser.error(f"Scan '{args.scan_id}' not found.")
        exporters = {
            "json": json_report,
            "csv": csv_report,
            "xlsx": xlsx_report,
            "html": lambda rs: html_report(rs, args.scan_id),
            "pdf": lambda rs: pdf_report(rs, args.scan_id),
        }
        out_path = args.output or f"waspa-report.{args.format}"
        Path(out_path).write_bytes(exporters[args.format](results))
        print(f"[+] Exported {out_path}")
        return

    if args.command == "discover":
        if not args.authorized:
            parser.error("Pass --authorized to confirm ownership or explicit permission to assess the target.")
        scanner = Scanner(settings)
        scan_id = str(uuid4())
        try:
            res = scanner.scan(
                args.target,
                crawl=True,
                max_pages=args.max_pages,
                max_depth=args.max_depth,
                include_subdomains=args.subdomains,
                scan_mode="passive",
                scan_id=scan_id,
            )
        except ScopeError as exc:
            parser.error(str(exc))
        database.save_many(scan_id, [res])
        database.log_audit(
            scan_id=scan_id,
            action="cli_discover",
            targets=[args.target],
            authorized=True,
            authorization_note="CLI --authorized flag",
            scan_mode="passive",
            outcome="completed",
        )
        print(f"[+] {res.target} HTTP={res.status_code} endpoints={len(res.endpoints)} params={len(res.findings)} scan_id={scan_id}")
        return

    # scan subcommand
    scope_cfg = _load_scope_file(args.scope) if args.scope else None
    urls: list[str] = []
    if scope_cfg:
        urls = list(scope_cfg.urls)
    if args.target:
        urls = [args.target]
    elif args.positional_url:
        urls = [args.positional_url]
    elif args.file:
        urls = [
            line.strip()
            for line in Path(args.file).read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
    if not urls:
        parser.error("Provide --target, a URL, --file, or --scope.")
    if len(urls) > settings.max_urls:
        parser.error(f"URL count exceeds WASPA_MAX_URLS={settings.max_urls}.")

    authorized = args.authorized or (scope_cfg.authorized if scope_cfg else False)
    auth_note = args.auth_note or (scope_cfg.authorization_note if scope_cfg else "")
    if not authorized:
        parser.error("Pass --authorized (or set authorized=true in --scope) before scanning.")

    scan_mode = scope_cfg.scan_mode if scope_cfg else args.mode
    if scan_mode == "authorized" and not auth_note.strip():
        parser.error("Mode 'authorized' requires --auth-note describing the permitted test environment.")

    scanner = Scanner(settings)
    scan_id = str(uuid4())
    results = []
    for url in urls:
        print(f"[+] {url}")
        try:
            res = scanner.scan(
                url,
                crawl=scope_cfg.crawl if scope_cfg else args.crawl,
                max_pages=scope_cfg.max_pages if scope_cfg else args.max_pages,
                max_depth=scope_cfg.max_depth if scope_cfg else args.max_depth,
                reflection_check=scope_cfg.reflection_check if scope_cfg else args.reflection_check,
                browser=scope_cfg.browser if scope_cfg else args.browser,
                scan_mode=scan_mode,
                include_subdomains=scope_cfg.include_subdomains if scope_cfg else args.subdomains,
                request_delay_seconds=scope_cfg.request_delay_seconds if scope_cfg else None,
                timeout_seconds=scope_cfg.timeout_seconds if scope_cfg else None,
                max_concurrency=scope_cfg.max_concurrency if scope_cfg else 2,
                follow_in_scope_redirects=scope_cfg.follow_in_scope_redirects if scope_cfg else False,
                respect_robots=scope_cfg.respect_robots if scope_cfg else True,
                custom_headers=scope_cfg.custom_headers if scope_cfg else None,
                run_ai_analysis=args.ai,
                scan_id=scan_id,
            )
        except ScopeError as exc:
            parser.error(str(exc))
        results.append(res)
        print(
            f"    HTTP={res.status_code} tls={res.tls_status} pages={len(res.pages_visited)} "
            f"params={len(res.findings)} endpoints={len(res.endpoints)} vulns={len(res.vulnerability_findings)}"
        )

    database.save_many(scan_id, results)
    database.log_audit(
        scan_id=scan_id,
        action="cli_scan",
        targets=urls,
        authorized=authorized,
        authorization_note=auth_note,
        scan_mode=scan_mode,
        outcome="completed",
    )
    exporters = {
        "json": json_report,
        "csv": csv_report,
        "xlsx": xlsx_report,
        "html": lambda rs: html_report(rs, scan_id),
        "pdf": lambda rs: pdf_report(rs, scan_id),
    }
    Path(args.output).write_bytes(exporters[args.format](results))
    print(f"[+] Saved {args.output}; scan ID: {scan_id}")


if __name__ == "__main__":
    main()
