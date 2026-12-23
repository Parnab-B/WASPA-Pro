from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from urllib.parse import parse_qs, urlparse
import pytest
from waspa import api
from waspa.cli import main as cli_main
from waspa.config import Settings
from waspa.models import ScanRequest
from waspa.scanner import Scanner


class MockTargetHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query, keep_blank_values=True)

        if parsed.path == "/robots.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"User-agent: *\nDisallow: /private\n")
            return

        if parsed.path == "/redirect":
            dest = (params.get("next") or ["/"])[0]
            self.send_response(302)
            self.send_header("Location", dest)
            self.end_headers()
            return

        if parsed.path == "/api/items":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"user_id": 7, "next_url": "/search?q=demo"}).encode())
            return

        if parsed.path == "/search":
            q = (params.get("q") or [""])[0]
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Set-Cookie", "sid=demo123; Path=/")
            self.end_headers()
            self.wfile.write(
                f"<html><title>Search</title><body><p>Query: {q}</p>"
                "<form method='POST' action='/submit'><input name='comment' required></form>"
                "</body></html>".encode()
            )
            return

        if parsed.path == "/private":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><title>Private</title></html>")
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(
            b"<html><title>Mock App</title><body>"
            b"<a href='/search?q=demo'>Search</a>"
            b"<a href='/redirect?next=/search'>Go</a>"
            b"<a href='/api/items'>API</a>"
            b"<a href='/private'>Private</a>"
            b"<a href='https://external.example.com/out'>External</a>"
            b"</body></html>"
        )


def _start_mock_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockTargetHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def test_end_to_end_scanner_and_api_and_cli(tmp_path, monkeypatch):
    server = _start_mock_server()
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    try:
        test_settings = Settings(
            frozenset({"127.0.0.1", "localhost"}),
            "test-secret-key",
            str(tmp_path / "waspa.db"),
            5,
            0.0,
            10,
            20,
            500000,
            "WASPA-Test",
            ["http://127.0.0.1:5173"],
            require_allowlist=False,
            allow_private_targets=False,
        )

        # 1. Scanner integration test
        scanner = Scanner(test_settings)
        res = scanner.scan(
            f"{base_url}/",
            crawl=True,
            max_pages=10,
            max_depth=3,
            scan_mode="safe",
            scan_id="int-1",
        )
        assert res.target_available is True
        assert res.status_code == 200
        assert f"{base_url}/private" not in res.pages_visited
        assert any(f.name == "q" and f.location == "query" for f in res.findings)
        assert any(f.name == "comment" and f.location == "form" for f in res.findings)
        assert any(f.name == "user_id" and f.location == "json" for f in res.findings)
        assert any(f.name == "sid" and f.location == "cookie" for f in res.findings)
        assert any(v.category == "Open Redirect" and v.validation_status == "Confirmed" for v in res.vulnerability_findings)
        assert any(v.category == "Cross-Site Scripting (XSS)" for v in res.vulnerability_findings)
        assert len(res.ai_analyses) > 0

        # 2. FastAPI layer tests (direct + TestClient when httpx is installed)
        monkeypatch.setattr(api, "settings", test_settings)
        monkeypatch.setattr(api, "database", api.ScanDatabase(test_settings.database_path))

        with pytest.raises(api.HTTPException):
            api.create_scan(ScanRequest(urls=[f"{base_url}/search?q=hello"], authorized=False))

        direct_out = api.create_scan(
            ScanRequest(
                urls=[f"{base_url}/search?q=hello", f"{base_url}/redirect?next=/home"],
                authorized=True,
                authorization_note="Local integration test",
                scan_mode="safe",
                crawl=False,
            )
        )
        assert len(direct_out["results"]) == 2
        scan_id = direct_out["scan_id"]
        for fmt in ("json", "csv", "xlsx", "html", "pdf"):
            resp = api.get_report(scan_id, format=fmt)
            assert resp.status_code == 200

        try:
            from fastapi.testclient import TestClient

            client = TestClient(api.app)
            assert client.get("/health").status_code == 200
            assert client.get("/api/config").status_code == 401
            hdr = {"X-API-Key": "test-secret-key"}
            assert client.get("/api/config", headers=hdr).status_code == 200
            assert client.get("/api/audit", headers=hdr).status_code == 200
        except RuntimeError:
            pass

        # 3. CLI smoke test
        monkeypatch.setenv("WASPA_ALLOWED_HOSTS", "127.0.0.1,localhost")
        monkeypatch.setenv("WASPA_DATABASE_PATH", str(tmp_path / "cli.db"))
        monkeypatch.setenv("WASPA_REQUEST_DELAY_SECONDS", "0")
        out_html = tmp_path / "cli-report.html"
        cli_main([
            "scan",
            "--target",
            f"{base_url}/search?q=cli_probe",
            "--authorized",
            "--mode",
            "safe",
            "--format",
            "html",
            "--output",
            str(out_html),
        ])
        assert out_html.exists() and b"WASPA Pro" in out_html.read_bytes()
    finally:
        server.shutdown()
        server.server_close()
