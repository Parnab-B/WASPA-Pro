"""SQLite persistence for scan results, scan metadata, and authorization audit logs."""

import json
import sqlite3
from pathlib import Path
from .models import AuditLogEntry, ScanResult


class ScanDatabase:
    """Thread-safe per-call SQLite storage for scans and audit trails."""

    def __init__(self, path: str):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._init()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path)

    def _init(self) -> None:
        with self._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                target TEXT NOT NULL,
                result_json TEXT NOT NULL
            )""")
            columns = db.execute("PRAGMA table_info(scans)").fetchall()
            if any(col[1] == "scan_id" and col[5] == 1 for col in columns):
                db.execute("ALTER TABLE scans RENAME TO scans_legacy")
                db.execute("""CREATE TABLE scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    target TEXT NOT NULL,
                    result_json TEXT NOT NULL
                )""")
                db.execute("""INSERT INTO scans(scan_id, created_at, target, result_json)
                    SELECT scan_id, created_at, target, result_json FROM scans_legacy ORDER BY rowid""")
                db.execute("DROP TABLE scans_legacy")
            db.execute("CREATE INDEX IF NOT EXISTS idx_scans_scan_id ON scans(scan_id)")

            db.execute("""CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                scan_id TEXT,
                action TEXT NOT NULL,
                targets_json TEXT NOT NULL,
                authorized INTEGER NOT NULL,
                authorization_note TEXT NOT NULL DEFAULT '',
                scan_mode TEXT NOT NULL DEFAULT 'safe',
                outcome TEXT NOT NULL
            )""")

    def save_many(self, scan_id: str, results: list[ScanResult]) -> None:
        with self._connect() as db:
            for result in results:
                db.execute(
                    "INSERT INTO scans(scan_id, target, result_json) VALUES(?, ?, ?)",
                    (scan_id, result.target, result.model_dump_json()),
                )

    def replace_many(self, scan_id: str, results: list[ScanResult]) -> None:
        with self._connect() as db:
            db.execute("DELETE FROM scans WHERE scan_id=?", (scan_id,))
            for result in results:
                db.execute(
                    "INSERT INTO scans(scan_id, target, result_json) VALUES(?, ?, ?)",
                    (scan_id, result.target, result.model_dump_json()),
                )

    def get_many(self, scan_id: str) -> list[ScanResult]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT result_json FROM scans WHERE scan_id=? ORDER BY rowid",
                (scan_id,),
            ).fetchall()
        return [ScanResult.model_validate_json(row[0]) for row in rows]

    def history(self, limit: int = 50) -> list[dict[str, object]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT scan_id, created_at, target, result_json FROM scans ORDER BY rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        items: list[dict[str, object]] = []
        for scan_id, created_at, target, raw_json in rows:
            try:
                parsed = json.loads(raw_json)
            except json.JSONDecodeError:
                parsed = {}
            items.append({
                "scan_id": scan_id,
                "created_at": created_at,
                "target": target,
                "scan_mode": parsed.get("scan_mode", "safe"),
                "status_code": parsed.get("status_code"),
                "findings_count": len(parsed.get("findings") or []),
                "vulnerabilities_count": len(parsed.get("vulnerability_findings") or []),
            })
        return items

    def log_audit(
        self,
        *,
        action: str,
        targets: list[str],
        authorized: bool,
        authorization_note: str,
        scan_mode: str,
        outcome: str,
        scan_id: str | None = None,
    ) -> None:
        with self._connect() as db:
            db.execute(
                """INSERT INTO audit_logs(scan_id, action, targets_json, authorized, authorization_note, scan_mode, outcome)
                   VALUES(?, ?, ?, ?, ?, ?, ?)""",
                (
                    scan_id,
                    action,
                    json.dumps(targets),
                    1 if authorized else 0,
                    authorization_note[:500],
                    scan_mode,
                    outcome[:240],
                ),
            )

    def list_audit_logs(self, limit: int = 50) -> list[AuditLogEntry]:
        with self._connect() as db:
            rows = db.execute(
                """SELECT id, created_at, scan_id, action, targets_json, authorized, authorization_note, scan_mode, outcome
                   FROM audit_logs ORDER BY id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        entries: list[AuditLogEntry] = []
        for row in rows:
            entries.append(
                AuditLogEntry(
                    id=row[0],
                    created_at=row[1],
                    scan_id=row[2],
                    action=row[3],
                    targets=json.loads(row[4]),
                    authorized=bool(row[5]),
                    authorization_note=row[6],
                    scan_mode=row[7],
                    outcome=row[8],
                )
            )
        return entries
