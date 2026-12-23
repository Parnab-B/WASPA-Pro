"""SQLAlchemy ORM models, schema migrations, and append-only historical storage."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker
from .models import DomainIntelligenceReport, DnsChangeEvent, HistoricalWhoisChange, IpHostingRecord, WhoisSnapshot
from .validation import parse_timestamp_honestly


class Base(DeclarativeBase):
    """Declarative base for Domain Intelligence persistence."""


class SchemaMigration(Base):
    __tablename__ = "domain_intel_migrations"

    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    applied_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class DomainRow(Base):
    __tablename__ = "domains"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    fqdn: Mapped[str] = mapped_column(String(255))
    tld: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_analyzed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class AnalysisJobRow(Base):
    __tablename__ = "analysis_jobs"

    scan_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    fqdn: Mapped[str] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(32), default="completed")
    report_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


class RegistrationRecordRow(Base):
    __tablename__ = "registration_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("analysis_jobs.scan_id"), index=True)
    registrar_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    registrar_iana_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    creation_raw: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expiry_raw: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_raw: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dnssec_status: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status_codes_json: Mapped[str] = mapped_column(Text, default="[]")
    data_source: Mapped[str] = mapped_column(String(120))
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class RegistrantRecordRow(Base):
    __tablename__ = "registrant_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("analysis_jobs.scan_id"), index=True)
    registrant_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    registrant_org: Mapped[str | None] = mapped_column(String(255), nullable=True)
    country: Mapped[str | None] = mapped_column(String(64), nullable=True)
    privacy_protected: Mapped[int] = mapped_column(Integer, default=0)
    payload_json: Mapped[str] = mapped_column(Text)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class WhoisSnapshotRow(Base):
    __tablename__ = "whois_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("analysis_jobs.scan_id"), index=True)
    source: Mapped[str] = mapped_column(String(120))
    source_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    registrar: Mapped[str | None] = mapped_column(String(255), nullable=True)
    registrant_org: Mapped[str | None] = mapped_column(String(255), nullable=True)
    nameservers_json: Mapped[str] = mapped_column(Text, default="[]")
    status_codes_json: Mapped[str] = mapped_column(Text, default="[]")
    creation_raw: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expiry_raw: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_raw: Mapped[str | None] = mapped_column(String(64), nullable=True)
    raw_excerpt: Mapped[str] = mapped_column(Text, default="")
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


class HistoricalDnsRecordRow(Base):
    __tablename__ = "historical_dns_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("analysis_jobs.scan_id"), index=True)
    record_type: Mapped[str] = mapped_column(String(16), index=True)
    name: Mapped[str] = mapped_column(String(255))
    value: Mapped[str] = mapped_column(Text)
    ttl: Mapped[int | None] = mapped_column(Integer, nullable=True)
    source: Mapped[str] = mapped_column(String(120))
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


class NameserverHistoryRow(Base):
    __tablename__ = "nameserver_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("analysis_jobs.scan_id"), index=True)
    nameserver: Mapped[str] = mapped_column(String(255))
    provider_hint: Mapped[str | None] = mapped_column(String(120), nullable=True)
    source: Mapped[str] = mapped_column(String(120))
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


class IpHistoryRow(Base):
    __tablename__ = "ip_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("analysis_jobs.scan_id"), index=True)
    ip_address: Mapped[str] = mapped_column(String(64), index=True)
    ip_version: Mapped[int] = mapped_column(Integer)
    asn: Mapped[str | None] = mapped_column(String(64), nullable=True)
    organization: Mapped[str | None] = mapped_column(String(255), nullable=True)
    hosting_provider: Mapped[str | None] = mapped_column(String(255), nullable=True)
    country: Mapped[str | None] = mapped_column(String(64), nullable=True)
    payload_json: Mapped[str] = mapped_column(Text, default="{}")
    source: Mapped[str] = mapped_column(String(120))
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


class CertificateRecordRow(Base):
    __tablename__ = "certificate_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("analysis_jobs.scan_id"), index=True)
    serial_number: Mapped[str | None] = mapped_column(String(128), nullable=True)
    fingerprint_sha256: Mapped[str | None] = mapped_column(String(128), nullable=True)
    subject: Mapped[str] = mapped_column(String(512))
    issuer: Mapped[str] = mapped_column(String(512))
    valid_from_raw: Mapped[str | None] = mapped_column(String(64), nullable=True)
    valid_until_raw: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source: Mapped[str] = mapped_column(String(120))
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class SubdomainRecordRow(Base):
    __tablename__ = "subdomain_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("analysis_jobs.scan_id"), index=True)
    subdomain: Mapped[str] = mapped_column(String(255), index=True)
    discovery_source: Mapped[str] = mapped_column(String(120))
    first_seen_raw: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_seen_raw: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resolved_ips_json: Mapped[str] = mapped_column(Text, default="[]")
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class ReputationRecordRow(Base):
    __tablename__ = "reputation_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("analysis_jobs.scan_id"), index=True)
    source: Mapped[str] = mapped_column(String(120))
    category: Mapped[str] = mapped_column(String(120))
    verdict: Mapped[str] = mapped_column(String(120))
    severity: Mapped[str] = mapped_column(String(32))
    details: Mapped[str] = mapped_column(Text)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class TimelineEventRow(Base):
    __tablename__ = "timeline_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("analysis_jobs.scan_id"), index=True)
    event_time_display: Mapped[str] = mapped_column(String(120))
    sort_key: Mapped[str] = mapped_column(String(64))
    category: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text)
    source: Mapped[str] = mapped_column(String(120))
    verification_status: Mapped[str] = mapped_column(String(32))


class DataSourceRow(Base):
    __tablename__ = "data_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("analysis_jobs.scan_id"), index=True)
    source_name: Mapped[str] = mapped_column(String(120))
    url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    status: Mapped[str] = mapped_column(String(32))
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    retrieved_at_utc: Mapped[str] = mapped_column(String(64))
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)


def build_database_url(database_path: str, explicit_url: str = "") -> str:
    """Resolve SQLAlchemy connection URI from explicit URL or SQLite path."""
    if explicit_url:
        return explicit_url
    db_file = Path(database_path)
    db_file.parent.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{db_file.as_posix()}"


class DomainIntelRepository:
    """Persistence and longitudinal diff manager for Domain Intelligence."""

    def __init__(self, database_path: str, explicit_url: str = ""):
        url = build_database_url(database_path, explicit_url)
        connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
        self.engine = create_engine(url, connect_args=connect_args, future=True)
        self.SessionLocal = sessionmaker(bind=self.engine, autoflush=False, expire_on_commit=False)
        self.run_migrations()

    def run_migrations(self) -> None:
        """Create missing tables and record idempotent schema migration version."""
        Base.metadata.create_all(self.engine)
        with self.SessionLocal() as session:
            existing = session.get(SchemaMigration, 1)
            if existing is None:
                session.add(SchemaMigration(version=1, name="initial_domain_intel_13_tables"))
                session.commit()

    def get_cached_report(self, domain: str, cache_seconds: int) -> DomainIntelligenceReport | None:
        if cache_seconds <= 0:
            return None
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=cache_seconds)
        with self.SessionLocal() as session:
            row = session.execute(
                select(AnalysisJobRow)
                .where(AnalysisJobRow.domain == domain, AnalysisJobRow.status == "completed")
                .order_by(AnalysisJobRow.created_at.desc())
                .limit(1)
            ).scalar_one_or_none()
            if row is None:
                return None
            created = row.created_at if row.created_at.tzinfo else row.created_at.replace(tzinfo=timezone.utc)
            if created < cutoff:
                return None
            report = DomainIntelligenceReport.model_validate_json(row.report_json)
            report.cached = True
            return report

    def get_latest_report(self, domain: str) -> DomainIntelligenceReport | None:
        with self.SessionLocal() as session:
            row = session.execute(
                select(AnalysisJobRow)
                .where(AnalysisJobRow.domain == domain)
                .order_by(AnalysisJobRow.created_at.desc())
                .limit(1)
            ).scalar_one_or_none()
            if row is None:
                return None
            return DomainIntelligenceReport.model_validate_json(row.report_json)

    def get_report_by_scan_id(self, scan_id: str) -> DomainIntelligenceReport | None:
        with self.SessionLocal() as session:
            row = session.get(AnalysisJobRow, scan_id)
            if row is None:
                return None
            return DomainIntelligenceReport.model_validate_json(row.report_json)

    def list_recent_jobs(self, limit: int = 25) -> list[dict[str, object]]:
        with self.SessionLocal() as session:
            rows = session.execute(
                select(AnalysisJobRow).order_by(AnalysisJobRow.created_at.desc()).limit(limit)
            ).scalars().all()
            items: list[dict[str, object]] = []
            for r in rows:
                try:
                    ov = json.loads(r.report_json).get("overview") or {}
                except json.JSONDecodeError:
                    ov = {}
                items.append({
                    "scan_id": r.scan_id,
                    "domain": r.domain,
                    "fqdn": r.fqdn,
                    "status": r.status,
                    "created_at": r.created_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "registrar": ov.get("registrar"),
                    "primary_ips": ov.get("primary_ips") or [],
                    "subdomain_count": ov.get("subdomain_count", 0),
                    "certificate_count": ov.get("certificate_count", 0),
                    "malicious_indicators_count": ov.get("malicious_indicators_count", 0),
                })
            return items

    def get_previous_whois_snapshots(self, domain: str, limit: int = 20) -> list[WhoisSnapshot]:
        with self.SessionLocal() as session:
            rows = session.execute(
                select(WhoisSnapshotRow)
                .where(WhoisSnapshotRow.domain == domain)
                .order_by(WhoisSnapshotRow.observed_at.asc())
                .limit(limit)
            ).scalars().all()
            return [
                WhoisSnapshot(
                    snapshot_id=str(r.id),
                    retrieved_at_utc=r.observed_at.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    source=r.source,
                    source_url=r.source_url,
                    registrar=r.registrar,
                    nameservers=json.loads(r.nameservers_json),
                    status_codes=json.loads(r.status_codes_json),
                    registrant_org=r.registrant_org,
                    creation_date_raw=r.creation_raw,
                    expiry_date_raw=r.expiry_raw,
                    updated_date_raw=r.updated_raw,
                    raw_excerpt=r.raw_excerpt,
                    evidence_status="Historical",
                )
                for r in rows
            ]

    def compute_local_history_diffs(
        self,
        domain: str,
        current_snapshot: WhoisSnapshot | None,
        current_dns_map: dict[str, list[str]],
    ) -> tuple[list[HistoricalWhoisChange], list[DnsChangeEvent], list[IpHostingRecord]]:
        """Compare newly observed state against previously stored snapshots without inventing changes."""
        whois_events: list[HistoricalWhoisChange] = []
        dns_changes: list[DnsChangeEvent] = []
        historical_ips: list[IpHostingRecord] = []

        with self.SessionLocal() as session:
            prev_snapshots = session.execute(
                select(WhoisSnapshotRow)
                .where(WhoisSnapshotRow.domain == domain)
                .order_by(WhoisSnapshotRow.observed_at.asc())
            ).scalars().all()

            all_snaps = list(prev_snapshots)
            if current_snapshot and all_snaps:
                last = all_snaps[-1]
                ts = parse_timestamp_honestly(current_snapshot.retrieved_at_utc, source="Local Snapshot Diff", status="Historical")
                if current_snapshot.registrar and last.registrar and current_snapshot.registrar != last.registrar:
                    whois_events.append(
                        HistoricalWhoisChange(
                            event_date=ts,
                            field_changed="registrar",
                            previous_value=last.registrar,
                            new_value=current_snapshot.registrar,
                            data_source="Local WHOIS Snapshot Archive",
                            confidence="High",
                            verification_status="Historical",
                            notes="Registrar changed between archived snapshots; does not prove ownership transfer.",
                        )
                    )
                prev_ns = sorted(json.loads(last.nameservers_json))
                cur_ns = sorted(current_snapshot.nameservers)
                if cur_ns and prev_ns and cur_ns != prev_ns:
                    whois_events.append(
                        HistoricalWhoisChange(
                            event_date=ts,
                            field_changed="nameservers",
                            previous_value=", ".join(prev_ns),
                            new_value=", ".join(cur_ns),
                            data_source="Local WHOIS Snapshot Archive",
                            confidence="High",
                            verification_status="Historical",
                        )
                    )
                if current_snapshot.registrant_org and last.registrant_org and current_snapshot.registrant_org != last.registrant_org:
                    whois_events.append(
                        HistoricalWhoisChange(
                            event_date=ts,
                            field_changed="registrant_organization",
                            previous_value=last.registrant_org,
                            new_value=current_snapshot.registrant_org,
                            data_source="Local WHOIS Snapshot Archive",
                            confidence="Medium",
                            verification_status="Historical",
                        )
                    )
                prev_status = sorted(json.loads(last.status_codes_json))
                cur_status = sorted(current_snapshot.status_codes)
                if cur_status and prev_status and cur_status != prev_status:
                    whois_events.append(
                        HistoricalWhoisChange(
                            event_date=ts,
                            field_changed="domain_status",
                            previous_value=", ".join(prev_status),
                            new_value=", ".join(cur_status),
                            data_source="Local WHOIS Snapshot Archive",
                            confidence="High",
                            verification_status="Historical",
                        )
                    )

            # Longitudinal DNS & IP checks against latest prior scan
            last_job = session.execute(
                select(AnalysisJobRow)
                .where(AnalysisJobRow.domain == domain)
                .order_by(AnalysisJobRow.created_at.desc())
                .limit(1)
            ).scalar_one_or_none()
            if last_job is not None:
                prev_dns_rows = session.execute(
                    select(HistoricalDnsRecordRow).where(HistoricalDnsRecordRow.scan_id == last_job.scan_id)
                ).scalars().all()
                prev_by_type: dict[str, set[str]] = {}
                for row in prev_dns_rows:
                    prev_by_type.setdefault(row.record_type, set()).add(row.value)

                now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                for rtype, change_kind in (("NS", "nameserver"), ("A", "ip_address"), ("AAAA", "ip_address"), ("MX", "mail_provider")):
                    old_vals = sorted(prev_by_type.get(rtype, set()))
                    new_vals = sorted(set(current_dns_map.get(rtype, [])))
                    if old_vals and new_vals and old_vals != new_vals:
                        dns_changes.append(
                            DnsChangeEvent(
                                detected_at_utc=now_str,
                                change_type=change_kind,
                                record_type=rtype,
                                previous_values=old_vals,
                                new_values=new_vals,
                                source="Local DNS Snapshot Archive",
                                status="Historical",
                            )
                        )

            # Historical IPs seen earlier for this domain
            ip_rows = session.execute(
                select(IpHistoryRow)
                .where(IpHistoryRow.domain == domain)
                .order_by(IpHistoryRow.observed_at.asc())
            ).scalars().all()
            seen_ips: dict[str, IpHostingRecord] = {}
            for row in ip_rows:
                obs_str = row.observed_at.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                if row.ip_address not in seen_ips:
                    payload = json.loads(row.payload_json or "{}")
                    seen_ips[row.ip_address] = IpHostingRecord(
                        ip_address=row.ip_address,
                        ip_version=4 if row.ip_version == 4 else 6,
                        is_current=False,
                        asn=row.asn,
                        isp_operator=payload.get("isp_operator"),
                        organization=row.organization,
                        hosting_provider=row.hosting_provider,
                        cloud_provider=payload.get("cloud_provider"),
                        country=row.country,
                        region=payload.get("region"),
                        reverse_dns=payload.get("reverse_dns"),
                        first_seen_utc=obs_str,
                        last_seen_utc=obs_str,
                        source=row.source,
                        status="Historical",
                    )
                else:
                    seen_ips[row.ip_address].last_seen_utc = obs_str
            historical_ips = list(seen_ips.values())

        return whois_events, dns_changes, historical_ips

    def save_report(self, report: DomainIntelligenceReport) -> None:
        """Persist complete report and append snapshot rows across all 13 tables."""
        with self.SessionLocal() as session:
            dom = session.execute(
                select(DomainRow).where(DomainRow.domain == report.domain)
            ).scalar_one_or_none()
            now_dt = datetime.now(timezone.utc)
            if dom is None:
                session.add(
                    DomainRow(
                        domain=report.domain,
                        fqdn=report.fqdn,
                        tld=report.registration.tld,
                        created_at=now_dt,
                        last_analyzed_at=now_dt,
                    )
                )
            else:
                dom.last_analyzed_at = now_dt
                dom.fqdn = report.fqdn

            session.add(
                AnalysisJobRow(
                    scan_id=report.scan_id,
                    domain=report.domain,
                    fqdn=report.fqdn,
                    status="completed",
                    report_json=report.model_dump_json(),
                    created_at=now_dt,
                )
            )
            session.add(
                RegistrationRecordRow(
                    domain=report.domain,
                    scan_id=report.scan_id,
                    registrar_name=str(report.registration.registrar_name.value) if report.registration.registrar_name.value else None,
                    registrar_iana_id=str(report.registration.registrar_iana_id.value) if report.registration.registrar_iana_id.value else None,
                    creation_raw=report.registration.creation_date.raw_value,
                    expiry_raw=report.registration.expiry_date.raw_value,
                    updated_raw=report.registration.last_updated_date.raw_value,
                    dnssec_status=str(report.registration.dnssec_status.value) if report.registration.dnssec_status.value else None,
                    status_codes_json=json.dumps(report.registration.status_codes),
                    data_source=report.registration.data_source,
                    observed_at=now_dt,
                )
            )
            session.add(
                RegistrantRecordRow(
                    domain=report.domain,
                    scan_id=report.scan_id,
                    registrant_name=str(report.registrant.registrant.name.value) if report.registrant.registrant.name.value else None,
                    registrant_org=str(report.registrant.registrant.organization.value) if report.registrant.registrant.organization.value else None,
                    country=str(report.registrant.registrant.country.value) if report.registrant.registrant.country.value else None,
                    privacy_protected=1 if report.registrant.privacy_protected else 0,
                    payload_json=report.registrant.model_dump_json(),
                    observed_at=now_dt,
                )
            )
            # Only append newly captured live snapshot(s) marked Observed/Verified (not re-saved Historical copies)
            for snap in report.whois_snapshots:
                if snap.snapshot_id is None:
                    session.add(
                        WhoisSnapshotRow(
                            domain=report.domain,
                            scan_id=report.scan_id,
                            source=snap.source,
                            source_url=snap.source_url,
                            registrar=snap.registrar,
                            registrant_org=snap.registrant_org,
                            nameservers_json=json.dumps(snap.nameservers),
                            status_codes_json=json.dumps(snap.status_codes),
                            creation_raw=snap.creation_date_raw,
                            expiry_raw=snap.expiry_date_raw,
                            updated_raw=snap.updated_date_raw,
                            raw_excerpt=snap.raw_excerpt,
                            observed_at=now_dt,
                        )
                    )

            for rec in report.dns.records:
                session.add(
                    HistoricalDnsRecordRow(
                        domain=report.domain,
                        scan_id=report.scan_id,
                        record_type=rec.record_type,
                        name=rec.name,
                        value=rec.value,
                        ttl=rec.ttl,
                        source=rec.source,
                        observed_at=now_dt,
                    )
                )
                if rec.record_type == "NS":
                    session.add(
                        NameserverHistoryRow(
                            domain=report.domain,
                            scan_id=report.scan_id,
                            nameserver=rec.value,
                            provider_hint=rec.provider_hint,
                            source=rec.source,
                            observed_at=now_dt,
                        )
                    )

            for ip_rec in report.hosting.current_ips:
                session.add(
                    IpHistoryRow(
                        domain=report.domain,
                        scan_id=report.scan_id,
                        ip_address=ip_rec.ip_address,
                        ip_version=ip_rec.ip_version,
                        asn=ip_rec.asn,
                        organization=ip_rec.organization,
                        hosting_provider=ip_rec.hosting_provider,
                        country=ip_rec.country,
                        payload_json=ip_rec.model_dump_json(),
                        source=ip_rec.source,
                        observed_at=now_dt,
                    )
                )

            certs_to_save = []
            if report.certificates.live_certificate:
                certs_to_save.append(report.certificates.live_certificate)
            certs_to_save.extend(report.certificates.historical_certificates[:50])
            for cert in certs_to_save:
                session.add(
                    CertificateRecordRow(
                        domain=report.domain,
                        scan_id=report.scan_id,
                        serial_number=cert.serial_number,
                        fingerprint_sha256=cert.sha256_fingerprint,
                        subject=cert.subject[:500],
                        issuer=cert.issuer[:500],
                        valid_from_raw=cert.valid_from.raw_value,
                        valid_until_raw=cert.valid_until.raw_value,
                        source=cert.source,
                        observed_at=now_dt,
                    )
                )

            for sub in report.subdomains.subdomains:
                session.add(
                    SubdomainRecordRow(
                        domain=report.domain,
                        scan_id=report.scan_id,
                        subdomain=sub.subdomain,
                        discovery_source=sub.discovery_source,
                        first_seen_raw=sub.first_seen_utc,
                        last_seen_raw=sub.last_seen_utc,
                        resolved_ips_json=json.dumps(sub.resolved_ips),
                        observed_at=now_dt,
                    )
                )

            for rep in report.reputation.indicators:
                session.add(
                    ReputationRecordRow(
                        domain=report.domain,
                        scan_id=report.scan_id,
                        source=rep.source,
                        category=rep.category,
                        verdict=rep.verdict,
                        severity=rep.severity,
                        details=rep.details,
                        observed_at=now_dt,
                    )
                )

            for ev in report.timeline:
                session.add(
                    TimelineEventRow(
                        domain=report.domain,
                        scan_id=report.scan_id,
                        event_time_display=ev.timestamp.utc_display,
                        sort_key=ev.sort_key,
                        category=ev.category,
                        title=ev.title[:255],
                        description=ev.description,
                        source=ev.source,
                        verification_status=ev.verification_status,
                    )
                )

            for src in report.data_sources:
                session.add(
                    DataSourceRow(
                        domain=report.domain,
                        scan_id=report.scan_id,
                        source_name=src.source_name,
                        url=src.url,
                        status=src.status,
                        http_status=src.http_status,
                        retrieved_at_utc=src.retrieved_at_utc,
                        notes=src.notes,
                    )
                )

            session.commit()
