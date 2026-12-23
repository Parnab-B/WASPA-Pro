"""Configuration management and structured logging for WASPA Pro."""

from dataclasses import dataclass
import json
import logging
from pathlib import Path
import os
from dotenv import load_dotenv

load_dotenv()


class JsonLogFormatter(logging.Formatter):
    """Formats log records as structured JSON lines without leaking secrets."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if hasattr(record, "scan_id"):
            payload["scan_id"] = getattr(record, "scan_id")
        if hasattr(record, "event"):
            payload["event"] = getattr(record, "event")
        return json.dumps(payload, ensure_ascii=True)


def configure_logging(level: str = "INFO") -> logging.Logger:
    """Configure structured JSON logging for WASPA Pro."""
    logger = logging.getLogger("waspa")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonLogFormatter())
        logger.addHandler(handler)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False
    return logger


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Immutable application settings loaded from environment variables."""

    allowed_hosts: frozenset[str]
    api_key: str
    database_path: str
    timeout_seconds: float
    request_delay_seconds: float
    max_urls: int
    max_pages: int
    max_response_bytes: int
    user_agent: str
    cors_origins: list[str]
    # Extended v2.1 public-internet & assessment controls (defaults preserve test signatures)
    require_allowlist: bool = True
    allow_private_targets: bool = False
    max_depth: int = 3
    max_concurrency: int = 3
    verify_tls: bool = True
    ai_api_url: str = ""
    ai_api_key: str = ""
    ai_model: str = ""
    log_level: str = "INFO"
    database_url: str = ""
    domain_cache_seconds: int = 600
    domain_throttle_seconds: float = 0.5
    virustotal_api_key: str = ""
    urlhaus_auth_key: str = ""
    ipinfo_token: str = ""
    whois_history_api_url: str = ""
    whois_history_api_key: str = ""
    passive_dns_api_url: str = ""
    passive_dns_api_key: str = ""


def get_settings() -> Settings:
    """Load runtime settings from environment variables and ensure DB directory exists."""
    hosts = frozenset(
        item.strip().lower().rstrip(".")
        for item in os.getenv("WASPA_ALLOWED_HOSTS", "").split(",")
        if item.strip()
    )
    db = os.getenv("WASPA_DATABASE_PATH", "./data/waspa.db")
    Path(db).parent.mkdir(parents=True, exist_ok=True)
    log_level = os.getenv("WASPA_LOG_LEVEL", "INFO")
    configure_logging(log_level)
    return Settings(
        allowed_hosts=hosts,
        api_key=os.getenv("WASPA_API_KEY", ""),
        database_path=db,
        timeout_seconds=max(1.0, float(os.getenv("WASPA_TIMEOUT_SECONDS", "10"))),
        request_delay_seconds=max(0.0, float(os.getenv("WASPA_REQUEST_DELAY_SECONDS", "1"))),
        max_urls=max(1, int(os.getenv("WASPA_MAX_URLS", "25"))),
        max_pages=max(1, int(os.getenv("WASPA_MAX_PAGES", "20"))),
        max_response_bytes=max(1024, int(os.getenv("WASPA_MAX_RESPONSE_BYTES", "2000000"))),
        user_agent=os.getenv("WASPA_USER_AGENT", "WASPA-Pro/2.0 (authorized security assessment)"),
        cors_origins=[
            x.strip()
            for x in os.getenv("WASPA_CORS_ORIGINS", "http://127.0.0.1:5173,http://localhost:5173").split(",")
            if x.strip()
        ],
        require_allowlist=_env_bool("WASPA_REQUIRE_ALLOWLIST", False),
        allow_private_targets=_env_bool("WASPA_ALLOW_PRIVATE_TARGETS", False),
        max_depth=max(1, min(10, int(os.getenv("WASPA_MAX_DEPTH", "3")))),
        max_concurrency=max(1, min(8, int(os.getenv("WASPA_MAX_CONCURRENCY", "3")))),
        verify_tls=_env_bool("WASPA_VERIFY_TLS", True),
        ai_api_url=os.getenv("WASPA_AI_API_URL", "").strip(),
        ai_api_key=os.getenv("WASPA_AI_API_KEY", "").strip(),
        ai_model=os.getenv("WASPA_AI_MODEL", "").strip(),
        log_level=log_level,
        database_url=os.getenv("WASPA_DATABASE_URL", "").strip(),
        domain_cache_seconds=max(0, int(os.getenv("WASPA_DOMAIN_CACHE_SECONDS", "600"))),
        domain_throttle_seconds=max(0.0, float(os.getenv("WASPA_DOMAIN_THROTTLE_SECONDS", "0.5"))),
        virustotal_api_key=os.getenv("WASPA_VIRUSTOTAL_API_KEY", "").strip(),
        urlhaus_auth_key=os.getenv("WASPA_URLHAUS_AUTH_KEY", "").strip(),
        ipinfo_token=os.getenv("WASPA_IPINFO_TOKEN", "").strip(),
        whois_history_api_url=os.getenv("WASPA_WHOIS_HISTORY_API_URL", "").strip(),
        whois_history_api_key=os.getenv("WASPA_WHOIS_HISTORY_API_KEY", "").strip(),
        passive_dns_api_url=os.getenv("WASPA_PASSIVE_DNS_API_URL", "").strip(),
        passive_dns_api_key=os.getenv("WASPA_PASSIVE_DNS_API_KEY", "").strip(),
    )
