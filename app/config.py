from __future__ import annotations

import os
import secrets
from dataclasses import dataclass


def _parse_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        return default
    return max(minimum, min(maximum, val))


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    data_dir: str
    auditor_api_key: str
    session_secret: str
    github_webhook_secret: str
    gemini_api_key: str
    gemini_model: str
    rate_limit_rpm: int
    log_level: str
    app_base_url: str


def load_settings() -> Settings:
    host = os.getenv("HOST", "0.0.0.0").strip() or "0.0.0.0"
    port = _parse_int("PORT", 8000, 1, 65535)
    data_dir = os.getenv("DATA_DIR", "./data").strip() or "./data"
    api_key = os.getenv("AUDITOR_API_KEY", "").strip() or secrets.token_hex(24)
    session_secret = os.getenv("SESSION_SECRET", "").strip() or secrets.token_hex(32)
    webhook_secret = os.getenv("GITHUB_WEBHOOK_SECRET", "").strip()
    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    gemini_model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
    rate_limit = _parse_int("RATE_LIMIT_RPM", 120, 10, 2000)
    log_level = os.getenv("LOG_LEVEL", "INFO").strip().upper() or "INFO"

    display_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    base_url = os.getenv("APP_BASE_URL", "").strip() or f"http://{display_host}:{port}"

    return Settings(
        host=host,
        port=port,
        data_dir=data_dir,
        auditor_api_key=api_key,
        session_secret=session_secret,
        github_webhook_secret=webhook_secret,
        gemini_api_key=gemini_key,
        gemini_model=gemini_model,
        rate_limit_rpm=rate_limit,
        log_level=log_level,
        app_base_url=base_url,
    )
