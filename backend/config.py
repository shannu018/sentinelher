"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("SENTINELHER_DATA_DIR", str(BASE_DIR / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    app_name: str = "SentinelHer API"
    app_version: str = "2.0.0"
    environment: str = os.getenv("SENTINELHER_ENV", "development")

    # Database: PostgreSQL + PostGIS when DATABASE_URL is provided and reachable,
    # otherwise falls back cleanly to SQLite geospatial store.
    database_url: str = os.getenv("DATABASE_URL", "")
    sqlite_path: Path = Path(os.getenv("SENTINELHER_SQLITE_PATH", str(DATA_DIR / "sentinelher.db")))

    # Security & Encryption
    secret_key: str = os.getenv("SENTINELHER_SECRET_KEY", "")
    rsa_key_path: Path = Path(os.getenv("SENTINELHER_RSA_KEY_PATH", str(DATA_DIR / "operator_rsa.pem")))
    token_ttl_minutes: int = int(os.getenv("SENTINELHER_TOKEN_TTL_MIN", "720"))
    rate_limit_requests: int = int(os.getenv("SENTINELHER_RATE_LIMIT_REQ", "180"))
    rate_limit_window_sec: int = int(os.getenv("SENTINELHER_RATE_LIMIT_WINDOW_SEC", "60"))
    cors_origins: list[str] = field(
        default_factory=lambda: [
            o.strip()
            for o in os.getenv(
                "SENTINELHER_CORS_ORIGINS",
                "http://localhost:8000,http://127.0.0.1:8000,http://localhost:5500,http://127.0.0.1:5500",
            ).split(",")
            if o.strip()
        ]
    )

    # SLA & External services
    sos_sla_ms: int = int(os.getenv("SENTINELHER_SOS_SLA_MS", "1500"))
    enable_external_routing: bool = _env_bool("SENTINELHER_EXTERNAL_ROUTING", True)
    gemini_api_key: str = os.getenv("GEMINI_API_KEY", "")
    mlflow_tracking_uri: str = os.getenv("MLFLOW_TRACKING_URI", "")
    mlflow_experiment_name: str = os.getenv("MLFLOW_EXPERIMENT_NAME", "sentinelher-sos-triage")

    # Safety-score weights (matching frontend data.js & PPT)
    weight_streetlight: float = 0.45
    weight_crime: float = 0.35
    weight_reports: float = 0.20

    # Demo operator credentials seeded idempotently on every startup
    demo_operator_email: str = os.getenv("SENTINELHER_DEMO_OPERATOR_EMAIL", "operator@sentinelher.local").strip().lower()
    demo_operator_password: str = os.getenv("SENTINELHER_DEMO_OPERATOR_PASSWORD", "Sentinel@2026").strip()


settings = Settings()
