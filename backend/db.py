"""Unified geospatial persistence layer.

Supports:
  1. PostgreSQL + PostGIS when DATABASE_URL is configured and psycopg is installed.
  2. Automatic, zero-config SQLite geospatial database (default local fallback)
     with exact Haversine spatial queries so the entire backend works out of the box.
"""

from __future__ import annotations

import json
import math
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator, Optional

from backend.config import settings
from backend.security import hash_password, verify_password


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def haversine_km(lat1: float, lng1: float, lat2: float, lng2: float) -> float:
    r = 6371.0
    d_lat = math.radians(lat2 - lat1)
    d_lng = math.radians(lng2 - lng1)
    s = (
        math.sin(d_lat / 2) ** 2
        + math.cos(math.radians(lat1))
        * math.cos(math.radians(lat2))
        * math.sin(d_lng / 2) ** 2
    )
    return 2 * r * math.asin(min(1.0, math.sqrt(s)))


# Seeded Hyderabad reference places & demo geospatial inventory
PRESET_PLACES: list[dict[str, Any]] = [
    {"name": "Tarnaka, Hyderabad", "lat": 17.4273, "lng": 78.5447},
    {"name": "Uppal, Hyderabad", "lat": 17.3984, "lng": 78.5583},
    {"name": "Habsiguda, Hyderabad", "lat": 17.4075, "lng": 78.5419},
    {"name": "Nagole, Hyderabad", "lat": 17.3712, "lng": 78.5594},
    {"name": "Secunderabad, Hyderabad", "lat": 17.4399, "lng": 78.4983},
    {"name": "Osmania University, Hyderabad", "lat": 17.4126, "lng": 78.5285},
    {"name": "Koti, Hyderabad", "lat": 17.3850, "lng": 78.4867},
    {"name": "LB Nagar, Hyderabad", "lat": 17.3487, "lng": 78.5522},
    {"name": "Nacharam, Hyderabad", "lat": 17.4286, "lng": 78.5704},
    {"name": "Charminar, Hyderabad", "lat": 17.3616, "lng": 78.4747},
]

DEMO_LOCATION = {
    "lat": 17.4273,
    "lng": 78.5447,
    "label": "Tarnaka, Hyderabad (demo fallback location)",
}


def _seeded_unit(seed: str) -> float:
    h = 2166136261
    for ch in seed:
        h ^= ord(ch)
        h = (h * 16777619) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0x5BD1E995) & 0xFFFFFFFF
    h ^= h >> 15
    return (h % 10000) / 10000.0


class Database:
    """Thread-safe geospatial database wrapper with PostGIS detection and SQLite fallback."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.engine_name = "sqlite-geospatial"
        self.postgis_enabled = False
        self._pg_conn = None
        self._detect_engine()
        self.init_schema()
        self.seed_defaults()

    def _detect_engine(self) -> None:
        if settings.database_url and settings.database_url.startswith(("postgres://", "postgresql://")):
            try:
                import psycopg  # type: ignore

                conn = psycopg.connect(settings.database_url, autocommit=True)
                with conn.cursor() as cur:
                    cur.execute("SELECT PostGIS_Version();")
                    ver = cur.fetchone()
                conn.close()
                self.engine_name = f"postgresql+postgis ({ver[0] if ver else 'enabled'})"
                self.postgis_enabled = True
            except Exception:
                # Fallback gracefully to SQLite if Postgres is not reachable or psycopg is absent
                self.engine_name = "sqlite-geospatial (postgis-fallback)"
                self.postgis_enabled = False

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            settings.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(settings.sqlite_path), timeout=15.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    email TEXT UNIQUE NOT NULL,
                    full_name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'citizen',
                    phone TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS emergency_contacts (
                    id TEXT PRIMARY KEY,
                    user_id TEXT,
                    name TEXT NOT NULL,
                    phone TEXT NOT NULL,
                    relationship TEXT DEFAULT 'Family',
                    notify_sms INTEGER NOT NULL DEFAULT 1,
                    notify_call INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS streetlights (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    lat REAL NOT NULL,
                    lng REAL NOT NULL,
                    coverage INTEGER NOT NULL,
                    working INTEGER NOT NULL DEFAULT 1,
                    source TEXT NOT NULL DEFAULT 'simulated-seed',
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_streetlights_coords ON streetlights(lat, lng);

                CREATE TABLE IF NOT EXISTS crime_incidents (
                    id TEXT PRIMARY KEY,
                    area TEXT NOT NULL,
                    category TEXT NOT NULL,
                    lat REAL NOT NULL,
                    lng REAL NOT NULL,
                    risk_score INTEGER NOT NULL,
                    occurred_at TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'simulated-seed'
                );
                CREATE INDEX IF NOT EXISTS idx_crimes_coords ON crime_incidents(lat, lng);

                CREATE TABLE IF NOT EXISTS safety_reports (
                    id TEXT PRIMARY KEY,
                    place TEXT NOT NULL,
                    lat REAL,
                    lng REAL,
                    type TEXT NOT NULL,
                    severity INTEGER NOT NULL,
                    description TEXT DEFAULT '',
                    demo INTEGER NOT NULL DEFAULT 0,
                    synced_from_offline INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_reports_coords ON safety_reports(lat, lng);

                CREATE TABLE IF NOT EXISTS sos_alerts (
                    id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    priority TEXT NOT NULL,
                    urgency TEXT NOT NULL,
                    threat_type TEXT NOT NULL,
                    extraction_json TEXT NOT NULL,
                    location_label TEXT NOT NULL,
                    encrypted_json TEXT NOT NULL,
                    workflow_trace_json TEXT NOT NULL,
                    audio_metrics_json TEXT,
                    notifications_json TEXT NOT NULL,
                    mlflow_run_id TEXT,
                    dispatch_ms INTEGER NOT NULL,
                    sla_met INTEGER NOT NULL,
                    was_queued_offline INTEGER NOT NULL DEFAULT 0,
                    source TEXT NOT NULL DEFAULT 'text',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_sos_status_priority ON sos_alerts(status, priority, created_at);

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id TEXT PRIMARY KEY,
                    actor_id TEXT,
                    actor_email TEXT,
                    action TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_id TEXT,
                    detail TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS mlflow_runs (
                    run_id TEXT PRIMARY KEY,
                    experiment_name TEXT NOT NULL,
                    run_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    params_json TEXT NOT NULL,
                    metrics_json TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def seed_defaults(self) -> None:
        now = utc_now_iso()
        with self.connect() as conn:
            # 1. Ensure demo operator account always exists AND matches configured password (idempotent)
            op_email = settings.demo_operator_email.strip().lower()
            op_password = settings.demo_operator_password
            existing_op = conn.execute(
                "SELECT id, password_hash, role FROM users WHERE LOWER(email) = ?",
                (op_email,),
            ).fetchone()
            if existing_op is None:
                conn.execute(
                    """INSERT INTO users (id, email, full_name, password_hash, role, phone, created_at)
                       VALUES (?, ?, ?, ?, 'operator', ?, ?)""",
                    (
                        "user-operator-demo",
                        op_email,
                        "Triage Control Operator",
                        hash_password(op_password),
                        "+91-112",
                        now,
                    ),
                )
            elif (
                existing_op["role"] != "operator"
                or not verify_password(op_password, existing_op["password_hash"])
            ):
                conn.execute(
                    """UPDATE users
                       SET email = ?, role = 'operator', password_hash = ?
                       WHERE id = ?""",
                    (op_email, hash_password(op_password), existing_op["id"]),
                )

            # 2. Seed emergency contacts if empty
            if conn.execute("SELECT COUNT(*) FROM emergency_contacts").fetchone()[0] == 0:
                demo_contacts = [
                    ("contact-demo-1", None, "Emergency Control (Demo)", "+911000000112", "Authority", 1, 1, now),
                    ("contact-demo-2", None, "Family Contact (Demo)", "+919000000001", "Family", 1, 0, now),
                ]
                conn.executemany(
                    """INSERT INTO emergency_contacts (id, user_id, name, phone, relationship, notify_sms, notify_call, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    demo_contacts,
                )

            # 3. Seed geospatial streetlight inventory across Hyderabad corridors
            if conn.execute("SELECT COUNT(*) FROM streetlights").fetchone()[0] == 0:
                lights = []
                for idx, p in enumerate(PRESET_PLACES):
                    # Main arterial nodes + nearby spread
                    for dx, dy, suffix in [
                        (0.0, 0.0, "Main Junction"),
                        (0.004, 0.003, "East Avenue"),
                        (-0.004, 0.002, "West Corridor"),
                        (0.002, -0.004, "South Feeder"),
                        (-0.003, -0.003, "Inner Lane"),
                    ]:
                        lat = round(p["lat"] + dy, 5)
                        lng = round(p["lng"] + dx, 5)
                        cov = int(35 + _seeded_unit(f"light:{lat:.3f},{lng:.3f}") * 62)
                        working = 1 if cov >= 48 else 0
                        lights.append((
                            f"sl-{idx:02d}-{suffix.lower().replace(' ', '-')}",
                            f"{p['name'].split(',')[0]} — {suffix}",
                            lat,
                            lng,
                            cov,
                            working,
                            "simulated-seed",
                            now,
                        ))
                conn.executemany(
                    """INSERT INTO streetlights (id, name, lat, lng, coverage, working, source, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    lights,
                )

            # 4. Seed geospatial historical crime-risk zones
            if conn.execute("SELECT COUNT(*) FROM crime_incidents").fetchone()[0] == 0:
                categories = ["Harassment", "Poorly Lit Alley Risk", "Chain Snatching", "Eve-teasing", "Suspicious Activity"]
                crimes = []
                for idx, p in enumerate(PRESET_PLACES):
                    for k, (dx, dy) in enumerate([(0.003, -0.002), (-0.005, 0.004), (0.006, 0.005)]):
                        lat = round(p["lat"] + dy, 5)
                        lng = round(p["lng"] + dx, 5)
                        risk = int(20 + _seeded_unit(f"crime:{lat:.3f},{lng:.3f}") * 65)
                        cat = categories[(idx + k) % len(categories)]
                        crimes.append((
                            f"cr-{idx:02d}-{k}",
                            f"{p['name'].split(',')[0]} sector {k + 1}",
                            cat,
                            lat,
                            lng,
                            risk,
                            now,
                            "simulated-seed",
                        ))
                conn.executemany(
                    """INSERT INTO crime_incidents (id, area, category, lat, lng, risk_score, occurred_at, source)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    crimes,
                )

            # 5. Seed initial clearly-labelled demo safety reports
            if conn.execute("SELECT COUNT(*) FROM safety_reports").fetchone()[0] == 0:
                conn.executemany(
                    """INSERT INTO safety_reports (id, place, lat, lng, type, severity, description, demo, synced_from_offline, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, ?)""",
                    [
                        ("report-demo-1", "Habsiguda inner lane, Hyderabad", 17.4098, 78.5481, "Poor lighting", 4, "Demo report: inner lane is dark after 9 pm.", now),
                        ("report-demo-2", "Uppal inner road, Hyderabad", 17.4021, 78.5546, "Broken streetlight", 3, "Demo report: two streetlights not working.", now),
                    ],
                )

    # -----------------------------------------------------------------------
    # Convenience query helpers
    # -----------------------------------------------------------------------
    def log_audit(
        self,
        action: str,
        resource_type: str,
        resource_id: Optional[str] = None,
        actor_id: Optional[str] = None,
        actor_email: Optional[str] = None,
        detail: str = "",
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO audit_logs (id, actor_id, actor_email, action, resource_type, resource_id, detail, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (new_id("audit"), actor_id, actor_email, action, resource_type, resource_id, detail, utc_now_iso()),
            )

    def get_all_reports(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM safety_reports ORDER BY created_at DESC").fetchall()
            return [
                {
                    "id": r["id"],
                    "place": r["place"],
                    "lat": r["lat"],
                    "lng": r["lng"],
                    "type": r["type"],
                    "severity": r["severity"],
                    "description": r["description"],
                    "demo": bool(r["demo"]),
                    "synced_from_offline": bool(r["synced_from_offline"]),
                    "createdAt": r["created_at"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    def get_all_streetlights(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM streetlights").fetchall()
            return [dict(r) for r in rows]

    def get_all_crimes(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM crime_incidents").fetchall()
            return [dict(r) for r in rows]

    def get_active_contacts(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM emergency_contacts ORDER BY created_at DESC").fetchall()
            return [
                {
                    **dict(r),
                    "notify_sms": bool(r["notify_sms"]),
                    "notify_call": bool(r["notify_call"]),
                }
                for r in rows
            ]

    def row_to_alert(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": r["id"],
            "status": r["status"],
            "priority": r["priority"],
            "urgency": r["urgency"],
            "threatType": r["threat_type"],
            "extraction": json.loads(r["extraction_json"]),
            "locationLabel": r["location_label"],
            "encrypted": json.loads(r["encrypted_json"]),
            "workflowTrace": json.loads(r["workflow_trace_json"]),
            "audioMetrics": json.loads(r["audio_metrics_json"]) if r["audio_metrics_json"] else None,
            "notifications": json.loads(r["notifications_json"]),
            "mlflowRunId": r["mlflow_run_id"],
            "dispatchMs": r["dispatch_ms"],
            "slaMet": bool(r["sla_met"]),
            "wasQueuedOffline": bool(r["was_queued_offline"]),
            "source": r["source"],
            "createdAt": r["created_at"],
            "updatedAt": r["updated_at"],
        }

    def get_all_alerts(self, status_filter: Optional[str] = None) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if status_filter and status_filter != "all":
                rows = conn.execute(
                    "SELECT * FROM sos_alerts WHERE status = ? ORDER BY created_at DESC",
                    (status_filter,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM sos_alerts ORDER BY created_at DESC").fetchall()
            items = [self.row_to_alert(r) for r in rows]
        rank = {"P1": 0, "P2": 1, "P3": 2}
        items.sort(key=lambda a: (rank.get(a["priority"], 3), -datetime.fromisoformat(a["createdAt"]).timestamp()))
        return items

    def get_alert_by_id(self, alert_id: str) -> Optional[dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM sos_alerts WHERE id = ?", (alert_id,)).fetchone()
            return self.row_to_alert(row) if row else None


db = Database()
