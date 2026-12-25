-- SentinelHer Production PostgreSQL + PostGIS Schema
CREATE EXTENSION IF NOT EXISTS postgis;

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'citizen',
    phone TEXT DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS emergency_contacts (
    id TEXT PRIMARY KEY,
    user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    phone TEXT NOT NULL,
    relationship TEXT DEFAULT 'Family',
    notify_sms BOOLEAN NOT NULL DEFAULT TRUE,
    notify_call BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS streetlights (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    geom GEOMETRY(Point, 4326) NOT NULL,
    coverage INTEGER NOT NULL CHECK (coverage BETWEEN 0 AND 100),
    working BOOLEAN NOT NULL DEFAULT TRUE,
    source TEXT NOT NULL DEFAULT 'municipal',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_streetlights_gist ON streetlights USING GIST (geom);

CREATE TABLE IF NOT EXISTS crime_incidents (
    id TEXT PRIMARY KEY,
    area TEXT NOT NULL,
    category TEXT NOT NULL,
    geom GEOMETRY(Point, 4326) NOT NULL,
    risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    source TEXT NOT NULL DEFAULT 'police-records'
);
CREATE INDEX IF NOT EXISTS idx_crimes_gist ON crime_incidents USING GIST (geom);

CREATE TABLE IF NOT EXISTS safety_reports (
    id TEXT PRIMARY KEY,
    place TEXT NOT NULL,
    geom GEOMETRY(Point, 4326),
    type TEXT NOT NULL,
    severity INTEGER NOT NULL CHECK (severity BETWEEN 1 AND 5),
    description TEXT DEFAULT '',
    demo BOOLEAN NOT NULL DEFAULT FALSE,
    synced_from_offline BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_reports_gist ON safety_reports USING GIST (geom);

CREATE TABLE IF NOT EXISTS sos_alerts (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    priority TEXT NOT NULL,
    urgency TEXT NOT NULL,
    threat_type TEXT NOT NULL,
    extraction JSONB NOT NULL,
    location_label TEXT NOT NULL,
    geom GEOMETRY(Point, 4326),
    encrypted JSONB NOT NULL,
    workflow_trace JSONB NOT NULL,
    audio_metrics JSONB,
    notifications JSONB NOT NULL,
    mlflow_run_id TEXT,
    dispatch_ms INTEGER NOT NULL,
    sla_met BOOLEAN NOT NULL,
    was_queued_offline BOOLEAN NOT NULL DEFAULT FALSE,
    source TEXT NOT NULL DEFAULT 'text',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sos_geom_gist ON sos_alerts USING GIST (geom);
CREATE INDEX IF NOT EXISTS idx_sos_status_priority ON sos_alerts (status, priority, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    actor_id TEXT,
    actor_email TEXT,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    detail TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Example PostGIS safety query used when calculating corridor risk around a walking route:
-- SELECT AVG(coverage) FROM streetlights WHERE ST_DWithin(geom::geography, ST_SetSRID(ST_MakePoint($1, $2), 4326)::geography, 800);
