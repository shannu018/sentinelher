"""Health check, Prometheus /metrics, and MLflow experiment tracking endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Query
from fastapi.responses import PlainTextResponse

from backend.config import settings
from backend.db import db
from backend.security import envelope_crypto
from backend.services.audio import whisper_status
from backend.services.observability import metrics, mlflow_tracker
from backend.services.triage_graph import orchestrator_engine

router = APIRouter(tags=["Observability"])


@router.get("/api/health")
def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
        "database": db.engine_name,
        "postgisEnabled": db.postgis_enabled,
        "crypto": f"AES-256-GCM+RSA-2048-OAEP-SHA256 (key_id={envelope_crypto.key_id})",
        "orchestrator": orchestrator_engine(),
        "whisperEngine": whisper_status(),
        "mlflowRemote": mlflow_tracker.remote_enabled,
        "sosSlaTargetMs": settings.sos_sla_ms,
    }


@router.get("/metrics", response_class=PlainTextResponse)
def prometheus_metrics() -> PlainTextResponse:
    return PlainTextResponse(
        content=metrics.render_prometheus(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@router.get("/api/observability/summary")
def observability_summary() -> dict[str, Any]:
    return {
        "metrics": metrics.snapshot(),
        "stack": {
            "database": db.engine_name,
            "orchestrator": orchestrator_engine(),
            "whisperEngine": whisper_status(),
            "cryptoScheme": "AES-256-GCM+RSA-2048-OAEP-SHA256",
            "keyId": envelope_crypto.key_id,
            "rateLimit": f"{settings.rate_limit_requests} req / {settings.rate_limit_window_sec}s",
            "mlflowEngine": "mlflow-server" if mlflow_tracker.remote_enabled else "local-mlflow-store",
            "geminiEnabled": bool(settings.gemini_api_key),
        },
        "mlflowRuns": mlflow_tracker.list_runs(limit=15),
    }


@router.get("/api/observability/mlflow/runs")
def list_mlflow_runs(limit: int = Query(default=30, ge=1, le=200)) -> dict[str, Any]:
    runs = mlflow_tracker.list_runs(limit=limit)
    return {
        "experiment": settings.mlflow_experiment_name,
        "remoteEnabled": mlflow_tracker.remote_enabled,
        "count": len(runs),
        "runs": runs,
    }
