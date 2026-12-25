"""Observability service: Prometheus metrics exporter & MLflow experiment tracker.

Zero external daemon required:
  * Prometheus metrics are rendered in real Prometheus text exposition format (0.0.4) at /metrics.
  * MLflow runs are persisted in the local DB (exposed via /api/observability/mlflow/runs)
    and optionally forwarded to a live MLflow tracking server when MLFLOW_TRACKING_URI is set.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from collections import defaultdict
from typing import Any, Optional

from backend.config import settings
from backend.db import db, utc_now_iso


class MetricsRegistry:
    """Thread-safe Prometheus-format metrics registry."""

    SOS_BUCKETS_MS = [50, 100, 250, 500, 1000, 1500, 3000]
    HTTP_BUCKETS_SEC = [0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0]

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started_at = time.time()
        self.http_requests: dict[tuple[str, str, int], int] = defaultdict(int)
        self.http_duration_sum: float = 0.0
        self.http_duration_count: int = 0
        self.http_duration_buckets: dict[float, int] = {b: 0 for b in self.HTTP_BUCKETS_SEC}

        self.sos_dispatches: dict[tuple[str, str], int] = defaultdict(int)
        self.sos_latency_sum_ms: float = 0.0
        self.sos_latency_count: int = 0
        self.sos_latency_buckets: dict[int, int] = {b: 0 for b in self.SOS_BUCKETS_MS}
        self.sos_sla_met: int = 0
        self.sos_sla_breached: int = 0

        self.route_requests: int = 0
        self.audio_denoise_runs: int = 0
        self.reports_created: int = 0
        self.decrypt_operations: int = 0
        self.rate_limit_blocks: int = 0
        self.ws_clients: int = 0

    def observe_http(self, method: str, path: str, status: int, duration_sec: float) -> None:
        with self._lock:
            self.http_requests[(method, path, status)] += 1
            self.http_duration_sum += duration_sec
            self.http_duration_count += 1
            for b in self.HTTP_BUCKETS_SEC:
                if duration_sec <= b:
                    self.http_duration_buckets[b] += 1

    def observe_sos(self, priority: str, status: str, dispatch_ms: int, sla_met: bool) -> None:
        with self._lock:
            self.sos_dispatches[(priority, status)] += 1
            self.sos_latency_sum_ms += dispatch_ms
            self.sos_latency_count += 1
            for b in self.SOS_BUCKETS_MS:
                if dispatch_ms <= b:
                    self.sos_latency_buckets[b] += 1
            if sla_met:
                self.sos_sla_met += 1
            else:
                self.sos_sla_breached += 1

    def inc_route(self) -> None:
        with self._lock:
            self.route_requests += 1

    def inc_denoise(self) -> None:
        with self._lock:
            self.audio_denoise_runs += 1

    def inc_report(self) -> None:
        with self._lock:
            self.reports_created += 1

    def inc_decrypt(self) -> None:
        with self._lock:
            self.decrypt_operations += 1

    def inc_rate_limit(self) -> None:
        with self._lock:
            self.rate_limit_blocks += 1

    def set_ws_clients(self, count: int) -> None:
        with self._lock:
            self.ws_clients = count

    def snapshot(self) -> dict[str, Any]:
        alerts = db.get_all_alerts()
        active_alerts = sum(1 for a in alerts if a["status"] != "resolved")
        reports_count = len(db.get_all_reports())
        with self._lock:
            avg_sos_ms = (
                round(self.sos_latency_sum_ms / self.sos_latency_count, 2)
                if self.sos_latency_count > 0
                else None
            )
            avg_http_ms = (
                round((self.http_duration_sum / self.http_duration_count) * 1000, 2)
                if self.http_duration_count > 0
                else None
            )
            total_sla = self.sos_sla_met + self.sos_sla_breached
            sla_pct = round((self.sos_sla_met / total_sla) * 100, 1) if total_sla else 100.0
            return {
                "uptime_seconds": round(time.time() - self.started_at, 1),
                "http_requests_total": sum(self.http_requests.values()),
                "http_avg_latency_ms": avg_http_ms,
                "sos_dispatches_total": self.sos_latency_count,
                "sos_avg_latency_ms": avg_sos_ms,
                "sos_sla_target_ms": settings.sos_sla_ms,
                "sos_sla_met": self.sos_sla_met,
                "sos_sla_breached": self.sos_sla_breached,
                "sos_sla_pass_rate_pct": sla_pct,
                "route_requests_total": self.route_requests,
                "audio_denoise_runs_total": self.audio_denoise_runs,
                "reports_total": reports_count,
                "active_alerts": active_alerts,
                "decrypt_operations_total": self.decrypt_operations,
                "rate_limit_blocks_total": self.rate_limit_blocks,
                "websocket_clients": self.ws_clients,
            }

    def render_prometheus(self) -> str:
        alerts = db.get_all_alerts()
        active_alerts = sum(1 for a in alerts if a["status"] != "resolved")
        lines: list[str] = []

        with self._lock:
            uptime = time.time() - self.started_at
            lines += [
                "# HELP sentinelher_uptime_seconds Backend uptime in seconds.",
                "# TYPE sentinelher_uptime_seconds gauge",
                f"sentinelher_uptime_seconds {uptime:.2f}",
                "# HELP sentinelher_http_requests_total Total HTTP requests processed.",
                "# TYPE sentinelher_http_requests_total counter",
            ]
            for (method, path, status), count in sorted(self.http_requests.items()):
                lines.append(
                    f'sentinelher_http_requests_total{{method="{method}",path="{path}",status="{status}"}} {count}'
                )

            lines += [
                "# HELP sentinelher_http_request_duration_seconds HTTP request latency histogram.",
                "# TYPE sentinelher_http_request_duration_seconds histogram",
            ]
            for b in self.HTTP_BUCKETS_SEC:
                lines.append(f'sentinelher_http_request_duration_seconds_bucket{{le="{b}"}} {self.http_duration_buckets[b]}')
            lines.append(f'sentinelher_http_request_duration_seconds_bucket{{le="+Inf"}} {self.http_duration_count}')
            lines.append(f"sentinelher_http_request_duration_seconds_sum {self.http_duration_sum:.6f}")
            lines.append(f"sentinelher_http_request_duration_seconds_count {self.http_duration_count}")

            lines += [
                "# HELP sentinelher_sos_dispatches_total Total SOS dispatches by priority and status.",
                "# TYPE sentinelher_sos_dispatches_total counter",
            ]
            for (prio, st), count in sorted(self.sos_dispatches.items()):
                lines.append(f'sentinelher_sos_dispatches_total{{priority="{prio}",status="{st}"}} {count}')

            lines += [
                "# HELP sentinelher_sos_dispatch_latency_ms SOS pipeline processing latency in milliseconds.",
                "# TYPE sentinelher_sos_dispatch_latency_ms histogram",
            ]
            for b in self.SOS_BUCKETS_MS:
                lines.append(f'sentinelher_sos_dispatch_latency_ms_bucket{{le="{b}"}} {self.sos_latency_buckets[b]}')
            lines.append(f'sentinelher_sos_dispatch_latency_ms_bucket{{le="+Inf"}} {self.sos_latency_count}')
            lines.append(f"sentinelher_sos_dispatch_latency_ms_sum {self.sos_latency_sum_ms:.2f}")
            lines.append(f"sentinelher_sos_dispatch_latency_ms_count {self.sos_latency_count}")

            lines += [
                "# HELP sentinelher_sos_sla_met_total SOS dispatches completing within 1500ms SLA.",
                "# TYPE sentinelher_sos_sla_met_total counter",
                f"sentinelher_sos_sla_met_total {self.sos_sla_met}",
                "# HELP sentinelher_sos_sla_breached_total SOS dispatches exceeding 1500ms SLA.",
                "# TYPE sentinelher_sos_sla_breached_total counter",
                f"sentinelher_sos_sla_breached_total {self.sos_sla_breached}",
                "# HELP sentinelher_route_requests_total Total safe-routing plan requests.",
                "# TYPE sentinelher_route_requests_total counter",
                f"sentinelher_route_requests_total {self.route_requests}",
                "# HELP sentinelher_audio_denoise_runs_total Total DSP audio denoising runs.",
                "# TYPE sentinelher_audio_denoise_runs_total counter",
                f"sentinelher_audio_denoise_runs_total {self.audio_denoise_runs}",
                "# HELP sentinelher_decrypt_operations_total Operator decryption operations.",
                "# TYPE sentinelher_decrypt_operations_total counter",
                f"sentinelher_decrypt_operations_total {self.decrypt_operations}",
                "# HELP sentinelher_rate_limit_blocks_total Requests blocked by rate limiter.",
                "# TYPE sentinelher_rate_limit_blocks_total counter",
                f"sentinelher_rate_limit_blocks_total {self.rate_limit_blocks}",
                "# HELP sentinelher_active_alerts Currently unresolved SOS alerts.",
                "# TYPE sentinelher_active_alerts gauge",
                f"sentinelher_active_alerts {active_alerts}",
                "# HELP sentinelher_websocket_clients Active triage WebSocket clients.",
                "# TYPE sentinelher_websocket_clients gauge",
                f"sentinelher_websocket_clients {self.ws_clients}",
            ]

        return "\n".join(lines) + "\n"


class MLflowTracker:
    """Tracks SOS triage & routing evaluation runs locally and optionally to remote MLflow."""

    def __init__(self) -> None:
        self.remote_enabled = False
        self._mlflow = None
        if settings.mlflow_tracking_uri:
            try:
                import mlflow  # type: ignore

                mlflow.set_tracking_uri(settings.mlflow_tracking_uri)
                mlflow.set_experiment(settings.mlflow_experiment_name)
                self._mlflow = mlflow
                self.remote_enabled = True
            except Exception:
                self.remote_enabled = False

    def log_run(
        self,
        run_name: str,
        params: dict[str, Any],
        metrics: dict[str, float],
        tags: Optional[dict[str, str]] = None,
    ) -> str:
        run_id = uuid.uuid4().hex
        all_tags = {"engine": "local-mlflow-store", **(tags or {})}

        if self.remote_enabled and self._mlflow is not None:
            try:
                with self._mlflow.start_run(run_name=run_name) as active_run:
                    run_id = active_run.info.run_id
                    self._mlflow.log_params({k: str(v)[:250] for k, v in params.items()})
                    self._mlflow.log_metrics({k: float(v) for k, v in metrics.items()})
                    self._mlflow.set_tags(all_tags)
                    all_tags["engine"] = "mlflow-server"
            except Exception:
                all_tags["engine"] = "local-mlflow-store (remote-fallback)"

        with db.connect() as conn:
            conn.execute(
                """INSERT INTO mlflow_runs (run_id, experiment_name, run_name, status, params_json, metrics_json, tags_json, created_at)
                   VALUES (?, ?, ?, 'FINISHED', ?, ?, ?, ?)""",
                (
                    run_id,
                    settings.mlflow_experiment_name,
                    run_name,
                    json.dumps(params),
                    json.dumps(metrics),
                    json.dumps(all_tags),
                    utc_now_iso(),
                ),
            )
        return run_id

    def list_runs(self, limit: int = 30) -> list[dict[str, Any]]:
        with db.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM mlflow_runs ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "run_id": r["run_id"],
                "experiment_name": r["experiment_name"],
                "run_name": r["run_name"],
                "status": r["status"],
                "params": json.loads(r["params_json"]),
                "metrics": json.loads(r["metrics_json"]),
                "tags": json.loads(r["tags_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]


metrics = MetricsRegistry()
mlflow_tracker = MLflowTracker()
