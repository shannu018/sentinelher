"""SentinelHer FastAPI entrypoint.

Serves:
  * All REST API endpoints (/api/...)
  * Live WebSocket triage channel (/ws/triage)
  * Prometheus metrics (/metrics)
  * Interactive OpenAPI docs (/docs)
  * The SentinelHer frontend (index.html, css/, js/) on the same origin
"""

from __future__ import annotations

import time
from pathlib import Path

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from backend.config import BASE_DIR, settings
from backend.routers import auth, contacts, observability, reports, routing, sos
from backend.routers.ws import ws_hub
from backend.security import rate_limiter
from backend.services.observability import metrics

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "Smart Safe Routing and Emergency SOS Triage backend (Batch B17). "
        "Features PostGIS-ready spatial scoring, DSP audio noise reduction, "
        "LangGraph-compatible SOS triage workflow, AES-256-GCM + RSA-2048 hybrid encryption, "
        "rate limiting, Prometheus metrics, and MLflow experiment tracking."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_rate_limit_and_metrics_middleware(request: Request, call_next):
    start = time.perf_counter()
    path = request.url.path

    # Apply sliding-window rate limiter on API endpoints (exempt static files & /metrics)
    if path.startswith("/api/"):
        client_ip = request.client.host if request.client else "unknown"
        allowed, retry_after = rate_limiter.allow(client_ip)
        if not allowed:
            metrics.inc_rate_limit()
            metrics.observe_http(request.method, path, 429, time.perf_counter() - start)
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Too many requests; please retry shortly."},
                headers={"Retry-After": str(retry_after)},
            )

    response = await call_next(request)

    # Hardened security headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(self), microphone=(self)"

    elapsed = time.perf_counter() - start
    # Collapse high-cardinality paths for Prometheus labels
    metric_path = path
    if path.startswith("/api/sos/alerts/"):
        metric_path = "/api/sos/alerts/{id}"
    elif path.startswith("/api/reports/"):
        metric_path = "/api/reports/{id}"
    elif path.startswith("/api/contacts/"):
        metric_path = "/api/contacts/{id}"
    metrics.observe_http(request.method, metric_path, response.status_code, elapsed)
    return response


# Register routers
app.include_router(observability.router)
app.include_router(auth.router)
app.include_router(routing.router)
app.include_router(reports.router)
app.include_router(contacts.router)
app.include_router(sos.router)


@app.websocket("/ws/triage")
async def triage_websocket(ws: WebSocket) -> None:
    await ws_hub.connect(ws)
    try:
        while True:
            # Keep connection alive; ignore client pings
            await ws.receive_text()
    except WebSocketDisconnect:
        ws_hub.disconnect(ws)
    except Exception:
        ws_hub.disconnect(ws)


# Static frontend assets
CSS_DIR: Path = BASE_DIR / "css"
JS_DIR: Path = BASE_DIR / "js"
ICONS_DIR: Path = BASE_DIR / "icons"
if CSS_DIR.exists():
    app.mount("/css", StaticFiles(directory=str(CSS_DIR)), name="css")
if JS_DIR.exists():
    app.mount("/js", StaticFiles(directory=str(JS_DIR)), name="js")
if ICONS_DIR.exists():
    app.mount("/icons", StaticFiles(directory=str(ICONS_DIR)), name="icons")


@app.get("/manifest.json", include_in_schema=False)
def pwa_manifest() -> FileResponse:
    return FileResponse(str(BASE_DIR / "manifest.json"), media_type="application/manifest+json")


@app.get("/sw.js", include_in_schema=False)
def pwa_service_worker() -> FileResponse:
    return FileResponse(
        str(BASE_DIR / "sw.js"),
        media_type="application/javascript",
        headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-cache"},
    )


@app.get("/.well-known/assetlinks.json", include_in_schema=False)
def android_asset_links() -> FileResponse:
    return FileResponse(
        str(BASE_DIR / ".well-known" / "assetlinks.json"),
        media_type="application/json",
    )


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> FileResponse:
    return FileResponse(str(ICONS_DIR / "favicon-64.png"), media_type="image/png")


@app.get("/", include_in_schema=False)
def serve_index() -> FileResponse:
    index_path = BASE_DIR / "index.html"
    return FileResponse(str(index_path))
