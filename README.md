# SentinelHer — Smart Safe Routing and SOS Triage (Full-Stack)

**Batch B17** · Department of Computer Science & Engineering · NNRG

- K. Shanmukha Sai — 237Z1A0585
- K. Gopi Charan — 237Z1A0583
- M. Aravind — 237Z1A0598
- Guide: Mr. D. Hari Lal, Assistant Professor

Full-stack implementation of every feature from the SentinelHer PPT:
1. **Smart Safe Routing** — OSRM walking directions + offline safety-aware A* corridor graph, scored **45% streetlights + 35% low crime risk + 20% live user reports** backed by a geospatial database.
2. **Voice DSP Noise Reduction & Acoustic Fear Analysis** — real `numpy`/`scipy` 4th-order Butterworth bandpass + STFT spectral subtraction, SNR gain measurement, wake-word detection (`"Activate Shield"` / `"Stop"`), acoustic fear cue proxy, and Whisper hook.
3. **LangGraph-Compatible 6-Node SOS Triage Pipeline** — `noise_reduction → speech_to_text → threat_extraction → live_location → encrypt_packet → dispatch_and_notify` with per-node millisecond trace & `< 1500 ms` SLA tracking.
4. **Hybrid Encryption & Security** — **AES-256-GCM + RSA-2048-OAEP-SHA256** envelope encryption per SOS alert, SHA-256 fingerprint, HMAC-SHA256 tamper verification, `bcrypt` + HS256 JWT operator authentication, sliding-window rate limiter, security headers, and operator audit logs.
5. **Offline-First Resilience** — weak-signal mode queues SOS alerts & safety reports in `localStorage` outbox and automatically syncs them to `/api/sos/sync` and `/api/reports/sync` on reconnect.
6. **Real-Time Triage Queue** — WebSocket live push updates (`/ws/triage`), priority sorting (`P1 → P3`), `dispatched → acknowledged → resolved` workflow, operator decryption.
7. **Observability (Prometheus + MLflow)** — real Prometheus exposition endpoint (`/metrics`), MLflow experiment tracking (local DB + optional remote `MLFLOW_TRACKING_URI`), and dedicated **Observability** tab in the UI.
8. **Production Docker Stack** — `docker-compose.yml` with **PostgreSQL + PostGIS** (`docker/init_postgis.sql`), **Prometheus** (`docker/prometheus.yml`), **MLflow**, and the FastAPI backend.

> ⚠️ College project demo. This app does **not** contact real emergency services. In a real emergency, call **112**.

## Quick Start (One Command — Runs Frontend + Backend)

From inside `SentinelHer/`:

```powershell
# Option 1 — Double-click start.bat (Windows)
# Option 2 — Terminal:
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

Then open:
- **App:** <http://localhost:8000>
- **Interactive API Docs (Swagger):** <http://localhost:8000/docs>
- **Prometheus Metrics:** <http://localhost:8000/metrics>
- **Health Check:** <http://localhost:8000/api/health>

### Demo Operator Credentials (for Triage Queue Decryption & Audit Logs)
- **Email:** `operator@sentinelher.local`
- **Password:** `Sentinel@2026`

## Run the Full Production Stack (PostgreSQL + PostGIS + MLflow + Prometheus)

```bash
docker compose up --build
```
Services started:
- SentinelHer API + UI: <http://localhost:8000>
- PostGIS DB: `localhost:5432`
- MLflow UI: <http://localhost:5000>
- Prometheus UI: <http://localhost:9090>

When run outside Docker without `DATABASE_URL`, the backend **automatically** uses its zero-config SQLite geospatial database (`data/sentinelher.db`) with exact Haversine spatial queries so everything works instantly on any laptop.

## Run Automated End-to-End Tests

```bash
python -m backend.tests.test_api
```

## Project Structure

```text
SentinelHer/
├── backend/
│   ├── config.py              # Settings & env configuration
│   ├── db.py                  # PostGIS detection + SQLite geospatial fallback + seeding
│   ├── main.py                # FastAPI app, middleware (CORS/rate-limit/headers/metrics), static UI
│   ├── schemas.py             # Pydantic v2 models
│   ├── security.py            # AES-256-GCM + RSA-2048-OAEP hybrid crypto, JWT, bcrypt, rate limiter
│   ├── services/
│   │   ├── routing.py         # Geocoding, OSRM proxy, offline safety-aware A*, spatial scoring
│   │   ├── audio.py           # STFT spectral subtraction + Butterworth bandpass + fear cues + Whisper hook
│   │   ├── triage_graph.py    # 6-node LangGraph-compatible SOS triage StateGraph
│   │   └── observability.py   # Prometheus /metrics exporter + MLflow tracker
│   ├── routers/               # auth, routing, reports, contacts, sos, observability, ws
│   ├── tests/test_api.py      # Full end-to-end test suite
│   └── requirements.txt
├── docker/
│   ├── init_postgis.sql       # PostgreSQL + PostGIS schema with GIST indexes
│   └── prometheus.yml         # Prometheus scrape config
├── docker-compose.yml         # Full production stack
├── Dockerfile
├── start.bat / start.sh       # One-click launchers
├── .env.example
├── index.html                 # Full-stack frontend UI
├── css/styles.css
└── js/                        # api.js, audio_client.js, main.js, routing.js, sos.js, crypto.js, storage.js, data.js
```

## API Endpoint Overview

| Group | Method & Path | Purpose |
|---|---|---|
| Observability | `GET /api/health` | Service, DB, crypto, orchestrator & Whisper status |
| Observability | `GET /metrics` | Prometheus text exposition metrics |
| Observability | `GET /api/observability/summary` | Live dashboard metrics + MLflow runs |
| Auth | `POST /api/auth/register` · `POST /api/auth/login` · `GET /api/auth/me` | JWT authentication |
| Auth | `GET /api/auth/operator-public-key` | Operator RSA-2048 public key PEM |
| Routing | `POST /api/routing/plan` | Safest / balanced / shortest walking route |
| Routing | `GET /api/routing/layers` · `/streetlights` · `/crimes` | DB geospatial layers |
| Reports | `GET /api/reports` · `POST /api/reports` · `DELETE /api/reports/{id}` | Live user safety reports |
| Reports | `POST /api/reports/sync` | Sync offline-queued reports |
| Contacts | `GET /api/contacts` · `POST /api/contacts` · `DELETE /api/contacts/{id}` | Trusted emergency contacts |
| SOS & Audio | `POST /api/sos/audio/denoise` | Real STFT + bandpass WAV denoising & fear cues |
| SOS & Triage | `POST /api/sos/dispatch` | Full 6-node SOS triage pipeline (`< 1500 ms` SLA) |
| SOS & Triage | `POST /api/sos/sync` | Sync offline-queued SOS alerts |
| SOS & Triage | `GET /api/sos/alerts` · `DELETE /api/sos/alerts/{id}` | Priority-sorted triage queue |
| SOS & Triage | `POST /api/sos/alerts/{id}/decrypt` | Operator-only RSA unwrap + HMAC check + decrypt |
| SOS & Triage | `PATCH /api/sos/alerts/{id}/status` | `dispatched → acknowledged → resolved` |
| SOS & Triage | `GET /api/sos/audit` | Operator security audit logs |
| Real-time | `WS /ws/triage` | Live triage queue & report updates |

## Honest Real-vs-Simulated Notes (for the Viva)

- **Real & working end-to-end:** FastAPI backend, SQLite/PostGIS schema, safety-aware A* + OSRM routing, live user report impact, real `numpy`/`scipy` STFT DSP audio noise reduction, 6-node LangGraph-compatible triage pipeline, real AES-256-GCM + RSA-2048-OAEP hybrid encryption with HMAC tamper checks, JWT/bcrypt RBAC + audit logs, rate limiting, offline outbox sync, WebSocket live updates, Prometheus `/metrics`, MLflow experiment tracking.
- **Simulated / demo inputs (clearly labelled):** Seeded streetlight & crime coordinates (`simulated-seed`), SMS/authority dispatch (simulated notification payloads — call **112** in a real emergency), acoustic fear score (signal-processing proxy rather than a fine-tuned RAVDESS Whisper v3 model), and optional remote integrations (`faster-whisper`, `langgraph`, `mlflow` server, `GEMINI_API_KEY`, PostgreSQL/PostGIS) which auto-activate when installed/configured.
