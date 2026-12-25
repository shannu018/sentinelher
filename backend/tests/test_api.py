"""Comprehensive end-to-end tests for SentinelHer FastAPI backend."""

from __future__ import annotations

import base64
import io
import math
import os
import tempfile
import wave
from pathlib import Path

# Isolate test DB and keys inside a temporary directory
_TMP_DIR = tempfile.mkdtemp(prefix="sentinelher_test_")
os.environ["SENTINELHER_DATA_DIR"] = _TMP_DIR
os.environ["SENTINELHER_SQLITE_PATH"] = str(Path(_TMP_DIR) / "test.db")
os.environ["SENTINELHER_RSA_KEY_PATH"] = str(Path(_TMP_DIR) / "test_rsa.pem")
os.environ["SENTINELHER_EXTERNAL_ROUTING"] = "false"  # Deterministic offline A* tests

from fastapi.testclient import TestClient  # noqa: E402

from backend.config import settings  # noqa: E402
from backend.main import app  # noqa: E402

client = TestClient(app)


def _make_noisy_wav_bytes(duration_sec: float = 1.5, sr: int = 16000) -> bytes:
    """Create synthetic noisy voice-band PCM WAV bytes."""
    import numpy as np

    n = int(sr * duration_sec)
    t = np.linspace(0, duration_sec, n, endpoint=False)
    rng = np.random.default_rng(42)
    hum = 0.20 * np.sin(2 * math.pi * 90 * t)
    noise = rng.normal(0, 0.08, n)
    burst = ((t > 0.3) & (t < 0.7)) | ((t > 0.9) & (t < 1.3))
    speech = np.where(burst, 0.55 * np.sin(2 * math.pi * 850 * t), 0.0)
    pcm = np.clip((hum + noise + speech) * 32767, -32768, 32767).astype(np.int16)

    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(pcm.tobytes())
    return buf.getvalue()


def test_frontend_and_health() -> None:
    home = client.get("/")
    assert home.status_code == 200
    assert "SentinelHer" in home.text

    health = client.get("/api/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "ok"
    assert "AES-256-GCM+RSA-2048-OAEP-SHA256" in body["crypto"]
    assert body["sosSlaTargetMs"] == 1500
    # Security headers present
    assert health.headers.get("X-Content-Type-Options") == "nosniff"
    assert health.headers.get("X-Frame-Options") == "DENY"


def test_safe_routing_and_layers() -> None:
    layers = client.get("/api/routing/layers")
    assert layers.status_code == 200
    ldata = layers.json()
    assert ldata["counts"]["streetlights"] > 0
    assert ldata["counts"]["crimeZones"] > 0
    assert ldata["counts"]["userReports"] >= 2

    plan = client.post(
        "/api/routing/plan",
        json={"from_query": "Tarnaka, Hyderabad", "to_query": "Uppal, Hyderabad", "prefer_offline_graph": True},
    )
    assert plan.status_code == 200
    pdata = plan.json()
    assert pdata["safest"]["safety"] > pdata["shortest"]["safety"]
    assert pdata["safest"]["distanceKm"] != pdata["shortest"]["distanceKm"]
    assert pdata["safest"]["profileLabel"] == "Safest A*"
    assert pdata["shortest"]["profileLabel"] == "Shortest A*"
    assert len(pdata["safest"]["path"]) >= 5
    assert len(pdata["safest"]["steps"]) >= 2


def test_reports_crud_and_offline_sync() -> None:
    created = client.post(
        "/api/reports",
        json={
            "place": "Habsiguda, Hyderabad",
            "type": "Poor lighting",
            "severity": 5,
            "description": "Test dark alley report",
        },
    )
    assert created.status_code == 201
    rid = created.json()["id"]
    assert created.json()["lat"] is not None

    listed = client.get("/api/reports")
    assert any(r["id"] == rid for r in listed.json()["reports"])

    sync = client.post(
        "/api/reports/sync",
        json={
            "reports": [
                {
                    "id": "offline-rep-1",
                    "place": "Nagole, Hyderabad",
                    "lat": 17.3712,
                    "lng": 78.5594,
                    "type": "Broken streetlight",
                    "severity": 4,
                    "description": "Queued offline",
                }
            ]
        },
    )
    assert sync.status_code == 200
    assert sync.json()["synced"] == 1

    assert client.delete(f"/api/reports/{rid}").status_code == 200
    assert client.delete("/api/reports/offline-rep-1").status_code == 200


def test_emergency_contacts_crud() -> None:
    c = client.post(
        "/api/contacts",
        json={"name": "Priya", "phone": "+919876543210", "relationship": "Sister", "notify_sms": True},
    )
    assert c.status_code == 201
    cid = c.json()["id"]
    assert any(x["id"] == cid for x in client.get("/api/contacts").json()["contacts"])
    assert client.delete(f"/api/contacts/{cid}").status_code == 200


def test_audio_dsp_noise_reduction() -> None:
    wav = _make_noisy_wav_bytes()
    res = client.post(
        "/api/sos/audio/denoise",
        files={"file": ("noisy_sos.wav", wav, "audio/wav")},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["snr_after_db"] >= data["snr_before_db"]
    assert 0.0 <= data["acoustic_fear_score"] <= 1.0
    assert data["denoised_wav_base64"]
    decoded = base64.b64decode(data["denoised_wav_base64"])
    assert decoded[:4] == b"RIFF"


def test_sos_full_pipeline_encryption_auth_and_audit() -> None:
    wav_b64 = base64.b64encode(_make_noisy_wav_bytes()).decode("ascii")
    dispatch = client.post(
        "/api/sos/dispatch",
        json={
            "transcript": "Activate Shield! Two men are following me near Habsiguda metro station, I am terrified and need help urgently!",
            "audio_base64": wav_b64,
            "location": {"lat": 17.4075, "lng": 78.5419, "label": "Habsiguda Metro"},
            "source": "audio_upload",
        },
    )
    assert dispatch.status_code == 201
    d = dispatch.json()
    alert_id = d["alert"]["id"]
    assert d["slaMet"] is True
    assert d["dispatchMs"] < 1500
    assert d["alert"]["priority"] == "P1"
    assert d["alert"]["extraction"]["wakeCommand"] == "ACTIVATE_SHIELD"
    assert d["alert"]["extraction"]["mentionedPlace"] == "Habsiguda"
    assert d["alert"]["extraction"]["people"] == "two men"
    assert len(d["alert"]["workflowTrace"]) == 6
    assert d["alert"]["encrypted"]["scheme"] == "AES-256-GCM+RSA-2048-OAEP-SHA256"
    assert d["alert"]["audioMetrics"]["snr_after_db"] >= d["alert"]["audioMetrics"]["snr_before_db"]

    # Unauthorized list, get, decrypt, and delete must be rejected (401)
    assert client.get("/api/sos/alerts").status_code == 401
    assert client.get(f"/api/sos/alerts/{alert_id}").status_code == 401
    assert client.delete(f"/api/sos/alerts/{alert_id}").status_code == 401
    assert client.get("/api/sos/audit").status_code == 401
    unauth = client.post(f"/api/sos/alerts/{alert_id}/decrypt")
    assert unauth.status_code == 401

    # Citizen role cannot list/decrypt/delete alerts (403)
    cit_reg = client.post(
        "/api/auth/register",
        json={
            "email": "citizen@test.local",
            "full_name": "Test Citizen",
            "password": "StrongPassword123",
        },
    )
    assert cit_reg.status_code == 201
    cit_headers = {"Authorization": f"Bearer {cit_reg.json()['access_token']}"}
    assert client.get("/api/sos/alerts", headers=cit_headers).status_code == 403
    assert client.delete(f"/api/sos/alerts/{alert_id}", headers=cit_headers).status_code == 403
    assert client.post(f"/api/sos/alerts/{alert_id}/decrypt", headers=cit_headers).status_code == 403

    # Operator login succeeds & /api/auth/me works
    op_login = client.post(
        "/api/auth/login",
        json={
            "email": settings.demo_operator_email,
            "password": settings.demo_operator_password,
        },
    )
    assert op_login.status_code == 200
    op_headers = {"Authorization": f"Bearer {op_login.json()['access_token']}"}
    me = client.get("/api/auth/me", headers=op_headers)
    assert me.status_code == 200
    assert me.json()["role"] == "operator"
    # Operator CAN list alerts
    listed = client.get("/api/sos/alerts", headers=op_headers)
    assert listed.status_code == 200
    assert any(a["id"] == alert_id for a in listed.json()["alerts"])

    dec = client.post(f"/api/sos/alerts/{alert_id}/decrypt", headers=op_headers)
    assert dec.status_code == 200
    assert dec.json()["integrityVerified"] is True
    assert "Habsiguda" in dec.json()["packet"]["transcript"]

    # Status transitions: dispatched -> acknowledged -> resolved
    ack = client.patch(
        f"/api/sos/alerts/{alert_id}/status",
        json={"status": "acknowledged", "note": "Unit notified"},
        headers=op_headers,
    )
    assert ack.status_code == 200
    assert ack.json()["status"] == "acknowledged"

    resolved = client.patch(
        f"/api/sos/alerts/{alert_id}/status",
        json={"status": "resolved", "note": "User confirmed safe"},
        headers=op_headers,
    )
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "resolved"

    # Audit log contains decrypt & status update entries
    audit = client.get("/api/sos/audit", headers=op_headers)
    assert audit.status_code == 200
    actions = {row["action"] for row in audit.json()["logs"]}
    assert "SOS_DECRYPTED" in actions
    assert "SOS_STATUS_UPDATED" in actions

    # Tamper detection check on hybrid crypto directly
    from backend.security import envelope_crypto
    tampered = dict(d["alert"]["encrypted"])
    tampered["ciphertext"] = base64.b64encode(b"tampered-bytes").decode("ascii")
    try:
        envelope_crypto.decrypt_packet(tampered)
        raise AssertionError("Tampered ciphertext must fail verification!")
    except ValueError:
        pass


def test_offline_sos_sync_and_observability() -> None:
    sync = client.post(
        "/api/sos/sync",
        json={
            "items": [
                {
                    "id": "offline-sos-001",
                    "transcript": "Auto driver took wrong route near Uppal",
                    "location": {"lat": 17.3984, "lng": 78.5583, "label": "Uppal"},
                }
            ]
        },
    )
    assert sync.status_code == 200
    assert sync.json()["synced"] == 1
    # Unauthenticated GET must return 401; operator GET succeeds
    assert client.get("/api/sos/alerts/offline-sos-001").status_code == 401
    op_login = client.post(
        "/api/auth/login",
        json={"email": settings.demo_operator_email, "password": settings.demo_operator_password},
    )
    op_headers = {"Authorization": f"Bearer {op_login.json()['access_token']}"}
    fetched = client.get("/api/sos/alerts/offline-sos-001", headers=op_headers)
    assert fetched.status_code == 200
    assert fetched.json()["wasQueuedOffline"] is True
    # Operator delete succeeds
    assert client.delete("/api/sos/alerts/offline-sos-001", headers=op_headers).status_code == 200

    # Prometheus metrics format check
    prom = client.get("/metrics")
    assert prom.status_code == 200
    assert "sentinelher_sos_dispatches_total" in prom.text
    assert "sentinelher_sos_sla_met_total" in prom.text
    assert "sentinelher_audio_denoise_runs_total" in prom.text
    assert "sentinelher_http_requests_total" in prom.text

    # MLflow tracking runs check
    ml = client.get("/api/observability/mlflow/runs")
    assert ml.status_code == 200
    assert ml.json()["count"] >= 2

    # Summary endpoint check
    summary = client.get("/api/observability/summary")
    assert summary.status_code == 200
    assert summary.json()["metrics"]["sos_dispatches_total"] >= 2


def test_operator_seeding_idempotent() -> None:
    """Regression test: if operator password hash drifts or role degrades, seed_defaults restores it."""
    from backend.db import db
    from backend.security import hash_password

    with db.connect() as conn:
        conn.execute(
            "UPDATE users SET password_hash = ?, role = 'citizen' WHERE LOWER(email) = ?",
            (hash_password("WrongOldPassword!"), settings.demo_operator_email.lower()),
        )
    # Must fail login before re-seed
    bad = client.post(
        "/api/auth/login",
        json={"email": settings.demo_operator_email, "password": settings.demo_operator_password},
    )
    assert bad.status_code == 401

    # Re-running idempotent seed restores operator role & configured password
    db.seed_defaults()
    good = client.post(
        "/api/auth/login",
        json={"email": settings.demo_operator_email, "password": settings.demo_operator_password},
    )
    assert good.status_code == 200
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {good.json()['access_token']}"})
    assert me.status_code == 200
    assert me.json()["role"] == "operator"


def test_operator_public_key_and_websocket() -> None:
    pk = client.get("/api/auth/operator-public-key")
    assert pk.status_code == 200
    assert "BEGIN PUBLIC KEY" in pk.json()["public_key_pem"]

    with client.websocket_connect("/ws/triage") as ws:
        res = client.post(
            "/api/sos/dispatch",
            json={"transcript": "Help me I feel unsafe near Koti"},
        )
        assert res.status_code == 201
        msg = ws.receive_json()
        assert msg["event"] == "sos.dispatched"
        assert msg["data"]["id"] == res.json()["alert"]["id"]


def test_pwa_assets() -> None:
    manifest = client.get("/manifest.json")
    assert manifest.status_code == 200
    assert "application/manifest+json" in manifest.headers.get("content-type", "")
    mdata = manifest.json()
    assert mdata["display"] == "standalone"
    assert len(mdata["icons"]) >= 3
    assert len(mdata["shortcuts"]) >= 2

    sw = client.get("/sw.js")
    assert sw.status_code == 200
    assert sw.headers.get("Service-Worker-Allowed") == "/"

    icon192 = client.get("/icons/icon-192.png")
    assert icon192.status_code == 200
    assert icon192.headers.get("content-type") == "image/png"

    icon512 = client.get("/icons/icon-512.png")
    assert icon512.status_code == 200
    assert icon512.headers.get("content-type") == "image/png"

    fav = client.get("/favicon.ico")
    assert fav.status_code == 200

    al = client.get("/.well-known/assetlinks.json")
    assert al.status_code == 200
    assert "application/json" in al.headers.get("content-type", "")
    assert al.json()[0]["target"]["package_name"] == "com.sentinelher.app"


if __name__ == "__main__":
    tests = [
        test_frontend_and_health,
        test_pwa_assets,
        test_safe_routing_and_layers,
        test_reports_crud_and_offline_sync,
        test_emergency_contacts_crud,
        test_audio_dsp_noise_reduction,
        test_sos_full_pipeline_encryption_auth_and_audit,
        test_offline_sos_sync_and_observability,
        test_operator_seeding_idempotent,
        test_operator_public_key_and_websocket,
    ]
    for t in tests:
        t()
        print(f"PASS: {t.__name__}")
    print(f"\nALL {len(tests)} TEST SUITES PASSED!")
