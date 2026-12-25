"""SOS dispatch, audio DSP denoising, triage queue, operator decryption & audit endpoints."""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile

from backend.db import db, utc_now_iso
from backend.routers.auth import require_operator
from backend.routers.ws import ws_hub
from backend.schemas import SosDispatchRequest, SosStatusUpdateRequest, SosSyncRequest
from backend.security import envelope_crypto
from backend.services.audio import denoise_and_analyze_wav, detect_wake_command, transcribe_if_whisper_available
from backend.services.observability import metrics
from backend.services.triage_graph import run_sos_triage_workflow

router = APIRouter(prefix="/api/sos", tags=["SOS & Triage"])

STATUS_TRANSITIONS = {
    "dispatched": {"acknowledged", "resolved"},
    "acknowledged": {"resolved"},
    "resolved": set(),
}


@router.post("/audio/denoise")
async def denoise_audio_upload(file: UploadFile = File(...)) -> dict[str, Any]:
    """Accept a WAV file, run real STFT spectral subtraction + Butterworth bandpass filtering."""
    raw = await file.read()
    if len(raw) == 0:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    if len(raw) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="WAV file exceeds 10 MB limit.")
    try:
        result = denoise_and_analyze_wav(raw, return_audio_base64=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Could not process WAV audio: {exc}") from exc

    transcript = transcribe_if_whisper_available(raw)
    result["transcript"] = transcript
    result["wakeCommand"] = detect_wake_command(transcript or "")
    return result


@router.post("/dispatch", status_code=201)
async def dispatch_sos(body: SosDispatchRequest) -> dict[str, Any]:
    loc_dict = body.location.model_dump() if body.location else None
    result = run_sos_triage_workflow(
        alert_id=body.id,
        transcript=body.transcript,
        audio_base64=body.audio_base64,
        location=loc_dict,
        source=body.source,
        was_queued_offline=body.was_queued_offline,
        trusted_contact_override=body.trusted_contact_override,
    )
    await ws_hub.broadcast("sos.dispatched", result["alert"])
    return result


@router.post("/sync")
async def sync_offline_sos(body: SosSyncRequest) -> dict[str, Any]:
    """Re-ingest SOS alerts queued offline so they enter the encrypted triage queue."""
    synced_ids: list[str] = []
    for item in body.items:
        if db.get_alert_by_id(item.id):
            continue
        transcript = item.transcript or (item.extraction or {}).get("threatType") or "Offline-queued emergency SOS."
        loc_dict = item.location.model_dump() if item.location else None
        res = run_sos_triage_workflow(
            alert_id=item.id,
            transcript=transcript,
            location=loc_dict,
            source="offline_outbox",
            was_queued_offline=True,
        )
        synced_ids.append(res["alert"]["id"])
        await ws_hub.broadcast("sos.dispatched", res["alert"])
    return {"synced": len(synced_ids), "alert_ids": synced_ids}


@router.get("/alerts")
def list_alerts(
    status: Optional[str] = Query(default=None),
    operator: dict[str, Any] = Depends(require_operator),
) -> dict[str, Any]:
    alerts = db.get_all_alerts(status_filter=status)
    return {"count": len(alerts), "alerts": alerts}


@router.get("/alerts/{alert_id}")
def get_alert(
    alert_id: str,
    operator: dict[str, Any] = Depends(require_operator),
) -> dict[str, Any]:
    alert = db.get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return alert


@router.post("/alerts/{alert_id}/decrypt")
def decrypt_alert(alert_id: str, operator: dict[str, Any] = Depends(require_operator)) -> dict[str, Any]:
    """Operator-only endpoint: unwraps per-alert AES-256 DEK with server RSA private key and decrypts."""
    alert = db.get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    try:
        packet = envelope_crypto.decrypt_packet(alert["encrypted"])
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Decryption failed: {exc}") from exc

    metrics.inc_decrypt()
    db.log_audit(
        action="SOS_DECRYPTED",
        resource_type="sos_alert",
        resource_id=alert_id,
        actor_id=operator["id"],
        actor_email=operator["email"],
        detail=f"Verified HMAC & unwrapped DEK ({alert['encrypted'].get('key_id')})",
    )
    return {
        "alertId": alert_id,
        "decryptedBy": operator["email"],
        "scheme": alert["encrypted"].get("scheme"),
        "integrityVerified": True,
        "packet": packet,
    }


@router.patch("/alerts/{alert_id}/status")
async def update_alert_status(
    alert_id: str,
    body: SosStatusUpdateRequest,
    operator: dict[str, Any] = Depends(require_operator),
) -> dict[str, Any]:
    alert = db.get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    current = alert["status"]
    if body.status != current and body.status not in STATUS_TRANSITIONS.get(current, set()):
        raise HTTPException(status_code=400, detail=f"Invalid transition: {current} -> {body.status}")

    now = utc_now_iso()
    with db.connect() as conn:
        conn.execute("UPDATE sos_alerts SET status = ?, updated_at = ? WHERE id = ?", (body.status, now, alert_id))
    updated = db.get_alert_by_id(alert_id) or {}
    db.log_audit(
        action="SOS_STATUS_UPDATED",
        resource_type="sos_alert",
        resource_id=alert_id,
        actor_id=operator["id"],
        actor_email=operator["email"],
        detail=f"{current} -> {body.status}. {body.note}".strip(),
    )
    await ws_hub.broadcast("sos.updated", updated)
    return updated


@router.delete("/alerts/{alert_id}")
async def delete_alert(
    alert_id: str,
    operator: dict[str, Any] = Depends(require_operator),
) -> dict[str, Any]:
    with db.connect() as conn:
        cur = conn.execute("DELETE FROM sos_alerts WHERE id = ?", (alert_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Alert not found.")
    db.log_audit(
        "SOS_DELETED",
        "sos_alert",
        alert_id,
        actor_id=operator["id"],
        actor_email=operator["email"],
    )
    await ws_hub.broadcast("sos.deleted", {"id": alert_id})
    return {"deleted": True, "id": alert_id}


@router.get("/audit")
def list_audit_logs(limit: int = Query(default=40, ge=1, le=200), operator: dict[str, Any] = Depends(require_operator)) -> dict[str, Any]:
    with db.connect() as conn:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return {"count": len(rows), "logs": [dict(r) for r in rows]}
