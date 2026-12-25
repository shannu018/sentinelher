"""Safety reports CRUD & offline outbox sync endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException

from backend.db import db, new_id, utc_now_iso
from backend.routers.ws import ws_hub
from backend.schemas import ReportCreateRequest, ReportSyncRequest
from backend.services.observability import metrics
from backend.services.routing import geocode

router = APIRouter(prefix="/api/reports", tags=["Safety Reports"])


@router.get("")
def list_reports() -> dict[str, Any]:
    reports = db.get_all_reports()
    return {"count": len(reports), "reports": reports}


@router.post("", status_code=201)
async def create_report(body: ReportCreateRequest) -> dict[str, Any]:
    lat, lng = body.lat, body.lng
    if lat is None or lng is None:
        try:
            geo = await geocode(body.place)
            lat, lng = geo["lat"], geo["lng"]
        except ValueError:
            lat, lng = None, None

    report_id = body.id or new_id("report")
    now = utc_now_iso()
    with db.connect() as conn:
        conn.execute(
            """INSERT OR REPLACE INTO safety_reports
               (id, place, lat, lng, type, severity, description, demo, synced_from_offline, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)""",
            (report_id, body.place.strip(), lat, lng, body.type.strip(), body.severity, body.description.strip(), 1 if body.demo else 0, now),
        )
    metrics.inc_report()
    report = {
        "id": report_id,
        "place": body.place.strip(),
        "lat": lat,
        "lng": lng,
        "type": body.type.strip(),
        "severity": body.severity,
        "description": body.description.strip(),
        "demo": body.demo,
        "synced_from_offline": False,
        "createdAt": now,
        "created_at": now,
    }
    db.log_audit("REPORT_CREATED", "safety_report", report_id, detail=f"{body.type} at {body.place}")
    await ws_hub.broadcast("report.created", report)
    return report


@router.post("/sync")
async def sync_offline_reports(body: ReportSyncRequest) -> dict[str, Any]:
    synced = 0
    for item in body.reports:
        now = item.created_at or utc_now_iso()
        with db.connect() as conn:
            conn.execute(
                """INSERT OR IGNORE INTO safety_reports
                   (id, place, lat, lng, type, severity, description, demo, synced_from_offline, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)""",
                (item.id, item.place.strip(), item.lat, item.lng, item.type.strip(), item.severity, item.description.strip(), 1 if item.demo else 0, now),
            )
            if conn.total_changes > 0:
                synced += 1
    if synced:
        await ws_hub.broadcast("report.synced", {"synced": synced})
    return {"synced": synced, "total": len(db.get_all_reports())}


@router.delete("/{report_id}")
async def delete_report(report_id: str) -> dict[str, Any]:
    with db.connect() as conn:
        cur = conn.execute("DELETE FROM safety_reports WHERE id = ?", (report_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Safety report not found.")
    db.log_audit("REPORT_DELETED", "safety_report", report_id)
    await ws_hub.broadcast("report.deleted", {"id": report_id})
    return {"deleted": True, "id": report_id}
