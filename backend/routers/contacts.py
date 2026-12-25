"""Emergency trusted contacts management endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException

from backend.db import db, new_id, utc_now_iso
from backend.schemas import ContactCreateRequest

router = APIRouter(prefix="/api/contacts", tags=["Emergency Contacts"])


@router.get("")
def list_contacts() -> dict[str, Any]:
    contacts = db.get_active_contacts()
    return {"count": len(contacts), "contacts": contacts}


@router.post("", status_code=201)
def create_contact(body: ContactCreateRequest) -> dict[str, Any]:
    cid = new_id("contact")
    now = utc_now_iso()
    with db.connect() as conn:
        conn.execute(
            """INSERT INTO emergency_contacts
               (id, user_id, name, phone, relationship, notify_sms, notify_call, created_at)
               VALUES (?, NULL, ?, ?, ?, ?, ?, ?)""",
            (cid, body.name.strip(), body.phone.strip(), body.relationship.strip(), 1 if body.notify_sms else 0, 1 if body.notify_call else 0, now),
        )
    db.log_audit("CONTACT_CREATED", "emergency_contact", cid, detail=body.name.strip())
    return {
        "id": cid,
        "name": body.name.strip(),
        "phone": body.phone.strip(),
        "relationship": body.relationship.strip(),
        "notify_sms": body.notify_sms,
        "notify_call": body.notify_call,
        "created_at": now,
    }


@router.delete("/{contact_id}")
def delete_contact(contact_id: str) -> dict[str, Any]:
    with db.connect() as conn:
        cur = conn.execute("DELETE FROM emergency_contacts WHERE id = ?", (contact_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Emergency contact not found.")
    db.log_audit("CONTACT_DELETED", "emergency_contact", contact_id)
    return {"deleted": True, "id": contact_id}
