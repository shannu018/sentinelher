"""Pydantic v2 request/response schemas for SentinelHer API."""

from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------
class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=4, max_length=160)
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    phone: str = Field(default="", max_length=32)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=160)
    password: str = Field(..., min_length=1, max_length=128)


class UserPublic(BaseModel):
    id: str
    email: str
    full_name: str
    role: Literal["citizen", "operator"]
    phone: str = ""
    created_at: str


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_seconds: int
    user: UserPublic


# ---------------------------------------------------------------------------
# Routing & Geospatial Data
# ---------------------------------------------------------------------------
class LatLng(BaseModel):
    lat: float = Field(..., ge=-90.0, le=90.0)
    lng: float = Field(..., ge=-180.0, le=180.0)


class PlaceResult(LatLng):
    name: str
    source: str = "preset"


class RoutePlanRequest(BaseModel):
    from_query: str = Field(..., min_length=1, max_length=200)
    to_query: str = Field(..., min_length=1, max_length=200)
    prefer_offline_graph: bool = False


class ReportCreateRequest(BaseModel):
    id: Optional[str] = Field(default=None, max_length=80)
    place: str = Field(..., min_length=2, max_length=200)
    lat: Optional[float] = Field(default=None, ge=-90.0, le=90.0)
    lng: Optional[float] = Field(default=None, ge=-180.0, le=180.0)
    type: str = Field(..., min_length=2, max_length=80)
    severity: int = Field(..., ge=1, le=5)
    description: str = Field(default="", max_length=1000)
    demo: bool = False


class OutboxReportSyncItem(BaseModel):
    id: str
    place: str
    lat: Optional[float] = None
    lng: Optional[float] = None
    type: str
    severity: int = Field(default=3, ge=1, le=5)
    description: str = ""
    created_at: Optional[str] = None
    demo: bool = False


class ReportSyncRequest(BaseModel):
    reports: list[OutboxReportSyncItem]


# ---------------------------------------------------------------------------
# Emergency Contacts
# ---------------------------------------------------------------------------
class ContactCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    phone: str = Field(..., min_length=6, max_length=32)
    relationship: str = Field(default="Family", max_length=60)
    notify_sms: bool = True
    notify_call: bool = False


# ---------------------------------------------------------------------------
# SOS & Triage
# ---------------------------------------------------------------------------
class LocationInput(BaseModel):
    lat: float = Field(..., ge=-90.0, le=90.0)
    lng: float = Field(..., ge=-180.0, le=180.0)
    label: str = Field(default="Live location", max_length=200)


class SosDispatchRequest(BaseModel):
    id: Optional[str] = Field(default=None, max_length=80)
    transcript: str = Field(default="", max_length=4000)
    audio_base64: Optional[str] = Field(default=None, description="Optional base64-encoded WAV audio")
    location: Optional[LocationInput] = None
    source: Literal["text", "speech", "audio_upload", "demo_script", "offline_outbox"] = "text"
    was_queued_offline: bool = False
    trusted_contact_override: Optional[str] = Field(default=None, max_length=32)


class SosStatusUpdateRequest(BaseModel):
    status: Literal["dispatched", "acknowledged", "resolved"]
    note: str = Field(default="", max_length=500)


class OutboxSosSyncItem(BaseModel):
    id: str
    transcript: Optional[str] = None
    extraction: Optional[dict[str, Any]] = None
    location: Optional[LocationInput] = None
    encrypted: Optional[dict[str, Any]] = None
    dispatch_ms: Optional[int] = None
    created_at: Optional[str] = None


class SosSyncRequest(BaseModel):
    items: list[OutboxSosSyncItem]
