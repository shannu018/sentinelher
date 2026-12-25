"""Smart Safe Routing & geospatial layers endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query

from backend.db import PRESET_PLACES, db
from backend.schemas import RoutePlanRequest
from backend.services.routing import geocode, plan_safe_route

router = APIRouter(prefix="/api/routing", tags=["Safe Routing"])


@router.get("/presets")
def list_presets() -> dict[str, Any]:
    return {"places": PRESET_PLACES}


@router.get("/geocode")
async def geocode_endpoint(q: str = Query(..., min_length=1, max_length=200)) -> dict[str, Any]:
    try:
        return await geocode(q)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/plan")
async def plan_route_endpoint(body: RoutePlanRequest) -> dict[str, Any]:
    try:
        return await plan_safe_route(body.from_query, body.to_query, prefer_offline_graph=body.prefer_offline_graph)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/layers")
def get_layers() -> dict[str, Any]:
    streetlights = db.get_all_streetlights()
    crimes = db.get_all_crimes()
    reports = db.get_all_reports()
    return {
        "engine": db.engine_name,
        "counts": {
            "streetlights": len(streetlights),
            "crimeZones": len(crimes),
            "userReports": len(reports),
        },
        "streetlights": streetlights,
        "crimeZones": crimes,
        "reports": reports,
    }


@router.get("/streetlights")
def get_streetlights() -> dict[str, Any]:
    items = db.get_all_streetlights()
    return {"count": len(items), "items": items}


@router.get("/crimes")
def get_crimes() -> dict[str, Any]:
    items = db.get_all_crimes()
    return {"count": len(items), "items": items}
