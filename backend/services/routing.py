"""Smart Safe Routing service.

Combines:
  * Geocoding: preset index + Nominatim OpenStreetMap proxy.
  * Walking route alternatives: OSRM proxy + built-in safety-aware Dijkstra/A*
    road graph fallback covering Hyderabad corridors (works 100% offline).
  * Geospatial safety scoring: queries DB streetlight coverage, crime risk
    incidents, and live user reports with weights:
      45% streetlight coverage + 35% low crime risk + 20% few user reports.
"""

from __future__ import annotations

import heapq
import math
from typing import Any, Optional

import httpx

from backend.config import settings
from backend.db import PRESET_PLACES, db, haversine_km
from backend.services.observability import metrics, mlflow_tracker

# Built-in corridor graph for offline / deterministic safety-aware A* pathfinding
_GRAPH_NODES: dict[str, tuple[float, float, str]] = {
    "tarnaka": (17.4273, 78.5447, "Tarnaka"),
    "secunderabad": (17.4399, 78.4983, "Secunderabad"),
    "mettuguda": (17.4352, 78.5194, "Mettuguda"),
    "ou_north": (17.4198, 78.5321, "OU North Gate"),
    "ou": (17.4126, 78.5285, "Osmania University"),
    "habsiguda": (17.4075, 78.5419, "Habsiguda Metro"),
    "nacharam": (17.4286, 78.5704, "Nacharam"),
    "mallapur": (17.4168, 78.5692, "Mallapur Road"),
    "habsiguda_inner": (17.4098, 78.5481, "Habsiguda Inner Lane"),
    "uppal_inner": (17.4021, 78.5546, "Uppal Inner Road"),
    "uppal": (17.3984, 78.5583, "Uppal Ring Road"),
    "ramanathapur": (17.3935, 78.5345, "Ramanathapur"),
    "amberpet": (17.3924, 78.5180, "Amberpet"),
    "nagole": (17.3712, 78.5594, "Nagole"),
    "koti": (17.3850, 78.4867, "Koti"),
    "lb_nagar": (17.3487, 78.5522, "LB Nagar"),
    "charminar": (17.3616, 78.4747, "Charminar"),
}

_GRAPH_EDGES: list[tuple[str, str, str]] = [
    ("secunderabad", "mettuguda", "Secunderabad Main Rd"),
    ("mettuguda", "tarnaka", "Tarnaka Flyover Rd"),
    ("secunderabad", "koti", "Tank Bund Link Rd"),
    ("tarnaka", "ou_north", "OU North Ave"),
    ("ou_north", "ou", "University Campus Rd"),
    ("tarnaka", "habsiguda", "Tarnaka–Habsiguda Main Rd"),
    ("tarnaka", "nacharam", "Nacharam Main Rd"),
    ("nacharam", "mallapur", "Industrial Well-Lit Ave"),
    ("mallapur", "uppal", "Uppal Survey Rd"),
    ("habsiguda", "habsiguda_inner", "Habsiguda Inner Lane"),
    ("habsiguda_inner", "uppal_inner", "Shortcut Alley"),
    ("uppal_inner", "uppal", "Uppal Inner Rd"),
    ("habsiguda", "ou", "OU South Rd"),
    ("habsiguda", "ramanathapur", "Habsiguda–Ramanathapur Rd"),
    ("ramanathapur", "uppal", "Uppal Main Arterial Rd"),
    ("ramanathapur", "amberpet", "Amberpet Rd"),
    ("amberpet", "koti", "Tilak Nagar Rd"),
    ("uppal", "nagole", "Nagole Main Rd"),
    ("nagole", "lb_nagar", "Inner Ring Rd"),
    ("koti", "charminar", "Old City Corridor"),
    ("koti", "lb_nagar", "Dilsukhnagar Main Rd"),
    ("ou", "amberpet", "Vidyanagar Rd"),
]

_ADJ: dict[str, list[tuple[str, float, str]]] = {k: [] for k in _GRAPH_NODES}
for _u, _v, _road in _GRAPH_EDGES:
    _d = haversine_km(_GRAPH_NODES[_u][0], _GRAPH_NODES[_u][1], _GRAPH_NODES[_v][0], _GRAPH_NODES[_v][1])
    _ADJ[_u].append((_v, _d, _road))
    _ADJ[_v].append((_u, _d, _road))


async def geocode(query: str) -> dict[str, Any]:
    q = query.strip().lower()
    for p in PRESET_PLACES:
        if p["name"].lower() == q or p["name"].lower().startswith(q) or q in p["name"].lower():
            return {**p, "source": "preset"}

    if settings.enable_external_routing:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                res = await client.get(
                    "https://nominatim.openstreetmap.org/search",
                    params={"format": "jsonv2", "limit": 1, "q": query},
                    headers={"User-Agent": "SentinelHer-SafetyRouter/2.0 (Academic Demo)"},
                )
                res.raise_for_status()
                items = res.json()
                if items:
                    return {
                        "name": ", ".join(items[0]["display_name"].split(",")[:2]),
                        "lat": float(items[0]["lat"]),
                        "lng": float(items[0]["lon"]),
                        "source": "nominatim",
                    }
        except Exception:
            pass

    raise ValueError(f"Could not resolve place “{query}”. Try a preset like Tarnaka, Habsiguda, Uppal, Nagole, or Secunderabad.")


def _nearest_node(lat: float, lng: float) -> str:
    return min(
        _GRAPH_NODES.keys(),
        key=lambda nid: haversine_km(lat, lng, _GRAPH_NODES[nid][0], _GRAPH_NODES[nid][1]),
    )


def _point_safety_factors(
    lat: float,
    lng: float,
    streetlights: list[dict[str, Any]],
    crimes: list[dict[str, Any]],
    reports: list[dict[str, Any]],
) -> tuple[float, float, float]:
    """Compute (streetlight_coverage, crime_risk, report_penalty) for a coordinate from DB layers."""
    # Nearest streetlights within 800m weighted by inverse distance
    light_wsum = 0.0
    light_vsum = 0.0
    for s in streetlights:
        d = haversine_km(lat, lng, s["lat"], s["lng"])
        if d < 0.85:
            w = 1.0 - d / 0.85
            effective = s["coverage"] if s["working"] else max(10, s["coverage"] * 0.35)
            light_vsum += effective * w
            light_wsum += w
    streetlight = (light_vsum / light_wsum) if light_wsum > 0 else 58.0

    # Nearby crime incidents within 900m
    crime_risk = 12.0
    for c in crimes:
        d = haversine_km(lat, lng, c["lat"], c["lng"])
        if d < 0.9:
            crime_risk += c["risk_score"] * 0.55 * (1.0 - d / 0.9)
    crime_risk = min(100.0, crime_risk)

    # Real user safety reports within 450m
    report_penalty = 0.0
    for r in reports:
        if r.get("lat") is None or r.get("lng") is None:
            continue
        d = haversine_km(lat, lng, r["lat"], r["lng"])
        if d < 0.45:
            report_penalty += (r.get("severity", 3) * 8.0) * (1.0 - d / 0.45)
    report_penalty = min(100.0, report_penalty)

    return streetlight, crime_risk, report_penalty


def _build_dijkstra_route(
    start_node: str,
    goal_node: str,
    safety_alpha: float,
    streetlights: list[dict[str, Any]],
    crimes: list[dict[str, Any]],
    reports: list[dict[str, Any]],
    label: str,
) -> Optional[dict[str, Any]]:
    """Run safety-aware A* pathfinding minimizing distance * (1 + safety_alpha * danger)."""
    pq: list[tuple[float, float, str, list[str], list[tuple[str, float]]]] = []
    heapq.heappush(pq, (0.0, 0.0, start_node, [start_node], []))
    best_cost: dict[str, float] = {start_node: 0.0}

    goal_lat, goal_lng, _ = _GRAPH_NODES[goal_node]

    while pq:
        f_cost, g_cost, u, path_nodes, edge_meta = heapq.heappop(pq)
        if u == goal_node:
            # Interpolate smoothly along road edges for rich map display
            poly: list[dict[str, float]] = []
            steps: list[dict[str, Any]] = []
            total_km = 0.0
            for i, (road_name, dist_km) in enumerate(edge_meta):
                a_lat, a_lng, _ = _GRAPH_NODES[path_nodes[i]]
                b_lat, b_lng, b_label = _GRAPH_NODES[path_nodes[i + 1]]
                total_km += dist_km
                sub_steps = max(4, int(dist_km / 0.25))
                for s_idx in range(sub_steps):
                    t = s_idx / sub_steps
                    poly.append({"lat": round(a_lat + (b_lat - a_lat) * t, 6), "lng": round(a_lng + (b_lng - a_lng) * t, 6)})
                if i == 0:
                    steps.append({"instruction": f"Start walking along {road_name} toward {b_label}", "distanceM": int(dist_km * 1000), "name": road_name})
                else:
                    steps.append({"instruction": f"Continue onto {road_name} toward {b_label}", "distanceM": int(dist_km * 1000), "name": road_name})
            end_lat, end_lng, end_label = _GRAPH_NODES[goal_node]
            poly.append({"lat": end_lat, "lng": end_lng})
            steps.append({"instruction": f"Arrive at {end_label}", "distanceM": 0, "name": ""})
            return {
                "path": poly,
                "distanceKm": round(total_km, 3),
                "durationMin": max(1, round((total_km / 4.8) * 60)),
                "steps": steps,
                "engine": "sentinelher-astar-graph",
                "profileLabel": label,
            }

        for v, dist_km, _road_name in _ADJ.get(u, []):
            # Sample 3 interior points along each edge so reports/risk zones anywhere on the edge count
            a_lat, a_lng, _ = _GRAPH_NODES[u]
            b_lat, b_lng, _ = _GRAPH_NODES[v]
            seg_safety_sum = 0.0
            for frac in (0.25, 0.5, 0.75):
                s_lat = a_lat + (b_lat - a_lat) * frac
                s_lng = a_lng + (b_lng - a_lng) * frac
                light, crime, rep_pen = _point_safety_factors(s_lat, s_lng, streetlights, crimes, reports)
                seg_safety_sum += (
                    settings.weight_streetlight * light
                    + settings.weight_crime * (100.0 - crime)
                    + settings.weight_reports * (100.0 - rep_pen)
                )
            seg_safety = seg_safety_sum / 3.0
            danger = max(0.0, (100.0 - seg_safety) / 100.0)
            if safety_alpha <= 0.0:
                edge_cost = dist_km
                h_est = haversine_km(_GRAPH_NODES[v][0], _GRAPH_NODES[v][1], goal_lat, goal_lng)
            else:
                # Nonlinear risk multiplier ensures genuinely safer corridors beat risky shortcuts
                risk_multiplier = 1.0 + safety_alpha * (danger * 2.5 + (danger ** 2) * 14.0)
                edge_cost = dist_km * risk_multiplier
                h_est = 0.0  # Exact Dijkstra when optimizing safety-weighted cost
            new_g = g_cost + edge_cost
            if new_g < best_cost.get(v, math.inf):
                best_cost[v] = new_g
                heapq.heappush(pq, (new_g + h_est, new_g, v, path_nodes + [v], edge_meta + [(_road_name, dist_km)]))
    return None


def _sample_path(path: list[dict[str, float]], max_samples: int = 40) -> list[dict[str, float]]:
    if len(path) <= max_samples:
        return path
    step = (len(path) - 1) / (max_samples - 1)
    return [path[round(i * step)] for i in range(max_samples)]


def score_route(
    route: dict[str, Any],
    streetlights: list[dict[str, Any]],
    crimes: list[dict[str, Any]],
    reports: list[dict[str, Any]],
) -> dict[str, Any]:
    samples = _sample_path(route["path"], 40)
    light_total = 0.0
    crime_total = 0.0
    penalty_total = 0.0
    details: list[dict[str, Any]] = []

    for pt in samples:
        light, crime, penalty = _point_safety_factors(pt["lat"], pt["lng"], streetlights, crimes, reports)
        light_total += light
        crime_total += crime
        penalty_total += penalty
        details.append(
            {
                "lat": pt["lat"],
                "lng": pt["lng"],
                "streetlight": round(light),
                "crimeRisk": round(crime),
                "reportPenalty": round(penalty),
            }
        )

    n = max(1, len(samples))
    avg_light = light_total / n
    avg_crime = crime_total / n
    avg_penalty = penalty_total / n
    safety = round(
        settings.weight_streetlight * avg_light
        + settings.weight_crime * (100.0 - avg_crime)
        + settings.weight_reports * (100.0 - avg_penalty)
    )
    safety = max(0, min(100, safety))

    return {
        **route,
        "safety": safety,
        "avgStreetlight": round(avg_light),
        "avgCrimeRisk": round(avg_crime),
        "avgReportPenalty": round(avg_penalty),
        "segmentDetails": details,
    }


def _describe_osrm_step(step: dict[str, Any]) -> str:
    man = step.get("maneuver") or {}
    m_type = man.get("type", "continue")
    mod = man.get("modifier", "")
    name = step.get("name", "")
    road = f" onto {name}" if name else ""
    if m_type == "depart":
        return f"Start walking{road}"
    if m_type == "arrive":
        return "Arrive at your destination"
    if m_type == "turn":
        return f"Turn {mod}{road}".replace("  ", " ").strip()
    if m_type in ("roundabout", "rotary"):
        return f"Take the roundabout{road}"
    return f"{m_type.capitalize()}{road}"


async def _fetch_osrm_alternatives(origin: dict[str, Any], dest: dict[str, Any]) -> list[dict[str, Any]]:
    if not settings.enable_external_routing:
        return []
    coords = f"{origin['lng']},{origin['lat']};{dest['lng']},{dest['lat']}"
    endpoints = [
        f"https://routing.openstreetmap.de/routed-foot/route/v1/driving/{coords}?overview=full&geometries=geojson&alternatives=3&steps=true",
        f"https://router.project-osrm.org/route/v1/foot/{coords}?overview=full&geometries=geojson&alternatives=3&steps=true",
    ]
    async with httpx.AsyncClient(timeout=6.0) as client:
        for url in endpoints:
            try:
                res = await client.get(url)
                if res.status_code != 200:
                    continue
                data = res.json()
                if data.get("code") != "Ok" or not data.get("routes"):
                    continue
                routes = []
                for r in data["routes"]:
                    poly = [{"lat": lat, "lng": lng} for lng, lat in r["geometry"]["coordinates"]]
                    steps = []
                    for s in r.get("legs", [{}])[0].get("steps", []):
                        if s.get("distance", 0) > 0 or s.get("maneuver", {}).get("type") == "arrive":
                            steps.append(
                                {
                                    "instruction": _describe_osrm_step(s),
                                    "distanceM": round(s.get("distance", 0)),
                                    "name": s.get("name", ""),
                                }
                            )
                    dist_km = r["distance"] / 1000.0
                    routes.append(
                        {
                            "path": poly,
                            "distanceKm": round(dist_km, 3),
                            "durationMin": max(1, round((dist_km / 4.8) * 60)),
                            "steps": steps,
                            "engine": "osrm-foot-routing",
                        }
                    )
                return routes
            except Exception:
                continue
    return []


async def plan_safe_route(from_query: str, to_query: str, prefer_offline_graph: bool = False) -> dict[str, Any]:
    metrics.inc_route()
    origin = await geocode(from_query)
    dest = await geocode(to_query)

    streetlights = db.get_all_streetlights()
    crimes = db.get_all_crimes()
    reports = db.get_all_reports()

    candidates: list[dict[str, Any]] = []
    routing_engine = "osrm-foot-routing"

    if not prefer_offline_graph:
        candidates = await _fetch_osrm_alternatives(origin, dest)

    # Always supplement with our safety-aware A* corridor graph if offline or fewer than 2 alternatives
    if not candidates:
        routing_engine = "sentinelher-astar-graph (offline)"
    start_n = _nearest_node(origin["lat"], origin["lng"])
    end_n = _nearest_node(dest["lat"], dest["lng"])
    if start_n != end_n and (not candidates or len(candidates) < 2):
        for alpha, lbl in [(0.0, "Shortest A*"), (1.2, "Balanced A*"), (4.0, "Safest A*")]:
            r = _build_dijkstra_route(start_n, end_n, alpha, streetlights, crimes, reports, lbl)
            if r:
                candidates.append(r)

    if not candidates:
        # Direct minimal fallback for very close points
        d_km = max(0.05, haversine_km(origin["lat"], origin["lng"], dest["lat"], dest["lng"]))
        candidates.append(
            {
                "path": [
                    {"lat": origin["lat"], "lng": origin["lng"]},
                    {"lat": dest["lat"], "lng": dest["lng"]},
                ],
                "distanceKm": round(d_km, 3),
                "durationMin": max(1, round((d_km / 4.8) * 60)),
                "steps": [
                    {"instruction": f"Walk toward {dest['name']}", "distanceM": int(d_km * 1000), "name": ""},
                    {"instruction": "Arrive at destination", "distanceM": 0, "name": ""},
                ],
                "engine": "direct-fallback",
            }
        )

    # Deduplicate near-identical paths
    unique: list[dict[str, Any]] = []
    for alt in candidates:
        sig = (round(alt["distanceKm"], 2), len(alt["path"]))
        if not any((round(u["distanceKm"], 2), len(u["path"])) == sig for u in unique):
            unique.append(alt)

    scored = [score_route(r, streetlights, crimes, reports) for r in unique]
    shortest = min(scored, key=lambda r: r["distanceKm"])
    safest = max(scored, key=lambda r: (r["safety"], -r["distanceKm"]))

    # Pick a balanced route if distinct from both
    balanced = None
    if len(scored) >= 3:
        balanced = max(
            scored,
            key=lambda r: (r["safety"] * 0.6) - (r["distanceKm"] * 10.0),
        )
        if balanced is safest or balanced is shortest:
            balanced = None

    # Assign accurate profile labels after final selection
    is_graph = "astar" in routing_engine or all("astar" in r.get("engine", "") for r in scored)
    shortest["profileLabel"] = "Shortest A*" if is_graph else "Shortest Route"
    safest["profileLabel"] = (
        ("Safest A*" if is_graph else "Safest Route")
        if safest is not shortest
        else ("Safest & Shortest A*" if is_graph else "Safest & Shortest Route")
    )
    if balanced is not None:
        balanced["profileLabel"] = "Balanced A*" if is_graph else "Balanced Route"

    mlflow_tracker.log_run(
        run_name="safe-route-plan",
        params={"from": origin["name"], "to": dest["name"], "engine": routing_engine},
        metrics={
            "alternatives_compared": len(scored),
            "safest_score": safest["safety"],
            "shortest_score": shortest["safety"],
            "safest_distance_km": safest["distanceKm"],
            "reports_active": len(reports),
        },
        tags={"workflow": "smart-safe-routing"},
    )

    return {
        "from": origin,
        "to": dest,
        "engine": routing_engine,
        "weights": {
            "streetlight": settings.weight_streetlight,
            "crime": settings.weight_crime,
            "reports": settings.weight_reports,
        },
        "dataSummary": {
            "streetlights": len(streetlights),
            "crimeZones": len(crimes),
            "userReports": len(reports),
        },
        "safest": safest,
        "shortest": shortest,
        "balanced": balanced,
        "alternatives": scored,
    }
