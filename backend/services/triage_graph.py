"""LangGraph-compatible SOS Triage StateGraph workflow.

Executes the exact 6-node workflow from Slide 8 of the SentinelHer PPT:
  1. noise_reduction      — DSP STFT denoising + acoustic fear cues (when WAV provided)
  2. speech_to_text       — Whisper hook / transcript passthrough + wake-keyword check
  3. threat_extraction    — Explainable NLP rule engine + optional Gemini enhancement
  4. live_location        — GPS validation + nearest landmark & nearby spatial risk context
  5. encrypt_packet       — Hybrid AES-256-GCM + RSA-2048-OAEP-SHA256 envelope + HMAC
  6. dispatch_and_notify  — Persist alert, build emergency contact notifications, MLflow & Prometheus

If `langgraph` is installed, it compiles and runs via `langgraph.graph.StateGraph`.
Otherwise, it runs through an identical deterministic StateGraph runner in pure Python.
"""

from __future__ import annotations

import base64
import json
import re
import time
from typing import Any, Optional, TypedDict

from backend.config import settings
from backend.db import DEMO_LOCATION, PRESET_PLACES, db, haversine_km, new_id, utc_now_iso
from backend.security import envelope_crypto
from backend.services.audio import (
    denoise_and_analyze_wav,
    detect_wake_command,
    transcribe_if_whisper_available,
    whisper_status,
)
from backend.services.observability import metrics, mlflow_tracker

try:
    from langgraph.graph import END, StateGraph  # type: ignore

    _LANGGRAPH_ENGINE = "langgraph.StateGraph"
except Exception:
    END = "__end__"
    StateGraph = None
    _LANGGRAPH_ENGINE = "python-stategraph-runner (langgraph-compatible)"


def orchestrator_engine() -> str:
    return _LANGGRAPH_ENGINE


THREAT_RULES: list[dict[str, Any]] = [
    {"type": "Physical attack / violence", "patterns": [r"attack", r"hit me", r"beating", r"weapon", r"knife", r"gun", r"grabbed", r"assault"], "base": 4},
    {"type": "Medical emergency", "patterns": [r"fainted", r"bleeding", r"injured", r"chest pain", r"unconscious", r"collapse"], "base": 4},
    {"type": "Being followed / stalked", "patterns": [r"follow", r"stalk", r"behind me", r"chasing"], "base": 3},
    {"type": "Unsafe vehicle / driver", "patterns": [r"driver", r"auto", r"cab", r"taxi", r"wrong route", r"not stopping", r"locked door"], "base": 3},
    {"type": "Harassment / intimidation", "patterns": [r"harass", r"shout", r"blocking", r"threaten", r"abusing", r"touch"], "base": 2},
    {"type": "Feeling unsafe", "patterns": [r"unsafe", r"scared", r"afraid", r"dark", r"alone", r"help"], "base": 1},
]

URGENCY_WORDS: list[tuple[str, int]] = [
    (r"urgent|immediately|right now|quickly|please hurry|fast", 1),
    (r"scared|afraid|terrified|panic|crying", 1),
    (r"alone|no one around|empty|isolated", 1),
    (r"weapon|knife|gun|blood", 2),
]

KNOWN_PLACES = [p["name"].split(",")[0] for p in PRESET_PLACES] + ["metro station", "bus stop", "railway station", "highway", "flyover"]

PEOPLE_PATTERNS = [
    r"\b(two|three|four|five|\d+)\s+(men|boys|people|persons|guys)\b",
    r"\b(a man|one man|a boy|a stranger|the driver|auto driver|cab driver)\b",
    r"\b(group of (?:men|boys|people))\b",
]


def extract_threat_rules(text: str, acoustic_fear_score: Optional[float] = None) -> dict[str, Any]:
    clean = (text or "").strip()
    signals: list[str] = []
    threat_type = "General emergency"
    score = 1

    for rule in THREAT_RULES:
        if any(re.search(p, clean, re.IGNORECASE) for p in rule["patterns"]):
            signals.append(rule["type"])
            if threat_type == "General emergency":
                threat_type = rule["type"]
            score = max(score, rule["base"])

    for pattern, points in URGENCY_WORDS:
        if re.search(pattern, clean, re.IGNORECASE):
            score += points

    # Acoustic fear boost (from Slide 5 literature survey: voice emotion recognition)
    if acoustic_fear_score is not None and acoustic_fear_score >= 0.68:
        score += 1
        signals.append("Elevated acoustic distress cue")

    urgency = "critical" if score >= 5 else "high" if score >= 4 else "medium" if score >= 2 else "low"
    priority = "P1" if score >= 4 else "P2" if score >= 2 else "P3"

    people = "Not stated"
    for pat in PEOPLE_PATTERNS:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            people = m.group(0).lower()
            break

    mentioned_place = next(
        (pl for pl in KNOWN_PLACES if pl.lower() in clean.lower()),
        "Not stated",
    )

    recommended_actions = [
        "Share live location with trusted emergency contacts",
        "Stay on a well-lit public road or enter the nearest open shop/metro station",
    ]
    if priority == "P1":
        recommended_actions.insert(0, "Immediate dispatch review + call 112 / She Teams helpline (181)")
    else:
        recommended_actions.insert(0, "Monitor location continuously until user marks safe")

    return {
        "threatType": threat_type,
        "urgency": urgency,
        "priority": priority,
        "severityScore": score,
        "people": people,
        "mentionedPlace": mentioned_place,
        "signals": signals,
        "recommendedActions": recommended_actions,
        "formattedAlert": f"[{priority} | {urgency.upper()}] {threat_type} — People: {people} | Place cue: {mentioned_place}",
        "nlpEngine": "sentinelher-rule-engine-v2",
    }


def _maybe_gemini_enrich(text: str, base_extraction: dict[str, Any]) -> dict[str, Any]:
    if not settings.gemini_api_key or not text.strip():
        return base_extraction
    try:
        import google.generativeai as genai  # type: ignore

        genai.configure(api_key=settings.gemini_api_key)
        model = genai.GenerativeModel("gemini-1.5-flash")
        prompt = (
            "Extract emergency triage summary as compact JSON with keys: "
            "summary (1 sentence), recommendedAction (1 short sentence). "
            f"Message: {text[:500]}"
        )
        resp = model.generate_content(prompt)
        raw = (resp.text or "").strip().strip("`").replace("json\n", "", 1)
        data = json.loads(raw)
        enriched = dict(base_extraction)
        if data.get("summary"):
            enriched["aiSummary"] = str(data["summary"])[:240]
        if data.get("recommendedAction"):
            enriched["recommendedActions"] = [str(data["recommendedAction"])[:200], *base_extraction["recommendedActions"]]
        enriched["nlpEngine"] = "sentinelher-rule-engine+gemini"
        return enriched
    except Exception:
        return base_extraction


class TriageState(TypedDict, total=False):
    alert_id: str
    transcript: str
    audio_base64: Optional[str]
    wav_bytes: Optional[bytes]
    location: dict[str, Any]
    source: str
    was_queued_offline: bool
    trusted_contact_override: Optional[str]
    started_at: float
    created_at: str

    audio_metrics: Optional[dict[str, Any]]
    wake_command: Optional[str]
    stt_engine: str
    extraction: dict[str, Any]
    location_context: dict[str, Any]
    encrypted: dict[str, Any]
    notifications: list[dict[str, Any]]
    mlflow_run_id: str
    dispatch_ms: int
    sla_met: bool
    workflow_trace: list[dict[str, Any]]
    alert_record: dict[str, Any]


def _trace(state: TriageState, node: str, t0: float, summary: str) -> None:
    ms = round((time.perf_counter() - t0) * 1000, 2)
    trace = list(state.get("workflow_trace", []))
    trace.append({"node": node, "latencyMs": ms, "status": "ok", "summary": summary})
    state["workflow_trace"] = trace


def node_noise_reduction(state: TriageState) -> TriageState:
    t0 = time.perf_counter()
    audio_b64 = state.get("audio_base64")
    if audio_b64:
        try:
            raw = base64.b64decode(audio_b64)
            state["wav_bytes"] = raw
            a_metrics = denoise_and_analyze_wav(raw, return_audio_base64=False)
            state["audio_metrics"] = a_metrics
            _trace(state, "noise_reduction", t0, f"DSP cleaned WAV · SNR gain {a_metrics['snr_gain_db']:+.2f} dB · fear cue {a_metrics['acoustic_fear_score']}")
            return state
        except Exception as exc:
            state["audio_metrics"] = {"error": str(exc)}
            _trace(state, "noise_reduction", t0, f"Skipped invalid WAV ({exc})")
            return state
    state["audio_metrics"] = None
    _trace(state, "noise_reduction", t0, "No raw WAV attached (text/browser speech input)")
    return state


def node_speech_to_text(state: TriageState) -> TriageState:
    t0 = time.perf_counter()
    transcript = (state.get("transcript") or "").strip()
    stt_engine = "client-transcript"

    wav_bytes = state.get("wav_bytes")
    if wav_bytes and not transcript:
        whisper_text = transcribe_if_whisper_available(wav_bytes)
        if whisper_text:
            transcript = whisper_text
            stt_engine = whisper_status()
        else:
            transcript = "Voice emergency audio captured (Whisper model not installed on host; operator review attached)."
            stt_engine = "whisper-pending-fallback"

    if not transcript:
        transcript = "Emergency SOS triggered without voice transcript."
        stt_engine = "empty-trigger"

    wake = detect_wake_command(transcript)
    state["transcript"] = transcript
    state["wake_command"] = wake
    state["stt_engine"] = stt_engine
    _trace(state, "speech_to_text", t0, f"Engine={stt_engine} · wake={wake or 'none'} · {len(transcript)} chars")
    return state


def node_threat_extraction(state: TriageState) -> TriageState:
    t0 = time.perf_counter()
    a_metrics = state.get("audio_metrics") or {}
    fear_score = a_metrics.get("acoustic_fear_score")
    extraction = extract_threat_rules(state.get("transcript", ""), acoustic_fear_score=fear_score)
    if state.get("wake_command"):
        extraction["wakeCommand"] = state["wake_command"]
    extraction = _maybe_gemini_enrich(state.get("transcript", ""), extraction)
    state["extraction"] = extraction
    _trace(state, "threat_extraction", t0, f"{extraction['priority']} ({extraction['urgency']}) · {extraction['threatType']}")
    return state


def node_live_location(state: TriageState) -> TriageState:
    t0 = time.perf_counter()
    loc = state.get("location") or dict(DEMO_LOCATION)
    lat, lng = float(loc["lat"]), float(loc["lng"])
    nearest = min(
        PRESET_PLACES,
        key=lambda p: haversine_km(lat, lng, p["lat"], p["lng"]),
    )
    dist_km = round(haversine_km(lat, lng, nearest["lat"], nearest["lng"]), 2)

    # Check nearby crime zones and streetlights for immediate responder context
    crimes = db.get_all_crimes()
    lights = db.get_all_streetlights()
    nearby_crimes = sum(1 for c in crimes if haversine_km(lat, lng, c["lat"], c["lng"]) < 1.0 and c["risk_score"] >= 50)
    nearby_dark = sum(1 for s in lights if haversine_km(lat, lng, s["lat"], s["lng"]) < 1.0 and not s["working"])

    state["location"] = {"lat": lat, "lng": lng, "label": loc.get("label", nearest["name"])}
    state["location_context"] = {
        "nearestLandmark": nearest["name"],
        "distanceToLandmarkKm": dist_km,
        "nearbyHighRiskZones": nearby_crimes,
        "nearbyBrokenStreetlights": nearby_dark,
        "mapsUrl": f"https://www.openstreetmap.org/?mlat={lat:.5f}&mlon={lng:.5f}#map=16/{lat:.5f}/{lng:.5f}",
    }
    _trace(state, "live_location", t0, f"Near {nearest['name']} ({dist_km} km) · {nearby_crimes} risk zones nearby")
    return state


def node_encrypt_packet(state: TriageState) -> TriageState:
    t0 = time.perf_counter()
    sensitive_payload = {
        "transcript": state["transcript"],
        "location": state["location"],
        "locationContext": state["location_context"],
        "extraction": state["extraction"],
        "audioMetrics": state.get("audio_metrics"),
        "createdAt": state["created_at"],
    }
    encrypted = envelope_crypto.encrypt_packet(sensitive_payload)
    state["encrypted"] = encrypted
    _trace(state, "encrypt_packet", t0, f"{encrypted['scheme']} · fp={encrypted['fingerprint'][:12]}…")
    return state


def node_dispatch_and_notify(state: TriageState) -> TriageState:
    t0 = time.perf_counter()
    contacts = db.get_active_contacts()
    override = (state.get("trusted_contact_override") or "").strip()
    notifications: list[dict[str, Any]] = []

    alert_msg = state["extraction"]["formattedAlert"]
    maps_url = state["location_context"]["mapsUrl"]
    for c in contacts:
        if c["notify_sms"]:
            notifications.append(
                {
                    "contactId": c["id"],
                    "name": c["name"],
                    "phone": c["phone"],
                    "channel": "sms-simulated",
                    "status": "queued",
                    "preview": f"SOS {alert_msg}. Map: {maps_url} (Demo — call 112 in real emergency)",
                }
            )
    if override and not any(n["phone"] == override for n in notifications):
        notifications.append(
            {
                "contactId": "override",
                "name": "Trusted Contact",
                "phone": override,
                "channel": "sms-simulated",
                "status": "queued",
                "preview": f"SOS {alert_msg}. Map: {maps_url}",
            }
        )

    # Measure total end-to-end processing time against 1500 ms SLA
    total_ms = max(1, round((time.perf_counter() - state["started_at"]) * 1000))
    sla_met = total_ms < settings.sos_sla_ms

    # Record trace for dispatch node before persisting
    _trace(state, "dispatch_and_notify", t0, f"Persisted + {len(notifications)} notification(s) · total {total_ms} ms")

    run_id = mlflow_tracker.log_run(
        run_name=f"sos-triage-{state['extraction']['priority']}",
        params={
            "threat_type": state["extraction"]["threatType"],
            "priority": state["extraction"]["priority"],
            "urgency": state["extraction"]["urgency"],
            "stt_engine": state.get("stt_engine", "unknown"),
            "nlp_engine": state["extraction"].get("nlpEngine", "rule-engine"),
            "orchestrator": _LANGGRAPH_ENGINE,
            "source": state.get("source", "text"),
        },
        metrics={
            "dispatch_ms": float(total_ms),
            "sla_met": 1.0 if sla_met else 0.0,
            "severity_score": float(state["extraction"].get("severityScore", 1)),
            "notifications_count": float(len(notifications)),
            "acoustic_fear_score": float((state.get("audio_metrics") or {}).get("acoustic_fear_score") or 0.0),
            "snr_gain_db": float((state.get("audio_metrics") or {}).get("snr_gain_db") or 0.0),
        },
        tags={"workflow": "emergency-sos-triage"},
    )

    alert_id = state["alert_id"]
    now = state["created_at"]
    with db.connect() as conn:
        conn.execute(
            """INSERT INTO sos_alerts (
                id, status, priority, urgency, threat_type, extraction_json,
                location_label, encrypted_json, workflow_trace_json, audio_metrics_json,
                notifications_json, mlflow_run_id, dispatch_ms, sla_met, was_queued_offline,
                source, created_at, updated_at
            ) VALUES (?, 'dispatched', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                alert_id,
                state["extraction"]["priority"],
                state["extraction"]["urgency"],
                state["extraction"]["threatType"],
                json.dumps(state["extraction"]),
                state["location"]["label"],
                json.dumps(state["encrypted"]),
                json.dumps(state["workflow_trace"]),
                json.dumps(state.get("audio_metrics")) if state.get("audio_metrics") else None,
                json.dumps(notifications),
                run_id,
                total_ms,
                1 if sla_met else 0,
                1 if state.get("was_queued_offline") else 0,
                state.get("source", "text"),
                now,
                now,
            ),
        )

    metrics.observe_sos(state["extraction"]["priority"], "dispatched", total_ms, sla_met)
    db.log_audit(
        action="SOS_DISPATCHED",
        resource_type="sos_alert",
        resource_id=alert_id,
        detail=f"{state['extraction']['priority']} {state['extraction']['threatType']} in {total_ms}ms",
    )

    state["notifications"] = notifications
    state["mlflow_run_id"] = run_id
    state["dispatch_ms"] = total_ms
    state["sla_met"] = sla_met
    state["alert_record"] = db.get_alert_by_id(alert_id) or {}
    return state


def _compile_graph():
    if StateGraph is None:
        return None
    g = StateGraph(TriageState)
    g.add_node("noise_reduction", node_noise_reduction)
    g.add_node("speech_to_text", node_speech_to_text)
    g.add_node("threat_extraction", node_threat_extraction)
    g.add_node("live_location", node_live_location)
    g.add_node("encrypt_packet", node_encrypt_packet)
    g.add_node("dispatch_and_notify", node_dispatch_and_notify)
    g.set_entry_point("noise_reduction")
    g.add_edge("noise_reduction", "speech_to_text")
    g.add_edge("speech_to_text", "threat_extraction")
    g.add_edge("threat_extraction", "live_location")
    g.add_edge("live_location", "encrypt_packet")
    g.add_edge("encrypt_packet", "dispatch_and_notify")
    g.add_edge("dispatch_and_notify", END)
    return g.compile()


_COMPILED_GRAPH = _compile_graph()


def run_sos_triage_workflow(
    *,
    alert_id: Optional[str] = None,
    transcript: str = "",
    audio_base64: Optional[str] = None,
    location: Optional[dict[str, Any]] = None,
    source: str = "text",
    was_queued_offline: bool = False,
    trusted_contact_override: Optional[str] = None,
) -> dict[str, Any]:
    initial: TriageState = {
        "alert_id": alert_id or new_id("sos"),
        "transcript": transcript,
        "audio_base64": audio_base64,
        "location": location or dict(DEMO_LOCATION),
        "source": source,
        "was_queued_offline": was_queued_offline,
        "trusted_contact_override": trusted_contact_override,
        "started_at": time.perf_counter(),
        "created_at": utc_now_iso(),
        "workflow_trace": [],
    }

    if _COMPILED_GRAPH is not None:
        final_state = _COMPILED_GRAPH.invoke(initial)
    else:
        state = initial
        for fn in (
            node_noise_reduction,
            node_speech_to_text,
            node_threat_extraction,
            node_live_location,
            node_encrypt_packet,
            node_dispatch_and_notify,
        ):
            state = fn(state)
        final_state = state

    return {
        "alert": final_state["alert_record"],
        "orchestrator": _LANGGRAPH_ENGINE,
        "locationContext": final_state["location_context"],
        "dispatchMs": final_state["dispatch_ms"],
        "slaMet": final_state["sla_met"],
        "slaTargetMs": settings.sos_sla_ms,
        "mlflowRunId": final_state["mlflow_run_id"],
    }
