// main.js — Integrated UI wiring for SentinelHer (Full-Stack + Offline-First).
//
// When the FastAPI backend is reachable (and Weak-Signal mode is off):
//   * Safe routing calls /api/routing/plan (OSRM + A* fallback + DB spatial scoring)
//   * Geospatial layers (streetlights, crime zones, reports) load from /api/routing/layers
//   * Safety reports & emergency contacts persist in the backend DB
//   * Voice WAV audio runs real STFT spectral subtraction at /api/sos/audio/denoise
//   * SOS dispatch executes the 6-node LangGraph-compatible workflow at /api/sos/dispatch
//   * Triage alerts update in real time over WebSocket (/ws/triage)
//   * Operator decryption uses JWT auth + RSA-2048-OAEP-SHA256 key unwrapping
//   * Observability tab displays live Prometheus metrics & MLflow experiment runs
//
// When offline or in Weak-Signal mode, reports & SOS alerts queue safely in the
// browser localStorage outbox and automatically sync to the backend on reconnect.

import { PRESET_PLACES, DEMO_SCRIPTS, DEMO_LOCATION, REPORT_TYPES } from "./data.js";
import {
  seedDemoDataIfNeeded,
  getReports, saveReports,
  getAlerts, saveAlerts,
  getOutbox, saveOutbox,
  getSettings, saveSettings,
  newId,
} from "./storage.js";
import { geocode, planRoutes, scoreRoute } from "./routing.js";
import { extractThreat, queueInOutbox, flushOutbox, nextStatus, sortAlertsForTriage } from "./sos.js";
import { encryptPacket, decryptPacket } from "./crypto.js";
import {
  apiState,
  setAuth,
  checkBackendHealth,
  loginOperator,
  planRouteApi,
  fetchLayersApi,
  fetchReportsApi,
  createReportApi,
  deleteReportApi,
  syncReportsApi,
  fetchContactsApi,
  createContactApi,
  deleteContactApi,
  dispatchSosApi,
  syncSosApi,
  fetchAlertsApi,
  decryptAlertApi,
  updateAlertStatusApi,
  deleteAlertApi,
  fetchAuditLogsApi,
  denoiseWavFileApi,
  fetchObservabilitySummaryApi,
  connectTriageWebSocket,
} from "./api.js";
import { blobToBase64, generateNoisySosSampleWav, recordMicWav } from "./audio_client.js";

const $ = (id) => document.getElementById(id);
const escapeHtml = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));

// Cached backend-loaded data
let dbReports = [];
let dbAlerts = [];
let dbContacts = [];
let dbLayers = { streetlights: [], crimeZones: [], counts: { streetlights: 0, crimeZones: 0, userReports: 0 } };
let obsSummary = null;
let currentAudioBase64 = null;
let triageSocket = null;
const isOperatorSignedIn = () => Boolean(apiState.user && apiState.user.role === "operator" && apiState.token);

// ---------------------------------------------------------------------------
// Connectivity / weak-signal mode
let settings = getSettings();
const isOffline = () => !navigator.onLine || settings.weakSignal;
const usingBackend = () => apiState.available && !isOffline();

function renderConnection() {
  const backendBadge = $("backend-badge");
  if (apiState.available) {
    backendBadge.textContent = `API: ${apiState.health?.database?.split(" ")[0] || "connected"}`;
    backendBadge.className = "badge badge-backend";
  } else {
    backendBadge.textContent = "API: offline (local demo)";
    backendBadge.className = "badge badge-backend-off";
  }

  const badge = $("connection-badge");
  const offline = isOffline();
  badge.textContent = offline
    ? settings.weakSignal && navigator.onLine
      ? "Weak signal (simulated)"
      : "Offline"
    : "Online";
  badge.classList.toggle("badge-offline", offline);
  const toggle = $("weak-signal-toggle");
  toggle.textContent = `Weak-signal mode: ${settings.weakSignal ? "on" : "off"}`;
  toggle.setAttribute("aria-pressed", String(settings.weakSignal));
}

async function syncOutboxToBackend() {
  const outbox = getOutbox();
  if (!outbox.length || !usingBackend()) return 0;

  const repItems = outbox
    .filter((i) => i.kind === "report")
    .map((i) => ({
      id: i.payload.id,
      place: i.payload.place,
      lat: i.payload.lat,
      lng: i.payload.lng,
      type: i.payload.type,
      severity: i.payload.severity,
      description: i.payload.description || "",
      created_at: i.payload.createdAt,
      demo: Boolean(i.payload.demo),
    }));

  const sosItems = outbox
    .filter((i) => i.kind === "sos")
    .map((i) => ({
      id: i.payload.id,
      transcript: i.payload.rawTranscript || i.payload.extraction?.threatType || "Emergency SOS",
      extraction: i.payload.extraction,
      location: i.payload.locationObj || DEMO_LOCATION,
      encrypted: i.payload.encrypted,
      dispatch_ms: i.payload.dispatchMs,
      created_at: i.payload.createdAt,
    }));

  let total = 0;
  if (repItems.length) {
    const r = await syncReportsApi(repItems);
    total += r.synced || repItems.length;
  }
  if (sosItems.length) {
    const s = await syncSosApi(sosItems);
    total += s.synced || sosItems.length;
  }
  saveOutbox([]);
  return total;
}

async function onConnectivityRestored() {
  await checkBackendHealth();
  renderConnection();
  if (!isOffline()) {
    try {
      if (apiState.available) {
        const synced = await syncOutboxToBackend();
        if (synced > 0) {
          $("sos-message").textContent = `Back online: ${synced} queued item(s) synced to backend server.`;
          $("sos-message").className = "message ok";
        }
        await refreshFromBackend();
      } else {
        const sent = flushOutbox();
        if (sent > 0) {
          $("sos-message").textContent = `Back online: ${sent} queued item(s) sent from local outbox.`;
          $("sos-message").className = "message ok";
        }
      }
    } catch {
      // Fallback flush locally if sync fails
      flushOutbox();
    }
  }
  renderAll();
}

$("weak-signal-toggle").addEventListener("click", () => {
  settings = { ...settings, weakSignal: !settings.weakSignal };
  saveSettings(settings);
  onConnectivityRestored();
});
window.addEventListener("online", onConnectivityRestored);
window.addEventListener("offline", renderConnection);

// ---------------------------------------------------------------------------
// Backend data refresh + WebSocket live triage
async function refreshFromBackend() {
  if (!apiState.available) return;
  try {
    const tasks = [
      fetchLayersApi(),
      fetchReportsApi(),
      fetchContactsApi(),
      fetchObservabilitySummaryApi().catch(() => null),
    ];
    const [layers, reportsRes, contactsRes, summary] = await Promise.all(tasks);
    dbLayers = layers;
    dbReports = reportsRes.reports || [];
    dbContacts = contactsRes.contacts || [];
    if (summary) obsSummary = summary;
  } catch {
    // keep cached values
  }

  if (isOperatorSignedIn()) {
    try {
      const alertsRes = await fetchAlertsApi("all");
      dbAlerts = alertsRes.alerts || [];
    } catch (err) {
      if (err.status === 401 || err.status === 403) {
        setAuth("", null);
        dbAlerts = [];
      }
    }
  } else {
    dbAlerts = [];
  }
}

function setupWebSocket() {
  if (triageSocket || !apiState.available) return;
  triageSocket = connectTriageWebSocket(async (msg) => {
    if (!msg?.event) return;
    if (msg.event.startsWith("sos.") || msg.event.startsWith("report.")) {
      await refreshFromBackend();
      renderAll();
      if (msg.event.startsWith("report.")) drawRoutes();
    }
  });
}

function activeReports() {
  return apiState.available ? dbReports : getReports();
}

function activeAlerts() {
  return apiState.available ? dbAlerts : getAlerts();
}

// ---------------------------------------------------------------------------
// Tabs
function showView(name) {
  document.querySelectorAll(".tab").forEach((t) =>
    t.classList.toggle("is-active", t.dataset.view === name)
  );
  document.querySelectorAll(".view").forEach((v) =>
    v.classList.toggle("is-active", v.id === `view-${name}`)
  );
  if (name === "routes") ensureMap();
  if (name === "observability") renderObservability();
  if (name === "triage") renderAuditLogs();
}
document.querySelectorAll(".tab").forEach((t) =>
  t.addEventListener("click", () => showView(t.dataset.view))
);
document.querySelectorAll("[data-goto]").forEach((b) =>
  b.addEventListener("click", () => showView(b.dataset.goto))
);

// ---------------------------------------------------------------------------
// Dashboard
function renderDashboard() {
  const reports = activeReports();
  const alerts = activeAlerts();
  const outbox = getOutbox();
  const m = apiState.available ? obsSummary?.metrics : null;
  const activeCount = m ? m.active_alerts : alerts.filter((a) => a.status !== "resolved").length;
  const totalSinceStart = m ? m.sos_dispatches_total : alerts.length;
  const avgMs = m && m.sos_avg_latency_ms !== null
    ? Math.round(m.sos_avg_latency_ms)
    : (() => {
        const measured = alerts.filter((a) => typeof a.dispatchMs === "number");
        return measured.length
          ? Math.round(measured.reduce((sum, a) => sum + a.dispatchMs, 0) / measured.length)
          : null;
      })();

  $("dashboard-stats").innerHTML = [
    [reports.length, "Safety reports (stored)"],
    [activeCount, "Active SOS alerts (currently active)"],
    [totalSinceStart, apiState.available ? "SOS dispatches total (since server start)" : "SOS alerts (local)"],
    [avgMs === null ? "—" : `${avgMs} ms`, "Avg. SOS latency (target < 1500 ms)"],
  ]
    .map(([value, label]) => `<div class="card stat"><div class="value">${value}</div><div class="label">${label}</div></div>`)
    .join("");

  const h = apiState.health;
  $("system-status").innerHTML = [
    ["Connection", isOffline() ? "Offline / weak signal — outbox active" : "Online"],
    ["Backend API", apiState.available ? `Connected (v${h?.version || "2.0"})` : "Standalone browser fallback"],
    ["Database", h?.database || "browser localStorage"],
    ["Offline outbox", `${outbox.length} item(s) waiting`],
    ["SOS encryption", h?.crypto || "AES-256-GCM (WebCrypto, local)"],
    ["Triage orchestrator", h?.orchestrator || "On-device rule engine"],
    ["Speech / DSP engine", h ? `DSP STFT + ${h.whisperEngine}` : "Browser speech recognition"],
    ["Observability", apiState.available ? "Prometheus (/metrics) + MLflow tracking active" : "Local stats only"],
  ]
    .map(([k, v]) => `<li><span>${k}</span><strong>${escapeHtml(v)}</strong></li>`)
    .join("");

  const recent = [
    ...alerts.slice(0, 4).map((a) => ({
      when: a.createdAt,
      text: `SOS ${a.priority || a.extraction?.priority || ""} — ${a.threatType || a.extraction?.threatType || "Emergency"} (${a.status})`,
    })),
    ...reports.slice(0, 4).map((r) => ({
      when: r.createdAt || r.created_at,
      text: `Report: ${r.type} at ${r.place}`,
    })),
  ].sort((a, b) => new Date(b.when) - new Date(a.when));

  $("recent-activity").innerHTML = recent.length
    ? recent
        .map((i) => `<div class="activity-item">${escapeHtml(i.text)}<div class="meta">${new Date(i.when).toLocaleString()}</div></div>`)
        .join("")
    : `<p class="empty">No activity yet. Plan a route or send a demo SOS.</p>`;
}

// ---------------------------------------------------------------------------
// Map (Leaflet via CDN, graceful fallback)
let map = null;
let mapLayers = { routes: null, streetlights: null, risk: null, reports: null };

function fitMapToRoutes() {
  if (!map || !currentPlan) return;
  const allPts = [];
  for (const r of [currentPlan.safest, currentPlan.shortest, currentPlan.balanced]) {
    if (r?.path?.length) {
      for (const p of r.path) allPts.push([p.lat, p.lng]);
    }
  }
  if (currentPlan.from) allPts.push([currentPlan.from.lat, currentPlan.from.lng]);
  if (currentPlan.to) allPts.push([currentPlan.to.lat, currentPlan.to.lng]);
  if (allPts.length) {
    map.fitBounds(L.latLngBounds(allPts), { padding: [44, 44], maxZoom: 15, animate: false });
  }
}

function ensureMap() {
  if (map) {
    setTimeout(() => {
      map.invalidateSize();
      fitMapToRoutes();
    }, 80);
    return;
  }
  if (typeof L === "undefined") {
    $("map").hidden = true;
    $("map-fallback").hidden = false;
    return;
  }
  map = L.map("map").setView([17.41, 78.55], 12);
  L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
    attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
    maxZoom: 19,
  }).addTo(map);
  for (const key of Object.keys(mapLayers)) mapLayers[key] = L.layerGroup().addTo(map);
  drawReportMarkers();
  setTimeout(() => {
    map.invalidateSize();
    fitMapToRoutes();
  }, 80);
}

function drawReportMarkers() {
  if (!map) return;
  mapLayers.reports.clearLayers();
  if (!$("layer-reports").checked) return;
  for (const report of activeReports()) {
    if (report.lat == null) continue;
    L.marker([report.lat, report.lng])
      .bindPopup(`<strong>${escapeHtml(report.type)}</strong><br>${escapeHtml(report.place)}<br>Severity ${report.severity}/5`)
      .addTo(mapLayers.reports);
  }
}

// ---------------------------------------------------------------------------
// Routing UI
let currentPlan = null;

function drawRoutes() {
  if (!map || !currentPlan) return;
  const { safest, shortest, balanced } = currentPlan;
  mapLayers.routes.clearLayers();
  mapLayers.streetlights.clearLayers();
  mapLayers.risk.clearLayers();

  const toLatLngs = (route) => route.path.map((p) => [p.lat, p.lng]);

  if ($("layer-shortest").checked && shortest && shortest !== safest) {
    L.polyline(toLatLngs(shortest), { color: "#b7791f", weight: 5, dashArray: "8 8" })
      .bindPopup(`Shortest route — safety ${shortest.safety}/100`)
      .addTo(mapLayers.routes);
  }
  if (balanced && balanced !== safest && balanced !== shortest) {
    L.polyline(toLatLngs(balanced), { color: "#2b6cb0", weight: 4, dashArray: "4 6" })
      .bindPopup(`Balanced route — safety ${balanced.safety}/100`)
      .addTo(mapLayers.routes);
  }
  L.polyline(toLatLngs(safest), { color: "#0e7c7b", weight: 6 })
    .bindPopup(`Safest route — safety ${safest.safety}/100`)
    .addTo(mapLayers.routes);

  L.marker([currentPlan.from.lat, currentPlan.from.lng])
    .bindPopup(`Start: ${escapeHtml(currentPlan.from.name)}`)
    .addTo(mapLayers.routes);
  L.marker([currentPlan.to.lat, currentPlan.to.lng])
    .bindPopup(`Destination: ${escapeHtml(currentPlan.to.name)}`)
    .addTo(mapLayers.routes);

  if ($("layer-streetlights").checked) {
    const lights = apiState.available && dbLayers.streetlights?.length
      ? dbLayers.streetlights
      : (safest.segmentDetails || []).filter((s) => s.streetlight >= 65).map((s) => ({
          lat: s.lat, lng: s.lng, coverage: s.streetlight, working: true, name: "Segment",
        }));
    for (const s of lights) {
      L.circleMarker([s.lat, s.lng], {
        radius: 5,
        color: s.working ? "#f2b705" : "#64748b",
        fillOpacity: s.working ? 0.85 : 0.45,
      })
        .bindPopup(`${escapeHtml(s.name || "Streetlight")} · ${s.coverage}/100 (${s.working ? "working" : "faulty"})`)
        .addTo(mapLayers.streetlights);
    }
  }
  if ($("layer-risk").checked) {
    const zones = apiState.available && dbLayers.crimeZones?.length
      ? dbLayers.crimeZones.filter((z) => z.risk_score >= 45)
      : (safest.segmentDetails || []).filter((s) => s.crimeRisk >= 55).map((s) => ({
          lat: s.lat, lng: s.lng, risk_score: s.crimeRisk, area: "High-risk segment", category: "Risk zone",
        }));
    for (const z of zones) {
      L.circle([z.lat, z.lng], { radius: 190, color: "#c62828", fillOpacity: 0.16 })
        .bindPopup(`<strong>${escapeHtml(z.category || "Risk zone")}</strong><br>${escapeHtml(z.area || "")}<br>Risk ${z.risk_score}/100 (simulated)`)
        .addTo(mapLayers.risk);
    }
  }

  fitMapToRoutes();
  drawReportMarkers();
}

function routeCard(title, route, cssClass) {
  return `
    <div class="route-card ${cssClass}">
      <h4>${title}</h4>
      <div class="score">${route.safety}<small>/100 safety</small></div>
      <div class="meter"><div style="width:${route.safety}%"></div></div>
      <p>${route.distanceKm.toFixed(2)} km · about ${route.durationMin} min walk</p>
      <ul>
        <li>Streetlight coverage: ${route.avgStreetlight}/100</li>
        <li>Crime risk: ${route.avgCrimeRisk}/100</li>
        <li>User-report penalty: ${route.avgReportPenalty}/100 (live reports)</li>
      </ul>
    </div>`;
}

function renderRouteResults() {
  if (!currentPlan) return;
  const { from, to, safest, shortest, balanced, alternatives, engine, dataSummary } = currentPlan;
  const sameRoute = safest === shortest || (safest.distanceKm === shortest.distanceKm && safest.safety === shortest.safety);
  const extraMin = safest.durationMin - shortest.durationMin;

  $("route-results").innerHTML = `
    <h3>${escapeHtml(from.name)} → ${escapeHtml(to.name)}</h3>
    <p class="muted" style="margin-top:-6px">
      Engine: <strong>${escapeHtml(engine || "osrm-foot-routing")}</strong>
      ${dataSummary ? ` · Scored against <strong>${dataSummary.streetlights}</strong> streetlights, <strong>${dataSummary.crimeZones}</strong> crime zones &amp; <strong>${dataSummary.userReports}</strong> user reports` : ""}
    </p>
    <div class="route-cards">
      ${routeCard("Safest route", safest, "safest")}
      ${balanced && balanced !== safest && balanced !== shortest ? routeCard("Balanced route", balanced, "balanced") : ""}
      ${sameRoute ? "" : routeCard("Shortest route", shortest, "shortest")}
    </div>
    <p><strong>Why this safest route?</strong>
      ${sameRoute
        ? "The shortest route is also the safest of the compared alternatives."
        : `It trades ${extraMin <= 0 ? "no extra time" : `${extraMin} extra minute(s)`} for better streetlight coverage, lower crime risk, and fewer user reports (${alternatives.length} route alternative(s) compared).`}
      Safety score = 45% streetlights + 35% low crime risk + 20% few user reports.
    </p>
    <div class="directions">
      <h4>Directions (safest route)</h4>
      <ol>
        ${safest.steps.map((s) => `<li>${escapeHtml(s.instruction)}${s.distanceM ? ` <span class="muted">(${s.distanceM} m)</span>` : ""}</li>`).join("")}
      </ol>
    </div>`;
}

async function planAndRender(fromQuery, toQuery) {
  const message = $("route-message");
  const button = $("route-submit");
  button.disabled = true;
  message.className = "message";
  message.textContent = "Computing safest walking route…";
  try {
    if (usingBackend()) {
      const plan = await planRouteApi(fromQuery, toQuery, false);
      currentPlan = plan;
    } else {
      const [from, to] = await Promise.all([geocode(fromQuery), geocode(toQuery)]);
      const plan = await planRoutes(from, to, activeReports());
      currentPlan = { from, to, engine: "browser-osrm-fallback", ...plan };
    }
    ensureMap();
    drawRoutes();
    renderRouteResults();
    message.className = "message ok";
    message.textContent = `Safest route scores ${currentPlan.safest.safety}/100 vs shortest ${currentPlan.shortest.safety}/100.`;
  } catch (err) {
    message.className = "message error";
    message.textContent = err.message;
  } finally {
    button.disabled = false;
  }
}

$("route-form").addEventListener("submit", (e) => {
  e.preventDefault();
  planAndRender($("route-from").value, $("route-to").value);
});
$("route-swap").addEventListener("click", () => {
  const from = $("route-from").value;
  $("route-from").value = $("route-to").value;
  $("route-to").value = from;
});
for (const id of ["layer-streetlights", "layer-risk", "layer-reports", "layer-shortest"]) {
  $(id).addEventListener("change", drawRoutes);
}

function rescoreCurrentPlanLocally() {
  if (!currentPlan) return;
  if (usingBackend()) {
    planAndRender($("route-from").value, $("route-to").value);
    return;
  }
  const reports = activeReports();
  const alternatives = currentPlan.alternatives.map((r) => scoreRoute(r, reports));
  currentPlan = {
    ...currentPlan,
    alternatives,
    shortest: [...alternatives].sort((a, b) => a.distanceKm - b.distanceKm)[0],
    safest: [...alternatives].sort((a, b) => b.safety - a.safety || a.distanceKm - b.distanceKm)[0],
  };
  drawRoutes();
  renderRouteResults();
}

// ---------------------------------------------------------------------------
// Safety reports
function renderReports() {
  const reports = activeReports();
  $("report-list").innerHTML = reports.length
    ? reports
        .map(
          (r) => `<div class="activity-item">
            <strong>${escapeHtml(r.type)}</strong> — ${escapeHtml(r.place)}
            ${r.demo ? '<span class="tag">demo</span>' : ""}
            ${r.synced_from_offline ? '<span class="tag">synced offline</span>' : ""}
            <div class="meta">Severity ${r.severity}/5 · ${new Date(r.createdAt || r.created_at).toLocaleString()}</div>
            ${r.description ? `<div>${escapeHtml(r.description)}</div>` : ""}
            <button class="btn btn-ghost" data-delete-report="${r.id}" type="button">Delete</button>
          </div>`
        )
        .join("")
    : `<p class="empty">No reports yet.</p>`;

  document.querySelectorAll("[data-delete-report]").forEach((b) =>
    b.addEventListener("click", async () => {
      const id = b.dataset.deleteReport;
      if (usingBackend()) {
        await deleteReportApi(id);
        await refreshFromBackend();
      } else {
        saveReports(getReports().filter((r) => r.id !== id));
      }
      renderAll();
      rescoreCurrentPlanLocally();
    })
  );
}

$("report-severity").addEventListener("input", (e) => {
  $("report-severity-value").textContent = e.target.value;
});

$("report-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const message = $("report-message");
  const place = $("report-place").value.trim();
  const payload = {
    place,
    type: $("report-type").value,
    severity: Number($("report-severity").value),
    description: $("report-description").value.trim(),
    demo: false,
  };

  if (isOffline()) {
    let coords = { lat: null, lng: null };
    try {
      coords = await geocode(place);
    } catch {
      const mid = currentPlan?.safest?.path[Math.floor(currentPlan.safest.path.length / 2)];
      if (mid) coords = { lat: mid.lat, lng: mid.lng };
    }
    queueInOutbox("report", { id: newId("report"), ...payload, lat: coords.lat, lng: coords.lng, createdAt: new Date().toISOString() });
    message.className = "message ok";
    message.textContent = "Offline: report queued in outbox and will sync on reconnect.";
  } else if (usingBackend()) {
    try {
      await createReportApi(payload);
      await refreshFromBackend();
      message.className = "message ok";
      message.textContent = "Report saved to backend DB. Route safety scores updated.";
    } catch (err) {
      message.className = "message error";
      message.textContent = err.message;
    }
  } else {
    let coords = { lat: null, lng: null };
    try { coords = await geocode(place); } catch { /* ignore */ }
    saveReports([{ id: newId("report"), ...payload, lat: coords.lat, lng: coords.lng, createdAt: new Date().toISOString() }, ...getReports()]);
    message.className = "message ok";
    message.textContent = "Report saved locally (backend offline). Route scores updated.";
  }
  e.target.reset();
  $("report-severity-value").textContent = "3";
  renderAll();
  rescoreCurrentPlanLocally();
});

// ---------------------------------------------------------------------------
// Emergency Contacts (Backend DB)
function renderContacts() {
  const box = $("contact-list");
  if (!apiState.available) {
    box.innerHTML = `<p class="empty">Backend offline — using single trusted contact number field above.</p>`;
    return;
  }
  box.innerHTML = dbContacts.length
    ? dbContacts
        .map(
          (c) => `<div class="activity-item" style="display:flex;justify-content:space-between;align-items:center;gap:8px">
            <div>
              <strong>${escapeHtml(c.name)}</strong> <span class="tag">${escapeHtml(c.relationship)}</span>
              <div class="meta">${escapeHtml(c.phone)} · SMS auto-notify: ${c.notify_sms ? "on" : "off"}</div>
            </div>
            <button class="btn btn-ghost" data-delete-contact="${c.id}" type="button">Remove</button>
          </div>`
        )
        .join("")
    : `<p class="empty">No emergency contacts saved yet.</p>`;

  document.querySelectorAll("[data-delete-contact]").forEach((b) =>
    b.addEventListener("click", async () => {
      await deleteContactApi(b.dataset.deleteContact);
      await refreshFromBackend();
      renderContacts();
    })
  );
}

$("contact-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!apiState.available) return;
  await createContactApi({
    name: $("contact-name").value.trim(),
    phone: $("contact-phone").value.trim(),
    relationship: $("contact-rel").value.trim(),
    notify_sms: true,
    notify_call: false,
  });
  e.target.reset();
  $("contact-rel").value = "Family";
  await refreshFromBackend();
  renderContacts();
});

// ---------------------------------------------------------------------------
// Audio DSP Noise Reduction Controls
async function processWavBlob(blob, label) {
  const out = $("dsp-result");
  out.innerHTML = `<p class="muted">Running STFT noise reduction &amp; acoustic fear analysis…</p>`;
  try {
    currentAudioBase64 = await blobToBase64(blob);
    if (isOffline()) {
      out.innerHTML = `<p class="message">Weak-signal / offline mode is ON — audio (${escapeHtml(label)}) is attached locally and will be processed when back online.</p>`;
      return;
    }
    if (!apiState.available) {
      await checkBackendHealth();
      renderConnection();
    }
    const res = await denoiseWavFileApi(blob, `${label}.wav`);
    apiState.available = true;
    renderConnection();
    const noisyUrl = URL.createObjectURL(blob);
    const cleanUrl = res.denoised_wav_base64
      ? `data:audio/wav;base64,${res.denoised_wav_base64}`
      : null;

    if (res.transcript && !$("sos-text").value.trim()) {
      $("sos-text").value = res.transcript;
    }

    out.innerHTML = `
      <div class="result-box" style="margin-top:10px;background:#fff">
        <dl class="kv">
          <dt>DSP Engine</dt><dd>${escapeHtml(res.engine)}</dd>
          <dt>SNR Improvement</dt><dd><strong>${res.snr_before_db} dB → ${res.snr_after_db} dB (${res.snr_gain_db >= 0 ? "+" : ""}${res.snr_gain_db} dB gain)</strong></dd>
          <dt>Acoustic Fear Score</dt><dd>${res.acoustic_fear_score} / 1.0 (${escapeHtml(res.emotion_cue)})</dd>
          <dt>Voice Activity (VAD)</dt><dd>${Math.round(res.voice_activity_ratio * 100)}% · ZCR ${res.zero_crossing_rate}</dd>
          <dt>Whisper Hook</dt><dd>${escapeHtml(res.whisper_engine)}</dd>
        </dl>
        <div class="dsp-audio-row">
          <div><small><strong>Original noisy audio</strong></small><audio controls src="${noisyUrl}"></audio></div>
          ${cleanUrl ? `<div><small><strong>Denoised output (STFT + bandpass)</strong></small><audio controls src="${cleanUrl}"></audio></div>` : ""}
        </div>
        <p class="muted" style="margin-bottom:0">Audio is attached — press <strong>SEND SOS</strong> to run the full 6-node triage pipeline with this voice sample.</p>
      </div>`;
  } catch (err) {
    const detail = err?.message || "Unexpected audio processing error.";
    out.innerHTML = `<p class="message error">Audio denoise failed: ${escapeHtml(detail)}</p>`;
  }
}

$("audio-sample-noisy").addEventListener("click", () => {
  const wav = generateNoisySosSampleWav();
  processWavBlob(wav, "noisy-sos-sample");
});

$("audio-record-wav").addEventListener("click", async () => {
  const btn = $("audio-record-wav");
  btn.disabled = true;
  btn.textContent = "Recording (3s)…";
  try {
    const wav = await recordMicWav(3000);
    await processWavBlob(wav, "mic-recording");
  } catch {
    $("dsp-result").innerHTML = `<p class="message error">Microphone permission denied or unavailable. Use “Generate Noisy SOS Sample” or “Upload WAV”.</p>`;
  } finally {
    btn.disabled = false;
    btn.textContent = "Record 3s WAV";
  }
});

$("audio-file-input").addEventListener("change", (e) => {
  const file = e.target.files?.[0];
  if (file) processWavBlob(file, file.name);
});

// ---------------------------------------------------------------------------
// SOS
function renderDemoScripts() {
  $("demo-scripts").innerHTML = DEMO_SCRIPTS.map(
    (s, i) => `<button class="chip" data-script="${i}" type="button">${escapeHtml(s.title)}</button>`
  ).join("");
  document.querySelectorAll("[data-script]").forEach((b) =>
    b.addEventListener("click", () => {
      $("sos-text").value = DEMO_SCRIPTS[Number(b.dataset.script)].text;
      $("sos-text").focus();
    })
  );
}

$("sos-dictate").addEventListener("click", () => {
  const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;
  const message = $("sos-message");
  if (!SpeechRecognition) {
    message.className = "message error";
    message.textContent = "Speech recognition is not available in this browser. Type, pick a demo script, or record WAV above.";
    return;
  }
  const recognition = new SpeechRecognition();
  recognition.lang = "en-IN";
  recognition.interimResults = false;
  message.className = "message";
  message.textContent = "Listening… speak now.";
  recognition.onresult = (event) => {
    $("sos-text").value = event.results[0][0].transcript;
    message.className = "message ok";
    message.textContent = "Dictation captured. Review it, then press SEND SOS.";
  };
  recognition.onerror = () => {
    message.className = "message error";
    message.textContent = "Dictation failed. Typing, WAV upload, and demo scripts still work.";
  };
  recognition.start();
});

function getLiveLocation() {
  return new Promise((resolve) => {
    if (!navigator.geolocation) return resolve(null);
    navigator.geolocation.getCurrentPosition(
      (pos) =>
        resolve({
          lat: pos.coords.latitude,
          lng: pos.coords.longitude,
          label: "Live browser location",
        }),
      () => resolve(null),
      { timeout: 3500, maximumAge: 60000 }
    );
  });
}

function updateSmsLink() {
  const contact = $("trusted-contact").value.trim();
  settings = { ...settings, trustedContact: contact };
  saveSettings(settings);
  const link = $("sos-sms");
  if (contact) {
    const body = encodeURIComponent(
      "SOS: I need help. This is a SentinelHer demo alert — please call me. (In a real emergency call 112.)"
    );
    link.href = `sms:${contact}?&body=${body}`;
    link.hidden = false;
  } else {
    link.hidden = true;
  }
}
$("trusted-contact").addEventListener("input", updateSmsLink);

$("sos-send").addEventListener("click", async () => {
  const message = $("sos-message");
  const text = $("sos-text").value.trim();
  if (!text && !currentAudioBase64) {
    message.className = "message error";
    message.textContent = "Type/dictate an emergency message, pick a demo script, or attach a WAV sample first.";
    return;
  }

  const button = $("sos-send");
  button.disabled = true;
  try {
    const location = $("sos-use-location").checked
      ? (await getLiveLocation()) || DEMO_LOCATION
      : DEMO_LOCATION;

    // 1. Online + backend connected -> run full 6-node backend workflow
    if (usingBackend()) {
      const res = await dispatchSosApi({
        transcript: text,
        audio_base64: currentAudioBase64,
        location: { lat: location.lat, lng: location.lng, label: location.label },
        source: currentAudioBase64 ? "audio_upload" : "text",
        trusted_contact_override: $("trusted-contact").value.trim() || null,
      });
      currentAudioBase64 = null;
      await refreshFromBackend();
      const a = res.alert;
      const ex = a.extraction;
      const traceHtml = (a.workflowTrace || [])
        .map(
          (step) => `<li class="pipeline-step">
            <span class="pipeline-node">${escapeHtml(step.node)}</span>
            <span class="pipeline-ms">${step.latencyMs} ms</span>
            <span>${escapeHtml(step.summary)}</span>
          </li>`
        )
        .join("");

      $("sos-result").innerHTML = `
        <div class="result-box">
          <h3>SOS dispatched through backend pipeline</h3>
          <dl class="kv">
            <dt>Orchestrator</dt><dd>${escapeHtml(res.orchestrator)}</dd>
            <dt>Threat type</dt><dd>${escapeHtml(ex.threatType)}</dd>
            <dt>Priority / urgency</dt><dd><span class="tag ${ex.priority}">${ex.priority} · ${escapeHtml(ex.urgency)}</span></dd>
            <dt>People / place cues</dt><dd>${escapeHtml(ex.people)} · ${escapeHtml(ex.mentionedPlace)}</dd>
            <dt>Location context</dt><dd>${escapeHtml(location.label)} (${res.locationContext.nearestLandmark}, ${res.locationContext.distanceToLandmarkKm} km) · ${res.locationContext.nearbyHighRiskZones} risk zone(s) nearby</dd>
            <dt>End-to-end SLA</dt><dd class="${res.slaMet ? "sla-ok" : "sla-warn"}">${res.dispatchMs} ms (target &lt; ${res.slaTargetMs} ms — ${res.slaMet ? "SLA MET" : "EXCEEDED"})</dd>
            <dt>Hybrid Encryption</dt><dd>${escapeHtml(a.encrypted.scheme)} · fp <code>${a.encrypted.fingerprint.slice(0, 20)}…</code></dd>
            <dt>MLflow Run ID</dt><dd><code>${escapeHtml(res.mlflowRunId)}</code></dd>
            <dt>Notifications queued</dt><dd>${(a.notifications || []).length} trusted contact(s)</dd>
          </dl>
          <h4>Workflow Execution Trace</h4>
          <ul class="pipeline-trace">${traceHtml}</ul>
          <p class="muted" style="margin-bottom:0">Encrypted packet is live in the Triage Queue (sign in as operator to decrypt with RSA-2048 private key).</p>
        </div>`;
      message.className = "message ok";
      message.textContent = `SOS dispatched in ${res.dispatchMs} ms (${res.slaMet ? "within 1.5s SLA" : "over SLA"}).`;
      renderAll();
      return;
    }

    // 2. Offline / weak-signal fallback -> on-device extraction + WebCrypto + outbox
    const started = performance.now();
    const extraction = extractThreat(text);
    const packet = { transcript: text, location, extraction, createdAt: new Date().toISOString() };
    const encrypted = await encryptPacket(packet);
    const dispatchMs = Math.round(performance.now() - started);
    const alert = {
      id: newId("sos"),
      createdAt: packet.createdAt,
      rawTranscript: text,
      extraction,
      locationObj: location,
      locationLabel: location.label,
      encrypted,
      dispatchMs,
      status: "dispatched",
    };

    if (isOffline()) {
      queueInOutbox("sos", alert);
    } else {
      saveAlerts([alert, ...getAlerts()]);
    }

    $("sos-result").innerHTML = `
      <div class="result-box">
        <h3>${isOffline() ? "SOS queued in offline outbox" : "SOS dispatched (local fallback)"}</h3>
        <dl class="kv">
          <dt>Threat type</dt><dd>${escapeHtml(extraction.threatType)}</dd>
          <dt>Priority / urgency</dt><dd>${extraction.priority} · ${escapeHtml(extraction.urgency)}</dd>
          <dt>Measured processing</dt><dd>${dispatchMs} ms (target &lt; 1500 ms)</dd>
          <dt>Encryption</dt><dd>AES-256-GCM (WebCrypto) · <code>${encrypted.fingerprint.slice(0, 20)}…</code></dd>
        </dl>
        <p class="muted">${isOffline()
          ? "Saved safely offline — will auto-sync to the backend server when online."
          : "Backend unreachable; processed on-device."}</p>
      </div>`;
    message.className = "message ok";
    message.textContent = isOffline() ? "SOS saved to offline outbox." : "SOS saved locally.";
    renderAll();
  } catch (err) {
    message.className = "message error";
    message.textContent = err.message;
  } finally {
    button.disabled = false;
  }
});

// ---------------------------------------------------------------------------
// Operator Authentication (JWT for Triage Queue Decryption & Audit)
function renderOperatorAuthBar() {
  const bar = $("operator-auth-bar");
  if (!apiState.available) {
    bar.innerHTML = `<span class="muted">Offline local mode — using browser WebCrypto demo key.</span>`;
    $("audit-card").hidden = true;
    return;
  }
  if (apiState.user) {
    bar.innerHTML = `
      <div style="flex:1">
        <strong>Signed in as:</strong> ${escapeHtml(apiState.user.full_name)}
        (<span class="tag">${escapeHtml(apiState.user.role)}</span> · ${escapeHtml(apiState.user.email)})
      </div>
      <button class="btn btn-ghost" id="operator-logout" type="button">Sign out</button>`;
    $("operator-logout").addEventListener("click", () => {
      setAuth("", null);
      dbAlerts = [];
      renderAll();
      renderAuditLogs();
    });
    return;
  }
  bar.innerHTML = `
    <label>Operator email <input id="op-email" value="operator@sentinelher.local" /></label>
    <label>Password <input id="op-password" type="password" value="Sentinel@2026" /></label>
    <button class="btn btn-primary" id="op-login-btn" type="button">Sign in as Operator</button>
    <span id="op-auth-msg" class="muted" style="width:100%;font-size:12.5px">Operator sign-in is required to view the triage queue, decrypt SOS packets, update alert status, delete alerts, and inspect audit logs.</span>`;
  $("op-login-btn").addEventListener("click", async () => {
    const btn = $("op-login-btn");
    btn.disabled = true;
    try {
      const res = await loginOperator($("op-email").value.trim(), $("op-password").value);
      setAuth(res.access_token, res.user);
      await refreshFromBackend();
      renderAll();
      renderAuditLogs();
    } catch (err) {
      $("op-auth-msg").textContent = err.message;
      $("op-auth-msg").className = "message error";
    } finally {
      btn.disabled = false;
    }
  });
}

async function renderAuditLogs() {
  const card = $("audit-card");
  if (!apiState.available || !apiState.user) {
    card.hidden = true;
    return;
  }
  card.hidden = false;
  try {
    const res = await fetchAuditLogsApi(20);
    $("audit-log-list").innerHTML = (res.logs || [])
      .map(
        (l) => `<div class="activity-item">
          <strong>${escapeHtml(l.action)}</strong> · ${escapeHtml(l.resource_type)} <code>${escapeHtml(l.resource_id || "")}</code>
          <div class="meta">${new Date(l.created_at).toLocaleString()} · ${escapeHtml(l.actor_email || "system")} · ${escapeHtml(l.detail || "")}</div>
        </div>`
      )
      .join("");
  } catch {
    card.hidden = true;
  }
}

// ---------------------------------------------------------------------------
// Triage queue
let triageFilter = "all";
document.querySelectorAll("[data-filter]").forEach((b) =>
  b.addEventListener("click", () => {
    triageFilter = b.dataset.filter;
    document.querySelectorAll("[data-filter]").forEach((x) =>
      x.classList.toggle("is-active", x === b)
    );
    renderTriage();
  })
);

function renderTriage() {
  if (apiState.available && !isOperatorSignedIn()) {
    const activeBadge = obsSummary?.metrics?.active_alerts || 0;
    $("triage-count").textContent = activeBadge || "";
    $("triage-list").innerHTML = `
      <div class="result-box" style="text-align:center;padding:24px">
        <h3 style="margin-top:0">Operator sign-in required</h3>
        <p class="muted" style="margin-bottom:0">
          For victim privacy, viewing, decrypting, updating, and deleting SOS alerts requires operator authentication.
          ${activeBadge ? `There are currently <strong>${activeBadge}</strong> active alert(s) waiting in the queue.` : "Sign in above to view the triage queue."}
        </p>
      </div>`;
    return;
  }

  const alerts = sortAlertsForTriage(activeAlerts());
  const visible = alerts.filter((a) => triageFilter === "all" || a.status === triageFilter);
  $("triage-count").textContent = alerts.filter((a) => a.status !== "resolved").length || "";

  $("triage-list").innerHTML = visible.length
    ? visible
        .map((a) => {
          const prio = a.priority || a.extraction?.priority || "";
          const urg = a.urgency || a.extraction?.urgency || "";
          const next = nextStatus(a.status);
          return `<article class="alert-card ${prio}">
            <div class="alert-head">
              <strong>${escapeHtml(a.threatType || a.extraction?.threatType || "Emergency")}</strong>
              <span>
                <span class="tag ${prio}">${prio} · ${escapeHtml(urg)}</span>
                <span class="tag">${escapeHtml(a.status)}</span>
                ${a.wasQueuedOffline ? '<span class="tag">synced from offline outbox</span>' : ""}
              </span>
            </div>
            <p class="muted">
              ${new Date(a.createdAt).toLocaleString()} · ${escapeHtml(a.locationLabel || "")}
              · people: ${escapeHtml(a.extraction?.people || "Not stated")}
              · place: ${escapeHtml(a.extraction?.mentionedPlace || "Not stated")}
              · processed in <strong>${a.dispatchMs} ms</strong>
            </p>
            <p class="muted">
              Scheme: <strong>${escapeHtml(a.encrypted?.scheme || "AES-256-GCM")}</strong>
              · fingerprint: <code>${escapeHtml((a.encrypted?.fingerprint || "").slice(0, 24))}…</code>
              ${a.mlflowRunId ? `· MLflow: <code>${escapeHtml(a.mlflowRunId.slice(0, 10))}…</code>` : ""}
            </p>
            <div class="alert-actions">
              <button class="btn btn-ghost" data-decrypt="${a.id}" type="button">Decrypt packet (operator)</button>
              ${next ? `<button class="btn btn-primary" data-advance="${a.id}" data-next="${next}" type="button">Mark ${next}</button>` : ""}
              <button class="btn btn-ghost" data-delete-alert="${a.id}" type="button">Delete</button>
            </div>
            <div id="decrypted-${a.id}"></div>
          </article>`;
        })
        .join("")
    : `<p class="empty">No alerts in this view. Send a demo SOS from the SOS tab.</p>`;

  document.querySelectorAll("[data-advance]").forEach((b) =>
    b.addEventListener("click", async () => {
      const id = b.dataset.advance;
      const next = b.dataset.next;
      if (apiState.available) {
        try {
          await updateAlertStatusApi(id, next, "Updated via triage dashboard");
          await refreshFromBackend();
          renderAll();
          renderAuditLogs();
        } catch (err) {
          alert(`Operator sign-in required: ${err.message}`);
        }
      } else {
        saveAlerts(getAlerts().map((a) => (a.id === id ? { ...a, status: next } : a)));
        renderAll();
      }
    })
  );

  document.querySelectorAll("[data-delete-alert]").forEach((b) =>
    b.addEventListener("click", async () => {
      const id = b.dataset.deleteAlert;
      if (apiState.available) {
        await deleteAlertApi(id);
        await refreshFromBackend();
      } else {
        saveAlerts(getAlerts().filter((a) => a.id !== id));
      }
      renderAll();
    })
  );

  document.querySelectorAll("[data-decrypt]").forEach((b) =>
    b.addEventListener("click", async () => {
      const id = b.dataset.decrypt;
      const target = $(`decrypted-${id}`);
      if (apiState.available) {
        try {
          const res = await decryptAlertApi(id);
          const p = res.packet;
          target.innerHTML = `<div class="result-box">
            <strong>Integrity verified:</strong> ${res.integrityVerified ? "HMAC-SHA256 + SHA-256 fingerprint OK" : "FAILED"}<br>
            <strong>Decrypted by:</strong> ${escapeHtml(res.decryptedBy)} (${escapeHtml(res.scheme)})<br>
            <strong>Transcript:</strong> ${escapeHtml(p.transcript)}<br>
            <strong>Location:</strong> ${escapeHtml(p.location.label)} (${p.location.lat.toFixed(5)}, ${p.location.lng.toFixed(5)})
          </div>`;
          renderAuditLogs();
        } catch (err) {
          target.innerHTML = `<p class="message error">${escapeHtml(err.message)} — Sign in as operator above first.</p>`;
        }
        return;
      }
      const alertObj = getAlerts().find((a) => a.id === id);
      try {
        const packet = await decryptPacket(alertObj.encrypted);
        target.innerHTML = `<div class="result-box">
          <strong>Decrypted transcript:</strong> ${escapeHtml(packet.transcript)}<br>
          <strong>Location:</strong> ${escapeHtml(packet.location.label)} (${packet.location.lat.toFixed(5)}, ${packet.location.lng.toFixed(5)})
        </div>`;
      } catch {
        target.innerHTML = `<p class="message error">Could not decrypt with this device's key.</p>`;
      }
    })
  );
}

// ---------------------------------------------------------------------------
// Observability (Prometheus & MLflow)
async function renderObservability() {
  if (!apiState.available) {
    $("obs-stats").innerHTML = `<p class="muted">Start the FastAPI backend to view live Prometheus &amp; MLflow metrics.</p>`;
    return;
  }
  try {
    const summary = await fetchObservabilitySummaryApi();
    const m = summary.metrics;
    $("obs-stats").innerHTML = [
      [m.http_requests_total, "HTTP requests total (since server start)"],
      [m.sos_dispatches_total, "SOS dispatches total (since server start)"],
      [m.active_alerts, "Active SOS alerts (currently active)"],
      [m.sos_avg_latency_ms === null ? "—" : `${m.sos_avg_latency_ms} ms`, "Avg SOS latency (since server start)"],
      [`${m.sos_sla_pass_rate_pct}%`, `SLA < ${m.sos_sla_target_ms} ms pass rate (since start)`],
      [m.route_requests_total, "Safe-route plans total (since server start)"],
      [m.audio_denoise_runs_total, "Audio DSP runs total (since server start)"],
      [m.decrypt_operations_total, "Operator decrypts total (since server start)"],
      [m.rate_limit_blocks_total, "Rate-limit blocks total (since server start)"],
    ]
      .map(([v, l]) => `<div class="card stat"><div class="value">${v}</div><div class="label">${l}</div></div>`)
      .join("");

    $("obs-stack").innerHTML = Object.entries(summary.stack)
      .map(([k, v]) => `<li><span>${escapeHtml(k)}</span><strong>${escapeHtml(String(v))}</strong></li>`)
      .join("");

    $("obs-layers").innerHTML = [
      ["Streetlights", `${dbLayers.counts?.streetlights || 0} nodes`],
      ["Crime risk zones", `${dbLayers.counts?.crimeZones || 0} zones`],
      ["Live user reports", `${dbLayers.counts?.userReports || 0} reports`],
      ["Emergency contacts", `${dbContacts.length} contacts`],
    ]
      .map(([k, v]) => `<li><span>${k}</span><strong>${v}</strong></li>`)
      .join("");

    const runs = summary.mlflowRuns || [];
    $("mlflow-runs-body").innerHTML = runs.length
      ? runs
          .map((r) => `<tr>
            <td><strong>${escapeHtml(r.run_name)}</strong><br><code style="font-size:11px">${escapeHtml(r.run_id.slice(0, 12))}…</code></td>
            <td>${escapeHtml(r.tags?.workflow || "")}</td>
            <td><code style="font-size:11.5px">${escapeHtml(JSON.stringify(r.metrics))}</code></td>
            <td><code style="font-size:11.5px">${escapeHtml(JSON.stringify(r.params))}</code></td>
            <td>${new Date(r.created_at).toLocaleString()}</td>
          </tr>`)
          .join("")
      : `<tr><td colspan="5" class="muted">No MLflow runs recorded yet — plan a route or send an SOS.</td></tr>`;
  } catch (err) {
    $("obs-stats").innerHTML = `<p class="message error">${escapeHtml(err.message)}</p>`;
  }
}

$("obs-refresh").addEventListener("click", renderObservability);

// ---------------------------------------------------------------------------
// PWA Service Worker, Install App prompt & Android shortcut deep links
let deferredInstallPrompt = null;
const installBtn = $("install-app-btn");

if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  });
}

window.addEventListener("beforeinstallprompt", (event) => {
  event.preventDefault();
  deferredInstallPrompt = event;
  if (installBtn) installBtn.hidden = false;
});

if (installBtn) {
  installBtn.addEventListener("click", async () => {
    if (!deferredInstallPrompt) return;
    deferredInstallPrompt.prompt();
    try {
      await deferredInstallPrompt.userChoice;
    } finally {
      deferredInstallPrompt = null;
      installBtn.hidden = true;
    }
  });
}

window.addEventListener("appinstalled", () => {
  deferredInstallPrompt = null;
  if (installBtn) installBtn.hidden = true;
});

// ---------------------------------------------------------------------------
// Init
function renderAll() {
  renderConnection();
  renderDashboard();
  renderReports();
  renderContacts();
  renderOperatorAuthBar();
  renderTriage();
}

async function boot() {
  seedDemoDataIfNeeded();
  $("preset-places").innerHTML = PRESET_PLACES.map(
    (p) => `<option value="${escapeHtml(p.name)}"></option>`
  ).join("");
  $("report-type").innerHTML = REPORT_TYPES.map(
    (t) => `<option>${escapeHtml(t)}</option>`
  ).join("");
  $("trusted-contact").value = settings.trustedContact || "";
  updateSmsLink();
  renderDemoScripts();

  await checkBackendHealth();
  if (apiState.available) {
    if (!isOffline()) {
      await syncOutboxToBackend().catch(() => 0);
    }
    await refreshFromBackend();
    setupWebSocket();
  }
  renderAll();
  const requestedTab = new URLSearchParams(window.location.search).get("tab");
  if (requestedTab && ["dashboard", "routes", "sos", "triage", "observability", "project"].includes(requestedTab)) {
    showView(requestedTab);
  }
  planAndRender("Tarnaka, Hyderabad", "Uppal, Hyderabad");
}

boot();
