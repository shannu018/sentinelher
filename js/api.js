// api.js — Backend REST + WebSocket client for SentinelHer FastAPI server.
// Automatically detects whether the backend is reachable; keeps auth token in sessionStorage.

const TOKEN_KEY = "sentinelher_operator_token_v1";
const USER_KEY = "sentinelher_operator_user_v1";

export const apiState = {
  available: false,
  health: null,
  token: sessionStorage.getItem(TOKEN_KEY) || "",
  user: (() => {
    try {
      const raw = sessionStorage.getItem(USER_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  })(),
};

export function setAuth(token, user) {
  apiState.token = token || "";
  apiState.user = user || null;
  if (token) {
    sessionStorage.setItem(TOKEN_KEY, token);
    sessionStorage.setItem(USER_KEY, JSON.stringify(user));
  } else {
    sessionStorage.removeItem(TOKEN_KEY);
    sessionStorage.removeItem(USER_KEY);
  }
}

async function request(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.json !== undefined) {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(options.json);
    delete options.json;
  }
  if (apiState.token) {
    headers["Authorization"] = `Bearer ${apiState.token}`;
  }
  const res = await fetch(path, { ...options, headers });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  if (!res.ok) {
    const msg = (data && typeof data === "object" && data.detail) || `HTTP ${res.status}`;
    const err = new Error(msg);
    err.status = res.status;
    throw err;
  }
  return data;
}

export async function checkBackendHealth() {
  try {
    const health = await request("/api/health", { method: "GET" });
    apiState.available = true;
    apiState.health = health;
    return health;
  } catch {
    apiState.available = false;
    apiState.health = null;
    return null;
  }
}

// Auth
export const loginOperator = (email, password) =>
  request("/api/auth/login", { method: "POST", json: { email, password } });
export const getOperatorPublicKey = () => request("/api/auth/operator-public-key");

// Routing & geospatial layers
export const planRouteApi = (from_query, to_query, prefer_offline_graph = false) =>
  request("/api/routing/plan", {
    method: "POST",
    json: { from_query, to_query, prefer_offline_graph },
  });
export const fetchLayersApi = () => request("/api/routing/layers");

// Safety reports
export const fetchReportsApi = () => request("/api/reports");
export const createReportApi = (report) =>
  request("/api/reports", { method: "POST", json: report });
export const deleteReportApi = (id) =>
  request(`/api/reports/${encodeURIComponent(id)}`, { method: "DELETE" });
export const syncReportsApi = (reports) =>
  request("/api/reports/sync", { method: "POST", json: { reports } });

// Emergency contacts
export const fetchContactsApi = () => request("/api/contacts");
export const createContactApi = (contact) =>
  request("/api/contacts", { method: "POST", json: contact });
export const deleteContactApi = (id) =>
  request(`/api/contacts/${encodeURIComponent(id)}`, { method: "DELETE" });

// SOS & Audio DSP & Triage
export const dispatchSosApi = (payload) =>
  request("/api/sos/dispatch", { method: "POST", json: payload });
export const syncSosApi = (items) =>
  request("/api/sos/sync", { method: "POST", json: { items } });
export const fetchAlertsApi = (status = "all") =>
  request(`/api/sos/alerts${status && status !== "all" ? `?status=${encodeURIComponent(status)}` : ""}`);
export const decryptAlertApi = (id) =>
  request(`/api/sos/alerts/${encodeURIComponent(id)}/decrypt`, { method: "POST" });
export const updateAlertStatusApi = (id, status, note = "") =>
  request(`/api/sos/alerts/${encodeURIComponent(id)}/status`, {
    method: "PATCH",
    json: { status, note },
  });
export const deleteAlertApi = (id) =>
  request(`/api/sos/alerts/${encodeURIComponent(id)}`, { method: "DELETE" });
export const fetchAuditLogsApi = (limit = 25) =>
  request(`/api/sos/audit?limit=${limit}`);

export async function denoiseWavFileApi(fileOrBlob, filename = "sos.wav") {
  const form = new FormData();
  form.append("file", fileOrBlob, filename);
  return request("/api/sos/audio/denoise", { method: "POST", body: form });
}

// Observability
export const fetchObservabilitySummaryApi = () =>
  request("/api/observability/summary");

// WebSocket live triage updates
export function connectTriageWebSocket(onEvent) {
  if (!apiState.available || typeof WebSocket === "undefined") return null;
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const url = `${proto}//${location.host}/ws/triage`;
  let ws = null;
  try {
    ws = new WebSocket(url);
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        onEvent(msg);
      } catch {
        // ignore malformed frame
      }
    };
  } catch {
    return null;
  }
  return ws;
}
