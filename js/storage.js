// storage.js — persistence layer.
//
// Everything is stored in the browser's localStorage so the app works with
// no backend and no build step, and so the offline outbox survives a reload.
// In the proposed production system this layer would be replaced by API
// calls to a Python backend with PostgreSQL/PostGIS.
//
// The in-memory fallback exists so the pure logic can also be unit-tested
// under Node (where localStorage does not exist).

const memoryFallback = new Map();

const backend =
  typeof localStorage !== "undefined"
    ? localStorage
    : {
        getItem: (k) => (memoryFallback.has(k) ? memoryFallback.get(k) : null),
        setItem: (k, v) => memoryFallback.set(k, String(v)),
        removeItem: (k) => memoryFallback.delete(k),
      };

export const KEYS = {
  reports: "sentinelher_reports_v1",
  alerts: "sentinelher_alerts_v1",
  outbox: "sentinelher_outbox_v1",
  settings: "sentinelher_settings_v1",
  cryptoKey: "sentinelher_aes_key_jwk_v1",
  seeded: "sentinelher_seeded_v1",
};

export function readJSON(key, fallback) {
  try {
    const raw = backend.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

export function writeJSON(key, value) {
  backend.setItem(key, JSON.stringify(value));
}

export const getReports = () => readJSON(KEYS.reports, []);
export const saveReports = (reports) => writeJSON(KEYS.reports, reports);

export const getAlerts = () => readJSON(KEYS.alerts, []);
export const saveAlerts = (alerts) => writeJSON(KEYS.alerts, alerts);

export const getOutbox = () => readJSON(KEYS.outbox, []);
export const saveOutbox = (items) => writeJSON(KEYS.outbox, items);

export const getSettings = () =>
  readJSON(KEYS.settings, { weakSignal: false, trustedContact: "" });
export const saveSettings = (settings) => writeJSON(KEYS.settings, settings);

export function newId(prefix) {
  const rand =
    typeof crypto !== "undefined" && crypto.randomUUID
      ? crypto.randomUUID().slice(0, 8)
      : Math.random().toString(36).slice(2, 10);
  return `${prefix}-${Date.now().toString(36)}-${rand}`;
}

/**
 * Seed a few clearly-labelled demo reports on first run so the report layer
 * and scoring effect are visible immediately. They are marked demo:true and
 * can be deleted from the Routes view.
 */
export function seedDemoDataIfNeeded() {
  if (readJSON(KEYS.seeded, false)) return;
  const now = new Date().toISOString();
  saveReports([
    {
      id: newId("report"),
      place: "Habsiguda inner lane, Hyderabad",
      lat: 17.4098,
      lng: 78.5481,
      type: "Poor lighting",
      severity: 4,
      description: "Demo report: inner lane is dark after 9 pm.",
      createdAt: now,
      demo: true,
    },
    {
      id: newId("report"),
      place: "Uppal inner road, Hyderabad",
      lat: 17.4021,
      lng: 78.5546,
      type: "Broken streetlight",
      severity: 3,
      description: "Demo report: two streetlights not working.",
      createdAt: now,
      demo: true,
    },
  ]);
  writeJSON(KEYS.seeded, true);
}
