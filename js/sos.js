// sos.js — SOS triage: rule-based threat extraction + offline outbox logic.
//
// Honesty note: threat extraction here is transparent, rule-based keyword
// matching that runs on the device. That is a deliberate, explainable
// substitute for the proposed production pipeline (Whisper transcription +
// a LangGraph agent). Browser speech recognition, when available, provides
// the transcript; typing and demo scripts always work as fallbacks.
//
// The extraction function is pure (text in, structured result out) so it can
// be unit-tested under Node without a browser.

import {
  getAlerts,
  saveAlerts,
  getReports,
  saveReports,
  getOutbox,
  saveOutbox,
  newId,
} from "./storage.js";

// Ordered rules: first match wins for the headline threat type, but every
// matched signal contributes to urgency. Keep the vocabulary explainable.
const THREAT_RULES = [
  {
    type: "Being followed / stalked",
    patterns: [/follow/i, /stalk/i, /behind me/i, /chasing/i],
    baseUrgency: 3,
  },
  {
    type: "Unsafe vehicle / driver",
    patterns: [/driver/i, /auto/i, /cab/i, /taxi/i, /wrong route/i, /not stopping/i],
    baseUrgency: 3,
  },
  {
    type: "Harassment / intimidation",
    patterns: [/harass/i, /shout/i, /blocking/i, /threaten/i, /abusing/i, /touch/i],
    baseUrgency: 2,
  },
  {
    type: "Physical attack / violence",
    patterns: [/attack/i, /hit me/i, /beating/i, /weapon/i, /knife/i, /gun/i, /grabbed/i],
    baseUrgency: 4,
  },
  {
    type: "Medical emergency",
    patterns: [/fainted/i, /bleeding/i, /injured/i, /chest pain/i, /unconscious/i],
    baseUrgency: 4,
  },
  {
    type: "Feeling unsafe",
    patterns: [/unsafe/i, /scared/i, /afraid/i, /dark/i, /alone/i, /help/i],
    baseUrgency: 1,
  },
];

const URGENCY_WORDS = [
  { pattern: /urgent|immediately|right now|quickly|please hurry/i, points: 1 },
  { pattern: /scared|afraid|terrified|panic/i, points: 1 },
  { pattern: /alone|no one around|empty/i, points: 1 },
  { pattern: /weapon|knife|gun/i, points: 2 },
];

const KNOWN_PLACES = [
  "Habsiguda",
  "Tarnaka",
  "Uppal",
  "Nagole",
  "Secunderabad",
  "Koti",
  "LB Nagar",
  "Nacharam",
  "Charminar",
  "Osmania University",
  "metro station",
  "bus stop",
];

const PEOPLE_PATTERNS = [
  /\b(two|three|four|five|\d+)\s+(men|boys|people|persons|guys)\b/i,
  /\b(a man|one man|a boy|a stranger|the driver|auto driver)\b/i,
  /\b(group of (?:men|boys|people))\b/i,
];

/**
 * Extract structured triage details from an emergency message.
 * Returns { threatType, urgency (low|medium|high|critical),
 *           priority (P1|P2|P3), people, mentionedPlace, signals[] }.
 */
export function extractThreat(text) {
  const clean = String(text || "").trim();
  const signals = [];
  let threatType = "General emergency";
  let score = 1;

  for (const rule of THREAT_RULES) {
    if (rule.patterns.some((p) => p.test(clean))) {
      signals.push(rule.type);
      if (threatType === "General emergency") {
        threatType = rule.type;
        score = Math.max(score, rule.baseUrgency);
      } else {
        score = Math.max(score, rule.baseUrgency);
      }
    }
  }

  for (const { pattern, points } of URGENCY_WORDS) {
    if (pattern.test(clean)) score += points;
  }
  if (clean.length > 0 && score < 1) score = 1;

  const urgency =
    score >= 5 ? "critical" : score >= 4 ? "high" : score >= 2 ? "medium" : "low";
  const priority = score >= 4 ? "P1" : score >= 2 ? "P2" : "P3";

  let people = "Not stated";
  for (const pattern of PEOPLE_PATTERNS) {
    const match = clean.match(pattern);
    if (match) {
      people = match[0].toLowerCase();
      break;
    }
  }

  const mentionedPlace =
    KNOWN_PLACES.find((place) =>
      clean.toLowerCase().includes(place.toLowerCase())
    ) || "Not stated";

  return { threatType, urgency, priority, people, mentionedPlace, signals };
}

// ---------------------------------------------------------------------------
// Offline outbox
//
// When the device is offline (or the weak-signal simulation toggle is on),
// SOS alerts and safety reports are written to a persistent outbox in
// localStorage instead of the main queues. When connectivity returns, the
// outbox flushes: alerts move to the triage queue as "dispatched" and
// reports join the report list. Nothing is lost on reload.

export function queueInOutbox(kind, payload) {
  const outbox = getOutbox();
  const item = { id: newId("outbox"), kind, payload, queuedAt: new Date().toISOString() };
  outbox.push(item);
  saveOutbox(outbox);
  return item;
}

/** Move every queued item into its real queue. Returns how many were sent. */
export function flushOutbox() {
  const outbox = getOutbox();
  if (!outbox.length) return 0;

  const alerts = getAlerts();
  const reports = getReports();
  let sent = 0;

  for (const item of outbox) {
    if (item.kind === "sos") {
      alerts.unshift({
        ...item.payload,
        status: "dispatched",
        dispatchedAt: new Date().toISOString(),
        wasQueuedOffline: true,
      });
      sent++;
    } else if (item.kind === "report") {
      reports.unshift(item.payload);
      sent++;
    }
  }

  saveAlerts(alerts);
  saveReports(reports);
  saveOutbox([]);
  return sent;
}

export const STATUS_FLOW = ["dispatched", "acknowledged", "resolved"];

export function nextStatus(status) {
  const i = STATUS_FLOW.indexOf(status);
  return i >= 0 && i < STATUS_FLOW.length - 1 ? STATUS_FLOW[i + 1] : null;
}

/** Priority order for the triage queue: P1 first, then newest first. */
export function sortAlertsForTriage(alerts) {
  const rank = { P1: 0, P2: 1, P3: 2 };
  return [...alerts].sort(
    (a, b) =>
      (rank[a.extraction?.priority] ?? 3) - (rank[b.extraction?.priority] ?? 3) ||
      new Date(b.createdAt) - new Date(a.createdAt)
  );
}
