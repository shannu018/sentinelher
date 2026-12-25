// routing.js — geocoding, real road routing and safety scoring.
//
// Real parts:
//   * Place search uses OpenStreetMap Nominatim.
//   * Route geometry comes from OSRM foot routing, so polylines follow
//     actual roads — never straight lines across buildings.
//   * Distance and walking time come from the routed geometry.
// Simulated parts (labelled in the UI):
//   * Per-segment streetlight coverage and crime risk are deterministic
//     demo values (see data.js), standing in for municipal/police data.
// Real user reports entered in the app lower the score of nearby segments.

import {
  PRESET_PLACES,
  SAFETY_WEIGHTS,
  simulatedSegmentValues,
  haversineKm,
} from "./data.js";

/** Resolve a place name to { name, lat, lng }. Presets work offline. */
export async function geocode(query) {
  const q = query.trim().toLowerCase();
  const preset = PRESET_PLACES.find(
    (p) => p.name.toLowerCase() === q || p.name.toLowerCase().startsWith(q)
  );
  if (preset) return { ...preset };

  const url =
    "https://nominatim.openstreetmap.org/search?format=jsonv2&limit=1&q=" +
    encodeURIComponent(query);
  const res = await fetch(url, { headers: { Accept: "application/json" } });
  if (!res.ok) throw new Error(`Place search failed (${res.status}).`);
  const results = await res.json();
  if (!results.length) throw new Error(`Could not find “${query}”. Try adding the city, e.g. “${query}, Hyderabad”.`);
  return {
    name: results[0].display_name.split(",").slice(0, 2).join(","),
    lat: Number(results[0].lat),
    lng: Number(results[0].lon),
  };
}

const OSRM_ENDPOINTS = [
  // FOSSGIS foot-routing server (walking profile)
  (coords) =>
    `https://routing.openstreetmap.de/routed-foot/route/v1/driving/${coords}?overview=full&geometries=geojson&alternatives=3&steps=true`,
  // Public OSRM demo server (foot profile) as fallback
  (coords) =>
    `https://router.project-osrm.org/route/v1/foot/${coords}?overview=full&geometries=geojson&alternatives=3&steps=true`,
];

/** Fetch up to 3 real road alternatives between two points. */
export async function fetchRouteAlternatives(from, to) {
  const coords = `${from.lng},${from.lat};${to.lng},${to.lat}`;
  let lastError = null;

  for (const buildUrl of OSRM_ENDPOINTS) {
    try {
      const res = await fetch(buildUrl(coords));
      if (!res.ok) throw new Error(`Routing failed (${res.status}).`);
      const data = await res.json();
      if (data.code !== "Ok" || !data.routes?.length) {
        throw new Error("No walking route found between those places.");
      }
      return data.routes.map(normaliseRoute);
    } catch (err) {
      lastError = err;
    }
  }
  throw lastError || new Error("Routing is unavailable. Check your internet connection.");
}

function normaliseRoute(route) {
  // GeoJSON coordinates are [lng, lat]; Leaflet wants [lat, lng].
  const path = route.geometry.coordinates.map(([lng, lat]) => ({ lat, lng }));
  const steps = (route.legs?.[0]?.steps || [])
    .filter((s) => s.distance > 0 || s.maneuver?.type === "arrive")
    .map((s) => ({
      instruction: describeStep(s),
      distanceM: Math.round(s.distance),
      name: s.name || "",
    }));
  return {
    path,
    distanceKm: route.distance / 1000,
    // OSRM foot duration can be optimistic; use a steady 4.8 km/h walk.
    durationMin: Math.max(1, Math.round((route.distance / 1000 / 4.8) * 60)),
    steps,
  };
}

function describeStep(step) {
  const { type, modifier } = step.maneuver || {};
  const road = step.name ? ` onto ${step.name}` : "";
  if (type === "depart") return `Start walking${road}`;
  if (type === "arrive") return "Arrive at your destination";
  if (type === "turn") return `Turn ${modifier || ""}${road}`.replace(/\s+/g, " ").trim();
  if (type === "continue") return `Continue${road}`;
  if (type === "roundabout" || type === "rotary") return `Take the roundabout${road}`;
  return `${type || "Continue"}${road}`;
}

/**
 * Score one route 0-100 and return the breakdown used by the UI.
 * Samples points along the real road geometry; each sample gets simulated
 * streetlight/crime values plus a real penalty from nearby user reports.
 */
export function scoreRoute(route, reports = []) {
  const samples = samplePath(route.path, 40);
  let lightTotal = 0;
  let crimeTotal = 0;
  let reportPenaltyTotal = 0;
  const segmentDetails = [];

  for (const point of samples) {
    const { streetlight, crimeRisk } = simulatedSegmentValues(point.lat, point.lng);
    // A report within ~350 m penalises this segment, scaled by severity.
    let penalty = 0;
    for (const report of reports) {
      if (report.lat == null || report.lng == null) continue;
      const d = haversineKm(point, report);
      if (d < 0.35) penalty += (report.severity || 3) * 6 * (1 - d / 0.35);
    }
    penalty = Math.min(100, penalty);

    lightTotal += streetlight;
    crimeTotal += crimeRisk;
    reportPenaltyTotal += penalty;
    segmentDetails.push({ ...point, streetlight, crimeRisk, reportPenalty: Math.round(penalty) });
  }

  const n = Math.max(1, samples.length);
  const avgLight = lightTotal / n;
  const avgCrime = crimeTotal / n;
  const avgPenalty = reportPenaltyTotal / n;

  const safety = Math.round(
    SAFETY_WEIGHTS.streetlight * avgLight +
      SAFETY_WEIGHTS.crime * (100 - avgCrime) +
      SAFETY_WEIGHTS.reports * (100 - avgPenalty)
  );

  return {
    ...route,
    safety: Math.max(0, Math.min(100, safety)),
    avgStreetlight: Math.round(avgLight),
    avgCrimeRisk: Math.round(avgCrime),
    avgReportPenalty: Math.round(avgPenalty),
    segmentDetails,
  };
}

function samplePath(path, maxSamples) {
  if (path.length <= maxSamples) return path;
  const step = (path.length - 1) / (maxSamples - 1);
  return Array.from({ length: maxSamples }, (_, i) => path[Math.round(i * step)]);
}

/**
 * Plan safest vs shortest: fetch alternatives, de-duplicate near-identical
 * geometries, score each, then label the shortest and the safest.
 */
export async function planRoutes(from, to, reports = []) {
  const alternatives = await fetchRouteAlternatives(from, to);

  const unique = [];
  for (const alt of alternatives) {
    const duplicate = unique.some(
      (u) => Math.abs(u.distanceKm - alt.distanceKm) < 0.05 && u.path.length === alt.path.length
    );
    if (!duplicate) unique.push(alt);
  }

  const scored = unique.map((r) => scoreRoute(r, reports));
  const shortest = [...scored].sort((a, b) => a.distanceKm - b.distanceKm)[0];
  const safest = [...scored].sort(
    (a, b) => b.safety - a.safety || a.distanceKm - b.distanceKm
  )[0];

  return { alternatives: scored, shortest, safest };
}
