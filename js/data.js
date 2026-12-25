// data.js — demo data, presets and the (labelled) simulated safety model.
//
// Honesty note for the viva: streetlight coverage and crime-risk values in
// this file are SIMULATED. They are generated deterministically from the
// coordinates of each road segment so the same road always gets the same
// score, but they do not come from municipal streetlight records or police
// crime data. In the proposed production system those values would come
// from PostGIS layers fed by official data. User reports, by contrast, are
// real data entered in the app and stored in localStorage.

export const PRESET_PLACES = [
  { name: "Tarnaka, Hyderabad", lat: 17.4273, lng: 78.5447 },
  { name: "Uppal, Hyderabad", lat: 17.3984, lng: 78.5583 },
  { name: "Habsiguda, Hyderabad", lat: 17.4075, lng: 78.5419 },
  { name: "Nagole, Hyderabad", lat: 17.3712, lng: 78.5594 },
  { name: "Secunderabad, Hyderabad", lat: 17.4399, lng: 78.4983 },
  { name: "Osmania University, Hyderabad", lat: 17.4126, lng: 78.5285 },
  { name: "Koti, Hyderabad", lat: 17.3850, lng: 78.4867 },
  { name: "LB Nagar, Hyderabad", lat: 17.3487, lng: 78.5522 },
  { name: "Nacharam, Hyderabad", lat: 17.4286, lng: 78.5704 },
  { name: "Charminar, Hyderabad", lat: 17.3616, lng: 78.4747 },
];

// Fallback/demo location used only when the browser cannot or may not
// provide a real geolocation fix. It is always labelled as a demo location.
export const DEMO_LOCATION = {
  lat: 17.4273,
  lng: 78.5447,
  label: "Tarnaka, Hyderabad (demo location)",
};

export const DEMO_SCRIPTS = [
  {
    title: "Demo script 1 — being followed",
    text: "Please help, two men are following me near Habsiguda metro station. I am scared, they have been behind me for five minutes.",
  },
  {
    title: "Demo script 2 — unsafe auto ride",
    text: "The auto driver is taking a wrong route near Uppal and not stopping. I am alone and I need help urgently.",
  },
  {
    title: "Demo script 3 — harassment at bus stop",
    text: "A man is harassing me at the Tarnaka bus stop, shouting and blocking my way. Please send help.",
  },
];

export const REPORT_TYPES = [
  "Poor lighting",
  "Harassment",
  "Following / stalking",
  "Unsafe crowd",
  "Broken streetlight",
  "Other",
];

// Safety-score weights (explain these in the viva):
//   45% streetlight coverage + 35% low crime risk + 20% few user reports
export const SAFETY_WEIGHTS = { streetlight: 0.45, crime: 0.35, reports: 0.2 };

/**
 * Deterministic pseudo-random number in [0, 1) from a string seed.
 * Same seed -> same value, so a road segment keeps its simulated
 * streetlight/crime values between visits. This is a demo stand-in for a
 * spatial database lookup, not real data.
 */
export function seededUnit(seed) {
  let h = 2166136261;
  for (let i = 0; i < seed.length; i++) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  // Final avalanche so nearby coordinates do not get near-identical values.
  h ^= h >>> 13;
  h = Math.imul(h, 0x5bd1e995);
  h ^= h >>> 15;
  return ((h >>> 0) % 10000) / 10000;
}

/**
 * Simulated streetlight coverage (0-100) and crime risk (0-100) for a point.
 * Coordinates are snapped to a ~110 m grid so a whole street segment shares
 * one value instead of flickering point to point.
 */
export function simulatedSegmentValues(lat, lng) {
  const key = `${lat.toFixed(3)},${lng.toFixed(3)}`;
  const streetlight = Math.round(30 + seededUnit(`light:${key}`) * 65); // 30-95
  const crimeRisk = Math.round(8 + seededUnit(`crime:${key}`) * 72); // 8-80
  return { streetlight, crimeRisk };
}

export function haversineKm(a, b) {
  const R = 6371;
  const dLat = ((b.lat - a.lat) * Math.PI) / 180;
  const dLng = ((b.lng - a.lng) * Math.PI) / 180;
  const s =
    Math.sin(dLat / 2) ** 2 +
    Math.cos((a.lat * Math.PI) / 180) *
      Math.cos((b.lat * Math.PI) / 180) *
      Math.sin(dLng / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(s));
}
