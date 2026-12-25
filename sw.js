// sw.js — Service Worker for SentinelHer installable PWA.
// Caches the app shell so SentinelHer opens fast and continues working even with weak/no signal.

const CACHE_NAME = "sentinelher-shell-v3";
const APP_SHELL = [
  "/",
  "/manifest.json",
  "/css/styles.css",
  "/js/main.js",
  "/js/api.js",
  "/js/audio_client.js",
  "/js/crypto.js",
  "/js/data.js",
  "/js/routing.js",
  "/js/sos.js",
  "/js/storage.js",
  "/icons/logo.png",
  "/icons/favicon-64.png",
  "/icons/icon-192.png",
  "/icons/icon-512.png",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(APP_SHELL)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))
      )
    )
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;

  const url = new URL(req.url);
  // Never cache WebSocket, metrics, API mutations, or external map tiles aggressively
  if (
    url.origin !== self.location.origin ||
    url.pathname.startsWith("/api/") ||
    url.pathname.startsWith("/ws/") ||
    url.pathname === "/metrics" ||
    url.pathname === "/docs"
  ) {
    return;
  }

  // Network-first for HTML navigation so updates show immediately, cache fallback when offline
  if (req.mode === "navigate") {
    event.respondWith(
      fetch(req)
        .then((res) => {
          const clone = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put("/", clone));
          return res;
        })
        .catch(() => caches.match("/"))
    );
    return;
  }

  // Stale-while-revalidate for static assets (CSS, JS, icons)
  event.respondWith(
    caches.match(req).then((cached) => {
      const network = fetch(req)
        .then((res) => {
          if (res && res.status === 200) {
            const clone = res.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(req, clone));
          }
          return res;
        })
        .catch(() => cached);
      return cached || network;
    })
  );
});
