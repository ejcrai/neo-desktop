// NEO · install as an app (8-dic-2026). This worker never caches the app: every page and file comes fresh from the network, so an
// installed NEO is always the current version. It only answers a navigation with a short offline page when there is no connection.
const OFFLINE = "neo-offline-v1";
const OFFLINE_HTML = '<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
  '<title>Sin conexión</title><body style="margin:0;display:grid;place-items:center;min-height:100vh;font:16px system-ui;background:#15120F;color:#f5efe8">' +
  '<div style="text-align:center;padding:24px"><h1 style="font-size:20px">Sin conexión</h1>' +
  '<p>NEO necesita internet. Vuelve a intentarlo cuando tengas conexión. / NEO needs the internet: try again when you are online.</p>' +
  '<button onclick="location.reload()" style="font:inherit;padding:8px 16px;border-radius:999px;border:1px solid #6b5a4a;background:none;color:inherit">Reintentar / Retry</button>' +
  '</div></body></html>';

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(OFFLINE).then((c) => c.put("offline", new Response(OFFLINE_HTML, { headers: { "content-type": "text/html; charset=utf-8" } }))));
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== OFFLINE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});

self.addEventListener("fetch", (event) => {
  if (event.request.mode !== "navigate") return;
  event.respondWith(fetch(event.request).catch(() => caches.open(OFFLINE).then((c) => c.match("offline"))
    .then((r) => r || new Response(OFFLINE_HTML, { headers: { "content-type": "text/html; charset=utf-8" } }))));
});
