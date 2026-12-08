// Service worker for the MathTests Browser. It hands proxied requests (/~/sj/...) to the Scramjet
// controller running in the tab page, which rewrites them and sends them over Wisp.
importScripts("/controller/controller.sw.js");

const PREFIX = "/~/sj/";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Browsers stop idle service workers. A restarted worker has forgotten which tab pages are
// listening, so the first proxied request after a restart asks every tab to re-register and
// waits briefly instead of falling through to the network.
async function routeAfterRevive(event) {
  const all = await self.clients.matchAll({ includeUncontrolled: true, type: "window" });
  for (const c of all) c.postMessage({ $controller$swrevive: {} });
  for (let i = 0; i < 50; i++) {
    await sleep(100);
    if ($scramjetController.shouldRoute(event)) return $scramjetController.route(event);
  }
  return new Response(
    "<!doctype html><meta charset=utf-8><meta name=mt-error content=controller_timeout><title></title>" +
      "<p style='font:14px system-ui;padding:24px'>This tab lost its connection to the browser. Reload it.</p>",
    { status: 503, headers: { "content-type": "text/html; charset=utf-8" } },
  );
}

self.addEventListener("fetch", (event) => {
  if ($scramjetController.shouldRoute(event)) {
    event.respondWith($scramjetController.route(event));
    return;
  }
  const url = new URL(event.request.url);
  if (url.origin === self.location.origin && url.pathname.startsWith(PREFIX)) {
    event.respondWith(routeAfterRevive(event));
  }
});
