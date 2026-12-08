// One MathTests Browser tab. Runs on the proxy origin inside an iframe owned by the MathTests
// /browser page. Talks to that page only through postMessage, checked against its origin.
//
// Parent -> tab:  mt:init {token}, mt:token {token}, mt:navigate {url}, mt:back, mt:forward,
//                 mt:reload, mt:stop
// Tab -> parent:  mt:ready, mt:started, mt:loading {loading}, mt:location {url,title,canBack,canForward},
//                 mt:error {code,message,url}, mt:open {url}
(() => {
  "use strict";

  const statusEl = document.getElementById("status");
  const iframe = document.getElementById("frame");

  const showStatus = (text) => {
    statusEl.textContent = text;
    statusEl.classList.toggle("show", !!text);
  };

  // The CSP frame-ancestors header already guarantees our embedder is an allowed MathTests origin.
  const parentOrigin =
    (location.ancestorOrigins && location.ancestorOrigins[0]) ||
    (document.referrer ? new URL(document.referrer).origin : "");

  if (window.parent === window || !parentOrigin) {
    showStatus("This page only works inside the MathTests Browser.");
    return;
  }

  const post = (msg) => window.parent.postMessage(msg, parentOrigin);

  let controller = null;
  let frame = null;
  let started = false;
  let navMode = ""; // "push" | "replace" while a navigation we started is in flight
  let stack = []; // our own history (the frame's real history is shared with the whole page)
  let index = -1;
  let lastUrl = "";
  let lastTitle = "";
  let token = "";
  let transportBroken = false; // set when a page failed because the Wisp connection is gone
  let pollTimer = 0;

  const wispUrl = (token) =>
    `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/wisp/?t=${encodeURIComponent(token)}`;

  const makeTransport = (token) => {
    const Epoxy = (globalThis.EpoxyTransport && (globalThis.EpoxyTransport.default || globalThis.EpoxyTransport)) || null;
    if (!Epoxy) throw new Error("transport_missing");
    return new Epoxy({ wisp: wispUrl(token) });
  };

  // ------------------------------------------------------------------ error pages
  const classify = (err) => {
    const m = String((err && (err.message || err)) || "").toLowerCase();
    if (/hostblocked|host blocked|blocked/.test(m)) return "blocked";
    if (/throttl|429|too many/.test(m)) return "rate_limited";
    if (/not resolved|invalidinfo|enotfound|dns|unreachable|connrefused|refused/.test(m)) return "not_found";
    if (/timed? ?out/.test(m)) return "timeout";
    if (/websocket|wisp|401|403|closed/.test(m)) return "proxy_unreachable";
    return "failed";
  };

  // The transport can't tell "blocked" from "site down"; ask the proxy service.
  async function explain(rawUrl) {
    try {
      const host = new URL(decode(rawUrl)).hostname;
      const r = await fetch(`/check?host=${encodeURIComponent(host)}&t=${encodeURIComponent(token)}`, { cache: "no-store" });
      const j = await r.json();
      return j.reason === "blocked" || j.reason === "not_found" ? j.reason : "failed";
    } catch {
      return "failed";
    }
  }

  const errorPage = (code) =>
    `<!doctype html><meta charset="utf-8"><meta name="mt-error" content="${code}"><title>Can't open page</title>` +
    `<body style="margin:0;display:grid;place-items:center;height:100vh;font:15px/1.5 system-ui,sans-serif;background:#faf9f7;color:#333">` +
    `<p>This page couldn't be opened.</p></body>`;

  function installErrorPages() {
    const { ManagedPlugin } = globalThis.$scramjetController;
    class ErrorPages extends ManagedPlugin {
      constructor() {
        super("mathtests-error-pages", []);
      }
      install(f) {
        this.tap(f.hooks.error.request, async (ctx, props) => {
          const dest = ctx.rawrequest && ctx.rawrequest.destination;
          if (dest === "document" || dest === "iframe") {
            let code = classify(ctx.error);
            if (code === "failed") code = await explain(ctx.rawrequest.rawUrl);
            if (code === "proxy_unreachable") transportBroken = true;
            props.setResponse = {
              body: errorPage(code),
              status: 502,
              statusText: "Bad Gateway",
              headers: [["content-type", "text/html; charset=utf-8"], ["x-mt-error", code]],
            };
            props.suppressError = true;
          }
        });
      }
    }
    return [new ErrorPages()];
  }

  // ------------------------------------------------------------------ URL helpers
  const prefixHref = () => new URL(frame.prefix, location.href).href;

  function decode(href) {
    if (!href || !frame) return "";
    const p = prefixHref();
    if (!href.startsWith(p)) return href.startsWith("http") && !href.startsWith(location.origin) ? href : "";
    try {
      return cleanUrl(controller.config.codec.decode(href.slice(p.length)));
    } catch {
      return "";
    }
  }

  // Scramjet adds bookkeeping parameters ($rfp, $io, ...) to navigations; hide them from the user.
  function cleanUrl(url) {
    const h = url.indexOf("#");
    let base = h >= 0 ? url.slice(0, h) : url;
    const hash = h >= 0 ? url.slice(h) : "";
    base = base.replace(/[?&]\$[A-Za-z0-9_]+=[^&?#]*/g, "");
    if (!base.includes("?") && base.includes("&")) base = base.replace("&", "?");
    return base + hash;
  }
  const encode = (url) => prefixHref() + controller.config.codec.encode(url);

  function load(url, mode) {
    navMode = mode;
    if (transportBroken && token) {
      // The old connection died (expired, dropped, or the proxy restarted): reconnect with the
      // newest token before loading.
      controller.setTransport(makeTransport(token));
      transportBroken = false;
    }
    post({ type: "mt:loading", loading: true });
    const target = encode(url);
    const win = iframe.contentWindow;
    if (win && iframe.getAttribute("src")) {
      // replace() keeps these navigations out of the page's real history.
      try {
        win.location.replace(target);
        return;
      } catch {
        /* fall through */
      }
    }
    iframe.src = target;
  }

  function report() {
    const win = iframe.contentWindow;
    let href = "";
    let title = "";
    let errCode = "";
    try {
      href = win.location.href;
      title = win.document.title || "";
      const meta = win.document.querySelector('meta[name="mt-error"]');
      if (meta) errCode = meta.getAttribute("content") || "failed";
    } catch {
      return;
    }
    const url = decode(href);
    if (!url) return;
    if (navMode) {
      // A navigation we started: "push" adds an entry, "replace" (back/forward/reload) updates the current one.
      if (navMode === "push") {
        stack = stack.slice(0, index + 1);
        stack.push(url);
        index = stack.length - 1;
      } else if (index >= 0) {
        stack[index] = url;
      }
      navMode = "";
    } else if (url !== stack[index]) {
      // The page navigated itself (link click, redirect, pushState).
      stack = stack.slice(0, index + 1);
      stack.push(url);
      index = stack.length - 1;
    }
    lastUrl = url;
    lastTitle = title;
    post({ type: "mt:location", url, title: errCode ? "" : title, failed: !!errCode, canBack: index > 0, canForward: index < stack.length - 1 });
    if (errCode) post({ type: "mt:error", code: errCode, url });
  }

  function hookPage() {
    const win = iframe.contentWindow;
    let doc;
    try {
      doc = win.document;
    } catch {
      return;
    }
    // Links that want a new window open as a new MathTests Browser tab instead.
    doc.addEventListener(
      "click",
      (e) => {
        const a = e.target && e.target.closest ? e.target.closest("a[href]") : null;
        if (!a) return;
        const t = (a.getAttribute("target") || "").toLowerCase();
        if (!t || t === "_self" || t === "_top" || t === "_parent") return;
        const url = decode(a.href) || a.href;
        if (!/^https?:/i.test(url)) return;
        e.preventDefault();
        post({ type: "mt:open", url });
      },
      true,
    );
    try {
      win.open = (u) => {
        try {
          const url = new URL(String(u || ""), lastUrl || undefined).href;
          if (/^https?:/i.test(url)) post({ type: "mt:open", url });
        } catch {
          /* ignore */
        }
        return null;
      };
    } catch {
      /* ignore */
    }
    win.addEventListener("beforeunload", () => post({ type: "mt:loading", loading: true }));
  }

  iframe.addEventListener("load", () => {
    if (!started || !iframe.getAttribute("src")) return;
    post({ type: "mt:loading", loading: false });
    report();
    hookPage();
  });

  // ------------------------------------------------------------------ start-up
  async function start(token) {
    if (started) return;
    showStatus("Starting…");
    if (!("serviceWorker" in navigator)) throw new Error("no_service_worker");
    const reg = await navigator.serviceWorker.register("/sw.js", { scope: "/" });
    await navigator.serviceWorker.ready;
    // A newer worker is about to take over (sw.js changed): wait for it so the controller
    // registers with the worker that will actually handle requests.
    if (reg.installing || reg.waiting) {
      await new Promise((resolve) => {
        navigator.serviceWorker.addEventListener("controllerchange", resolve, { once: true });
        setTimeout(resolve, 5000);
      });
    }
    const sw = navigator.serviceWorker.controller || reg.active;
    if (!sw) throw new Error("no_service_worker");

    const { Controller } = globalThis.$scramjetController;
    controller = new Controller({ serviceworker: sw, transport: makeTransport(token) });
    await Promise.race([
      controller.wait(),
      new Promise((_, rej) => setTimeout(() => rej(new Error("controller_timeout")), 15000)),
    ]);
    frame = controller.createFrame(iframe, { plugins: installErrorPages() });
    started = true;
    showStatus("");
    post({ type: "mt:started" });
    clearInterval(pollTimer);
    pollTimer = setInterval(() => {
      // Single-page apps change the URL without a load event.
      try {
        const w = iframe.contentWindow;
        if (decode(w.location.href) !== lastUrl || (w.document.title || "") !== lastTitle) report();
      } catch {
        /* navigating */
      }
    }, 800);
  }

  // If the worker is replaced later (update, or the browser restarted it under a new version),
  // re-register this tab with the new one.
  navigator.serviceWorker?.addEventListener("controllerchange", () => {
    const sw = navigator.serviceWorker.controller;
    if (!controller || !sw) return;
    controller.serviceWorkerController = sw;
    controller.guardServiceWorkerRevive = false;
    try {
      controller.setupMessagePort();
    } catch {
      /* next revive retries */
    }
  });

  window.addEventListener("message", async (e) => {
    if (e.source !== window.parent || e.origin !== parentOrigin) return;
    const msg = e.data;
    if (!msg || typeof msg !== "object" || typeof msg.type !== "string") return;
    try {
      switch (msg.type) {
        case "mt:init":
          if (typeof msg.token === "string") {
            token = msg.token;
            await start(msg.token);
          }
          break;
        case "mt:token":
          // Used the next time the connection has to be re-opened.
          if (typeof msg.token === "string") token = msg.token;
          break;
        case "mt:navigate":
          if (started && typeof msg.url === "string" && /^https?:\/\//i.test(msg.url)) load(msg.url, "push");
          break;
        case "mt:back":
          if (started && index > 0) load(stack[--index], "replace");
          break;
        case "mt:forward":
          if (started && index < stack.length - 1) load(stack[++index], "replace");
          break;
        case "mt:reload":
          if (started && stack[index]) load(stack[index], "replace");
          break;
        case "mt:stop":
          try {
            iframe.contentWindow.stop();
          } catch {
            /* ignore */
          }
          post({ type: "mt:loading", loading: false });
          break;
      }
    } catch (err) {
      showStatus("");
      post({ type: "mt:error", code: String((err && err.message) || "failed").slice(0, 40), url: "" });
    }
  });

  post({ type: "mt:ready" });
})();
