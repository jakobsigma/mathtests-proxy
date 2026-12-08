// MathTests proxy service.
//
// Serves the Scramjet proxy runtime (service worker, rewriter, Wisp transport) on its own origin
// and runs an authenticated Wisp server that carries the actual traffic. Pages opened in the
// MathTests Browser never run on the MathTests origin, so they can't read its cookies.
//
// Only signed-in MathTests users can use it: every Wisp connection must present a short-lived
// token signed by the MathTests app with PROXY_TOKEN_SECRET. See PROXY_ARCHITECTURE.md.
//
// License: AGPL-3.0-only (Scramjet and the Epoxy transport are AGPL). If you run this for other
// people you must offer them this service's source code; the "Source" link on / does that.

import http from "node:http";
import { lookup } from "node:dns/promises";
import { readFile } from "node:fs/promises";
import { randomUUID, timingSafeEqual } from "node:crypto";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { server as wisp, logging } from "@mercuryworkshop/wisp-js/server";
import { verifyToken } from "./token.js";
import { buildBlocklist, isBlocked } from "./blocklist.js";
import { RateLimiter, ByteBudget, Counter } from "./limits.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const pkg = JSON.parse(await readFile(path.join(root, "package.json"), "utf8"));

// wisp-js doesn't export its TCP socket class; import it by file URL (same module instance,
// so it shares the options object configured below) to count bytes per user.
// Packages are installed in this service's own node_modules (see package.json).
const pkgDir = (name) => path.join(root, "node_modules", ...name.split("/"));
const wispDir = pkgDir("@mercuryworkshop/wisp-js");
const { NodeTCPSocket } = await import(pathToFileURL(path.join(wispDir, "src/server/net.mjs")).href);

// ---------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------
const env = process.env;
const int = (v, d) => (Number.isFinite(Number.parseInt(v, 10)) ? Number.parseInt(v, 10) : d);

export const config = {
  port: int(env.PORT, 8080),
  host: env.HOST || "0.0.0.0",
  tokenSecret: env.PROXY_TOKEN_SECRET || "",
  adminSecret: env.PROXY_ADMIN_SECRET || "",
  // Origins allowed to embed the proxy tab page (the MathTests site). Comma-separated.
  parentOrigins: (env.ALLOWED_PARENT_ORIGINS || "http://localhost:3000")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean),
  // The public origin of this service (used to check the WebSocket Origin header). Defaults to
  // whatever Host the request came in on.
  // Render sets RENDER_EXTERNAL_URL (https://<service>.onrender.com) automatically.
  publicOrigin: env.PUBLIC_ORIGIN || env.RENDER_EXTERNAL_URL || "",
  trustProxy: env.TRUST_PROXY === "1",
  maxConnTotal: int(env.MAX_CONNECTIONS_TOTAL, 300),
  maxConnPerUser: int(env.MAX_CONNECTIONS_PER_USER, 10),
  maxConnPerIp: int(env.MAX_CONNECTIONS_PER_IP, 30),
  upgradesPerMinute: int(env.UPGRADES_PER_MINUTE, 20),
  httpPerMinutePerIp: int(env.HTTP_REQUESTS_PER_MINUTE, 600),
  streamsPerConn: int(env.STREAM_LIMIT_TOTAL, 96),
  streamsPerHost: int(env.STREAM_LIMIT_PER_HOST, 24),
  mbPerHourPerUser: int(env.MAX_MB_PER_HOUR_PER_USER, 1500),
  maxConnMinutes: int(env.MAX_CONNECTION_MINUTES, 60),
  sourceUrl: env.SOURCE_URL || "https://github.com/MercuryWorkshop/scramjet",
  blockedHosts: env.BLOCKED_HOSTS || "",
  disabled: env.PROXY_DISABLED === "1",
};

const blocklist = buildBlocklist(config.blockedHosts);

wisp.options.allow_udp_streams = false; // web browsing only needs TCP
wisp.options.allow_direct_ip = false; // hostnames only (raw IPs are a common abuse pattern)
wisp.options.allow_private_ips = false; // never reach the host's own network
wisp.options.allow_loopback_ips = false;
wisp.options.port_whitelist = [80, 443, 8080, 8443];
wisp.options.hostname_blacklist = blocklist;
wisp.options.stream_limit_total = config.streamsPerConn;
wisp.options.stream_limit_per_host = config.streamsPerHost;
wisp.options.parse_real_ip = config.trustProxy;
wisp.options.parse_real_ip_from = config.trustProxy ? ["127.0.0.1", "::1", "::ffff:127.0.0.1"] : [];
wisp.options.wisp_motd = null;
logging.set_level(env.WISP_LOG === "debug" ? logging.DEBUG : logging.WARN);

// ---------------------------------------------------------------------------------------------
// State + stats
// ---------------------------------------------------------------------------------------------
const startedAt = Date.now();
const conns = new Map(); // id -> { user, ip, socket, openedAt, bytesIn, bytesOut, streams }
const perUser = new Counter();
const perIp = new Counter();
const upgradeLimiter = new RateLimiter(config.upgradesPerMinute, 60_000);
const ipUpgradeLimiter = new RateLimiter(config.upgradesPerMinute * 3, 60_000);
const httpLimiter = new RateLimiter(config.httpPerMinutePerIp, 60_000);
const bytes = new ByteBudget(config.mbPerHourPerUser * 1024 * 1024, 3_600_000);
const stats = {
  connectionsAccepted: 0,
  streamsOpened: 0,
  bytesIn: 0,
  bytesOut: 0,
  rejected: { no_token: 0, bad_token: 0, bad_origin: 0, rate_limited: 0, too_many: 0, quota: 0, disabled: 0, bad_path: 0 },
  blockedStreams: 0,
};

setInterval(() => {
  upgradeLimiter.sweep();
  ipUpgradeLimiter.sweep();
  httpLimiter.sweep();
  bytes.sweep();
}, 60_000).unref();

function clientIp(req) {
  const raw = req.socket.remoteAddress || "unknown";
  if (config.trustProxy) {
    const fwd = req.headers["x-forwarded-for"];
    if (typeof fwd === "string" && fwd) return fwd.split(",")[0].trim();
  }
  return raw;
}

function selfOrigin(req) {
  if (config.publicOrigin) return config.publicOrigin;
  const proto = config.trustProxy && req.headers["x-forwarded-proto"] === "https" ? "https" : "http";
  return `${proto}://${req.headers.host}`;
}

// ---------------------------------------------------------------------------------------------
// Static files (explicit allow-list; nothing else on disk is reachable)
// ---------------------------------------------------------------------------------------------
const scramjetDist = path.join(pkgDir("@mercuryworkshop/scramjet"), "dist");
const controllerDist = path.join(pkgDir("@mercuryworkshop/scramjet-controller"), "dist");
const epoxyDist = path.join(pkgDir("@mercuryworkshop/epoxy-transport"), "dist");
const publicDir = path.join(root, "public");

const STATIC = {
  "/scramjet/scramjet.js": path.join(scramjetDist, "scramjet.js"),
  "/scramjet/scramjet.wasm": path.join(scramjetDist, "scramjet.wasm"),
  "/controller/controller.api.js": path.join(controllerDist, "controller.api.js"),
  "/controller/controller.inject.js": path.join(controllerDist, "controller.inject.js"),
  "/controller/controller.sw.js": path.join(controllerDist, "controller.sw.js"),
  "/transport/epoxy.js": path.join(epoxyDist, "index.js"),
  "/sw.js": path.join(publicDir, "sw.js"),
  "/tab": path.join(publicDir, "tab.html"),
  "/tab.js": path.join(publicDir, "tab.js"),
  "/": path.join(publicDir, "index.html"),
  "/favicon.ico": null,
};

const TYPES = { ".js": "text/javascript; charset=utf-8", ".wasm": "application/wasm", ".html": "text/html; charset=utf-8" };
const fileCache = new Map();

async function loadFile(file) {
  if (env.NODE_ENV === "production" && fileCache.has(file)) return fileCache.get(file);
  const buf = await readFile(file);
  if (env.NODE_ENV === "production") fileCache.set(file, buf);
  return buf;
}

function baseHeaders(extra = {}) {
  return {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    ...extra,
  };
}

function sendJson(res, status, body, extra = {}) {
  res.writeHead(status, baseHeaders({ "Content-Type": "application/json", "Cache-Control": "no-store", ...extra }));
  res.end(JSON.stringify(body));
}

function adminAuthorized(req) {
  if (!config.adminSecret) return false;
  const h = req.headers.authorization || "";
  const given = Buffer.from(h.startsWith("Bearer ") ? h.slice(7) : "");
  const want = Buffer.from(config.adminSecret);
  return given.length === want.length && timingSafeEqual(given, want);
}

export function snapshot() {
  return {
    ok: !config.disabled,
    service: "mathtests-proxy",
    version: pkg.version,
    uptimeSeconds: Math.round((Date.now() - startedAt) / 1000),
    activeConnections: conns.size,
    activeUsers: perUser.size,
    limits: {
      maxConnTotal: config.maxConnTotal,
      maxConnPerUser: config.maxConnPerUser,
      maxConnPerIp: config.maxConnPerIp,
      upgradesPerMinute: config.upgradesPerMinute,
      streamsPerConn: config.streamsPerConn,
      mbPerHourPerUser: config.mbPerHourPerUser,
      blockedDomains: blocklist.length,
    },
    totals: { ...stats, rejected: { ...stats.rejected } },
    memoryMb: Math.round(process.memoryUsage().rss / 1048576),
  };
}

async function handleHttp(req, res) {
  const url = new URL(req.url, "http://x");
  const ip = clientIp(req);

  if (url.pathname === "/health") {
    return sendJson(res, 200, { ok: !config.disabled, version: pkg.version, uptimeSeconds: Math.round((Date.now() - startedAt) / 1000) }, { "Access-Control-Allow-Origin": "*" });
  }
  if (url.pathname === "/stats") {
    if (!adminAuthorized(req)) return sendJson(res, 401, { error: "unauthorized" });
    return sendJson(res, 200, snapshot());
  }

  // Explains a failed page load to the tab: blocked by policy, or the name doesn't resolve.
  // Token-protected so it isn't a free DNS-lookup service.
  if (url.pathname === "/check") {
    if (!verifyToken(url.searchParams.get("t") ?? "", config.tokenSecret)) return sendJson(res, 401, { error: "unauthorized" });
    if (!httpLimiter.take(ip)) return sendJson(res, 429, { error: "rate_limited" });
    const host = (url.searchParams.get("host") ?? "").toLowerCase().slice(0, 253);
    if (!host) return sendJson(res, 400, { error: "bad_request" });
    if (isBlocked(host, blocklist) || /^[\d.]+$/.test(host) || host.includes(":")) return sendJson(res, 200, { reason: "blocked" });
    try {
      await Promise.race([lookup(host), new Promise((_, rej) => setTimeout(() => rej(new Error("timeout")), 3000))]);
      return sendJson(res, 200, { reason: "unknown" });
    } catch {
      return sendJson(res, 200, { reason: "not_found" });
    }
  }

  if (url.pathname === "/admin/disconnect") {
    if (req.method !== "POST") return sendJson(res, 405, { error: "method_not_allowed" });
    if (!adminAuthorized(req)) return sendJson(res, 401, { error: "unauthorized" });
    const user = url.searchParams.get("user");
    let closed = 0;
    for (const c of conns.values()) {
      if (!user || c.user === user) {
        c.socket.destroy();
        closed++;
      }
    }
    return sendJson(res, 200, { closed });
  }

  if (!httpLimiter.take(ip)) return sendJson(res, 429, { error: "rate_limited" }, { "Retry-After": "60" });
  if (req.method !== "GET" && req.method !== "HEAD") return sendJson(res, 405, { error: "method_not_allowed" });

  // Requests for proxied pages normally never reach the server: the service worker answers them.
  // If one does, the worker isn't running yet (first load, or it was cleared).
  if (url.pathname.startsWith("/~/")) {
    res.writeHead(503, baseHeaders({ "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }));
    return res.end("<!doctype html><meta charset=utf-8><title>Starting…</title><p style='font:14px system-ui;padding:24px'>The MathTests Browser is still starting. Reload the tab.</p>");
  }

  if (!(url.pathname in STATIC)) return sendJson(res, 404, { error: "not_found" });
  const file = STATIC[url.pathname];
  if (!file) {
    res.writeHead(204, baseHeaders());
    return res.end();
  }

  let body;
  try {
    body = await loadFile(file);
  } catch {
    return sendJson(res, 500, { error: "missing_file" });
  }
  if (url.pathname === "/") body = Buffer.from(body.toString("utf8").replaceAll("%SOURCE_URL%", config.sourceUrl));

  const ext = path.extname(file);
  const headers = baseHeaders({
    "Content-Type": TYPES[ext] || "application/octet-stream",
    // Our own files revalidate on every load (so fixes ship immediately); library files are
    // versioned by package.json and can be cached for an hour.
    "Cache-Control": file.startsWith(publicDir) ? "no-cache" : "public, max-age=3600",
  });
  if (url.pathname === "/tab") {
    headers["Content-Security-Policy"] = [
      "default-src 'self'",
      "script-src 'self' 'wasm-unsafe-eval'",
      "style-src 'self' 'unsafe-inline'",
      // data:/blob: are fetched by the Scramjet controller when a page uses inline data URLs.
      "connect-src 'self' ws: wss: data: blob:",
      "frame-src 'self'",
      "img-src 'self' data:",
      `frame-ancestors ${config.parentOrigins.join(" ")}`,
      "base-uri 'none'",
      "form-action 'none'",
      "object-src 'none'",
    ].join("; ");
  } else if (ext === ".html") {
    headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'";
  }
  if (url.pathname === "/sw.js") headers["Service-Worker-Allowed"] = "/";
  res.writeHead(200, headers);
  res.end(req.method === "HEAD" ? undefined : body);
}

// ---------------------------------------------------------------------------------------------
// Wisp upgrade (authenticated)
// ---------------------------------------------------------------------------------------------
function reject(socket, status, reason) {
  stats.rejected[reason] = (stats.rejected[reason] ?? 0) + 1;
  socket.write(`HTTP/1.1 ${status} ${http.STATUS_CODES[status]}\r\nConnection: close\r\nContent-Length: 0\r\nX-Reason: ${reason}\r\n\r\n`);
  socket.destroy();
}

function handleUpgrade(req, socket, head) {
  socket.on("error", () => {});
  const url = new URL(req.url, "http://x");
  const ip = clientIp(req);

  if (config.disabled) return reject(socket, 503, "disabled");
  if (url.pathname !== "/wisp/") return reject(socket, 404, "bad_path");
  if (req.headers.origin !== selfOrigin(req)) return reject(socket, 403, "bad_origin");
  if (!ipUpgradeLimiter.take(ip)) return reject(socket, 429, "rate_limited");

  const token = url.searchParams.get("t");
  if (!token) return reject(socket, 401, "no_token");
  const claims = verifyToken(token, config.tokenSecret);
  if (!claims) return reject(socket, 401, "bad_token");
  const user = claims.sub;

  if (!upgradeLimiter.take(user)) return reject(socket, 429, "rate_limited");
  if (bytes.exceeded(user)) return reject(socket, 429, "quota");
  if (conns.size >= config.maxConnTotal || perUser.get(user) >= config.maxConnPerUser || perIp.get(ip) >= config.maxConnPerIp) {
    return reject(socket, 429, "too_many");
  }

  const id = randomUUID();
  const entry = { user, ip, socket, openedAt: Date.now(), bytesIn: 0, bytesOut: 0, streams: 0 };
  conns.set(id, entry);
  perUser.inc(user);
  perIp.inc(ip);
  stats.connectionsAccepted++;

  // Tokens are checked when a connection opens; an open connection lives at most maxConnMinutes.
  // After that (or any drop) the tab reconnects with a fresh token, so a ban or a disabled
  // browser takes effect within that window. /admin/disconnect ends connections immediately.
  const killTimer = setTimeout(() => socket.destroy(), config.maxConnMinutes * 60_000);

  socket.once("close", () => {
    clearTimeout(killTimer);
    if (conns.delete(id)) {
      perUser.dec(user);
      perIp.dec(ip);
    }
  });

  const overQuota = () => {
    stats.rejected.quota++;
    socket.destroy();
  };

  class MeteredTCPSocket extends NodeTCPSocket {
    constructor(hostname, port) {
      super(hostname, port);
      entry.streams++;
      stats.streamsOpened++;
      if (isBlocked(hostname, blocklist)) stats.blockedStreams++;
    }
    async recv() {
      const data = await super.recv();
      if (data) {
        entry.bytesIn += data.length;
        stats.bytesIn += data.length;
        if (!bytes.add(user, data.length)) overQuota();
      }
      return data;
    }
    async send(data) {
      entry.bytesOut += data.length;
      stats.bytesOut += data.length;
      if (!bytes.add(user, data.length)) overQuota();
      return super.send(data);
    }
  }

  // wisp-js picks Wisp mode only for paths ending in "/" (anything else is its raw "wsproxy" mode),
  // so drop the token query before handing over.
  req.url = "/wisp/";
  wisp.routeRequest(req, socket, head, { TCPSocket: MeteredTCPSocket });
}

// ---------------------------------------------------------------------------------------------
export function createServer() {
  const server = http.createServer((req, res) => {
    handleHttp(req, res).catch(() => {
      if (!res.headersSent) sendJson(res, 500, { error: "internal" });
      else res.destroy();
    });
  });
  server.on("upgrade", handleUpgrade);
  server.headersTimeout = 15_000;
  server.requestTimeout = 30_000;
  return server;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  if (config.tokenSecret.length < 32) {
    console.error("PROXY_TOKEN_SECRET is missing or shorter than 32 characters. Refusing to start (see PROXY_SETUP.md).");
    process.exit(1);
  }
  const server = createServer();
  server.listen(config.port, config.host, () => {
    console.log(`mathtests-proxy ${pkg.version} listening on http://${config.host}:${config.port}`);
    console.log(`  allowed parent origins: ${config.parentOrigins.join(", ")}`);
    if (!config.adminSecret) console.log("  PROXY_ADMIN_SECRET not set: /stats is disabled");
    if (config.disabled) console.log("  PROXY_DISABLED=1: all connections are refused");
  });
  const shutdown = () => {
    for (const { socket } of conns.values()) socket.destroy();
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 3000).unref();
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
