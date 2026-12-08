import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";

const SECRET = "test-secret-test-secret-test-secret-1234";
process.env.PROXY_TOKEN_SECRET = SECRET;
process.env.PROXY_ADMIN_SECRET = "admin-secret";
process.env.ALLOWED_PARENT_ORIGINS = "http://localhost:3000";
process.env.MAX_CONNECTIONS_PER_USER = "2";
process.env.BLOCKED_HOSTS = "blocked.example";

const { signToken, verifyToken } = await import("../src/token.js");
const { buildBlocklist, isBlocked } = await import("../src/blocklist.js");
const { createServer } = await import("../src/server.js");
const { WebSocket } = await import("ws");

const USER = "11111111-2222-3333-4444-555555555555";
const now = () => Math.floor(Date.now() / 1000);
const tokenFor = (sub = USER, ttl = 600) => signToken({ v: 1, sub, iat: now(), exp: now() + ttl }, SECRET);

let server;
let base;
before(async () => {
  server = createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

test("tokens verify, and tampered/expired/foreign tokens don't", () => {
  const t = tokenFor();
  assert.equal(verifyToken(t, SECRET).sub, USER);
  assert.equal(verifyToken(t, "another-secret-another-secret-another"), null);
  assert.equal(verifyToken(t.slice(0, -2) + "xx", SECRET), null);
  assert.equal(verifyToken(tokenFor(USER, -5), SECRET), null);
  assert.equal(verifyToken(signToken({ v: 1, sub: "admin", iat: now(), exp: now() + 60 }, SECRET), SECRET), null);
  assert.equal(verifyToken("garbage", SECRET), null);
  assert.equal(verifyToken(undefined, SECRET), null);
});

test("blocklist matches domains and subdomains only", () => {
  const list = buildBlocklist("blocked.example, *.also.example");
  assert.ok(isBlocked("pornhub.com", list));
  assert.ok(isBlocked("www.pornhub.com", list));
  assert.ok(isBlocked("blocked.example", list));
  assert.ok(isBlocked("x.also.example", list));
  assert.ok(isBlocked("something.casino", list));
  assert.ok(!isBlocked("notpornhub.company", list));
  assert.ok(!isBlocked("wikipedia.org", list));
  assert.ok(!isBlocked("stakeholder.com", list));
});

test("health is public, stats needs the admin secret", async () => {
  const h = await fetch(`${base}/health`);
  assert.equal(h.status, 200);
  assert.equal((await h.json()).ok, true);
  assert.equal((await fetch(`${base}/stats`)).status, 401);
  assert.equal((await fetch(`${base}/stats`, { headers: { authorization: "Bearer nope" } })).status, 401);
  const s = await fetch(`${base}/stats`, { headers: { authorization: "Bearer admin-secret" } });
  assert.equal(s.status, 200);
  assert.equal(typeof (await s.json()).activeConnections, "number");
});

test("only allow-listed static files are served; the tab page is frameable only by MathTests", async () => {
  const tab = await fetch(`${base}/tab`);
  assert.equal(tab.status, 200);
  assert.match(tab.headers.get("content-security-policy"), /frame-ancestors http:\/\/localhost:3000(;|$)/);
  assert.equal((await fetch(`${base}/scramjet/scramjet.js`)).status, 200);
  assert.equal((await fetch(`${base}/sw.js`)).status, 200);
  assert.equal((await fetch(`${base}/../package.json`)).status, 404);
  assert.equal((await fetch(`${base}/src/token.js`)).status, 404);
  assert.equal((await fetch(`${base}/.env`)).status, 404);
  const root = await fetch(`${base}/`);
  assert.match(root.headers.get("content-security-policy"), /frame-ancestors 'none'/);
});

test("/check needs a token and reports blocked hosts", async () => {
  assert.equal((await fetch(`${base}/check?host=stake.com`)).status, 401);
  const t = encodeURIComponent(tokenFor());
  assert.deepEqual(await (await fetch(`${base}/check?host=stake.com&t=${t}`)).json(), { reason: "blocked" });
  assert.deepEqual(await (await fetch(`${base}/check?host=sub.blocked.example&t=${t}`)).json(), { reason: "blocked" });
  assert.deepEqual(await (await fetch(`${base}/check?host=10.0.0.1&t=${t}`)).json(), { reason: "blocked" });
  assert.deepEqual(await (await fetch(`${base}/check?host=does-not-exist.invalid&t=${t}`)).json(), { reason: "not_found" });
});

function connect(path, origin) {
  return new Promise((resolve) => {
    const ws = new WebSocket(`${base.replace("http", "ws")}${path}`, { headers: origin ? { origin } : {} });
    ws.on("open", () => resolve({ ok: true, ws }));
    ws.on("unexpected-response", (_req, res) => resolve({ ok: false, status: res.statusCode, reason: res.headers["x-reason"] }));
    ws.on("error", () => resolve({ ok: false, status: 0 }));
  });
}

test("wisp refuses connections without a valid token or from another origin", async () => {
  const self = base;
  assert.deepEqual(await connect("/wisp/", self), { ok: false, status: 401, reason: "no_token" });
  assert.deepEqual(await connect("/wisp/?t=bad.token", self), { ok: false, status: 401, reason: "bad_token" });
  assert.deepEqual(await connect(`/wisp/?t=${tokenFor(USER, -1)}`, self), { ok: false, status: 401, reason: "bad_token" });
  assert.deepEqual(await connect(`/wisp/?t=${tokenFor()}`, "https://evil.example"), { ok: false, status: 403, reason: "bad_origin" });
  assert.deepEqual(await connect(`/wisp/?t=${tokenFor()}`, undefined), { ok: false, status: 403, reason: "bad_origin" });
  assert.deepEqual(await connect(`/somewhere/?t=${tokenFor()}`, self), { ok: false, status: 404, reason: "bad_path" });
});

test("a valid token connects, and the per-user cap holds", async () => {
  const a = await connect(`/wisp/?t=${tokenFor()}`, base);
  const b = await connect(`/wisp/?t=${tokenFor()}`, base);
  const c = await connect(`/wisp/?t=${tokenFor()}`, base);
  assert.equal(a.ok, true);
  assert.equal(b.ok, true);
  assert.deepEqual(c, { ok: false, status: 429, reason: "too_many" });
  const other = await connect(`/wisp/?t=${tokenFor("99999999-2222-3333-4444-555555555555")}`, base);
  assert.equal(other.ok, true);
  for (const x of [a, b, other]) x.ws.close();
});
