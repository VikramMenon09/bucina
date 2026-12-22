import { DurableObject } from "cloudflare:workers";

const PROTOCOL = "bucina-v1";
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const IDLE = 90 * DAY;
// Frames a day; the sums behind them are in docs/cloud-protocol.md, section 5.
const DAILY = 200_000; // for one group
const SHARE = 50_000; // for one device other than the owner, so a noisy one cannot use up the group's day
const RESERVE = 2_000; // on top of DAILY for the owner alone, who must still be able to remove that device
const MAX_CREATE = 200; // bytes; {"id","hash"} takes about 100
const ID = /^[0-9a-f]{16}$/;
const HASH = /^[0-9a-f]{64}$/; // SHA-256 of the token string as sent, lowercase hex
const AUTH = /^auth\.([0-9a-f]{16})\.([A-Za-z0-9_-]{43})$/;
const ROLES = ["owner", "host", "viewer"];

const offered = (request) =>
  (request.headers.get("Sec-WebSocket-Protocol") ?? "").split(",").map((p) => p.trim());

function upgrade(request, client) {
  const headers = offered(request).includes(PROTOCOL) ? { "Sec-WebSocket-Protocol": PROTOCOL } : {};
  return new Response(null, { status: 101, webSocket: client, headers });
}

// Browsers cannot read a failed upgrade's status, so refusals are a socket that closes.
function refuse(request, code) {
  const [client, server] = Object.values(new WebSocketPair());
  server.accept();
  server.close(code);
  return upgrade(request, client);
}

// Exactly these keys, so unknown input is never half-understood.
const shaped = (value, ...keys) =>
  value !== null && typeof value === "object" && !Array.isArray(value) &&
  Object.keys(value).length === keys.length && keys.every((k) => Object.hasOwn(value, k));

function parse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

// Who the limits count: an IPv4 address, or the /64 of an IPv6 one, since a single user holds all of a /64.
function network(address) {
  if (!address?.includes(":")) return address ?? "local";
  let text;
  try {
    text = new URL(`http://[${address}]`).hostname.slice(1, -1); // one spelling for every valid form
  } catch {
    return "invalid";
  }
  const [head, tail] = text.split("::").map((side) => (side ? side.split(":") : []));
  const parts = tail ? [...head, ...Array(8 - head.length - tail.length).fill("0"), ...tail] : head;
  if (parts.slice(0, 6).join(":") === "0:0:0:0:0:ffff") { // IPv4-mapped
    return parts.slice(6).flatMap((part) => [parseInt(part, 16) >> 8, parseInt(part, 16) & 255]).join(".");
  }
  return parts.slice(0, 4).join(":");
}

// The body as text, or null. The declared size is checked first, and the real one while reading.
async function small(request, limit) {
  const size = request.headers.get("Content-Length") ?? "";
  if (!/^\d{1,9}$/.test(size) || Number(size) > limit || !request.body) return null;
  const decoder = new TextDecoder();
  let text = "", left = limit;
  for await (const chunk of request.body) {
    if ((left -= chunk.byteLength) < 0) return null;
    text += decoder.decode(chunk, { stream: true });
  }
  return text;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const create = url.pathname === "/api/groups" && request.method === "POST";
    const group = url.pathname.match(/^\/ws\/group\/([0-9a-f]{64})$/);
    const pair = url.pathname.match(/^\/ws\/pair\/([0-9a-f]{32})\/(host|join)$/);
    // First of all, so nothing that reaches the Worker escapes the limits.
    const limiter = create ? env.CREATE_LIMIT : env.SOCKET_LIMIT;
    const { success } = await limiter.limit({ key: network(request.headers.get("CF-Connecting-IP")) });
    if (!success) return new Response("Too many requests", { status: 429 });
    // Static files are served before the Worker runs, so anything else is missing.
    if (!create && !group && !pair) return new Response("Not found", { status: 404 });

    const origin = request.headers.get("Origin");
    if (origin !== null && origin !== url.origin) return new Response("Forbidden", { status: 403 });
    if (!create && request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Expected a WebSocket", { status: 426 });
    }

    if (create) {
      const body = parse(await small(request, MAX_CREATE));
      if (!shaped(body, "id", "hash") || !ID.test(body.id) || !HASH.test(body.hash)) {
        return new Response("Bad request", { status: 400 });
      }
      const id = env.GROUP.newUniqueId();
      await env.GROUP.get(id).create(body.id, body.hash);
      return Response.json({ gid: id.toString() });
    }
    if (group) {
      let id;
      try {
        id = env.GROUP.idFromString(group[1]); // throws for ids this namespace never made
      } catch {
        return refuse(request, 4004);
      }
      return env.GROUP.get(id).fetch(request);
    }
    return env.PAIR.get(env.PAIR.idFromName(pair[1])).fetch(request);
  },
};

// Open sockets the relay has not already let go of. `left` outlives hibernation.
const live = (ctx, tag) =>
  ctx.getWebSockets(tag).filter((ws) => ws.readyState === 1 && !ws.deserializeAttachment()?.left);

export class Group extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.rate = new Map(); // may reset on hibernation, which needs 10 quiet seconds
  }

  // Reading sqlite_master writes nothing, so unknown objects stay empty.
  exists() {
    return this.ctx.storage.sql
      .exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'device'")
      .toArray().length > 0;
  }

  device(id) {
    return this.ctx.storage.sql.exec("SELECT role, hash FROM device WHERE id = ?", id).toArray()[0];
  }

  async create(id, hash) {
    this.ctx.storage.sql.exec("CREATE TABLE device (id TEXT PRIMARY KEY, role TEXT, hash TEXT)");
    this.ctx.storage.sql.exec("INSERT INTO device VALUES (?, 'owner', ?)", id, hash);
    this.ctx.storage.sql.exec("CREATE TABLE used (id TEXT PRIMARY KEY, day INTEGER, frames INTEGER) WITHOUT ROWID"); // id '' is the group
    await this.ctx.storage.setAlarm(Date.now() + HOUR);
  }

  // Whether this device may send one more frame before 00:00 UTC. Each open socket carries its own count in its
  // attachment, which outlives hibernation and is no storage write; the table gets that count once, when the socket goes.
  allowed(day, { id, role }) {
    const rows = this.ctx.storage.sql.exec("SELECT id, frames FROM used WHERE id IN ('', ?) AND day = ?", id, day).toArray();
    const open = live(this.ctx).map((ws) => ws.deserializeAttachment()).filter((a) => a.day === day);
    const sum = (key, sockets) => sockets.reduce((n, a) => n + a.n, rows.find((row) => row.id === key)?.frames ?? 0);
    const group = sum("", open);
    if (role === "owner") return group < DAILY + RESERVE;
    return group < DAILY && sum(id, open.filter((a) => a.id === id)) < SHARE;
  }

  // Counts one frame. False if it was one too many.
  count(ws, me) {
    const day = Math.floor(Date.now() / DAY);
    const allowed = this.allowed(day, me);
    ws.serializeAttachment({ ...me, day, n: me.day === day ? me.n + 1 : 1 });
    return allowed;
  }

  async fetch(request) {
    const [, id, token] = offered(request)[1]?.match(AUTH) ?? [];
    // Hash first: nothing may await between reading the table and accepting the socket.
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token ?? ""));
    if (!this.exists()) return refuse(request, 4004);
    const row = id && offered(request)[0] === PROTOCOL ? this.device(id) : undefined;
    const stored = row && Uint8Array.from(row.hash.match(/../g), (h) => parseInt(h, 16));
    if (!row || !crypto.subtle.timingSafeEqual(digest, stored)) return refuse(request, 4003);
    if (!this.allowed(Math.floor(Date.now() / DAY), { id, role: row.role })) return refuse(request, 4030);

    const older = live(this.ctx, id);
    const [client, server] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server, [id]);
    server.serializeAttachment({ id, role: row.role });
    for (const ws of older) this.drop(ws, 4001);
    const peers = this.peers(row.role);
    this.here(server);
    for (const ws of peers) this.here(ws);
    if (row.role === "owner") await this.ctx.storage.setAlarm(Date.now() + IDLE);
    return upgrade(request, client);
  }

  // Allowed links are viewer-host, viewer-owner and host-owner: any two different roles.
  peers(role) {
    return live(this.ctx).filter((ws) => ws.deserializeAttachment().role !== role);
  }

  here(ws) {
    const ids = this.peers(ws.deserializeAttachment().role).map((p) => p.deserializeAttachment().id);
    ws.send(JSON.stringify({ t: "here", ids }));
  }

  leave(ws) {
    const me = ws.deserializeAttachment();
    if (!me || me.left) return;
    ws.serializeAttachment({ ...me, left: true });
    if (me.n && this.exists()) { // a deleted group must not be written to again
      for (const id of this.device(me.id) ? ["", me.id] : [""]) {
        this.ctx.storage.sql.exec(
          "INSERT INTO used VALUES (?, ?, ?) ON CONFLICT (id) DO UPDATE SET " +
          "frames = CASE day WHEN excluded.day THEN frames ELSE 0 END + excluded.frames, day = excluded.day " +
          "WHERE day <= excluded.day", id, me.day, me.n);
      }
    }
    if (live(this.ctx, me.id).length) return; // a newer socket took over
    for (const peer of this.peers(me.role)) peer.send(JSON.stringify({ t: "gone", id: me.id }));
  }

  drop(ws, code) {
    this.leave(ws);
    ws.close(code);
  }

  async webSocketMessage(ws, message) {
    const me = ws.deserializeAttachment();
    if (!me || me.left) return;

    const now = Date.now();
    let count = this.rate.get(me.id);
    if (!count || now - count.since >= 60_000) this.rate.set(me.id, (count = { since: now, n: 0 }));
    if (++count.n > 120) return this.drop(ws, 4029);
    if (!this.count(ws, me)) return this.drop(ws, 4030);

    if (typeof message !== "string") return this.drop(ws, 1003);
    if (message.length > 90_000) return this.drop(ws, 1009);
    const m = parse(message);

    // A `from` sent by a client is accepted and thrown away: only the relay says who is talking.
    if (shaped(m, "to", "s", "k", "d") || shaped(m, "to", "s", "k", "d", "from")) {
      const { to, s, k, d } = m;
      if (!ID.test(to) || !ID.test(s) || !["1", "2", "m"].includes(k) || typeof d !== "string") {
        return this.drop(ws, 1008);
      }
      const target = this.device(to);
      if (!target) return; // removed or never listed: nothing to deliver to
      if (target.role === me.role) return this.drop(ws, 1008);
      for (const peer of live(this.ctx, to)) peer.send(JSON.stringify({ from: me.id, s, k, d }));
      return;
    }
    if (me.role === "owner" && shaped(m, "t", "devices") && m.t === "devices" && this.valid(m.devices, me.id)) {
      return this.replace(ws, m.devices);
    }
    if (me.role === "owner" && shaped(m, "t") && m.t === "delete") return this.erase();
    this.drop(ws, 1008);
  }

  // At most 20 devices, unique ids, and the sender stays the one owner.
  valid(list, owner) {
    return Array.isArray(list) && list.length <= 20 &&
      list.every((d) =>
        shaped(d, "id", "role", "hash") && typeof d.id === "string" && ID.test(d.id) &&
        ROLES.includes(d.role) && typeof d.hash === "string" && HASH.test(d.hash)) &&
      new Set(list.map((d) => d.id)).size === list.length &&
      list.filter((d) => d.role === "owner").length === 1 &&
      list.some((d) => d.role === "owner" && d.id === owner);
  }

  replace(owner, list) {
    const { sql } = this.ctx.storage;
    const before = new Map(sql.exec("SELECT id, role, hash FROM device").toArray().map((d) => [d.id, d]));
    this.ctx.storage.transactionSync(() => {
      sql.exec("DELETE FROM device");
      for (const d of list) sql.exec("INSERT INTO device VALUES (?, ?, ?)", d.id, d.role, d.hash);
      sql.exec("DELETE FROM used WHERE id != '' AND id NOT IN (SELECT id FROM device)");
    });
    const after = new Map(list.map((d) => [d.id, d]));
    for (const ws of live(this.ctx)) {
      const { id } = ws.deserializeAttachment();
      const d = after.get(id);
      // A changed role or token counts as removal: that socket was let in on the old one.
      if (ws !== owner && (d?.role !== before.get(id)?.role || d?.hash !== before.get(id)?.hash)) {
        this.drop(ws, 4003);
      }
    }
    owner.send(JSON.stringify({ t: "ok" }));
  }

  async erase() {
    for (const ws of live(this.ctx)) {
      ws.serializeAttachment({ ...ws.deserializeAttachment(), left: true });
      ws.close(4004);
    }
    await this.ctx.storage.deleteAll(); // also clears the alarm
  }

  async webSocketClose(ws) {
    const owner = ws.deserializeAttachment()?.role === "owner";
    this.leave(ws);
    // exists() first: a deleted group must not be written to again.
    if (owner && this.exists()) await this.ctx.storage.setAlarm(Date.now() + IDLE);
  }

  webSocketError(ws) {
    return this.webSocketClose(ws);
  }

  async alarm() {
    // A connected owner has not had its last connection yet.
    if (live(this.ctx).some((ws) => ws.deserializeAttachment().role === "owner")) {
      return this.ctx.storage.setAlarm(Date.now() + IDLE);
    }
    await this.erase();
  }
}

// One pairing attempt: forwards a few small frames between two sockets and stores only its alarm.
export class Pair extends DurableObject {
  async fetch(request) {
    const side = new URL(request.url).pathname.endsWith("/host") ? "host" : "join";
    const hosts = live(this.ctx, "host");
    if (side === "host" ? hosts.length : !hosts.length || live(this.ctx, "join").length) {
      return refuse(request, 4009);
    }
    const [client, server] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server, [side]);
    server.serializeAttachment({ side, n: 0 });
    if (side === "join") hosts[0].send(JSON.stringify({ t: "joined" }));
    else await this.ctx.storage.setAlarm(Date.now() + 10 * 60_000);
    return upgrade(request, client);
  }

  async webSocketMessage(ws, message) {
    const me = ws.deserializeAttachment();
    if (!me || me.left) return;
    ws.serializeAttachment({ ...me, n: me.n + 1 });
    if (me.n >= 8) return this.end(ws, 1008);
    if (typeof message !== "string") return this.end(ws, 1003);
    if (message.length > 4096) return this.end(ws, 1009);
    const m = parse(message);
    // Only {k, d}, so neither side can forge the relay's own {t} messages.
    if (!shaped(m, "k", "d") || !["key", "1", "2", "m"].includes(m.k) || typeof m.d !== "string") {
      return this.end(ws, 1008);
    }
    for (const peer of live(this.ctx, me.side === "host" ? "join" : "host")) peer.send(message);
  }

  // Either side going takes both down.
  async end(culprit, code) {
    for (const ws of live(this.ctx)) {
      ws.serializeAttachment({ ...ws.deserializeAttachment(), left: true });
      ws.close(ws === culprit ? code : 1000);
    }
    await this.ctx.storage.deleteAll();
  }

  async webSocketClose(ws) {
    // A socket already let go must not end a later pairing on the same slot.
    const me = ws.deserializeAttachment();
    if (me && !me.left) {
      ws.serializeAttachment({ ...me, left: true });
      await this.end();
    }
  }

  webSocketError(ws) {
    return this.webSocketClose(ws);
  }

  alarm() {
    return this.end();
  }
}
