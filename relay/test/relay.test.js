import { env, exports } from "cloudflare:workers";
import { evictDurableObject, listDurableObjectIds, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { describe, expect, it, vi } from "vitest";

const BASE = "https://relay.test";
const PROTOCOL = "bucina-v1";
const DAY = 86_400_000;

const hex = (bytes) => [...crypto.getRandomValues(new Uint8Array(bytes))].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha = async (text) =>
  [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)))]
    .map((b) => b.toString(16).padStart(2, "0")).join("");

// A fresh address per request keeps the rate limits out of the other tests.
const call = (path, headers = {}, init = {}) =>
  exports.default.fetch(BASE + path, { ...init, headers: { "CF-Connecting-IP": hex(8), ...headers } });

async function device(role) {
  const token = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
    .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  return { id: hex(8), role, token, hash: await sha(token) };
}

const entry = ({ id, role, hash }) => ({ id, role, hash });

async function open(path, protocols, headers = {}) {
  const res = await call(path, { Upgrade: "websocket", ...(protocols && { "Sec-WebSocket-Protocol": protocols.join(", ") }), ...headers });
  expect(res.status).toBe(101);
  const ws = res.webSocket;
  const queue = [];
  const waiting = [];
  ws.addEventListener("message", (e) => {
    const message = JSON.parse(e.data);
    if (waiting.length) waiting.shift()(message);
    else queue.push(message);
  });
  const closed = new Promise((done) => ws.addEventListener("close", (e) => done(e.code)));
  ws.accept();
  return {
    ws,
    closed,
    protocol: res.headers.get("Sec-WebSocket-Protocol"),
    send: (value) => ws.send(typeof value === "string" ? value : JSON.stringify(value)),
    next: () => (queue.length ? Promise.resolve(queue.shift()) : new Promise((done) => waiting.push(done))),
  };
}

const connect = (gid, d, token = d.token) => open(`/ws/group/${gid}`, [PROTOCOL, `auth.${d.id}.${token}`]);
const stubFor = (gid) => env.GROUP.get(env.GROUP.idFromString(gid));
const frame = (to, extra = {}) => ({ to: to.id, s: "00000000000000aa", k: "m", d: "aGVsbG8=", ...extra });

// As a real client would: with the size of the body declared. Headers can say otherwise.
const create = (body, headers = {}) => {
  const text = typeof body === "string" ? body : JSON.stringify(body);
  return call("/api/groups", { "Content-Length": String(new TextEncoder().encode(text).length), ...headers }, { method: "POST", body: text });
};

async function createGroup(owner) {
  const res = await create({ id: owner.id, hash: owner.hash });
  expect(res.status).toBe(200);
  return (await res.json()).gid;
}

// A group with an owner, one host and two viewers, only the owner connected.
async function group() {
  const [owner, host, phone, tablet] = await Promise.all(["owner", "host", "viewer", "viewer"].map(device));
  const gid = await createGroup(owner);
  const o = await connect(gid, owner);
  expect(await o.next()).toEqual({ t: "here", ids: [] });
  const list = [owner, host, phone, tablet].map(entry);
  o.send({ t: "devices", devices: list });
  expect(await o.next()).toEqual({ t: "ok" });
  return { gid, owner, host, phone, tablet, o, list };
}

// Connects a device and drains the presence messages that follow.
async function join(g, d, peers) {
  const socket = await connect(g.gid, d);
  expect((await socket.next()).t).toBe("here");
  for (const peer of peers) expect((await peer.next()).t).toBe("here");
  return socket;
}

const stored = (stub) =>
  runInDurableObject(stub, async (_, state) => {
    const tables = state.storage.sql
      .exec("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '\\_cf\\_%' ESCAPE '\\' ORDER BY name")
      .toArray().map((t) => t.name);
    return {
      tables,
      used: tables.includes("used") ? state.storage.sql.exec("SELECT * FROM used").toArray() : [],
      rows: tables.includes("device") ? state.storage.sql.exec("SELECT * FROM device ORDER BY id").toArray() : [],
      keys: [...(await state.storage.list()).keys()],
      alarm: await state.storage.getAlarm(),
    };
  });
const EMPTY = { tables: [], used: [], rows: [], keys: [], alarm: null };
const byId = (list) => [...list].sort((a, b) => a.id.localeCompare(b.id));
const near = (alarm, from, ms) => expect(Math.abs(alarm - from - ms)).toBeLessThan(60_000);

describe("authentication and origin", () => {
  it("echoes only the first subprotocol", async () => {
    const g = await group();
    expect(g.o.protocol).toBe(PROTOCOL);
  });

  it("closes 4003 for a wrong token, unknown device or missing protocol", async () => {
    const g = await group();
    const stranger = await device("viewer");
    const attempts = [
      connect(g.gid, g.owner, stranger.token),
      connect(g.gid, stranger),
      open(`/ws/group/${g.gid}`, [PROTOCOL]),
      open(`/ws/group/${g.gid}`, ["other", `auth.${g.owner.id}.${g.owner.token}`]),
      open(`/ws/group/${g.gid}`),
    ];
    for (const attempt of attempts) expect(await (await attempt).closed).toBe(4003);
  });

  it("starts no object for an unknown gid", async () => {
    const d = await device("owner");
    const before = (await listDurableObjectIds(env.GROUP)).length;
    expect(await (await connect(hex(32), d)).closed).toBe(4004);
    expect((await listDurableObjectIds(env.GROUP)).length).toBe(before);
  });

  it("writes nothing in an object with no table", async () => {
    const d = await device("owner");
    const gid = env.GROUP.newUniqueId().toString();
    expect(await (await connect(gid, d)).closed).toBe(4004);
    expect(await stored(stubFor(gid))).toEqual(EMPTY);
  });

  it("refuses a foreign Origin and allows its own", async () => {
    const d = await device("owner");
    const gid = await createGroup(d);
    const evil = { Origin: "https://evil.test", Upgrade: "websocket" };
    expect((await call(`/ws/group/${gid}`, evil)).status).toBe(403);
    expect((await call(`/ws/pair/${hex(16)}/host`, evil)).status).toBe(403);
    expect((await create({ id: d.id, hash: d.hash }, { Origin: evil.Origin })).status).toBe(403);
    const own = await open(`/ws/group/${gid}`, [PROTOCOL, `auth.${d.id}.${d.token}`], { Origin: BASE });
    expect((await own.next()).t).toBe("here");
  });

  it("rejects bad requests", async () => {
    const d = await device("owner");
    const bodies = ["", "nonsense", "[]", JSON.stringify({ id: d.id }), JSON.stringify({ id: "x", hash: d.hash }),
      JSON.stringify({ id: d.id, hash: d.hash, extra: 1 }), "x".repeat(10_000)];
    for (const body of bodies) expect((await create(body)).status).toBe(400);
    expect((await call(`/ws/group/${hex(32)}`)).status).toBe(426);
    expect((await call("/api/other")).status).toBe(404);
  });

  it("limits group creation and socket opens per address", async () => {
    const d = await device("owner");
    const one = { "CF-Connecting-IP": hex(8) };
    const post = () => create({ id: d.id, hash: d.hash }, one);
    for (let i = 0; i < 5; i++) expect((await post()).status).toBe(200);
    expect((await post()).status).toBe(429);
    const two = { "CF-Connecting-IP": hex(8) };
    for (let i = 0; i < 30; i++) await (await open(`/ws/group/${hex(32)}`, [PROTOCOL], two)).closed;
    expect((await call(`/ws/group/${hex(32)}`, { ...two, Upgrade: "websocket" })).status).toBe(429);
  });

  it("limits unknown paths and requests that are not WebSockets too", async () => {
    const one = { "CF-Connecting-IP": hex(8) };
    for (let i = 0; i < 15; i++) {
      expect((await call("/nothing" + i, one)).status).toBe(404);
      expect((await call(`/ws/group/${hex(32)}`, one)).status).toBe(426);
    }
    expect((await call("/nothing", one)).status).toBe(429);
    expect((await call("/", { ...one, Upgrade: "websocket" })).status).toBe(429);
  });

  it("counts an IPv6 /64 as one address, however it is written", async () => {
    const d = await device("owner");
    const net = `2001:db8:${hex(2)}`; // fresh for each run
    const tries = (list) => list.reduce(async (all, ip) =>
      [...await all, (await create({ id: d.id, hash: d.hash }, { "CF-Connecting-IP": ip })).status], []);
    const same = [`${net}::1`, `${net}:0:ffff:ffff:ffff:ffff`, `${net}:0000::`, `${net.toUpperCase()}::192.0.2.7`, `${net}:0::a:b`, `${net}::2`];
    expect(await tries(same)).toEqual([200, 200, 200, 200, 200, 429]);
    expect(await tries([`${net}:1::1`, `${net}:1:0:0:0:0:1`])).toEqual([200, 200]); // the next /64 is someone else
    // "::" at the start and at the end
    expect(await tries(["::5", "::6", "0::7", "0:0:0:0:8::", "::0.0.0.9", "::a"])).toEqual([200, 200, 200, 200, 200, 429]);

    const [a, b] = crypto.getRandomValues(new Uint8Array(2));
    const h = (n) => n.toString(16).padStart(2, "0");
    const v4 = [`10.9.${a}.${b}`, `::ffff:10.9.${a}.${b}`, `::FFFF:0a09:${h(a)}${h(b)}`, `0:0:0:0:0:ffff:10.9.${a}.${b}`, `0000::ffff:a09:${h(a)}${h(b)}`, `::ffff:10.9.${a}.${b}`];
    expect(await tries(v4)).toEqual([200, 200, 200, 200, 200, 429]);
    expect(await tries([`::ffff:10.8.${a}.${b}`])).toEqual([200]); // mapped addresses do not share one /64
    expect((await tries(["::ffff:1.2.3.4.5", "1:2", ":::", "1::2::3", "fe80::1%en0", "12345::"])).at(-1)).toBe(429); // junk shares one limit
  });

  it("refuses a body without a size or over 200 bytes, and never reads more than that", async () => {
    const d = await device("owner");
    const good = JSON.stringify({ id: d.id, hash: d.hash });
    for (const size of [null, "", "201", "1e2", "-5", "0x10", "9".repeat(30)]) {
      const headers = { "CF-Connecting-IP": hex(8), ...(size !== null && { "Content-Length": size }) };
      const body = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode(good)); c.close(); } }); // valid in itself
      expect((await exports.default.fetch(BASE + "/api/groups", { method: "POST", headers, body })).status, String(size)).toBe(400);
    }
    let sent = 0;
    const endless = new ReadableStream({ pull(c) { if (++sent > 100) throw new Error("read too far"); c.enqueue(new Uint8Array(150).fill(32)); } }, { highWaterMark: 0 });
    const res = await exports.default.fetch(BASE + "/api/groups", { method: "POST", headers: { "CF-Connecting-IP": hex(8), "Content-Length": "100" }, body: endless });
    expect(res.status).toBe(400);
    expect(sent).toBeLessThan(5);
  });
});

describe("routing", () => {
  it("shows each device only its permitted peers", async () => {
    const g = await group();
    const h = await connect(g.gid, g.host);
    expect(await h.next()).toEqual({ t: "here", ids: [g.owner.id] });
    expect(await g.o.next()).toEqual({ t: "here", ids: [g.host.id] });
    const p = await connect(g.gid, g.phone);
    expect((await p.next()).ids.sort()).toEqual([g.owner.id, g.host.id].sort());
    expect((await g.o.next()).ids.sort()).toEqual([g.host.id, g.phone.id].sort());
    expect((await h.next()).ids.sort()).toEqual([g.owner.id, g.phone.id].sort());
    const t = await connect(g.gid, g.tablet);
    expect((await t.next()).ids).not.toContain(g.phone.id);
    p.ws.close(1000);
    expect(await g.o.next()).toMatchObject({ t: "here" });
    expect(await g.o.next()).toEqual({ t: "gone", id: g.phone.id });
  });

  it("overwrites a forged from", async () => {
    const g = await group();
    const p = await join(g, g.phone, [g.o]);
    p.send(frame(g.owner, { from: g.host.id }));
    expect(await g.o.next()).toEqual({ from: g.phone.id, s: "00000000000000aa", k: "m", d: "aGVsbG8=" });
  });

  it("forwards between computers and viewers", async () => {
    const g = await group();
    const h = await join(g, g.host, [g.o]);
    const p = await join(g, g.phone, [g.o, h]);
    for (const [from, socket, to, target] of [
      [g.phone, p, g.host, h], [g.host, h, g.phone, p], [g.host, h, g.owner, g.o], [g.owner, g.o, g.phone, p],
    ]) {
      socket.send(frame(to));
      expect((await target.next()).from).toBe(from.id);
    }
  });

  it("refuses viewer to viewer", async () => {
    const g = await group();
    const p = await join(g, g.phone, [g.o]);
    const t = await join(g, g.tablet, [g.o]);
    p.send(frame(g.tablet));
    expect(await p.closed).toBe(1008);
    g.o.send(frame(g.tablet));
    expect((await t.next()).from).toBe(g.owner.id); // nothing from the phone came first
  });

  it("drops a frame for an unlisted device", async () => {
    const g = await group();
    const p = await join(g, g.phone, [g.o]);
    p.send(frame({ id: hex(8) }));
    p.send(frame(g.owner));
    expect((await g.o.next()).from).toBe(g.phone.id);
  });

  it("closes on anything unknown or malformed and changes nothing", async () => {
    const g = await group();
    const ok = frame(g.owner);
    const bad = ["not json", "null", "[]", "{}", { ...ok, extra: 1 }, { ...ok, k: "key" }, { ...ok, s: "zz" },
      { ...ok, to: 5 }, { ...ok, d: {} }, { t: "nope" }, { t: "delete", extra: 1 }];
    for (const message of bad) {
      const p = await connect(g.gid, g.phone);
      await p.next();
      p.send(message);
      expect(await p.closed, JSON.stringify(message)).toBe(1008);
    }
    const p = await connect(g.gid, g.phone);
    await p.next();
    p.ws.send(new Uint8Array([1, 2]));
    expect(await p.closed).toBe(1003);
    expect((await stored(stubFor(g.gid))).rows).toEqual(byId(g.list));
  });
});

describe("owner-only commands", () => {
  it("only the owner may send devices or delete", async () => {
    const g = await group();
    for (const d of [g.host, g.phone]) {
      for (const message of [{ t: "devices", devices: [entry(g.owner)] }, { t: "delete" }]) {
        const socket = await connect(g.gid, d);
        await socket.next();
        socket.send(message);
        expect(await socket.closed).toBe(1008);
      }
    }
    expect((await stored(stubFor(g.gid))).rows).toEqual(byId(g.list));
  });

  it("rejects a bad device list and keeps the old one", async () => {
    const g = await group();
    const owner = entry(g.owner);
    const other = entry(g.phone);
    const many = await Promise.all(Array.from({ length: 20 }, async () => entry(await device("viewer"))));
    const bad = {
      empty: [], noOwner: [other], twoOwners: [owner, { ...other, role: "owner" }],
      newOwner: [{ ...other, role: "owner" }, { ...owner, role: "host" }], duplicate: [owner, other, other],
      tooMany: [owner, ...many], badRole: [owner, { ...other, role: "admin" }], badHash: [owner, { ...other, hash: "00" }],
      extraKey: [owner, { ...other, name: "iPhone" }], notAnEntry: [owner, null],
    };
    for (const [name, devices] of Object.entries(bad)) {
      const socket = await connect(g.gid, g.owner);
      await socket.next();
      socket.send({ t: "devices", devices });
      expect(await socket.closed, name).toBe(1008);
    }
    expect((await stored(stubFor(g.gid))).rows).toEqual(byId(g.list));
    const socket = await connect(g.gid, g.owner);
    await socket.next();
    socket.send({ t: "devices", devices: [owner, ...many.slice(1)] }); // 20 is allowed
    expect(await socket.next()).toEqual({ t: "ok" });
  });

  it("closes a removed device and never lets it back", async () => {
    const g = await group();
    const p = await join(g, g.phone, [g.o]);
    const t = await join(g, g.tablet, [g.o]);
    g.o.send({ t: "devices", devices: [g.owner, g.host, g.tablet].map(entry) });
    expect(await p.closed).toBe(4003);
    expect(await g.o.next()).toEqual({ t: "gone", id: g.phone.id });
    expect(await g.o.next()).toEqual({ t: "ok" });
    expect(await (await connect(g.gid, g.phone)).closed).toBe(4003);
    t.send(frame(g.owner)); // the device that stayed is untouched
    expect((await g.o.next()).from).toBe(g.tablet.id);
  });

  it("closes a device whose role or token changed", async () => {
    const g = await group();
    const p = await join(g, g.phone, [g.o]);
    const t = await join(g, g.tablet, [g.o]);
    const fresh = await device("viewer");
    g.o.send({ t: "devices", devices: [entry(g.owner), { ...entry(g.phone), role: "host" }, { ...entry(g.tablet), hash: fresh.hash }] });
    expect(await p.closed).toBe(4003);
    expect(await t.closed).toBe(4003);
  });

  it("delete erases everything", async () => {
    const g = await group();
    const p = await join(g, g.phone, [g.o]);
    g.o.send({ t: "delete" });
    expect(await g.o.closed).toBe(4004);
    expect(await p.closed).toBe(4004);
    await vi.waitFor(async () => expect(await stored(stubFor(g.gid))).toEqual(EMPTY));
    expect(await (await connect(g.gid, g.owner)).closed).toBe(4004);
    expect(await stored(stubFor(g.gid))).toEqual(EMPTY);
  });
});

describe("limits and sockets", () => {
  it("closes the first socket with 4001 and announces no false gone", async () => {
    const g = await group();
    const first = await join(g, g.phone, [g.o]);
    const second = await join(g, g.phone, [g.o]);
    expect(await first.closed).toBe(4001);
    second.send(frame(g.owner));
    expect((await g.o.next()).from).toBe(g.phone.id); // no "gone" came first
    g.o.send(frame(g.phone));
    expect((await second.next()).from).toBe(g.owner.id);
  });

  it("closes on an oversized frame", async () => {
    const g = await group();
    const p = await join(g, g.phone, [g.o]);
    const sized = (n) => {
      const shell = JSON.stringify(frame(g.owner, { d: "" })).length;
      return JSON.stringify(frame(g.owner, { d: "A".repeat(n - shell) }));
    };
    p.send(sized(90_000));
    expect((await g.o.next()).from).toBe(g.phone.id);
    p.send(sized(90_001));
    expect(await p.closed).toBe(1009);
  });

  it("closes a flood at the 121st frame in a minute, even after reconnecting", async () => {
    const g = await group();
    const p = await join(g, g.phone, [g.o]);
    for (let i = 0; i < 120; i++) p.send(frame(g.owner));
    for (let i = 0; i < 120; i++) await g.o.next();
    p.send(frame(g.owner));
    expect(await p.closed).toBe(4029);
    const again = await connect(g.gid, g.phone);
    await again.next();
    again.send(frame(g.owner));
    expect(await again.closed).toBe(4029);
  });

  const today = () => Math.floor(Date.now() / DAY);
  const setUsed = (g, day, frames, id = "") => runInDurableObject(stubFor(g.gid), (_, state) => {
    state.storage.sql.exec("INSERT OR REPLACE INTO used VALUES (?, ?, ?)", id, day, frames);
  });
  const used = async (g, id = "") => (await stored(stubFor(g.gid))).used.find((row) => row.id === id);

  it("stops a group at its daily limit, also after hibernation and reconnecting", async () => {
    const g = await group(); // the owner has sent one frame, its device list
    const p = await join(g, g.phone, [g.o]);
    await setUsed(g, today(), 200_000 - 4);
    p.send(frame(g.owner));
    expect((await g.o.next()).from).toBe(g.phone.id);
    await evictDurableObject(stubFor(g.gid));
    g.o.send(frame(g.phone));
    expect((await p.next()).from).toBe(g.owner.id);
    expect((await stored(stubFor(g.gid))).used).toEqual([{ id: "", day: today(), frames: 200_000 - 4 }]); // no write for a frame
    await evictDurableObject(stubFor(g.gid));
    p.send(frame(g.owner)); // the last one allowed
    expect((await g.o.next()).from).toBe(g.phone.id);
    p.send(frame(g.owner));
    expect(await p.closed).toBe(4030);
    expect(await used(g)).toEqual({ id: "", day: today(), frames: 200_000 - 1 }); // the phone's three; the owner's two are still in its socket
    expect(await (await connect(g.gid, g.phone)).closed).toBe(4030);
    expect(await (await connect(g.gid, g.host)).closed).toBe(4030);
    expect(await g.o.next()).toEqual({ t: "gone", id: g.phone.id });
  });

  it("stops one noisy device at its own share, while the others go on", async () => {
    const g = await group();
    let p = await join(g, g.phone, [g.o]);
    await setUsed(g, today(), 50_000 - 3, g.phone.id);
    p.send(frame(g.owner));
    expect((await g.o.next()).from).toBe(g.phone.id);
    p.ws.close(1000);
    expect((await g.o.next()).t).toBe("gone");
    await evictDurableObject(stubFor(g.gid));
    p = await join(g, g.phone, [g.o]); // reconnecting does not start the count again
    p.send(frame(g.owner));
    p.send(frame(g.owner)); // the last one allowed
    for (let i = 0; i < 2; i++) expect((await g.o.next()).from).toBe(g.phone.id);
    p.send(frame(g.owner));
    expect(await p.closed).toBe(4030);
    expect((await g.o.next()).t).toBe("gone");
    expect(await (await connect(g.gid, g.phone)).closed).toBe(4030);

    const t = await join(g, g.tablet, [g.o]);
    t.send(frame(g.owner));
    expect((await g.o.next()).from).toBe(g.tablet.id);
    g.o.send(frame(g.tablet));
    expect((await t.next()).from).toBe(g.owner.id);
    await setUsed(g, today() - 1, 50_000, g.phone.id);
    await join(g, g.phone, [g.o]);
  });

  it("lets the owner connect and remove a device when the group is over its limit", async () => {
    const g = await group();
    const t = await join(g, g.tablet, [g.o]);
    g.o.ws.close(1000);
    expect((await t.next()).t).toBe("gone");
    await setUsed(g, today(), 200_000);
    const o = await join(g, g.owner, [t]);
    o.send({ t: "devices", devices: g.list.filter((d) => d.id !== g.phone.id && d.id !== g.tablet.id) });
    expect(await o.next()).toEqual({ t: "gone", id: g.tablet.id });
    expect(await o.next()).toEqual({ t: "ok" });
    expect(await t.closed).toBe(4003);
    expect(await (await connect(g.gid, g.phone)).closed).toBe(4003);
    expect(await (await connect(g.gid, g.host)).closed).toBe(4030);
  });

  it("caps what is kept for the owner too, also after reconnecting", async () => {
    const g = await group();
    g.o.ws.close(1000);
    await vi.waitFor(async () => expect((await used(g))?.frames).toBe(1));
    await setUsed(g, today(), 202_000 - 2);
    let o = await join(g, g.owner, []);
    o.send({ t: "devices", devices: g.list });
    expect(await o.next()).toEqual({ t: "ok" });
    o.ws.close(1000);
    await vi.waitFor(async () => expect((await used(g)).frames).toBe(202_000 - 1));
    o = await join(g, g.owner, []);
    o.send({ t: "devices", devices: g.list }); // the last one allowed
    expect(await o.next()).toEqual({ t: "ok" });
    o.send({ t: "devices", devices: g.list });
    expect(await o.closed).toBe(4030);
    expect(await (await connect(g.gid, g.owner)).closed).toBe(4030);
  });

  it("forgets a removed device's count but keeps it in the group's", async () => {
    const g = await group();
    const p = await join(g, g.phone, [g.o]);
    p.send(frame(g.owner));
    await g.o.next();
    await setUsed(g, today(), 7, g.tablet.id);
    g.o.send({ t: "devices", devices: g.list.filter((d) => d.id !== g.phone.id && d.id !== g.tablet.id) });
    expect(await p.closed).toBe(4003);
    expect((await stored(stubFor(g.gid))).used).toEqual([{ id: "", day: today(), frames: 1 }]);
  });

  it("starts the daily count again on the next day, and keeps groups apart", async () => {
    const [g, other] = [await group(), await group()];
    await setUsed(g, today() - 1, 200_000);
    const p = await join(g, g.phone, [g.o]);
    p.send(frame(g.owner));
    expect((await g.o.next()).from).toBe(g.phone.id);
    p.ws.close(1000);
    await vi.waitFor(async () => expect(await used(g)).toEqual({ id: "", day: today(), frames: 1 }));
    await setUsed(g, today(), 200_000);
    expect(await (await connect(g.gid, g.phone)).closed).toBe(4030);
    await join(other, other.phone, [other.o]);
  });

  it("keeps working across eviction", async () => {
    const g = await group();
    const p = await join(g, g.phone, [g.o]);
    await evictDurableObject(stubFor(g.gid));
    p.send(frame(g.owner, { from: g.host.id }));
    expect((await g.o.next()).from).toBe(g.phone.id);
    expect((await stored(stubFor(g.gid))).rows).toEqual(byId(g.list));
  });
});

describe("storage and alarms", () => {
  it("holds only id, role, hash and the numbers of frames today after traffic", async () => {
    const g = await group();
    const p = await join(g, g.phone, [g.o]);
    p.send(frame(g.owner, { d: "c2VjcmV0" }));
    await g.o.next();
    p.ws.close(1000);
    const day = Math.floor(Date.now() / DAY);
    await vi.waitFor(async () => expect((await stored(stubFor(g.gid))).used).toEqual([{ id: "", day, frames: 1 }, { id: g.phone.id, day, frames: 1 }]));
    const { tables, rows, keys } = await stored(stubFor(g.gid));
    expect(tables).toEqual(["device", "used"]);
    expect(keys).toEqual([]);
    expect(rows).toEqual(byId(g.list)); // exactly these columns and values
  });

  it("erases a group whose owner never connects, after an hour", async () => {
    const owner = await device("owner");
    const before = Date.now();
    const gid = await createGroup(owner);
    near((await stored(stubFor(gid))).alarm, before, DAY / 24);
    expect(await runDurableObjectAlarm(stubFor(gid))).toBe(true);
    expect(await stored(stubFor(gid))).toEqual(EMPTY);
  });

  it("erases a group 90 days after the owner's last connection", async () => {
    const g = await group();
    near((await stored(stubFor(g.gid))).alarm, Date.now(), 90 * DAY);

    // Still connected when the alarm fires: keep the group.
    await runDurableObjectAlarm(stubFor(g.gid));
    expect((await stored(stubFor(g.gid))).rows).toEqual(byId(g.list));
    near((await stored(stubFor(g.gid))).alarm, Date.now(), 90 * DAY);

    // Disconnecting restarts the 90 days.
    await runInDurableObject(stubFor(g.gid), (_, state) => state.storage.setAlarm(Date.now() + DAY));
    g.o.ws.close(1000);
    await vi.waitFor(async () => near((await stored(stubFor(g.gid))).alarm, Date.now(), 90 * DAY));

    const p = await connect(g.gid, g.phone);
    await p.next();
    await runDurableObjectAlarm(stubFor(g.gid));
    expect(await p.closed).toBe(4004);
    expect(await stored(stubFor(g.gid))).toEqual(EMPTY);
  });
});

describe("pairing", () => {
  const side = (slot, name) => open(`/ws/pair/${slot}/${name}`, [PROTOCOL]);
  const pairStub = (slot) => env.PAIR.get(env.PAIR.idFromName(slot));
  const pair = async () => {
    const slot = hex(16);
    const host = await side(slot, "host");
    const joiner = await side(slot, "join");
    expect(await host.next()).toEqual({ t: "joined" });
    return { slot, host, joiner };
  };

  it("forwards frames both ways, also after eviction", async () => {
    const { slot, host, joiner } = await pair();
    expect(host.protocol).toBe(PROTOCOL);
    host.send({ k: "key", d: "a" });
    expect(await joiner.next()).toEqual({ k: "key", d: "a" });
    await evictDurableObject(pairStub(slot));
    joiner.send({ k: "1", d: "b" });
    expect(await host.next()).toEqual({ k: "1", d: "b" });
  });

  it("closes 4009 with no host or a side already taken", async () => {
    expect(await (await side(hex(16), "join")).closed).toBe(4009);
    const { slot, host, joiner } = await pair();
    expect(await (await side(slot, "host")).closed).toBe(4009);
    expect(await (await side(slot, "join")).closed).toBe(4009);
    host.send({ k: "2", d: "still here" });
    expect((await joiner.next()).d).toBe("still here");
  });

  it("closes both when either leaves, and frees the slot", async () => {
    for (const leaver of ["host", "joiner"]) {
      const p = await pair();
      p[leaver].ws.close(1000);
      expect(await p[leaver === "host" ? "joiner" : "host"].closed).toBe(1000);
      await vi.waitFor(async () => expect(await stored(pairStub(p.slot))).toEqual(EMPTY));
      const next = await side(p.slot, "host");
      await side(p.slot, "join");
      expect(await next.next()).toEqual({ t: "joined" });
    }
  });

  it("allows 8 frames of 4,096 characters each way", async () => {
    const { host, joiner } = await pair();
    const full = { k: "m", d: "A".repeat(4096 - JSON.stringify({ k: "m", d: "" }).length) };
    for (const [from, to] of [[host, joiner], [joiner, host]]) {
      for (let i = 0; i < 8; i++) {
        from.send(full);
        expect(await to.next()).toEqual(full);
      }
    }
    joiner.send(full);
    expect(await joiner.closed).toBe(1008);
    expect(await host.closed).toBe(1000);
  });

  it("closes on oversized or forged frames", async () => {
    const bad = [["x".repeat(4097), 1009], [{ t: "joined" }, 1008], [{ k: "z", d: "" }, 1008], ["nope", 1008]];
    for (const [message, code] of bad) {
      const { host, joiner } = await pair();
      joiner.send(message);
      expect(await joiner.closed).toBe(code);
      expect(await host.closed).toBe(1000);
    }
  });

  it("erases everything when its alarm fires", async () => {
    const before = Date.now();
    const { slot, host, joiner } = await pair();
    const state = await stored(pairStub(slot));
    expect(state.tables).toEqual([]);
    near(state.alarm, before, 600_000);
    await runDurableObjectAlarm(pairStub(slot));
    expect(await host.closed).toBe(1000);
    expect(await joiner.closed).toBe(1000);
    expect(await stored(pairStub(slot))).toEqual(EMPTY);
  });
});
