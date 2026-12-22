import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { after, before, test as nodeTest } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { build } from "../build.mjs";

const path = (relative) => fileURLToPath(new URL(relative, import.meta.url));
const read = (relative) => readFileSync(path(relative), "utf8");
const REMOTE = read("../page/remote.js");
vm.runInThisContext(read("../page/noise.js"));
const V = JSON.parse(read("../../docs/cloud-vectors.json"));
const test = (name, run) => nodeTest(name, { timeout: 10000 }, run); // a broken page may never answer
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const b64 = (text) => Buffer.from(text, "hex").toString("base64");
const id16 = () => hex(randomBytes(8));
const sha = (text) => createHash("sha256").update(text).digest("hex");
const GID = "ab".repeat(32);
const VIEWER = "0123456789abcdef";
const UUID_A = "11111111-1111-4111-8111-111111111111";
const UUID_B = "22222222-2222-4222-8222-222222222222";

// Waits for real work (crypto, Python) while the page's own clock stands still.
async function until(check, what = check) {
  for (const end = Date.now() + 5000; Date.now() < end;) {
    const value = await check();
    if (value) return value;
    await new Promise((done) => setTimeout(done, 1));
  }
  assert.fail(`never happened: ${what}`);
}
const settle = () => new Promise((done) => setTimeout(done, 40));

// ---- the real Python responder, many sessions in one process
const RESPONDER = `
import json, sys
import noise
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
live = {}
for line in sys.stdin:
    q = json.loads(line)
    try:
        if q["op"] == "public":
            out = {"d": X25519PrivateKey.from_private_bytes(bytes.fromhex(q["s"])).public_key().public_bytes_raw().hex()}
        elif q["op"] == "code":
            code = noise.pairing_code(bytes.fromhex(q["secret"]), bytes.fromhex(q["pub"]))
            slot, psk = noise.slot_and_psk(bytes.fromhex(q["secret"]))
            out = {"code": code, "slot": slot, "psk": psk.hex()}
        elif q["op"] == "first":
            r = noise.Responder(bytes.fromhex(q["s"]), bytes.fromhex(q["psk"]), q["prologue"].encode())
            key = r.read(bytes.fromhex(q["d"]))
            message, live[q["at"]] = r.write()
            out = {"key": key.hex(), "d": message.hex(), "compare": noise.compare_code(live[q["at"]].h)}
        else:
            out = {"d": getattr(live[q["at"]], q["op"])(bytes.fromhex(q["d"])).hex()}
    except noise.NoiseError as error:
        out = {"error": str(error)}
    print(json.dumps(out), flush=True)
`;
let child, replies;
let lock = Promise.resolve();
before(() => {
  child = spawn(path("../../app/.venv/bin/python"), ["-c", RESPONDER], { cwd: path("../../app"), stdio: ["pipe", "pipe", "inherit"] });
  replies = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
});
after(() => child.kill());
const py = (op, more) => (lock = lock.then(async () => {
  child.stdin.write(JSON.stringify({ op, ...more }) + "\n");
  return JSON.parse((await replies.next()).value);
}));

// ---- a computer: answers handshakes, records what it reads, and says what the test tells it to
class Computer {
  constructor(relay, id, name) {
    Object.assign(this, { relay, id, name, s: hex(randomBytes(32)), got: [], handshakes: 0, rows: [], answer: null, mute: false });
  }
  async setup() {
    this.pub = (await py("public", { s: this.s })).d;
    return this;
  }
  async frame({ s: sid, k, d }) {
    if (this.mute) return;
    if (k === "1") {
      this.handshakes++;
      const prologue = ["bucina-v1", "session", GID, VIEWER, this.id, sid].join("\n");
      const at = sid + this.id;
      const out = await py("first", { at, s: this.s, psk: "00".repeat(32), prologue, d: Buffer.from(d, "base64").toString("hex") });
      assert.equal(out.error, undefined);
      Object.assign(this, { at, sid, key: out.key });
      return this.relay.toPhone({ from: this.id, s: sid, k: "2", d: b64(out.d) });
    }
    const { d: plain, error } = await py("decrypt", { at: sid + this.id, d: Buffer.from(d, "base64").toString("hex") });
    assert.equal(error, undefined);
    const m = JSON.parse(Buffer.from(plain, "hex"));
    this.got.push(m);
    if (m.t === "hello") {
      if (this.hosts) await this.say({ t: "roster", hosts: this.hosts });
      await this.say(list(this.rows));
    } else if (m.t === "ping") await this.say({ t: "pong" });
    else if (m.t === "send" && this.answer) await this.say({ t: "sent", sendId: m.sendId, ...this.answer(m) });
  }
  async seal(m) {
    const { d } = await py("encrypt", { at: this.at, d: Buffer.from(typeof m === "string" ? m : JSON.stringify(m)).toString("hex") });
    return { from: this.id, s: this.sid, k: "m", d: b64(d) };
  }
  async say(m) {
    this.relay.toPhone(await this.seal(m));
  }
  sends() {
    return this.got.filter((m) => m.t === "send");
  }
}
const row = (id, more) => ({
  tool: "claude", id, title: "Title", project: "proj", model: null, status: "idle", inferred: false, lastActivity: 10, subagents: null, canMessage: true, ...more,
});
const SOURCES = [{ tool: "claude", ok: true, total: 1, note: null }];
const list = (sessions) => ({ t: "sessions", data: { generatedAt: 5, sources: SOURCES, sessions, truncated: false } });
const ok = (m) => ({ status: 200, reply: { results: m.targets.map((t) => ({ ...t, ok: true, error: null })) } });

// ---- a relay that refuses what relay/src/index.js refuses
class Relay {
  constructor() {
    Object.assign(this, { sockets: [], computers: new Map(), broken: [], refuse: 0, pair: null });
  }
  open(ws, url, protocols) {
    this.sockets.push(ws);
    const [, kind, name] = url.match(/^wss:\/\/relay\.test\/ws\/(group|pair)\/([0-9a-f]+(?:\/join)?)$/) || [];
    if (kind === "group") {
      const auth = protocols[1]?.match(/^auth\.([0-9a-f]{16})\.([A-Za-z0-9_-]{43})$/);
      if (name !== GID || protocols.length !== 2 || protocols[0] !== "bucina-v1" || !auth || auth[1] !== VIEWER) this.broken.push("auth");
      this.hash ||= sha(auth[2]);
      if (this.refuse || this.hash !== sha(auth[2])) return ws.end(this.refuse || 4003);
      ws.up();
      this.here();
    } else if (kind === "pair") {
      assert.deepEqual(protocols, ["bucina-v1"]);
      if (!this.pair || name !== this.pair.slot + "/join") return ws.end(4009);
      ws.up();
      this.pair.joined(ws);
    } else this.broken.push(url);
  }
  receive(ws, text) {
    const m = JSON.parse(text);
    const keys = Object.keys(m).sort().join();
    const bad = ws.url.includes("/pair/")
      ? keys !== "d,k" || !["1", "2", "m", "key"].includes(m.k) || text.length > 4096 || ++ws.count > 8
      : keys !== "d,k,s,to" || !/^[0-9a-f]{16}$/.test(m.to) || !/^[0-9a-f]{16}$/.test(m.s) || !["1", "2", "m"].includes(m.k) || text.length > 90000;
    if (bad || typeof m.d !== "string") {
      this.broken.push(text.slice(0, 200));
      return ws.end(1008);
    }
    if (ws.url.includes("/pair/")) this.pair.frame(m).catch((e) => this.broken.push(e.message));
    else this.computers.get(m.to)?.frame(m).catch((e) => this.broken.push(e.message));
  }
  get socket() {
    return this.sockets.findLast((ws) => ws.url.includes("/group/"));
  }
  toPhone(m) {
    if (this.socket.readyState === 1) this.socket.onmessage?.({ data: typeof m === "string" ? m : JSON.stringify(m) });
  }
  here() {
    this.toPhone({ t: "here", ids: [...this.computers.keys()] });
  }
}

// ---- a browser
function clock() {
  let at = 1000, serial = 0;
  const timers = new Map();
  const add = (every) => (run, ms = 0) => (timers.set(++serial, { run, due: at + ms, every: every && ms }), serial);
  return {
    now: () => at, setTimeout: add(false), setInterval: add(true), clear: (id) => timers.delete(id),
    advance(ms) {
      for (const end = at + ms; ;) {
        const [id, next] = [...timers].filter(([, t]) => t.due <= end).sort((a, b) => a[1].due - b[1].due)[0] || [];
        if (!next) return void (at = end);
        at = next.due;
        if (next.every) next.due += next.every; else timers.delete(id);
        next.run();
      }
    },
  };
}
// One record store. Copies values on the way in and out, as the real one does.
function fakeDatabase(disk) {
  const later = (run) => setImmediate(run);
  const request = (result) => {
    const r = { result };
    later(() => r.onsuccess?.());
    return r;
  };
  return {
    open() {
      const r = {};
      (disk.slow ? (run) => setTimeout(run, 20) : later)(() => {
        if (disk.broken) return ((r.error = new Error("no storage")), r.onerror());
        r.result = {
          createObjectStore() {}, close() {},
          transaction(_, mode) {
            const tx = {};
            const write = (change) => {
              assert.equal(mode, "readwrite");
              if (!disk.full) return request(change());
              later(() => ((tx.error = new Error("full")), tx.onabort()));
              return {};
            };
            tx.objectStore = () => ({
              get: () => request(structuredClone(disk.me)),
              put: (value) => write(() => { disk.me = structuredClone(value); disk.puts = (disk.puts || 0) + 1; }),
              delete: () => write(() => { delete disk.me; }),
            });
            setTimeout(() => (disk.full && mode === "readwrite" ? 0 : tx.oncomplete()), 4);
            return tx;
          },
        };
        r.onupgradeneeded?.();
        r.onsuccess();
      });
      return r;
    },
  };
}
function browser(relay, { disk = {}, hash = "", hidden = false, source = REMOTE } = {}) {
  const page = { disk, clock: clock(), changes: 0, wall: 1e12, log: [] };
  const on = {};
  const listener = (type, run) => { on[type] = run; };
  page.window = { addEventListener: listener };
  page.location = { origin: "https://relay.test", pathname: "/", search: "", hash };
  page.document = { hidden, addEventListener: listener };
  const history = { replaceState: (_, __, url) => { page.log.push("cleared"); page.location.hash = ""; page.url = url; } };
  class WebSocket {
    constructor(url, protocols) {
      Object.assign(this, { url, readyState: 0, count: 0 });
      setImmediate(() => relay.open(this, url, protocols));
    }
    up() { this.readyState = 1; }
    send(text) { if (this.readyState === 1) relay.receive(this, text); }
    end(code) { this.readyState = 3; this.code = code; this.onclose?.({ code }); }
    close() { if (this.readyState < 2) { this.readyState = 2; setImmediate(() => this.end(1005)); } }
  }
  const globals = {
    window: page.window, location: page.location, document: page.document, history, WebSocket,
    navigator: { userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0)" }, indexedDB: fakeDatabase(disk),
    setTimeout: page.clock.setTimeout, clearTimeout: page.clock.clear, setInterval: page.clock.setInterval, clearInterval: page.clock.clear,
    performance: { now: page.clock.now }, Date: { now: () => page.wall + page.clock.now() },
  };
  new Function(...Object.keys(globals), source)(...Object.values(globals));
  const { remote, remoteApi } = page.window;
  remote.onchange = () => { page.changes++; };
  return Object.assign(page, {
    remote, api: remoteApi,
    status: (wanted) => until(() => remote.state.status === wanted, `status ${wanted}, still ${remote.state.status}: ${remote.state.error}`),
    show(visible) { page.document.hidden = !visible; on.visibilitychange(); },
    go(next) { page.location.hash = next; on.hashchange(); },
    sessions: async () => (await (await remoteApi("/api/sessions", { headers: {} })).json()),
    send: (body) => remoteApi("/api/send", { method: "POST", body: JSON.stringify(body) }),
  });
}
const message = (targets, more) => ({ sendId: randomUUID(), text: "do it", targets: targets.map((id) => ({ tool: "claude", id })), ...more });

// A phone that is already paired with `names.length` computers; the first is the owner.
async function paired(t, names = ["One"], options = {}) {
  const relay = new Relay();
  const computers = [];
  for (const name of names) computers.push(await new Computer(relay, id16(), name).setup());
  const hosts = computers.map(({ id, name, pub }) => ({ id, name, pub }));
  computers[0].hosts = hosts.map((h) => ({ ...h, pub: b64(h.pub) }));
  for (const c of computers) relay.computers.set(c.id, c);
  const keys = await crypto.subtle.generateKey("X25519", false, ["deriveBits"]);
  const disk = { me: {
    privateKey: keys.privateKey, publicKey: new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey)),
    token: randomBytes(32).toString("base64url"), gid: GID, id: VIEWER, owner: hosts[0].id,
    hosts: hosts.map((h) => ({ ...h, pub: new Uint8Array(Buffer.from(h.pub, "hex")) })),
  } };
  const publicKey = hex(disk.me.publicKey);
  computers.forEach((c, n) => { c.rows = [row(UUID_A, { title: "From " + c.name, lastActivity: n })]; });
  const page = browser(relay, { disk, ...options });
  t.after(() => assert.deepEqual(relay.broken, []));
  const listed = () => until(async () => (await page.sessions().catch(() => null))?.sessions.length === names.length, "every list");
  if (!options.hidden) await listed();
  return { relay, computers, page, disk, publicKey, listed };
}

// The owner's side of one pairing.
async function pairingHost(t, change = {}) {
  const relay = new Relay();
  const s = hex(randomBytes(32)), secret = hex(randomBytes(12));
  const pub = (await py("public", { s })).d;
  const { code, slot, psk } = await py("code", { secret, pub });
  const owner = await new Computer(relay, id16(), "Owner").setup();
  Object.assign(owner, { s, pub, hosts: [{ id: owner.id, name: "Owner", pub: b64(pub) }], rows: [row(UUID_A)] });
  const host = {
    slot, frames: [],
    say: (m) => host.ws.onmessage?.({ data: JSON.stringify(m) }),
    joined(ws) { host.ws = ws; host.say({ k: "key", d: b64(change.pub || pub) }); },
    async frame({ k, d }) {
      host.frames.push(k);
      const raw = Buffer.from(d, "base64").toString("hex");
      if (k === "1") {
        const out = await py("first", { at: slot, s, psk, prologue: ["bucina-v1", "pair", slot].join("\n"), d: raw });
        assert.equal(out.error, undefined);
        Object.assign(host, out);
        host.say({ k: "2", d: b64(out.d) });
      } else host.join = JSON.parse(Buffer.from((await py("decrypt", { at: slot, d: raw })).d, "hex"));
    },
    async reply(m) {
      const { d } = await py("encrypt", { at: slot, d: Buffer.from(JSON.stringify(m)).toString("hex") });
      host.say({ k: "m", d: b64(d) });
    },
    async grant() {
      relay.hash = host.join.hash; // the relay compares this with the token it is offered
      relay.computers.set(owner.id, owner);
      await host.reply({ t: "grant", gid: GID, id: VIEWER, owner: { id: owner.id, name: "Ow\u202ener" } });
    },
  };
  relay.pair = host;
  t.after(() => assert.deepEqual(relay.broken, []));
  return { relay, host, code, owner, pub };
}

// ---- pairing
test("a scanned code pairs, and the token hash is that of the token text", async (t) => {
  const { host, code, relay, owner } = await pairingHost(t);
  const page = browser(relay, { hash: "#p=" + code });
  assert.equal(page.location.hash, "");
  assert.equal(page.url, "/");
  await until(() => page.remote.state.code === code);
  page.remote.pair(page.remote.state.code); // the tap
  await page.status("compare");
  assert.equal(page.remote.state.code, "");
  await until(() => host.join);
  assert.equal(page.remote.state.compare.replace(" ", ""), host.compare);
  assert.match(page.remote.state.compare, /^\d{3} \d{3}$/);
  assert.equal(page.disk.me.gid, undefined, "nothing is paired before approval");
  assert.match(page.disk.me.token, /^[\w-]{43}$/);
  assert.deepEqual(host.join, { t: "join", v: 1, role: "viewer", name: "iPhone", hash: sha(page.disk.me.token) });
  await host.grant();
  await page.status("connected");
  assert.equal(owner.key, host.key, "the same key is used later");
  assert.equal(page.disk.me.privateKey.extractable, false);
  await assert.rejects(crypto.subtle.exportKey("pkcs8", page.disk.me.privateKey));
  assert.deepEqual(page.remote.state.computers.map((c) => c.name), ["Owner"]); // no text-direction characters
});

test("a link only offers its code: nothing is stored or sent until the user taps", async (t) => {
  const { host, code, relay } = await pairingHost(t);
  const page = browser(relay, { hash: "#p=" + code });
  await until(() => page.remote.state.code === code);
  await settle();
  assert.deepEqual([page.remote.state.status, page.remote.state.error], ["unpaired", ""]);
  page.go("#p=" + code.toLowerCase()); // and the same for a link that arrives later
  assert.equal(page.location.hash, "");
  await until(() => page.remote.state.code === code.toLowerCase());
  page.go("#p=" + "x".repeat(5000));
  await until(() => page.remote.state.code === "x".repeat(40));
  await settle();
  assert.equal(relay.sockets.length, 0, "the relay was not contacted");
  assert.equal(host.ws, undefined);
  assert.equal(page.disk.me, undefined, "no key was made");
  await page.remote.forget();
  assert.equal(page.remote.state.code, "");
});

test("the code leaves the address even when everything else fails", async () => {
  const noise = globalThis.BucinaNoise;
  const page = browser(new Relay(), { hash: "#p=ABC", disk: { broken: true } });
  assert.deepEqual(page.log, ["cleared"]);
  await page.status("unpaired");
  try {
    delete globalThis.BucinaNoise;
    const seen = {};
    const location = { hash: "#p=ABC", pathname: "/", search: "", get origin() { throw new Error("later failure"); } };
    assert.throws(() => new Function("location", "history", REMOTE)(location, { replaceState: (...a) => { seen.url = a[2]; } }), /later failure/);
    assert.equal(seen.url, "/");
  } finally {
    globalThis.BucinaNoise = noise;
  }
});

test("a key that does not match the code stops before the handshake", async (t) => {
  const other = (await py("public", { s: "77".repeat(32) })).d;
  const { host, code, relay } = await pairingHost(t, { pub: other });
  const page = browser(relay);
  await page.status("unpaired");
  await page.remote.pair(code.toLowerCase().match(/.{4}/g).join(" "));
  assert.equal(page.remote.state.status, "unpaired");
  assert.match(page.remote.state.error, /may not be your computer/);
  assert.deepEqual(host.frames, [], "nothing was sent to it");
});

test("pairing failures say why and can be retried", async (t) => {
  const { host, code, relay } = await pairingHost(t);
  const page = browser(relay);
  await page.remote.pair("nonsense");
  assert.match(page.remote.state.error, /not a pairing code/);
  relay.pair = null;
  await page.remote.pair(code);
  assert.match(page.remote.state.error, /expired or was already used/);
  relay.pair = host;
  let done = page.remote.pair(code);
  await until(() => host.join);
  await host.reply({ t: "denied" });
  await done;
  assert.match(page.remote.state.error, /refused/);
  done = page.remote.pair(code);
  await until(() => host.ws.readyState === 1 && page.remote.state.status === "compare");
  await until(() => host.frames.length === 4);
  await host.reply({ t: "old" });
  await done;
  assert.deepEqual([page.remote.state.status, page.remote.state.error], ["update", "Update both sides."]);
  done = page.remote.pair(code);
  await page.status("compare");
  page.clock.advance(600001); // nobody approved
  await done;
  assert.match(page.remote.state.error, /did not finish/);
  done = page.remote.pair(code);
  await page.status("compare");
  await until(() => host.frames.length === 8);
  await host.reply({ t: "role" });
  await done;
  assert.match(page.remote.state.error, /for adding a computer/);
  assert.equal(page.disk.me.gid, undefined);
});

test("no stored key, no pairing: the code is not spent and no weaker key is made", async (t) => {
  const { host, code, relay } = await pairingHost(t);
  const real = crypto.subtle.generateKey;
  const asked = [];
  t.after(() => { crypto.subtle.generateKey = real; });
  crypto.subtle.generateKey = function (algorithm, extractable, uses) {
    asked.push(extractable);
    return real.call(this, algorithm, extractable, uses);
  };
  for (const problem of ["full", "broken"]) {
    const page = browser(relay, { disk: { [problem]: true } });
    await page.remote.pair(code);
    assert.equal(page.remote.state.status, "unpaired");
    assert.match(page.remote.state.error, /could not create or keep a private key/);
  }
  crypto.subtle.generateKey = async (_, extractable) => { asked.push(extractable); throw new Error("unsupported"); };
  const page = browser(relay);
  await page.remote.pair(code);
  assert.match(page.remote.state.error, /could not create or keep a private key/);
  assert.ok(asked.length === 3 && asked.every((extractable) => extractable === false), String(asked));
  assert.equal(relay.sockets.length, 0);
  assert.equal(host.ws, undefined);
});

test("out-of-order, repeated and malformed pairing frames end the pairing", async (t) => {
  for (const bad of [{ k: "2", d: "AAAA" }, { k: "m", d: "AAAA" }, { k: "key", d: "AAAA" }, { k: "key", d: 7 }, [], null, { t: "grant" }]) {
    const { host, code, relay } = await pairingHost(t);
    host.joined = (ws) => { host.ws = ws; host.say(bad); };
    const page = browser(relay);
    await page.remote.pair(code);
    assert.equal(page.remote.state.status, "unpaired");
    assert.match(page.remote.state.error, /did not finish/);
    assert.deepEqual(host.frames, []);
  }
});

test("a new link cannot replace an existing pairing, and Forget erases it", async (t) => {
  const { page, disk, relay } = await paired(t);
  const key = disk.me;
  page.go("#p=" + V.app.code);
  assert.equal(page.location.hash, "");
  await until(() => /already paired/.test(page.remote.state.error));
  assert.equal(page.remote.state.status, "connected");
  assert.equal(disk.me.id, key.id);
  assert.ok(relay.sockets.every((ws) => !ws.url.includes("/pair/")));
  await page.remote.forget();
  assert.equal(disk.me, undefined);
  assert.equal(page.remote.state.status, "unpaired");
  await assert.rejects(page.sessions());
});

test("Forget during a roster save stays forgotten", async (t) => {
  const { page, disk, computers: [owner] } = await paired(t);
  await settle();
  const seen = new Promise((done) => { page.remote.onchange = done; });
  disk.slow = true; // the save opens the database late, after Forget has emptied it
  await owner.say({ t: "roster", hosts: owner.hosts });
  await seen;
  disk.slow = false;
  await page.remote.forget();
  await settle();
  assert.equal(disk.me, undefined);
});

// ---- the relay
test("refusals keep the keys and stop reconnecting", async (t) => {
  for (const [code, status] of [[4003, "removed"], [4004, "removed"], [4030, "removed"], [4001, "elsewhere"]]) {
    const { page, disk, relay, publicKey } = await paired(t);
    const count = relay.sockets.length;
    relay.socket.end(code);
    await page.status(status);
    assert.ok(page.remote.state.error);
    page.clock.advance(600000);
    await settle();
    assert.equal(relay.sockets.length, count, `no reconnect after ${code}`);
    assert.equal(hex(disk.me.publicKey), publicKey);
    assert.ok(disk.me.privateKey instanceof CryptoKey);
    page.show(false);
    page.show(true); // the person came back to this tab
    await page.status("connected");
    assert.equal(relay.sockets.length, count + 1);
  }
});

test("other closes reconnect with growing delays", async (t) => {
  const { page, relay } = await paired(t);
  relay.refuse = 1006;
  relay.socket.end(1006);
  let count = relay.sockets.length;
  for (const seconds of [2, 3, 5, 9]) {
    page.clock.advance((seconds - 1.001) * 1000);
    await settle();
    assert.equal(relay.sockets.length, count, `not before ${seconds - 1} s`);
    page.clock.advance(1002);
    await until(() => relay.sockets.length === count + 1 && relay.socket.code);
    count++;
  }
  relay.refuse = 0;
  page.clock.advance(18000);
  await page.status("connected");
});

test("hostile frames change nothing and never throw", async (t) => {
  const { page, relay, computers: [one, two] } = await paired(t, ["One", "Two"]);
  const good = await page.sessions();
  const frame = { from: one.id, s: one.sid, k: "m", d: "AAAA" };
  for (const bad of ["", "{", "null", "[]", "7", '"x"', {}, { t: "here" }, { t: "here", ids: 5 }, { t: "gone" }, { t: "gone", id: {} },
    { t: "nope" }, { t: "here", ids: [one.id, two.id, null, {}, id16(), "__proto__"] },
    { ...frame, from: id16() }, { ...frame, from: "__proto__" }, { ...frame, from: null }, { ...frame, s: id16() }, { ...frame, s: 1 },
    { ...frame, d: 5 }, { ...frame, k: "9" }, { ...frame, k: "1" }, { ...frame, k: "2" }]) relay.toPhone(bad);
  await settle();
  assert.deepEqual(await page.sessions(), good);
  assert.deepEqual([one.handshakes, two.handshakes], [1, 1]);

  // One computer's frame passed off as the other's cannot be read, and only that session restarts.
  const moved = { ...(await one.seal(list([row(UUID_B, { title: "Moved" })]))), from: two.id, s: two.sid };
  relay.toPhone(moved);
  await until(() => page.remote.state.computers[1].connected === false);
  assert.ok(!JSON.stringify(await page.sessions()).includes("Moved"));
  assert.equal(page.remote.state.computers[0].connected, true);
});

test("a replayed frame ends that session and a fresh one starts", async (t) => {
  const { page, relay, computers: [one] } = await paired(t);
  const frame = await one.seal(list([row(UUID_A, { title: "Newer" })]));
  relay.toPhone(frame);
  await until(async () => (await page.sessions()).sessions[0].title === "Newer");
  const old = one.sid;
  relay.toPhone(frame);
  await page.status("connecting");
  page.clock.advance(5000);
  await page.status("connected");
  assert.notEqual(one.sid, old);
  relay.toPhone(frame); // an old session's frame is ignored
  await settle();
  assert.equal(page.remote.state.status, "connected");
});

test("floods and oversized frames drop the socket, then it recovers", async (t) => {
  for (const flood of [(relay) => { for (let n = 0; n < 5000; n++) relay.toPhone("{}"); }, (relay) => relay.toPhone("x".repeat(100001))]) {
    const { page, relay } = await paired(t);
    const ws = relay.socket;
    flood(relay);
    assert.ok(ws.readyState >= 2);
    await until(() => page.remote.state.status === "connecting");
    page.clock.advance(3000);
    await page.status("connected");
    assert.notEqual(relay.socket, ws);
  }
});

test("a computer that says something wrong is cut off", async (t) => {
  const { page, computers: [owner, other] } = await paired(t, ["One", "Two"]);
  const impostor = [{ id: owner.id, name: "One", pub: b64(other.pub) }];
  const roster = { t: "roster", hosts: other.relay.computers.get(owner.id).hosts };
  for (const [who, bad] of [[other, { t: "nope" }], [other, roster], [other, "[]"], [other, { t: "sessions", data: { sessions: 5 } }], [other, "not json"],
    [owner, { t: "roster", hosts: impostor }], [owner, { t: "roster", hosts: [] }], [owner, { t: "roster", hosts: [...owner.hosts, ...owner.hosts] }],
    [owner, { t: "roster", hosts: [...owner.hosts, { id: id16(), name: "x", pub: "AAAA" }] }], [other, { t: "sent", sendId: 5 }]]) {
    const n = page.remote.state.computers.findIndex((c) => c.id === who.id);
    await until(() => page.remote.state.computers[n].connected);
    await until(() => who.got.at(-1)?.t === "hello");
    await settle();
    await who.say(bad);
    await until(() => !page.remote.state.computers[n].connected, JSON.stringify(bad));
    assert.deepEqual(page.remote.state.computers.map((c) => c.name), ["One", "Two"]);
    who.got.length = 0;
    page.clock.advance(5000); // the next try is allowed
  }
});

test("an old computer asks for an update and is left alone", async (t) => {
  const { page, relay, computers: [one] } = await paired(t);
  await one.say({ t: "old" });
  await page.status("update");
  assert.equal(page.remote.state.error, "Update both sides.");
  relay.here();
  page.clock.advance(20000);
  await settle();
  assert.equal(one.handshakes, 1);
});

test("the owner's roster adds and removes computers", async (t) => {
  const { page, relay, disk, computers: [owner] } = await paired(t);
  const extra = await new Computer(relay, id16(), "ignored").setup();
  extra.rows = [row(UUID_A, { title: "From extra" })];
  relay.computers.set(extra.id, extra);
  relay.here();
  await settle();
  assert.equal(extra.handshakes, 0, "the relay cannot add a computer");
  await owner.say({ t: "roster", hosts: [...owner.hosts, { id: extra.id, name: "Extra", pub: b64(extra.pub) }] });
  await until(async () => (await page.sessions()).sessions.length === 2);
  assert.deepEqual((await page.sessions()).sessions.map((s) => s.computer).sort(), ["Extra", "One"]);
  await until(() => disk.me.hosts.length === 2);
  await owner.say({ t: "roster", hosts: owner.hosts });
  await until(async () => (await page.sessions()).sessions.length === 1);
  await until(() => disk.me.hosts.length === 1);
});

test("a computer that learns about this phone late is tried again at once", async (t) => {
  const { page, relay, computers: [owner] } = await paired(t);
  const extra = await new Computer(relay, id16(), "ignored").setup();
  extra.rows = [row(UUID_A, { title: "From extra" })];
  extra.mute = true; // it does not have the list of phones yet
  relay.computers.set(extra.id, extra);
  relay.here();
  const hosts = [...owner.hosts, { id: extra.id, name: "Extra", pub: b64(extra.pub) }];
  await owner.say({ t: "roster", hosts });
  await settle();
  extra.mute = false;
  await owner.say({ t: "roster", hosts }); // the owner says so once the computer has it
  await until(async () => (await page.sessions()).sessions.length === 2); // with the page's clock standing still
  assert.equal(owner.handshakes, 1, "working sessions stay");
});

test("the socket closes while hidden, but not under a waiting send", async (t) => {
  const { page, relay, computers: [one], listed } = await paired(t, ["One"], { hidden: true });
  await settle();
  assert.equal(relay.sockets.length, 0);
  page.show(true);
  await listed();
  const sent = page.send(message([`${one.id}.${UUID_A}`]));
  await until(() => one.sends().length);
  page.show(false);
  assert.equal(relay.socket.readyState, 1);
  await one.say({ t: "sent", sendId: one.sends()[0].sendId, ...ok(one.sends()[0]) });
  assert.equal((await sent).status, 200);
  assert.ok(relay.socket.readyState >= 2);
});

test("pings keep the link up, and silence restarts it", async (t) => {
  const { page, relay, computers: [one] } = await paired(t);
  for (let n = 1; n <= 4; n++) {
    page.clock.advance(25000);
    await until(() => one.got.filter((m) => m.t === "ping").length === n);
    await settle();
  }
  assert.equal(one.handshakes, 1);
  const ws = relay.socket;
  one.mute = true;
  page.clock.advance(65000);
  assert.notEqual(page.remote.state.status, "connected");
  one.mute = false;
  page.clock.advance(3000);
  await page.status("connected");
  assert.notEqual(relay.socket, ws, "a silent socket is replaced");
});

// ---- sessions
test("only allowed fields of the right type reach the page", async (t) => {
  const { page, computers: [one] } = await paired(t);
  const good = { tool: "claude", title: "Title", project: "proj", model: null, status: "idle", inferred: false, lastActivity: 10, subagents: null, canMessage: true };
  const filled = { computer: "One", openUrl: null, actions: [], cwd: null, folderMissing: false, startedAt: null };
  await one.say(list([
    row(UUID_A, { cwd: "/secret", openUrl: "claude://x", actions: ["stop"], startedAt: 4, computer: "Fake", extra: 1, folderMissing: true }),
    row(UUID_A, { title: "Same id again" }),
    row(UUID_B, { title: ["x"], project: {}, model: 5, inferred: "yes", subagents: -1, canMessage: "true" }),
    row("bad/id"), row(7), row("x", { tool: "constructor" }), row("x", { status: "odd" }), row("x", { lastActivity: "1" }), null, 5,
  ]));
  await until(async () => (await page.sessions()).sessions.length === 2);
  const out = await page.sessions();
  assert.deepEqual(out.sessions, [
    { ...good, ...filled, title: "Same id again", id: `${one.id}.${UUID_A}` },
    { ...good, ...filled, title: "Untitled session", project: "", canMessage: false, id: `${one.id}.${UUID_B}` },
  ]);
  assert.deepEqual(out.sources.map((s) => s.tool), ["claude", "codex", "antigravity", "gemini", "grok"]);
});

test("two computers with the same session id stay apart", async (t) => {
  const { page, relay, computers: [one, two] } = await paired(t, ["One", "Two"]);
  one.answer = two.answer = ok;
  const { sessions } = await page.sessions();
  assert.deepEqual(sessions.map((s) => [s.id, s.computer, s.title]), [[`${two.id}.${UUID_A}`, "Two", "From Two"], [`${one.id}.${UUID_A}`, "One", "From One"]]);
  const res = await page.send(message([`${two.id}.${UUID_A}`]));
  assert.equal((await res.json()).results[0].ok, true);
  assert.deepEqual(two.sends()[0].targets, [{ tool: "claude", id: UUID_A }]);
  assert.equal(one.sends().length, 0);
  // Rows outlive a short gap, but not a long one.
  relay.computers.delete(two.id);
  relay.toPhone({ t: "gone", id: two.id });
  await until(() => !page.remote.state.computers[1].connected);
  assert.equal((await page.sessions()).sessions.length, 2);
  page.clock.advance(59000);
  await settle();
  page.clock.advance(2000);
  assert.deepEqual((await page.sessions()).sessions.map((s) => s.computer), ["One"]);
});

// ---- sending
test("results from several computers come back in the original order", async (t) => {
  const { page, computers: [one, two] } = await paired(t, ["One", "Two"]);
  const reply = (m) => ({ status: 200, reply: { results: m.targets.map((x) => ({ ...x, ok: x.id === UUID_A, error: x.id === UUID_A ? null : "It is no longer running" })) } });
  one.answer = two.answer = reply;
  const body = message([`${two.id}.${UUID_B}`, `${one.id}.${UUID_A}`, `${two.id}.${UUID_A}`, `${one.id}.${UUID_B}`]);
  const { results } = await (await page.send(body)).json();
  assert.deepEqual(results.map((r) => ({ tool: r.tool, id: r.id })), body.targets);
  assert.deepEqual(results.map((r) => r.ok), [false, true, true, false]);
  assert.equal(results[0].error, "It is no longer running");
  for (const c of [one, two]) assert.deepEqual(c.sends().map((m) => [m.sendId, m.text]), [[body.sendId, "do it"]]);
  assert.deepEqual(two.sends()[0].targets.map((x) => x.id), [UUID_B, UUID_A]);
});

test("an unanswered send throws after 20 s, and the retry reuses its sendId everywhere", async (t) => {
  const { page, relay, computers: [one, two] } = await paired(t, ["One", "Two"]);
  one.answer = ok;
  const body = message([`${one.id}.${UUID_A}`, `${two.id}.${UUID_A}`]);
  let settled = false;
  const first = page.send(body).finally(() => { settled = true; });
  first.catch(() => {});
  await until(() => one.sends().length && two.sends().length);
  await assert.rejects(page.send(body), /already sending/);
  // Duplicated and forged answers do not count, and a new session does not repeat the message.
  await one.say({ t: "sent", sendId: body.sendId, ...ok(one.sends()[0]) });
  relay.here();
  relay.toPhone({ t: "gone", id: two.id });
  relay.here();
  page.clock.advance(5000);
  await until(() => two.handshakes === 2);
  await settle();
  page.clock.advance(14900);
  await settle();
  assert.equal(settled, false);
  assert.deepEqual([one.sends().length, two.sends().length], [1, 1]);
  page.clock.advance(200);
  await assert.rejects(first, /isn't known/);
  two.answer = ok;
  assert.equal((await (await page.send(body)).json()).results.every((r) => r.ok), true);
  for (const c of [one, two]) assert.deepEqual(c.sends().map((m) => m.sendId), [body.sendId, body.sendId]);
  page.wall += 86400001;
  assert.equal((await page.send(body)).status, 409);
  assert.equal(two.sends().length, 2);
});

test("a send carries the time since the session began, also when it had to wait", async (t) => {
  const { page, relay, computers: [one] } = await paired(t);
  one.answer = ok;
  page.clock.advance(1234.5);
  await page.send(message([`${one.id}.${UUID_A}`]));
  assert.equal(one.sends()[0].at, 1234);
  assert.deepEqual(Object.keys(one.sends()[0]).sort(), ["at", "sendId", "t", "targets", "text"]);
  relay.toPhone({ t: "gone", id: one.id });
  await until(() => !page.remote.state.computers[0].connected);
  const sent = page.send(message([`${one.id}.${UUID_A}`]));
  page.clock.advance(5000);
  relay.here();
  assert.equal((await sent).status, 200);
  assert.equal(one.sends()[1].at, 0, "counted from the new session");
});

test("after the device slept, a send waits for a new session", async (t) => {
  const { page, computers: [one] } = await paired(t);
  one.answer = ok;
  const old = one.sid;
  page.clock.advance(2000);
  page.wall += 40000; // the page's own clock stood still
  assert.equal((await page.send(message([`${one.id}.${UUID_A}`]))).status, 200);
  assert.notEqual(one.sid, old);
  assert.equal(one.sends()[0].at, 0);
  const next = one.sid;
  page.wall += 40000;
  page.clock.advance(5000); // the same without a send
  await until(() => one.sid !== next && page.remote.state.computers[0].connected);
});

test("a send that arrived too late says that nothing was sent, and the next one starts afresh", async (t) => {
  const { page, computers: [one] } = await paired(t);
  const old = one.sid;
  page.clock.advance(2000);
  one.answer = () => ({ status: 408, reply: { ok: false, error: "The message took too long to arrive. Nothing was sent." } });
  const { results } = await (await page.send(message([`${one.id}.${UUID_A}`]))).json();
  assert.deepEqual(results.map((r) => [r.ok, r.error]), [[false, "The message took too long to arrive. Nothing was sent."]]);
  one.answer = ok;
  assert.equal((await (await page.send(message([`${one.id}.${UUID_A}`]))).json()).results[0].ok, true);
  assert.notEqual(one.sid, old);
});

test("a computer that forgot the session costs one failed send, not several", async (t) => {
  const { page, relay, computers: [one] } = await paired(t);
  one.answer = ok;
  const { frame } = one, dead = one.sid;
  one.frame = async function (m) { return m.s === dead ? undefined : frame.call(this, m); }; // it restarted, and the relay did not say so
  const body = message([`${one.id}.${UUID_A}`]);
  const first = page.send(body);
  first.catch(() => {});
  await settle();
  page.clock.advance(20001);
  await assert.rejects(first, /isn't known/);
  assert.equal((await (await page.send(body)).json()).results[0].ok, true); // with no more waiting
  assert.equal(one.sends().length, 1);
  assert.equal(relay.sockets.length, 1);
});

test("partial failure: a refusal or an absent computer is a clear per-session error", async (t) => {
  const { page, relay, computers: [one, two, three] } = await paired(t, ["One", "Two", "Three"]);
  one.answer = ok;
  two.answer = () => ({ status: 429, reply: { error: "Too many messages." } });
  relay.computers.delete(three.id);
  relay.toPhone({ t: "gone", id: three.id });
  await until(() => !page.remote.state.computers[2].connected);
  const body = message([three, two, one].map((c) => `${c.id}.${UUID_A}`));
  const sent = page.send(body);
  await until(() => one.sends().length && two.sends().length);
  await settle();
  page.clock.advance(20001);
  const { results } = await (await sent).json();
  assert.deepEqual(results.map((r) => [r.ok, r.error]), [
    [false, "Three is not connected. Nothing was sent."], [false, "Too many messages. Nothing was sent."], [true, null]]);
  const pattern = new RegExp(read("../../app/index.html").match(/const NOT_DELIVERED = \/(.*)\/;/)[1]);
  assert.ok(pattern.test(results[0].error) && pattern.test(results[1].error));
  relay.computers.set(three.id, three);
  relay.here();
  page.clock.advance(5000);
  await until(() => page.remote.state.computers[2].connected);
  await settle();
  assert.equal(three.sends().length, 0, "a send reported as not sent never goes out later");
});

test("a computer that goes away after receiving a message is never called undelivered", async (t) => {
  const { page, relay, computers: [one] } = await paired(t);
  const body = message([`${one.id}.${UUID_A}`]);
  const first = page.send(body);
  await until(() => one.sends().length);
  relay.computers.delete(one.id);
  relay.toPhone({ t: "gone", id: one.id });
  await settle();
  page.clock.advance(20001);
  await assert.rejects(first);
  await settle();
  const second = page.send(body);
  await settle();
  page.clock.advance(20001);
  await assert.rejects(second, /isn't known/);
});

test("wrong or unclear answers confirm nothing", async (t) => {
  for (const answer of [() => ({ status: 200, reply: { results: [] } }), () => ({ status: 200, reply: { results: [{ tool: "claude", id: UUID_B, ok: true, error: null }] } }),
    () => ({ status: 500, reply: { error: "x" } }), () => ({ status: "200", reply: {} }), () => ({ status: 200, reply: null })]) {
    const { page, computers: [one] } = await paired(t);
    one.answer = answer;
    const sent = page.send(message([`${one.id}.${UUID_A}`]));
    sent.catch(() => {}); // it may fail before the clock moves
    await until(() => one.sends().length);
    await settle();
    page.clock.advance(20001);
    await assert.rejects(sent, /isn't known/);
  }
});

test("everything else is refused without touching the network", async (t) => {
  const { page, relay, computers: [one] } = await paired(t);
  const frames = one.got.length;
  for (const [where, init] of [["/api/action", { method: "POST", body: "{}" }], ["/api/cloud"], ["/api/sessions", { method: "POST" }], ["/api/send"], ["/"], ["https://x.test/api/sessions"]]) {
    assert.equal((await page.api(where, init)).status, 404);
  }
  const target = `${one.id}.${UUID_A}`;
  for (const body of ["{", "null", undefined, ...[{ sendId: "x" }, { text: 5 }, { targets: [] }, { targets: [null] }, { targets: [{ tool: "claude", id: UUID_A }] },
    { targets: [{ tool: "x", id: target }] }].map((x) => JSON.stringify({ ...message([target]), ...x }))]) {
    assert.equal((await page.api("/api/send", { method: "POST", body })).status, 400);
  }
  assert.equal((await page.send(message([target], { text: "\u0001".repeat(11000) }))).status, 413);
  assert.equal(one.got.length, frames);
  assert.equal(relay.sockets.length, 1);
});

// ---- the build
test("the built page has no placeholders, matches its CSP, and is the same every time", () => {
  const { html, headers } = build();
  assert.deepEqual(build(), { html, headers });
  assert.ok(!/__TOKEN__|__NONCE__/.test(html + headers));
  const csp = headers.match(/Content-Security-Policy: (.*)/)[1];
  const blocks = [...html.matchAll(/<(script|style)[^>]*>([\s\S]*?)<\/\1>/g)];
  assert.deepEqual(blocks.map((b) => b[1]), ["style", "script", "script", "script"]);
  for (const kind of ["script", "style"]) {
    const wanted = blocks.filter((b) => b[1] === kind).map((b) => `'sha256-${createHash("sha256").update(b[2]).digest("base64")}'`);
    assert.ok(csp.includes(`${kind}-src ${wanted.join(" ")};`));
  }
  assert.ok(blocks[1][2].includes("BucinaNoise =") && blocks[2][2].includes(REMOTE) && blocks[3][2].includes("poll();"));
  assert.ok(!/unsafe|\*|wss?:/.test(csp));
  for (const line of ["/*", "  Referrer-Policy: no-referrer", "  X-Content-Type-Options: nosniff", "  Cache-Control: no-store"]) {
    assert.ok(headers.split("\n").includes(line));
  }
  assert.ok(headers.split("\n").every((line) => line.length < 2000)); // Cloudflare's limit
});

test("the build stops rather than leave a script without a hash", () => {
  const source = read("../../app/index.html");
  assert.throws(() => build(source.replace("</body>", '<script src="x.js"></script></body>')), /no hash/);
  assert.throws(() => build(source + "__TOKEN__"), /placeholder/);
  assert.throws(() => build(source.replace("__NONCE__", "")), /exactly once/);
  assert.throws(() => build(source.replaceAll("\n", "\r\n")), /exactly once|LF/);
});
