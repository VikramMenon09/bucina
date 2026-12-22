// End to end: the real relay under `wrangler dev`, real app/cloud.py processes (fake snapshot and send) and the real
// page/remote.js (a stand-in browser: no DOM, IndexedDB in memory). Run: node test/e2e.mjs  (needs local ports,
// relay/node_modules and app/.venv; about a minute). `npm test` picks this file up by its glob, so it skips itself there.
// E2E_APP=<dir> runs another copy of app/, to show that the tests can fail.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { after, before, describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

if (process.env.NODE_TEST_CONTEXT) {
  console.log("e2e.mjs skipped under `node --test`; run `node test/e2e.mjs`");
  process.exit(0);
}

const path = (relative) => fileURLToPath(new URL(relative, import.meta.url));
const APP = process.env.E2E_APP || path("../../app");
const PYTHON = path("../../app/.venv/bin/python");
vm.runInThisContext(readFileSync(path("../page/noise.js"), "utf8"));
const REMOTE = readFileSync(path("../page/remote.js"), "utf8");
const TMP = mkdtempSync(join(tmpdir(), "bucina-e2e-"));
const stoppers = [];

const sleep = (ms) => new Promise((done) => setTimeout(done, ms)); // only between polls
async function until(check, what, ms = 30000) {
  for (const end = Date.now() + ms; ;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > end) assert.fail(`never happened: ${typeof what === "function" ? what() : what}`);
    await sleep(25);
  }
}
const freePort = () => new Promise((done) => {
  const s = net.createServer().listen(0, "127.0.0.1", () => {
    const { port } = s.address();
    s.close(() => done(port));
  });
});
const exited = (child) => child.exitCode !== null || child.signalCode !== null;
async function kill(child, signal = "SIGTERM") {
  if (exited(child)) return;
  const gone = new Promise((done) => child.once("exit", done));
  child.kill(signal);
  const hard = setTimeout(() => child.kill("SIGKILL"), 5000);
  await gone;
  clearTimeout(hard);
}

// ---- the relay, behind a proxy that records everything it sees and can cut one connection
function frames(seen) {
  let buffer = Buffer.alloc(0);
  return (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    for (;;) {
      if (buffer.length < 2) return;
      let size = buffer[1] & 127, at = 2;
      if (size === 126) { if (buffer.length < 4) return; size = buffer.readUInt16BE(2); at = 4; }
      else if (size === 127) { if (buffer.length < 10) return; size = Number(buffer.readBigUInt64BE(2)); at = 10; }
      const masked = buffer[1] & 128;
      const start = at + (masked ? 4 : 0);
      if (buffer.length < start + size) return;
      const payload = Buffer.from(buffer.subarray(start, start + size));
      if (masked) for (let i = 0; i < size; i++) payload[i] ^= buffer[at + (i & 3)];
      seen.push(payload);
      buffer = buffer.subarray(start + size);
    }
  };
}

async function startRelay(name) {
  const dir = join(TMP, name);
  const config = JSON.parse(readFileSync(path("../wrangler.jsonc"), "utf8").replace(/^\s*\/\/.*$/gm, ""));
  delete config.$schema;
  config.main = path("../src/index.js");
  config.assets.directory = path("../dist");
  const file = join(TMP, name + ".json");
  writeFileSync(file, JSON.stringify(config));
  const port = await freePort(), inspector = await freePort();
  // lag: ms to hold back a computer that wants to wait for a pairing (a slow network).
  const relay = { seen: [], sockets: new Set(), lag: 0, child: null, log: "" };

  relay.start = async () => {
    relay.child = spawn(path("../node_modules/.bin/wrangler"), ["dev", "-c", file, "--ip", "127.0.0.1", "--port", String(port),
      "--inspector-port", String(inspector), "--persist-to", dir], {
      cwd: TMP, detached: true, stdio: ["ignore", "pipe", "pipe"],
      env: { PATH: process.env.PATH, HOME: join(TMP, "home"), CI: "1", WRANGLER_SEND_METRICS: "false", WRANGLER_HIDE_BANNER: "true" },
    });
    for (const out of [relay.child.stdout, relay.child.stderr]) out.on("data", (d) => { relay.log += d; });
    await until(() => new Promise((done) => {
      if (exited(relay.child)) throw new Error("wrangler stopped:\n" + relay.log);
      http.get({ port, host: "127.0.0.1", path: "/" }, (res) => { res.resume(); done(res.statusCode === 200); })
        .on("error", () => done(false));
    }), "relay ready");
  };
  relay.stop = async () => {
    for (const s of relay.sockets) s.cut();
    if (!relay.child || exited(relay.child)) return;
    const gone = new Promise((done) => relay.child.once("exit", done));
    process.kill(-relay.child.pid, "SIGKILL"); // wrangler and the workerd it started
    await gone;
  };

  // Each connection gets its own address, so the per-address rate limits (unchanged) do not throttle the whole run.
  let address = 0;
  const forwarded = (headers) => {
    const out = { ...headers, "cf-connecting-ip": `10.${(address >> 8) & 255}.${address++ & 255}.1` };
    delete out["sec-websocket-extensions"]; // no compression, so frames can be read
    return out;
  };
  const server = http.createServer((req, res) => {
    const up = http.request({ host: "127.0.0.1", port, method: req.method, path: req.url, headers: forwarded(req.headers) }, (back) => {
      res.writeHead(back.statusCode, back.headers);
      back.on("data", (d) => { relay.seen.push(d); res.write(d); }).on("end", () => res.end());
    });
    relay.seen.push(Buffer.from(req.url + JSON.stringify(req.headers)));
    req.on("data", (d) => { relay.seen.push(d); up.write(d); }).on("end", () => up.end());
    up.on("error", () => res.destroy());
  });
  server.on("upgrade", (req, client, head) => {
    const up = net.connect(port, "127.0.0.1");
    const link = {
      device: /auth\.([0-9a-f]{16})\./.exec(req.headers["sec-websocket-protocol"] || "")?.[1],
      cut: () => { client.destroy(); up.destroy(); relay.sockets.delete(link); },
    };
    relay.sockets.add(link);
    relay.seen.push(Buffer.from(req.url + JSON.stringify(req.headers)));
    const request = `${req.method} ${req.url} HTTP/1.1\r\n` + Object.entries(forwarded(req.headers)).map(([k, v]) => `${k}: ${v}\r\n`).join("") + "\r\n";
    if (relay.lag && /^\/ws\/pair\/[0-9a-f]+\/host$/.test(req.url)) setTimeout(() => up.write(request), relay.lag);
    else up.write(request);
    const out = frames(relay.seen), back = frames(relay.seen);
    let answered = false, start = Buffer.alloc(0);
    client.on("data", (d) => { out(d); up.write(d); });
    if (head.length) { out(head); up.write(head); }
    up.on("data", (d) => {
      client.write(d);
      if (answered) return back(d);
      start = Buffer.concat([start, d]);
      const end = start.indexOf("\r\n\r\n");
      if (end >= 0) { answered = true; back(start.subarray(end + 4)); }
    });
    // "end" too: an upgraded socket may stay half open, and the relay must hear that the other side died.
    for (const s of [client, up]) s.on("error", link.cut).on("end", link.cut).on("close", link.cut);
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  relay.url = `http://127.0.0.1:${server.address().port}`;
  relay.cut = (device) => {
    const found = [...relay.sockets].filter((s) => s.device === device);
    for (const s of found) s.cut();
    return found.length;
  };
  stoppers.push(async () => { await relay.stop(); server.close(); });
  await relay.start();
  return relay;
}

// ---- a computer: a real cloud.py process
const CANARY = "CANARY" + randomBytes(6).toString("hex");
const sid = (n) => `${String(n).padStart(8, "0")}-0000-4000-8000-000000000000`;
const row = (id, label) => ({
  tool: "claude", id, title: `${CANARY}-title-${label}`, project: `${CANARY}-project-${label}`, model: `${CANARY}-model`,
  status: "idle", inferred: false, lastActivity: 1797920000, subagents: null, canMessage: true,
  cwd: `/tmp/${CANARY}-cwd`,
});

class Computer {
  constructor(relay, label, { rows = [row(sid(1), label)], within } = {}) {
    Object.assign(this, { relay, label, rows, within, name: `${CANARY}-pc-${label}`, sent: [], n: 0, waiting: new Map(),
      folder: join(TMP, "pc-" + label + randomBytes(3).toString("hex")) });
  }
  async boot() {
    const args = [path("e2e_computer.py"), APP, this.folder, this.relay.url, JSON.stringify(this.rows)];
    this.child = spawn(PYTHON, this.within ? [...args, String(this.within)] : args,
      { stdio: ["pipe", "pipe", "pipe"], env: { HOME: join(TMP, "home"), PATH: "/usr/bin:/bin", PYTHONDONTWRITEBYTECODE: "1" } });
    this.errors = "";
    this.child.stderr.on("data", (d) => { this.errors += d; });
    createInterface({ input: this.child.stdout }).on("line", (line) => {
      const m = JSON.parse(line);
      if (m.event === "send") return this.sent.push(m.body);
      this.waiting.get(m.n)?.(m);
    });
    stoppers.push(() => kill(this.child));
    return this;
  }
  async ask(op, body) {
    const n = ++this.n;
    const reply = new Promise((done) => this.waiting.set(n, done));
    this.child.stdin.write(JSON.stringify({ n, op, body }) + "\n");
    let timer;
    const late = new Promise((done) => { timer = setTimeout(done, 30000, { error: "no answer from the helper: " + this.errors }); });
    const m = await Promise.race([reply, late]);
    clearTimeout(timer);
    if (m.error) throw new Error(m.error);
    return m.value;
  }
  status() { return this.ask("status"); }
  command(action, more) { return this.ask("command", { action, ...more }); }
  async when(check, what) {
    let last;
    return until(async () => check(last = await this.status()) && last, () => `${this.label}: ${what}; status ${JSON.stringify(last)}`);
  }
  on() { return this.command("on", { name: this.name }); }
  get online() { return this.when((s) => s.state === "on", "connected to the relay"); }
  async code(role = "viewer") {
    await this.online;
    await this.command("pair", { role });
    const { pair } = await this.when((s) => s.pair?.code, "shows a code");
    assert.deepEqual([pair.stage, pair.role], ["waiting", role]);
    assert.equal(pair.url, role === "viewer" ? `${this.relay.url}/#p=${pair.code}` : null);
    assert.equal(!!pair.qr, role === "viewer");
    return pair.code;
  }
}

// ---- a phone: the real remote.js
function database(disk) {
  const request = (result) => {
    const r = { result };
    setImmediate(() => r.onsuccess?.());
    return r;
  };
  return {
    open() {
      const r = {};
      setImmediate(() => {
        r.result = {
          createObjectStore() {}, close() {},
          transaction() {
            const tx = {
              objectStore: () => ({
                get: () => request(structuredClone(disk.me)),
                put: (value) => { disk.me = structuredClone(value); return request(); },
                delete: () => { delete disk.me; return request(); },
              }),
            };
            setImmediate(() => setImmediate(() => tx.oncomplete())); // after the requests made on it
            return tx;
          },
        };
        r.onsuccess();
      });
      return r;
    },
  };
}

class Phone {
  constructor(relay, { disk = {}, hash = "" } = {}) {
    Object.assign(this, { relay, disk, timers: new Set() });
    const on = {};
    const window = { addEventListener: (type, run) => { on[type] = run; } };
    const track = (make) => (run, ms) => { const id = make(run, ms); this.timers.add(id); return id; };
    const sockets = this.sockets = [];
    class Socket extends WebSocket {
      constructor(...args) { super(...args); sockets.push(this); }
    }
    const globals = {
      window, location: { origin: relay.url, pathname: "/", search: "", hash },
      document: { hidden: false, addEventListener: window.addEventListener }, history: { replaceState() {} },
      WebSocket: Socket, navigator: { userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0)" }, indexedDB: database(disk),
      setTimeout: track(setTimeout), setInterval: track(setInterval),
    };
    new Function(...Object.keys(globals), REMOTE)(...Object.values(globals));
    this.remote = window.remote;
    this.api = window.remoteApi;
    stoppers.push(() => this.close());
  }
  // The tab goes away: timers and sockets die, the stored keys stay.
  close() {
    for (const id of this.timers) clearTimeout(id);
    for (const ws of this.sockets) {
      ws.onopen = ws.onclose = ws.onmessage = null;
      ws.close();
    }
  }
  reload() {
    this.close();
    return new Phone(this.relay, { disk: this.disk });
  }
  status(wanted) {
    return until(() => this.remote.state.status === wanted,
      () => `phone ${wanted}; it is ${this.remote.state.status} ${this.remote.state.error}`);
  }
  async sessions() {
    return (await (await this.api("/api/sessions")).json()).sessions;
  }
  listed(count, ms) {
    let last = [];
    return until(async () => (last = await this.sessions().catch(() => [])).length === count && last, `phone lists ${count} sessions`, ms);
  }
  send(targets, more) { // not async: the request body must stay readable on the returned promise
    const body = { sendId: randomUUID(), text: `${CANARY}-text`, targets: targets.map(({ tool, id }) => ({ tool, id })), ...more };
    const answer = this.api("/api/send", { method: "POST", body: JSON.stringify(body) })
      .then(async (res) => ({ status: res.status, ...(await res.json()) }), (e) => ({ threw: e.message }));
    return Object.assign(answer, { body });
  }
}
const target = (s) => ({ tool: s.tool, id: s.id });
const sentOk = (answer) => assert.deepEqual(answer.results?.map((r) => r.ok), answer.results?.map(() => true), JSON.stringify(answer));

const refused = (answer) => assert.ok(answer.results?.every((r) => !r.ok && /Nothing was sent/.test(r.error)), JSON.stringify(answer));

async function approve(owner, phone) {
  await phone.status("compare");
  const s = await owner.when((s) => s.pair?.stage === "confirm", "asks for approval");
  const shown = phone.remote.state.compare.replace(" ", "");
  assert.match(shown, /^\d{6}$/);
  assert.equal(s.pair.compare, shown, "both show the same number");
  await owner.command("approve", { compare: shown });
  await owner.when((x) => x.pair?.stage === "done", "pairing done");
}
async function pairPhone(owner, { link = false } = {}) {
  const code = await owner.code();
  const phone = link ? new Phone(owner.relay, { hash: "#p=" + code }) : new Phone(owner.relay);
  if (link) await until(() => phone.remote.state.code === code, "the link offers its code");
  phone.remote.pair(link ? phone.remote.state.code : code.toLowerCase().match(/.{4}/g).join("-"));
  await approve(owner, phone);
  await phone.status("connected");
  return phone;
}
async function ownerWith(relay, label, options) {
  const owner = await new Computer(relay, label, options).boot();
  await owner.on();
  await owner.online;
  return owner;
}
async function addHost(owner, label, options) {
  const host = await new Computer(owner.relay, label, options).boot();
  await host.command("join", { code: await owner.code("host"), name: host.name });
  const asking = await owner.when((s) => s.pair?.stage === "confirm", "asks about the computer");
  const there = await host.when((s) => s.pair?.compare, "shows the number");
  assert.equal(there.pair.compare, asking.pair.compare, "both computers show the same number");
  assert.equal(asking.pair.role, "host");
  await owner.command("approve", { compare: asking.pair.compare });
  await host.when((s) => s.state === "on" && s.role === "host", "joined and connected");
  return host;
}

let relay, second;
before(async () => { [relay, second] = [await startRelay("relay-a"), await startRelay("relay-b")]; }, { timeout: 60000 });
after(async () => {
  for (const stop of stoppers.reverse()) await stop();
  rmSync(TMP, { recursive: true, force: true });
});

describe("end to end", { concurrency: true, timeout: 90000 }, () => {
  test("turn on, pair by typed code, compare, approve, list, send once; a link pairs a second phone", async () => {
    const owner = await ownerWith(relay, "main");
    const code = await owner.code();
    const phone = new Phone(relay);
    phone.remote.pair(code);
    await phone.status("compare");
    assert.deepEqual((await owner.status()).devices, [], "nothing is added before approval");
    await assert.rejects(phone.sessions(), "no list before approval");
    await approve(owner, phone);
    await phone.status("connected");
    const [s] = await phone.listed(1);
    assert.equal(s.title, `${CANARY}-title-main`);
    assert.equal(s.computer, owner.name.slice(0, 40));
    assert.equal(s.cwd, null);
    const answer = phone.send([s]);
    const got = await answer;
    assert.equal(got.status, 200);
    assert.deepEqual(got.results, [{ ...target(s), ok: true, error: null }]);
    assert.deepEqual(owner.sent, [{ sendId: answer.body.sendId, text: `${CANARY}-text`, targets: [{ tool: "claude", id: sid(1) }] }]);
    sentOk(await phone.send([s], { sendId: answer.body.sendId }));
    assert.equal(owner.sent.length, 1, "a repeat is not delivered again");
    const other = await pairPhone(owner, { link: true });
    await other.listed(1);
    assert.equal((await owner.status()).devices.length, 2);
  });

  for (const side of ["computer", "phone"]) {
    test(`the ${side}'s connection is cut after delivery, before the reply: the retry delivers nothing new`, async () => {
      const owner = await ownerWith(relay, "cut-" + side);
      const phone = await pairPhone(owner);
      const [s] = await phone.listed(1);
      await owner.ask("hold");
      const first = phone.send([s]);
      await until(() => owner.sent.length === 1, "delivered");
      const device = side === "phone" ? phone.disk.me.id : phone.disk.me.owner;
      assert.ok(relay.cut(device) > 0, "a socket was cut");
      await owner.ask("release");
      assert.match((await first).threw, /isn't known/);
      await phone.status("connected");
      const retry = await phone.send([s], { sendId: first.body.sendId });
      sentOk(retry);
      assert.equal(owner.sent.length, 1, "one delivery in all");
    });
  }

  test("the computer's app is killed after delivery, before the reply: the retry says it is not clear", async () => {
    const owner = await ownerWith(relay, "crash");
    const phone = await pairPhone(owner);
    const [s] = await phone.listed(1);
    await owner.ask("hold");
    const first = phone.send([s]);
    await until(() => owner.sent.length === 1, "delivered");
    await kill(owner.child, "SIGKILL");
    await owner.boot();
    await owner.online;
    assert.match((await first).threw, /isn't known/);
    await phone.status("connected");
    const retry = await phone.send([s], { sendId: first.body.sendId });
    assert.equal(retry.results?.[0].ok, false, JSON.stringify(retry));
    assert.match(retry.results[0].error, /not clear/);
    assert.equal(owner.sent.length, 1, "one delivery in all");
  });

  test("two computers with one session id: both listed, sends reach the right one; a removed phone is cut off everywhere", async () => {
    const owner = await ownerWith(relay, "two-a");
    const phone = await pairPhone(owner);
    const host = await addHost(owner, "two-b"); // joins after the phone, so the phone learns it from a new roster
    const both = await phone.listed(2);
    const [a, b] = ["two-a", "two-b"].map((label) => both.find((s) => s.title.endsWith(label)));
    assert.equal(a.id.slice(17), b.id.slice(17));
    assert.notEqual(a.id, b.id);
    sentOk(await phone.send([b]));
    assert.deepEqual([owner.sent.length, host.sent.length], [0, 1]);
    sentOk(await phone.send([a, b]));
    assert.deepEqual([owner.sent.length, host.sent.length], [1, 2]);
    assert.deepEqual(owner.sent[0].targets, [{ tool: "claude", id: sid(1) }]);
    await host.when((s) => s.devices.length === 1, "the further computer knows the phone");

    await owner.command("remove", { id: phone.disk.me.id });
    await phone.status("removed");
    await host.when((s) => s.devices.length === 0, "the further computer drops the phone");
    const again = new Phone(relay, { disk: phone.disk }); // a reload, with the old page's send still waiting
    await again.status("removed");
    await assert.rejects(again.sessions());
    for (const answer of await Promise.all([phone.send([a, b]), again.send([a, b])])) refused(answer);
    assert.deepEqual([owner.sent.length, host.sent.length], [1, 2], "nothing was delivered after removal");
  });

  test("a phone removed while the further computer is off is gone from it when it returns", async () => {
    const owner = await ownerWith(relay, "off-a");
    const phone = await pairPhone(owner);
    const host = await addHost(owner, "off-b");
    await host.when((s) => s.devices.length === 1, "knows the phone");
    await kill(host.child);
    await owner.command("remove", { id: phone.disk.me.id });
    await phone.status("removed");
    await host.boot();
    await host.when((s) => s.state === "on" && s.devices.length === 0, "drops the phone");
  });

  test("the first computer's app restarts and the phone reconnects, also after a reload", async () => {
    const owner = await ownerWith(relay, "restart");
    const phone = await pairPhone(owner);
    await phone.listed(1);
    await kill(owner.child);
    await until(() => phone.remote.state.status === "connecting", "phone notices");
    await owner.boot();
    await owner.online;
    await phone.status("connected");
    const [s] = await phone.listed(1);
    sentOk(await phone.send([s]));
    const again = phone.reload();
    await again.status("connected");
    sentOk(await again.send([(await again.listed(1))[0]]));
    assert.equal(owner.sent.length, 2);
  });

  test("the relay restarts and everyone reconnects", async () => {
    const owner = await ownerWith(second, "relay-a");
    const host = await addHost(owner, "relay-b");
    const phone = await pairPhone(owner);
    await phone.listed(2);
    await second.stop();
    await until(() => phone.remote.state.computers.every((c) => !c.connected), "phone notices");
    await owner.when((s) => s.state === "connecting", "computer notices");
    await second.start();
    await owner.online;
    await host.online;
    await until(() => phone.remote.state.computers.filter((c) => c.connected).length === 2, "phone reconnects to both", 45000);
    sentOk(await phone.send(await phone.listed(2)));
    assert.deepEqual([owner.sent.length, host.sent.length], [1, 1]);
  });

  test("rejected, wrong, malformed and used codes add nothing", async () => {
    const owner = await ownerWith(relay, "codes");
    const code = await owner.code();
    const swap = (at) => code.slice(0, at) + (code[at] === "A" ? "B" : "A") + code.slice(at + 1);
    const phone = new Phone(relay);
    await phone.remote.pair("nonsense");
    assert.match(phone.remote.state.error, /not a pairing code/);
    await phone.remote.pair(swap(0)); // another secret: the relay knows no such pairing
    assert.match(phone.remote.state.error, /expired or was already used/);
    assert.equal((await owner.status()).pair.stage, "waiting", "a wrong code does not spoil the real one");
    const done = phone.remote.pair(code);
    await phone.status("compare");
    const thief = new Phone(relay);
    await thief.remote.pair(code);
    assert.match(thief.remote.state.error, /expired or was already used/);
    await owner.when((s) => s.pair?.stage === "confirm", "asks");
    await owner.command("reject");
    await done;
    assert.equal(phone.remote.state.status, "unpaired");
    assert.match(phone.remote.state.error, /refused/);
    const s = await owner.when((x) => x.pair?.stage === "failed", "says it was rejected");
    assert.deepEqual(s.devices, []);
    await thief.remote.pair(code);
    assert.match(thief.remote.state.error, /expired or was already used/);
    assert.equal(phone.disk.me.gid, undefined);

    const next = await owner.code(); // the same secret with another key fingerprint: a different computer's code
    await phone.remote.pair(next.slice(0, 30) + (next[30] === "A" ? "Q" : "A") + next[31]);
    assert.match(phone.remote.state.error, /may not be your computer/);
    assert.deepEqual((await owner.status()).devices, []);
  });

  test("a code made for a phone does not add a computer, nor the other way round", async () => {
    const owner = await ownerWith(relay, "role-a");
    const host = await new Computer(relay, "role-b").boot();
    await host.command("join", { code: await owner.code("viewer"), name: host.name });
    assert.match((await host.when((s) => s.pair?.stage === "failed", "fails")).pair.error, /for a phone/);
    assert.match((await owner.when((s) => s.pair?.stage === "failed", "fails")).pair.error, /a computer used it/);
    const phone = new Phone(relay);
    const code = await owner.code("host");
    await phone.remote.pair(code);
    assert.match(phone.remote.state.error, /for adding a computer/);
    await owner.when((s) => s.pair?.stage === "failed", "fails");
    await phone.remote.pair(code);
    assert.match(phone.remote.state.error, /expired or was already used/);
    assert.deepEqual((await owner.status()).devices, []);
  });

  test("a second computer with a wrong code is told so and joins nothing", async () => {
    const owner = await ownerWith(relay, "badjoin-a");
    const code = await owner.code("host");
    const host = await new Computer(relay, "badjoin-b").boot();
    await host.command("join", { code: (code[0] === "A" ? "B" : "A") + code.slice(1), name: host.name });
    const s = await host.when((x) => x.pair?.stage === "failed", "fails");
    assert.match(s.pair.error, /wrong, used or too old/);
    assert.equal(s.state, "off");
    assert.equal((await owner.status()).pair.stage, "waiting");
  });

  test("an expired code pairs nothing", async () => {
    const owner = await ownerWith(relay, "expired", { within: 2 });
    const code = await owner.code();
    const s = await owner.when((x) => x.pair?.stage === "failed", "expires");
    assert.match(s.pair.error, /time is up/);
    const phone = new Phone(relay);
    await phone.remote.pair(code);
    assert.equal(phone.remote.state.status, "unpaired");
    assert.match(phone.remote.state.error, /expired or was already used/);
    assert.deepEqual((await owner.status()).devices, []);
  });

  test("a phone that joins as soon as the code appears is let in", async () => {
    const owner = await ownerWith(relay, "early");
    relay.lag = 1000;
    try {
      assert.equal((await owner.command("pair", { role: "viewer" })).pair.code, null);
      const { pair } = await owner.when((s) => s.pair?.code, "shows a code");
      const phone = new Phone(relay);
      phone.remote.pair(pair.code);
      await until(() => phone.remote.state.status === "compare" || phone.remote.state.error, "the phone gets an answer");
      assert.equal(phone.remote.state.error, "");
    } finally {
      relay.lag = 0;
    }
  });

  test("a paired phone lists a newly added computer within 5 s", async () => {
    const owner = await ownerWith(relay, "late-a");
    const phone = await pairPhone(owner);
    await phone.listed(1);
    await addHost(owner, "late-b");
    await phone.listed(2, 5000);
  });

  test("after cloud access is turned off the phone can do nothing, at either computer", async () => {
    const owner = await ownerWith(relay, "bye-a");
    const phone = await pairPhone(owner);
    const host = await addHost(owner, "bye-b");
    const both = await phone.listed(2);
    const s = await owner.command("off");
    assert.equal(s.state, "off");
    await phone.status("removed");
    await assert.rejects(phone.sessions());
    refused(await phone.send(both));
    const again = phone.reload();
    await again.status("removed");
    await assert.rejects(again.sessions());
    await kill(owner.child);
    await owner.boot();
    assert.equal((await owner.status()).state, "off", "stays off after a restart");
    await host.when((x) => x.state !== "on", "the further computer is no longer served");
    assert.deepEqual([owner.sent.length, host.sent.length], [0, 0]);
  });
});

test("nothing the relay saw is readable", () => {
  const readable = (chunks) => {
    const found = [];
    const look = (buffer, how) => {
      const text = buffer.toString("latin1");
      if (text.includes(CANARY)) found.push(how + ": " + text.slice(0, 120));
      if (how.length > 20) return;
      for (const run of text.match(/[A-Za-z0-9+/_-]{16,}={0,2}/g) || []) {
        for (let skip = 0; skip < 4; skip++) look(Buffer.from(run.slice(skip), "base64"), how + " b64");
      }
      for (const run of text.match(/(?:[0-9a-f]{2}){12,}/gi) || []) look(Buffer.from(run, "hex"), how + " hex");
    };
    for (const chunk of chunks) look(chunk, "raw");
    return found;
  };
  const planted = [Buffer.from(JSON.stringify({ d: Buffer.from(`x${CANARY}`).toString("base64") }))];
  assert.equal(readable(planted).length > 0, true, "the search itself finds a base64 canary");
  const seen = [...relay.seen, ...second.seen];
  const transport = seen.filter((b) => b.includes('"k":"m"')).length;
  assert.ok(transport > 50, `only ${transport} encrypted frames were captured`);
  console.log(`searched ${seen.length} captured chunks, ${transport} of them encrypted frames`);
  assert.deepEqual(readable(seen), []);
});
