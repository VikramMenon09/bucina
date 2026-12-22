// The phone's side of the encrypted link: pairing, one Noise session per computer, and the two API calls the
// page needs. Classic script, runs after noise.js and before the page's own script. No DOM work here.
// See docs/cloud-protocol.md, sections 2-4 and 7.
//
// window.remoteApi(path, init) -> Promise<Response>. GET /api/sessions and POST /api/send, shaped as in
//   docs/local-api.md; anything else is a 404. Session ids are "<computer id>.<session id>", and each row also has
//   `computer`, its name. It rejects when no computer has answered yet, or when a send is unconfirmed after 20 s.
// window.remote.state -> { status, compare, error, code, computers: [{ id, name, connected, old }] }, a fresh copy:
//   "starting"    reading this phone's storage
//   "unpaired"    needs pairing: ask for the code and call pair(code). `error` says why the last try failed
//   "pairing"     checking the code
//   "compare"     show `compare` ("237 742") and wait for approval on the computer
//   "connecting"  paired, no computer connected yet
//   "connected"   at least one computer is connected
//   "elsewhere"   open in another tab; continues when this tab is next shown, or after a reload
//   "removed"     the relay refused this phone. Keys are kept; offer Reload and Forget
//   "update"      a computer speaks another version: "Update both sides."
//   `code` came with a #p= link while unpaired, unchecked. Anyone can make such a link, so nothing happens with it
//   until the page has warned the user and calls pair(code) after a tap.
//   `error` is plain text safe to show with textContent, in any status. `old` marks a computer that needs an update.
// window.remote.pair(code)  starts pairing; never rejects.
// window.remote.forget()    erases this phone's keys, or cancels a pairing. Rejects if the browser could not erase.
// window.remote.onchange    set to a function; called with no arguments after new sessions or a new state.
(() => {
  "use strict";
  // First of all, so a failure further down cannot leave the code in the address bar or history.
  function takeCode() {
    const { hash } = location;
    if (!hash.startsWith("#p=")) return "";
    history.replaceState(null, "", location.pathname + location.search);
    return hash.slice(3);
  }
  const scanned = takeCode();

  const N = globalThis.BucinaNoise;
  const PROTOCOL = "bucina-v1";
  const RELAY = location.origin.replace(/^http/, "ws");
  const ID = /^[0-9a-f]{16}$/;
  const GROUP = /^[0-9a-f]{64}$/;
  const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
  const SESSION_ID = /^[\w.:-]{1,100}$/;
  const TOOLS = ["claude", "codex", "antigravity", "gemini", "grok"];
  const STATUSES = ["working", "waiting", "idle", "recent"];
  const MAX_FRAME = 100000;   // the relay allows 90,000 characters
  const MAX_PAYLOAD = 65519;
  const MAX_WAITING = 200;    // frames not yet handled; more than this is a flood
  const SEND_WAIT = 20000;
  const CLOCK_GAP = 5000;     // how far this page's two clocks may drift apart in one session
  const DAY = 86400000;
  const NOTHING_SENT = "Nothing was sent."; // the page's NOT_DELIVERED pattern looks for these words

  const TEXT = {
    storage: "This browser could not create or keep a private key, so it can't be paired. Update it, or leave private browsing, then try again.",
    code: "That is not a pairing code. Check it and try again.",
    paired: "This phone is already paired. To pair it again, forget it first, then use a new code.",
    computer: "This may not be your computer, so pairing was stopped. Make a new code on the computer.",
    used: "That code has expired or was already used. Make a new one on the computer.",
    denied: "The computer refused this phone.",
    role: "That code is for adding a computer. On the computer, choose Add phone and use that code here.",
    lost: "Pairing did not finish. Make a new code on the computer and try again.",
    old: "Update both sides.",
    removed: "This phone was removed, or the relay refused it.",
    gone: "Phone access was turned off on the computer, or the relay refused this phone.",
    elsewhere: "Open in another tab.",
    daily: "Your devices reached the relay's daily limit. It starts again at 00:00 UTC. Reload this page after that.",
  };
  class Stop extends Error {} // its message is one of the lines above

  const now = () => performance.now();
  const utf8 = (text) => new TextEncoder().encode(text);
  const hex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  const same = (a, b) => hex(a) === hex(b);
  const random = (size) => crypto.getRandomValues(new Uint8Array(size));
  const unb64 = (text) => Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
  function b64(bytes) {
    let text = "";
    for (const byte of bytes) text += String.fromCharCode(byte);
    return btoa(text);
  }

  // Everything from outside goes through these. They throw, and the caller drops the session.
  function need(ok) {
    if (!ok) throw new Error("bad message");
  }
  function object(value) {
    need(value !== null && typeof value === "object" && !Array.isArray(value));
    return value;
  }
  function match(pattern, value) {
    need(typeof value === "string" && pattern.test(value));
    return value;
  }
  function publicKey(text) {
    need(typeof text === "string");
    const raw = unb64(text);
    need(raw.length === 32);
    return raw;
  }
  function cleanName(value) {
    need(typeof value === "string");
    return [...value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, "")].slice(0, 40).join("").trim() || "Computer";
  }
  const read = (bytes) => object(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)));

  let me = null;            // the stored record: { privateKey, publicKey, token, gid, id, owner, hosts }
  let hosts = new Map();    // computer id -> { id, name, pub, link, list, lost, next, tries, old }
  let phase = "starting";
  let compare = "";
  let error = "";
  let offered = "";         // a code from a link, waiting for the user's tap
  let turn = 0;             // raised to make older async work give up
  let socket = null, ticker = 0, retry = 0, drops = 0, quiet = 0;
  let online = new Set();
  let pairing = null;       // the pairing socket
  const jobs = new Map();   // computer id + sendId -> a send waiting for its answer
  const wired = new Map();  // computer id + sendId -> when it was first handed to the socket

  const connected = () => [...hosts.values()].filter((host) => host.link?.channel);

  function change() {
    try {
      remote.onchange?.();
    } catch (e) {
      console.error(e); // a page bug must not break the link
    }
  }
  function become(next, why = "") {
    phase = next;
    error = why;
    change();
  }

  // ---- storage
  function db(mode, work) {
    return new Promise((resolve, reject) => {
      const open = indexedDB.open("bucina", 1);
      open.onupgradeneeded = () => open.result.createObjectStore("s");
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        const base = open.result;
        let result;
        const tx = base.transaction("s", mode);
        tx.oncomplete = () => { base.close(); resolve(result); };
        tx.onabort = () => { base.close(); reject(tx.error || new Error("storage failed")); };
        work(tx.objectStore("s"), (value) => { result = value; });
      };
    });
  }
  const load = () => db("readonly", (store, out) => {
    const got = store.get("me");
    got.onsuccess = () => out(got.result);
  });
  // Checks and writes in one transaction, so another tab's pairing or Forget is never overwritten.
  const save = (record, allowed) => db("readwrite", (store, out) => {
    const got = store.get("me");
    got.onsuccess = () => {
      const ok = allowed(got.result);
      if (ok) store.put(record, "me");
      out(ok);
    };
  });
  const unpaired = (saved) => !saved?.gid;

  // ---- sockets
  // Handles one frame at a time. Whatever arrives, nothing is thrown out of the socket's handler.
  function listen(ws, onFrame, onBad) {
    let queue = Promise.resolve();
    let waiting = 0;
    ws.onmessage = ({ data }) => {
      if (typeof data !== "string" || data.length > MAX_FRAME || waiting >= MAX_WAITING) {
        ws.onmessage = null;
        return ws.onclose({ code: 0 });
      }
      waiting++;
      queue = queue.then(() => onFrame(object(JSON.parse(data)))).catch(onBad).then(() => { waiting--; });
    };
  }

  // ---- pairing
  async function pair(text) {
    await ready;
    if (phase === "pairing" || phase === "compare") return;
    if (me) return become(phase, TEXT.paired);
    const mine = ++turn;
    offered = "";
    become("pairing");
    try {
      const code = await N.parseCode(String(text)).catch(() => { throw new Stop(TEXT.code); });
      // The key is stored and read back before the one-time code is spent.
      const record = await newKey();
      const { slot, psk } = await N.slotAndPsk(code.secret);
      if (mine !== turn) return;
      const grant = await meet(record, code.fp, slot, psk, mine);
      if (mine !== turn) return;
      const kept = await save({ ...record, ...grant }, unpaired).catch(() => { throw new Stop(TEXT.storage); });
      if (!kept) throw new Stop(TEXT.paired);
      if (mine === turn) await (ready = start());
    } catch (e) {
      if (mine === turn) become(e.message === TEXT.old ? "update" : "unpaired", e instanceof Stop ? e.message : TEXT.lost);
    }
  }

  async function offer(code) {
    await ready;
    if (phase === "pairing" || phase === "compare") return;
    if (me) return become(phase, TEXT.paired);
    offered = code.slice(0, 40);
    become("unpaired");
  }

  async function newKey() {
    try {
      const made = await crypto.subtle.generateKey("X25519", false, ["deriveBits"]);
      const raw = new Uint8Array(await crypto.subtle.exportKey("raw", made.publicKey));
      const token = b64(random(32)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
      if (!(await save({ privateKey: made.privateKey, publicKey: raw, token }, unpaired))) throw new Stop(TEXT.paired);
      const kept = await load();
      need(kept.privateKey instanceof CryptoKey && kept.privateKey.extractable === false);
      navigator.storage?.persist?.().catch(() => {});
      return kept;
    } catch (e) {
      throw e instanceof Stop ? e : new Stop(TEXT.storage); // never an extractable key instead
    }
  }

  // Resolves with what to store once the computer's user has approved.
  function meet(record, fp, slot, psk, mine) {
    const ws = pairing = new WebSocket(`${RELAY}/ws/pair/${slot}/join`, [PROTOCOL]);
    let timer;
    return new Promise((resolve, reject) => {
      const limit = (ms) => {
        clearTimeout(timer);
        timer = setTimeout(() => reject(new Stop(TEXT.lost)), ms);
      };
      const say = (k, bytes) => ws.send(JSON.stringify({ k, d: b64(bytes) }));
      let step = "key";
      let pub, noise, channel;
      limit(30000);
      ws.onclose = ({ code }) => reject(new Stop(code === 4009 ? TEXT.used : TEXT.lost));
      listen(ws, async ({ k, d }) => {
        if (mine !== turn) return;
        need(k === step && typeof d === "string");
        step = null; // each step happens once
        if (k === "key") {
          pub = publicKey(d);
          if (!same(await N.fingerprint(pub), fp)) throw new Stop(TEXT.computer);
          noise = await N.initiator({ ...record, remote: pub, psk, prologue: utf8([PROTOCOL, "pair", slot].join("\n")) });
          say("1", await noise.write());
          step = "2";
        } else if (k === "2") {
          channel = await noise.read(unb64(d));
          const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", utf8(record.token))); // of the text as sent
          const name = /iPhone|iPad|Android/.exec(navigator.userAgent)?.[0] || "Browser";
          const join = { t: "join", v: 1, role: "viewer", name, hash: hex(digest) };
          const sealed = await channel.encrypt(utf8(JSON.stringify(join)));
          const shown = await N.compareCode(channel.h);
          if (mine !== turn) return;
          compare = shown.slice(0, 3) + " " + shown.slice(3);
          become("compare");
          limit(600000);
          step = "m";
          say("m", sealed);
        } else {
          const m = read(await channel.decrypt(unb64(d)));
          if (m.t === "denied") throw new Stop(TEXT.denied);
          if (m.t === "old") throw new Stop(TEXT.old);
          if (m.t === "role") throw new Stop(TEXT.role);
          need(m.t === "grant");
          const owner = { id: match(ID, object(m.owner).id), name: cleanName(m.owner.name), pub };
          need(owner.id !== m.id);
          resolve({ gid: match(GROUP, m.gid), id: match(ID, m.id), owner: owner.id, hosts: [owner] });
        }
      }, reject);
    }).finally(() => {
      clearTimeout(timer);
      ws.onclose = ws.onmessage = null;
      ws.close();
    });
  }

  // ---- the group socket
  async function start() {
    const mine = ++turn;
    shut();
    let saved;
    try {
      saved = await load(); // every time, so a Forget in another tab counts here too
    } catch {
      saved = me; // Safari can lose its storage connection while the phone sleeps
      if (!saved && mine === turn) return become("unpaired", TEXT.storage);
    }
    if (mine !== turn) return;
    if (unpaired(saved)) {
      me = null;
      hosts = new Map();
      return become("unpaired");
    }
    me = saved;
    adopt();
    become("paired");
    if (!document.hidden || jobs.size) dial();
  }

  // Makes `hosts` match the stored list. A computer whose key changed starts from nothing.
  function adopt() {
    const before = hosts;
    hosts = new Map(me.hosts.map(({ id, name, pub }) => {
      const old = before.get(id);
      return [id, old && same(old.pub, pub) ? Object.assign(old, { name })
        : { id, name, pub, link: null, list: null, lost: -Infinity, next: 0, tries: 0, old: false }];
    }));
    for (const host of before.values()) if (hosts.get(host.id) !== host) host.link = null;
  }

  function shut() {
    const ws = socket;
    socket = null;
    clearInterval(ticker);
    clearTimeout(retry);
    online = new Set();
    for (const host of hosts.values()) lose(host, host.link);
    if (ws) {
      ws.onclose = ws.onmessage = null;
      ws.close();
    }
  }

  function dial() {
    const ws = socket = new WebSocket(`${RELAY}/ws/group/${me.gid}`, [PROTOCOL, `auth.${me.id}.${me.token}`]);
    quiet = now();
    for (const host of hosts.values()) host.old = false;
    ws.onclose = ({ code }) => {
      shut();
      // The relay could fake any of these, so none of them erases anything.
      if (code === 4001) return become("elsewhere", TEXT.elsewhere);
      if (code === 4003) return become("removed", TEXT.removed);
      if (code === 4004) return become("removed", TEXT.gone);
      if (code === 4030) return become("removed", TEXT.daily);
      retry = setTimeout(() => { ready = start(); }, 1000 * Math.min(60, 2 ** drops++) + 1000 * Math.random());
      change();
    };
    listen(ws, (m) => (socket === ws ? fromRelay(m) : undefined), () => {}); // a bad frame is only ignored
    ticker = setInterval(tick, 5000);
  }

  function tick() {
    let timedOut = false;
    for (const host of hosts.values()) {
      const { link } = host;
      if (!link) continue;
      if (now() - link.heard > (link.channel ? 60000 : 10000)) {
        timedOut = true;
        lose(host, link);
      } else if (link.channel && slept(link)) {
        lose(host, link);
      } else if (link.channel && now() - link.pinged > 24000) {
        link.pinged = now();
        post(host, link, { t: "ping" });
      }
    }
    if (connected().length) quiet = now();
    // With nobody answering, the socket itself may be dead without having closed.
    else if (timedOut || now() - quiet > 60000) return socket.onclose({ code: 0 });
    greetAll();
  }

  async function fromRelay(m) {
    if (m.t === "here") {
      need(Array.isArray(m.ids));
      online = new Set(m.ids);
      return greetAll();
    }
    if (m.t === "gone") {
      online.delete(m.id);
      const host = hosts.get(m.id);
      if (host) lose(host, host.link);
      return;
    }
    const host = hosts.get(m.from);
    const link = host?.link;
    if (!link || m.s !== link.sid || typeof m.d !== "string") return; // forged, or left over from an older session
    try {
      if (m.k === "2" && link.noise && !link.channel) {
        const channel = await link.noise.read(unb64(m.d));
        if (host.link !== link) return;
        link.channel = channel;
        link.heard = link.pinged = link.since = now();
        link.wall = Date.now();
        post(host, link, { t: "hello", v: 1 });
        flush(host);
        change();
      } else if (m.k === "m" && link.channel) {
        const message = read(await link.channel.decrypt(unb64(m.d)));
        if (host.link !== link) return;
        fromComputer(host, link, message);
        link.heard = now();
        host.tries = drops = 0;
      }
    } catch {
      lose(host, link);
    }
  }

  // Sends carry the time since `since`. That clock may stop while the device sleeps, and the computer's does not, so
  // after a sleep every send would look late. It can never look too fresh: this clock is not set, only stopped.
  const slept = (link) => Math.abs(Date.now() - link.wall - (now() - link.since)) > CLOCK_GAP;

  // ---- one session with one computer
  function greetAll() {
    for (const host of hosts.values()) {
      if (online.has(host.id) && !host.link && !host.old && now() >= host.next) greet(host);
    }
  }

  async function greet(host) {
    const link = host.link = { sid: hex(random(8)), noise: null, channel: null, out: Promise.resolve(), heard: now(), pinged: 0 };
    host.next = now() + 1000 * Math.min(60, 2 ** host.tries++); // the computer allows 10 handshakes a minute
    try {
      const prologue = utf8([PROTOCOL, "session", me.gid, me.id, host.id, link.sid].join("\n"));
      const noise = await N.initiator({ ...me, remote: host.pub, psk: new Uint8Array(32), prologue });
      const first = await noise.write();
      if (host.link !== link) return;
      link.noise = noise;
      put(host, link, "1", first);
    } catch {
      lose(host, link);
    }
  }

  function lose(host, link) {
    if (!link || host.link !== link) return;
    if (link.channel) host.lost = now();
    host.link = null;
    change();
  }

  function put(host, link, k, bytes) {
    if (host.link === link && socket?.readyState === 1) {
      socket.send(JSON.stringify({ to: host.id, s: link.sid, k, d: b64(bytes) }));
    }
  }
  // Encrypt, then send, one at a time: the other side accepts counters only in order.
  function post(host, link, message) {
    link.out = link.out
      .then(async () => put(host, link, "m", await link.channel.encrypt(utf8(JSON.stringify(message)))))
      .catch(() => lose(host, link));
  }

  function fromComputer(host, link, m) {
    if (m.t === "pong") return;
    if (m.t === "sessions") {
      host.list = cleanList(object(m.data));
      change();
    } else if (m.t === "sent") {
      answered(host, link, m);
    } else if (m.t === "roster") {
      need(host.id === me.owner); // only the owner may name computers
      roster(m.hosts, host.pub);
      // A later list means a computer was added or has only now learned about this phone: try the silent ones again.
      if (link.rostered) {
        for (const other of hosts.values()) {
          if (other.link?.channel) continue;
          lose(other, other.link);
          other.next = 0;
        }
        greetAll();
      }
      link.rostered = true;
    } else if (m.t === "old") {
      host.old = true;
      lose(host, link);
    } else {
      need(false);
    }
  }

  function roster(list, ownerPub) {
    need(Array.isArray(list) && list.length <= 20);
    const next = list.map((h) => ({ id: match(ID, object(h).id), name: cleanName(h.name), pub: publicKey(h.pub) }));
    const owner = next.find((h) => h.id === me.owner);
    need(owner && same(owner.pub, ownerPub)); // pinned at pairing
    need(new Set(next.map((h) => h.id)).size === next.length && !next.some((h) => h.id === me.id));
    me = { ...me, hosts: next };
    adopt();
    const { id } = me; // compared later, so a Forget meanwhile stays forgotten
    save(me, (saved) => saved?.id === id).catch(() => {}); // the owner sends it again on the next connection
    greetAll();
    change();
  }

  // ---- /api/sessions
  function cleanList(data) {
    need(Array.isArray(data.sessions) && Array.isArray(data.sources) && Number.isFinite(data.generatedAt));
    const text = (value, size) => (typeof value === "string" ? value.slice(0, size) : null);
    const whole = (value) => (Number.isInteger(value) && value >= 0 ? value : null);
    const sessions = new Map(); // a repeated id would break the page's rows
    for (const s of data.sessions) {
      if (!s || !TOOLS.includes(s.tool) || typeof s.id !== "string" || !SESSION_ID.test(s.id)) continue;
      if (!STATUSES.includes(s.status) || !Number.isFinite(s.lastActivity)) continue;
      sessions.set(s.tool + "/" + s.id, {
        tool: s.tool, id: s.id, title: text(s.title, 200) || "Untitled session", project: text(s.project, 100) || "",
        model: text(s.model, 100), status: s.status, inferred: s.inferred === true, lastActivity: s.lastActivity,
        subagents: whole(s.subagents), canMessage: s.canMessage === true,
      });
    }
    const sources = data.sources.filter((x) => x && TOOLS.includes(x.tool))
      .map((x) => ({ tool: x.tool, ok: x.ok === true, total: whole(x.total) || 0, note: text(x.note, 300) }));
    return { generatedAt: data.generatedAt, truncated: data.truncated === true, sessions: [...sessions.values()], sources };
  }

  function sessions() {
    if (!connected().some((host) => host.list)) throw new Error("No computer is connected.");
    // A computer that just dropped keeps its rows for a minute, so a short gap does not clear the ticks in the composer.
    const shown = [...hosts.values()].filter((host) => host.list && (host.link?.channel || now() - host.lost < 60000));
    const lists = shown.map((host) => host.list);
    const sources = TOOLS.map((tool) => {
      const parts = shown.flatMap(({ name, list }) => list.sources.filter((x) => x.tool === tool).map((x) => ({ ...x, name })));
      return {
        tool, ok: parts.every((x) => x.ok), total: parts.reduce((sum, x) => sum + x.total, 0),
        note: parts.filter((x) => x.note).map((x) => (shown.length > 1 ? `${x.name}: ${x.note}` : x.note)).join(" ") || null,
      };
    });
    return {
      generatedAt: Math.max(...lists.map((list) => list.generatedAt)), truncated: lists.some((list) => list.truncated), sources,
      sessions: shown.flatMap((host) => host.list.sessions.map((s) => ({
        ...s, id: host.id + "." + s.id, computer: host.name,
        openUrl: null, actions: [], cwd: null, folderMissing: false, startedAt: null,
      }))).sort((a, b) => b.lastActivity - a.lastActivity),
    };
  }

  // ---- /api/send
  const json = (status, body) => Response.json(body, { status });
  const refuse = (status, why) => json(status, { ok: false, error: why });

  async function send(text) {
    let body;
    try {
      body = object(JSON.parse(text));
      match(UUID, body.sendId);
      need(typeof body.text === "string" && Array.isArray(body.targets) && body.targets.length > 0 && body.targets.length <= 100);
      for (const { tool, id } of body.targets) {
        need(TOOLS.includes(tool) && typeof id === "string" && ID.test(id.slice(0, 16)) && id[16] === "." && SESSION_ID.test(id.slice(17)));
      }
    } catch {
      return refuse(400, "That message could not be read. " + NOTHING_SENT);
    }
    const { sendId } = body;
    const split = new Map(); // computer id -> its targets, with their own ids
    for (const { tool, id } of body.targets) {
      const host = id.slice(0, 16);
      if (!split.has(host)) split.set(host, []);
      split.get(host).push({ tool, id: id.slice(17) });
    }
    // `at` is filled in when the message leaves; this is its longest form, for the size check.
    const messages = [...split].map(([host, targets]) => ({ host,
      message: { t: "send", sendId, at: Number.MAX_SAFE_INTEGER, text: body.text, targets } }));
    if (messages.some(({ message }) => utf8(JSON.stringify(message)).length > MAX_PAYLOAD)) {
      return refuse(413, "That message is too long to send at once. Shorten it or choose fewer sessions.");
    }
    for (const { host } of messages) {
      if (jobs.has(host + sendId)) throw new Error("already sending");
      // Computers remember a send for 7 days; past that, a retry could deliver it again.
      if (Date.now() - wired.get(host + sendId) > DAY) {
        return refuse(409, "This message was first sent more than a day ago, so it can't be repeated safely. Check the sessions, then send it as a new one.");
      }
    }
    const answers = new Map(await Promise.all(messages.map(async ({ host, message }) => [host, await ask(host, message)])));
    if ([...answers.values()].includes(null)) throw new Error("It isn't known whether this arrived.");
    return json(200, { results: body.targets.map(({ tool, id }) => ({ tool, id, ...answers.get(id.slice(0, 16)).shift() })) });
  }

  const allRefused = (message, why) => message.targets.map(() => ({ ok: false, error: why }));

  // One computer's results in target order, or null when it isn't known whether the message arrived.
  function ask(id, message) {
    const key = id + message.sendId;
    return new Promise((resolve) => {
      const done = (answer) => {
        clearTimeout(timer);
        jobs.delete(key);
        resolve(answer);
        if (document.hidden && !jobs.size) shut();
      };
      // `wired` covers earlier tries too, so "Nothing was sent" is only said when that is certain.
      const timer = setTimeout(() => {
        const host = hosts.get(id);
        done(wired.has(key) ? null : allRefused(message, `${host?.name || "That computer"} is not connected. ${NOTHING_SENT}`));
        if (host && job.link) { // the computer may have restarted and forgotten this session, so the next try gets a new one
          lose(host, job.link);
          greetAll();
        }
      }, SEND_WAIT);
      const job = { id, message, done, link: null };
      jobs.set(key, job);
      const host = hosts.get(id);
      if (host) flush(host);
    });
  }

  // Each job goes out once. After a lost answer only the page's own retry repeats it, with the same sendId.
  function flush(host) {
    const { link } = host;
    if (!link?.channel) return;
    if (slept(link)) {
      lose(host, link);
      return greetAll();
    }
    for (const [key, job] of jobs) {
      if (job.id !== host.id || job.link) continue;
      job.link = link;
      if (!wired.has(key)) wired.set(key, Date.now());
      post(host, link, { ...job.message, at: Math.floor(now() - link.since) });
    }
  }

  function answered(host, link, { sendId, status, reply }) {
    match(UUID, sendId);
    need(Number.isInteger(status));
    object(reply);
    const job = jobs.get(host.id + sendId);
    if (!job?.link) return; // late, or not asked for
    const { targets } = job.message;
    if (status === 200) {
      need(Array.isArray(reply.results) && reply.results.length === targets.length);
      job.done(reply.results.map((r, n) => {
        need(object(r).tool === targets[n].tool && r.id === targets[n].id && typeof r.ok === "boolean");
        need(r.ok || typeof r.error === "string");
        return { ok: r.ok, error: r.ok ? null : r.error.slice(0, 300) };
      }));
    } else if (status >= 400 && status < 500) {
      need(typeof reply.error === "string");
      const why = reply.error.slice(0, 300).trim();
      job.done(allRefused(job.message, why.endsWith(NOTHING_SENT) ? why : `${why} ${NOTHING_SENT}`));
      if (status === 408) { // the times no longer fit, so start counting again
        lose(host, link);
        greetAll();
      }
    } else {
      job.done(null);
    }
  }

  // ---- what the page uses
  async function remoteApi(path, { method = "GET", body } = {}) {
    if (path === "/api/sessions" && method === "GET") return json(200, sessions());
    if (path === "/api/send" && method === "POST") return send(body);
    return refuse(404, "Not found.");
  }

  async function forget() {
    turn++;
    pairing?.close();
    shut();
    me = null;
    hosts = new Map();
    offered = "";
    become("unpaired");
    await db("readwrite", (store) => store.delete("me"));
  }

  const remote = {
    onchange: null,
    get state() {
      const status = phase !== "paired" ? phase : connected().length ? "connected"
        : [...hosts.values()].some((host) => host.old) ? "update" : "connecting";
      return {
        status, compare: phase === "compare" ? compare : "", code: phase === "unpaired" ? offered : "", error: error || (status === "update" ? TEXT.old : ""),
        computers: [...hosts.values()].map((host) => ({ id: host.id, name: host.name, connected: !!host.link?.channel, old: host.old })),
      };
    },
    pair,
    forget,
  };
  window.remoteApi = remoteApi;
  window.remote = remote;

  document.addEventListener("visibilitychange", () => {
    if (phase === "pairing" || phase === "compare") return;
    if (document.hidden) {
      if (!jobs.size) shut();
    } else if (!socket) {
      drops = 0;
      ready = start();
    }
  });
  window.addEventListener("hashchange", () => {
    const code = takeCode();
    if (code) offer(code);
  });
  let ready = start();
  if (scanned) offer(scanned);
})();
