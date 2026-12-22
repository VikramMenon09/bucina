import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { test, mock } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const path = (relative) => fileURLToPath(new URL(relative, import.meta.url));
const SOURCE = readFileSync(path("../page/noise.js"), "utf8");
const load = (source) => {
  vm.runInThisContext(source); // as a classic script, the way the page runs it
  return globalThis.BucinaNoise;
};
const N = load(SOURCE);
const { noise: V, app: APP } = JSON.parse(readFileSync(path("../../docs/cloud-vectors.json"), "utf8"));
const { subtle } = crypto;
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const hx = (text) => new Uint8Array(Buffer.from(text, "hex"));
const utf8 = (text) => new TextEncoder().encode(text);
const text = (bytes) => new TextDecoder().decode(bytes);
const flip = (bytes, n) => bytes.map((byte, at) => (at === n ? byte ^ 1 : byte));

const PSK = hx(V.init_psks[0]);
const PROLOGUE = hx(V.init_prologue);
const REMOTE = hx(V.init_remote_static);
// u = 0, u = 1, and p - 1: public keys whose shared secret is always zero.
const LOW_ORDER = ["00".repeat(32), "01" + "00".repeat(31), "ec" + "ff".repeat(30) + "7f"].map(hx);

// Private keys are imported as non-extractable, as the phone holds them.
async function pair(privateHex) {
  const pkcs8 = hx("302e020100300506032b656e04220420" + privateHex);
  const { x } = await subtle.exportKey("jwk", await subtle.importKey("pkcs8", pkcs8, "X25519", true, ["deriveBits"]));
  const publicKey = await subtle.importKey("raw", Buffer.from(x, "base64url"), "X25519", true, []);
  const privateKey = await subtle.importKey("pkcs8", pkcs8, "X25519", false, ["deriveBits"]);
  assert.equal(privateKey.extractable, false);
  return { privateKey, publicKey, raw: new Uint8Array(await subtle.exportKey("raw", publicKey)) };
}
const STATIC = await pair(V.init_static);
const EPHEMERAL = await pair(V.init_ephemeral);
const start = (changes, from = N) => from.initiator({
  privateKey: STATIC.privateKey, publicKey: STATIC.raw, remote: REMOTE, psk: PSK, prologue: PROLOGUE, ...changes,
});

// The published vector has handshake payloads, but this protocol only allows empty ones.
// Swap them in at the cipher, so the shipped code needs no payload option.
async function vectorHandshake(from = N) {
  const real = { encrypt: subtle.encrypt, decrypt: subtle.decrypt };
  const opened = [];
  mock.method(subtle, "encrypt", (algorithm, key, data) =>
    real.encrypt.call(subtle, algorithm, key, data.length ? data : hx(V.messages[0].payload)));
  mock.method(subtle, "decrypt", async (...args) => {
    opened.push(hex(await real.decrypt.apply(subtle, args)));
    return new ArrayBuffer(0);
  });
  try {
    const i = await start({ ephemeral: EPHEMERAL }, from);
    const first = await i.write();
    const channel = await i.read(hx(V.messages[1].ciphertext));
    assert.deepEqual(opened, [V.messages[1].payload]);
    return { first, channel };
  } finally {
    mock.restoreAll();
  }
}
const FROM_PEER = [3, 5].map((n) => V.messages[n]);
const TO_PEER = [2, 4].map((n) => V.messages[n]);

async function assertDead(channel, goodFrame) {
  await assert.rejects(channel.decrypt(goodFrame), /closed/);
  await assert.rejects(channel.encrypt(utf8("x")), /closed/);
}

// The real Python responder, one JSON line in and one out.
const RESPONDER = `
import json, sys
import noise
def reply(**out): print(json.dumps(out), flush=True)
def lines():
    for line in sys.stdin: yield json.loads(line)
lines = lines()
setup = next(lines)
prologue, psk = setup["prologue"], bytes(32)
if "code" in setup:
    slot, psk = noise.slot_and_psk(noise.parse_code(setup["code"])[0])
    prologue += "\\n" + slot
if "psk" in setup: psk = bytes.fromhex(setup["psk"])
r = noise.Responder(bytes.fromhex(setup["s"]), psk, prologue.encode())
try:
    key = r.read(bytes.fromhex(next(lines)["d"]))
    message, channel = r.write()
    reply(key=key.hex(), d=message.hex(), h=channel.h.hex(), compare=noise.compare_code(channel.h))
    for line in lines:
        data = channel.decrypt(bytes.fromhex(line["d"]))
        reply(d=channel.encrypt(b"echo:" + data).hex())
except noise.NoiseError as error:
    reply(error=str(error))
`;
function python(t, setup) {
  const child = spawn(path("../../app/.venv/bin/python"), ["-c", RESPONDER],
    { cwd: path("../../app"), stdio: ["pipe", "pipe", "inherit"] });
  t.after(() => child.kill());
  const replies = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const send = (value) => child.stdin.write(JSON.stringify(value) + "\n");
  send({ s: V.resp_static, ...setup });
  return async (bytes) => {
    send({ d: hex(bytes) });
    const { value, done } = await replies.next();
    assert.ok(!done, "the Python responder stopped");
    return JSON.parse(value);
  };
}
async function connect(t, setup, changes) {
  const ask = python(t, setup);
  const i = await start(changes);
  const answer = await ask(await i.write());
  assert.equal(answer.error, undefined);
  return { ask, answer, i };
}

test("published vector", async () => {
  assert.equal(V.messages.length, 6);
  const { first, channel } = await vectorHandshake();
  assert.equal(hex(first), V.messages[0].ciphertext);
  assert.equal(hex(first.slice(0, 32)), hex(EPHEMERAL.raw));
  assert.equal(hex(channel.h), V.handshake_hash);
  for (const m of TO_PEER) assert.equal(hex(await channel.encrypt(hx(m.payload))), m.ciphertext);
  for (const m of FROM_PEER) assert.equal(hex(await channel.decrypt(hx(m.ciphertext))), m.payload);
});

test("app vectors", async () => {
  assert.equal(hex(await N.fingerprint(hx(APP.owner_public))), APP.fp);
  const typed = APP.code.toLowerCase().match(/.{4}/g).join("-") + " \n";
  const { secret, fp } = await N.parseCode(typed);
  assert.equal(hex(secret), APP.secret);
  assert.equal(hex(fp), APP.fp);
  const { slot, psk } = await N.slotAndPsk(secret);
  assert.equal(slot, APP.slot);
  assert.equal(hex(psk), APP.psk);
  assert.equal(await N.compareCode(hx(APP.h)), APP.compare);
  const codes = await Promise.all(Array.from({ length: 200 }, (_, n) => N.compareCode(Uint8Array.of(n))));
  assert.ok(codes.every((code) => /^\d{6}$/.test(code)) && codes.some((code) => code[0] === "0"));
  for (const bad of ["", APP.code.slice(1), APP.code + "A", "1" + APP.code.slice(1)]) {
    await assert.rejects(N.parseCode(bad), /bad pairing code/);
  }
});

test("any flipped or missing byte of a transport frame kills the channel", async () => {
  const frame = hx(FROM_PEER[0].ciphertext);
  const bad = Array.from(frame, (_, n) => [flip(frame, n), frame.slice(0, n)]).flat();
  for (const message of bad) {
    const { channel } = await vectorHandshake();
    await assert.rejects(channel.decrypt(message), /channel closed/);
    await assertDead(channel, frame);
  }
});

test("replayed, skipped and reflected frames kill the channel", async () => {
  const [first, second] = FROM_PEER.map((m) => hx(m.ciphertext));
  let { channel } = await vectorHandshake();
  await channel.decrypt(first);
  await assert.rejects(channel.decrypt(first));
  await assertDead(channel, second);
  ({ channel } = await vectorHandshake());
  await assert.rejects(channel.decrypt(second));
  await assertDead(channel, first);
  ({ channel } = await vectorHandshake());
  await assert.rejects(channel.decrypt(await channel.encrypt(utf8("mine"))));
});

test("overlapping calls never share or skip a counter", async () => {
  const { channel } = await vectorHandshake();
  const counters = [];
  const real = subtle.encrypt;
  mock.method(subtle, "encrypt", async (algorithm, key, data) => {
    counters.push(Buffer.from(algorithm.iv).readBigUInt64BE(4));
    await new Promise((done) => setTimeout(done, Math.random() * 3));
    return real.call(subtle, algorithm, key, data);
  });
  try {
    const buffer = hx(TO_PEER[0].payload);
    const calls = [channel.encrypt(buffer)];
    buffer.fill(0); // reusing the buffer must not change what was sent
    calls.push(assert.rejects(channel.encrypt("text"), TypeError));
    calls.push(assert.rejects(channel.encrypt(new Uint8Array(65520)), /too long/));
    calls.push(channel.encrypt(hx(TO_PEER[1].payload)));
    for (let n = 2; n < 40; n++) calls.push(channel.encrypt(utf8("x")));
    const out = await Promise.all(calls);
    assert.equal(hex(out[0]), TO_PEER[0].ciphertext);
    assert.equal(hex(out[3]), TO_PEER[1].ciphertext);
    assert.deepEqual(counters, Array.from({ length: 40 }, (_, n) => BigInt(n)));
  } finally {
    mock.restoreAll();
  }
  const both = await Promise.all(FROM_PEER.map((m) => channel.decrypt(hx(m.ciphertext))));
  assert.deepEqual(both.map(hex), FROM_PEER.map((m) => m.payload));
  const bad = channel.decrypt(new Uint8Array(16));
  const after = channel.encrypt(utf8("queued behind a failure"));
  await assert.rejects(bad, /channel closed/);
  await assert.rejects(after, /closed/);
});

test("the reserved counter is refused", async () => {
  for (const name of ["sent", "received"]) {
    // The counters are private, so start one near the end in a copy of the source.
    const line = `let ${name} = 0n;`;
    assert.equal(SOURCE.split(line).length, 2);
    const near = load(SOURCE.replace(line, `let ${name} = 2n ** 64n - 2n;`));
    globalThis.BucinaNoise = N;
    const { channel } = await vectorHandshake(near);
    if (name === "sent") {
      await channel.encrypt(utf8("last"));
      await assert.rejects(channel.encrypt(utf8("x")), /used up/);
    } else {
      // No valid frame exists for that counter, so let the cipher accept anything.
      mock.method(subtle, "decrypt", async (algorithm, key, data) => {
        assert.equal(Buffer.from(algorithm.iv).toString("hex"), "00000000fffffffffffffffe");
        return new ArrayBuffer(0);
      });
      try {
        await channel.decrypt(new Uint8Array(16));
        await assert.rejects(channel.decrypt(new Uint8Array(16)), /used up/);
      } finally {
        mock.restoreAll();
      }
    }
    await assertDead(channel, hx(FROM_PEER[0].ciphertext));
  }
});

test("all-zero and other low-order public keys are rejected", async () => {
  for (const bad of LOW_ORDER) {
    // OperationError comes from the key agreement itself, not from a later failed decrypt.
    await assert.rejects(async () => (await start({ remote: bad })).write(), { name: "OperationError" });
    const i = await start();
    await i.write();
    await assert.rejects(i.read(new Uint8Array([...bad, ...new Uint8Array(16)])), { name: "OperationError" });
  }
});

test("a handshake payload is refused", async () => {
  const i = await start();
  await i.write();
  mock.method(subtle, "decrypt", async () => new ArrayBuffer(1));
  try {
    await assert.rejects(i.read(hx(V.messages[1].ciphertext)), /payload must be empty/);
  } finally {
    mock.restoreAll();
  }
});

test("handshake steps run once and in order", async () => {
  await assert.rejects((await start()).read(new Uint8Array(48)), /order/);
  const i = await start();
  await i.write();
  await assert.rejects(i.write(), /order/);
  await assert.rejects(start({ psk: new Uint8Array(31) }), /bad psk/);
});

const SESSION = ["bucina-v1", "session", "ab".repeat(32), "0123456789abcdef", "fedcba9876543210", "00112233aabbccdd"].join("\n");

async function exchange({ ask, answer, i }) {
  assert.equal(answer.key, hex(STATIC.raw));
  const channel = await i.read(hx(answer.d));
  assert.equal(hex(channel.h), answer.h);
  assert.equal(await N.compareCode(channel.h), answer.compare);
  for (const message of ["hello", "", "héllo ✓", "x".repeat(65519 - 5)]) {
    const reply = await ask(await channel.encrypt(utf8(message)));
    assert.equal(text(await channel.decrypt(hx(reply.d))), "echo:" + message);
  }
  return channel;
}

test("interop with Python: session", async (t) => {
  await exchange(await connect(t, { prologue: SESSION }, { prologue: utf8(SESSION), psk: new Uint8Array(32) }));
});

test("interop with Python: pairing", async (t) => {
  const { secret, fp } = await N.parseCode(APP.code);
  assert.equal(hex(fp), hex(await N.fingerprint(REMOTE)));
  const { slot, psk } = await N.slotAndPsk(secret);
  const prologue = utf8(["bucina-v1", "pair", slot].join("\n"));
  await exchange(await connect(t, { prologue: "bucina-v1\npair", code: APP.code }, { prologue, psk }));
});

test("interop with Python: tampering, wrong psk, prologue and responder key fail", async (t) => {
  const mine = { prologue: utf8(SESSION), psk: new Uint8Array(32) };
  // Message 2, every byte. One exchange is enough: replay it to initiators with the same ephemeral key.
  const { answer, i } = await connect(t, { prologue: SESSION }, { ...mine, ephemeral: EPHEMERAL });
  const second = hx(answer.d);
  const again = async () => {
    const next = await start({ ...mine, ephemeral: EPHEMERAL });
    await next.write();
    return next;
  };
  for (let n = 0; n < second.length; n++) {
    for (const bad of [flip(second, n), second.slice(0, n)]) {
      const next = await again();
      await assert.rejects(next.read(bad));
      await assert.rejects(next.read(second), /order/); // dead, even with the right message
    }
  }
  await i.read(second); // the untouched message still works

  const wrongPsk = await connect(t, { prologue: SESSION, psk: "01".repeat(32) }, mine);
  await assert.rejects(wrongPsk.i.read(hx(wrongPsk.answer.d)), /handshake failed/);

  for (const [setup, changes] of [
    [{ prologue: SESSION + "x" }, mine],
    [{ prologue: SESSION, s: V.init_static }, mine],
  ]) {
    const refused = await python(t, setup)(await (await start(changes)).write());
    assert.equal(refused.error, "handshake failed");
  }
  const first = await (await start(mine)).write();
  assert.equal((await python(t, { prologue: SESSION })(flip(first, 40))).error, "handshake failed");

  const live = await connect(t, { prologue: SESSION }, mine);
  const channel = await live.i.read(hx(live.answer.d));
  const frame = await channel.encrypt(utf8("once"));
  assert.ok((await live.ask(frame)).d);
  assert.match((await live.ask(frame)).error, /cannot decrypt/);
});
