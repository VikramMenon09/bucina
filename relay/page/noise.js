// Noise_IKpsk2_25519_AESGCM_SHA256 (initiator only) and the pairing code. See docs/cloud-protocol.md.
(() => {
  "use strict";
  const subtle = crypto.subtle;
  const utf8 = (text) => new TextEncoder().encode(text);
  const NAME = utf8("Noise_IKpsk2_25519_AESGCM_SHA256"); // exactly 32 bytes, so Noise uses it unhashed as the first h
  const EMPTY = new Uint8Array(0);
  const MAX_MESSAGE = 65535;
  const TAG = 16;
  const RESERVED_COUNTER = 2n ** 64n - 1n;
  const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

  function concat(...parts) {
    const out = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
    let at = 0;
    for (const part of parts) {
      out.set(part, at);
      at += part.length;
    }
    return out;
  }

  const sha256 = async (...parts) => new Uint8Array(await subtle.digest("SHA-256", concat(...parts)));

  async function hmac(key, data) {
    const k = await subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await subtle.sign("HMAC", k, data));
  }

  async function hkdf(ck, material, count) {
    const temp = await hmac(ck, material);
    const out = [EMPTY];
    for (let i = 1; i <= count; i++) out.push(await hmac(temp, concat(out[i - 1], [i])));
    return out.slice(1);
  }

  const aesKey = (raw, use) => subtle.importKey("raw", raw, "AES-GCM", false, [use]);

  function gcm(counter, ad) {
    const iv = new Uint8Array(12);
    new DataView(iv.buffer).setBigUint64(4, counter); // big-endian
    return { name: "AES-GCM", iv, additionalData: ad };
  }

  async function dh(privateKey, raw) {
    const key = await subtle.importKey("raw", raw, "X25519", true, []);
    // WebCrypto refuses an all-zero result, so low-order public keys fail here.
    return new Uint8Array(await subtle.deriveBits({ name: "X25519", public: key }, privateKey, 256));
  }

  async function initiator({ privateKey, publicKey, remote, psk, prologue, ephemeral }) {
    if (psk.length !== 32) throw new Error("bad psk");
    let e = ephemeral || (await subtle.generateKey("X25519", false, ["deriveBits"]));
    let step = "write";
    let h = NAME;
    let ck = NAME;
    let k;

    function enter(wanted) {
      // Cleared first, so a handshake that failed or was used out of order stays dead.
      const current = step;
      step = null;
      if (current !== wanted) throw new Error("handshake step out of order");
    }
    const mixHash = async (data) => { h = await sha256(h, data); };
    const mixKey = async (material) => { [ck, k] = await hkdf(ck, material, 2); };
    async function mixEphemeral(raw) {
      await mixHash(raw);
      await mixKey(raw); // the extra step that psk patterns need (Noise 9.2)
    }
    // Every handshake key in this pattern is used exactly once, so its counter is always 0.
    async function seal(data) {
      const out = new Uint8Array(await subtle.encrypt(gcm(0n, h), await aesKey(k, "encrypt"), data));
      await mixHash(out);
      return out;
    }

    await mixHash(prologue);
    await mixHash(remote);

    return {
      async write() {
        enter("write");
        const raw = new Uint8Array(await subtle.exportKey("raw", e.publicKey));
        await mixEphemeral(raw);
        await mixKey(await dh(e.privateKey, remote));
        const s = await seal(publicKey);
        await mixKey(await dh(privateKey, remote));
        const out = concat(raw, s, await seal(EMPTY));
        step = "read";
        return out;
      },
      async read(msg) {
        enter("read");
        const re = msg.slice(0, 32);
        const sealed = msg.slice(32);
        await mixEphemeral(re);
        await mixKey(await dh(e.privateKey, re));
        await mixKey(await dh(privateKey, re));
        let temp;
        [ck, temp, k] = await hkdf(ck, psk, 3);
        await mixHash(temp);
        const payload = await subtle.decrypt(gcm(0n, h), await aesKey(k, "decrypt"), sealed)
          .catch(() => { throw new Error("handshake failed"); });
        if (payload.byteLength) throw new Error("handshake payload must be empty");
        await mixHash(sealed);
        const [send, receive] = await hkdf(ck, EMPTY, 2);
        e = ck = k = psk = null;
        return channel(h, await aesKey(send, "encrypt"), await aesKey(receive, "decrypt"));
      },
    };
  }

  function channel(h, sendKey, receiveKey) {
    let sent = 0n;
    let received = 0n;
    let dead = false;
    let queue = Promise.resolve();

    // One job at a time: overlapping calls must never read the same counter.
    function enqueue(job) {
      const result = queue.then(job);
      queue = result.catch(() => {});
      return result;
    }
    function check(counter) {
      if (dead) throw new Error("channel is closed");
      if (counter === RESERVED_COUNTER) {
        dead = true;
        throw new Error("channel is used up");
      }
    }

    return {
      h,
      async encrypt(data) {
        if (!(data instanceof Uint8Array)) throw new TypeError("encrypt needs a Uint8Array");
        if (data.length > MAX_MESSAGE - TAG) throw new Error("message too long");
        const copy = new Uint8Array(data); // the caller may reuse its buffer while this waits
        return enqueue(async () => {
          check(sent);
          const out = await subtle.encrypt(gcm(sent, EMPTY), sendKey, copy);
          sent++;
          return new Uint8Array(out);
        });
      },
      async decrypt(data) {
        const copy = new Uint8Array(data);
        return enqueue(async () => {
          check(received);
          try {
            if (copy.length > MAX_MESSAGE) throw new Error();
            const out = await subtle.decrypt(gcm(received, EMPTY), receiveKey, copy);
            received++;
            return new Uint8Array(out);
          } catch {
            dead = true;
            throw new Error("cannot decrypt, channel closed");
          }
        });
      },
    };
  }

  const fingerprint = async (pub) => (await sha256(utf8("host-key-v1"), pub)).slice(0, 8);

  async function parseCode(text) {
    const code = text.replace(/[\s-]/g, "").toUpperCase();
    if (!/^[A-Z2-7]{32}$/.test(code)) throw new Error("bad pairing code");
    const raw = [];
    let bits = 0;
    let held = 0;
    for (const char of code) {
      held = ((held << 5) | BASE32.indexOf(char)) & 0xfff;
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        raw.push((held >> bits) & 0xff);
      }
    }
    return { secret: Uint8Array.from(raw.slice(0, 12)), fp: Uint8Array.from(raw.slice(12)) };
  }

  async function slotAndPsk(secret) {
    const slot = (await hmac(secret, utf8("pair-slot-v1"))).slice(0, 16);
    return {
      slot: Array.from(slot, (byte) => byte.toString(16).padStart(2, "0")).join(""),
      psk: await hmac(secret, utf8("pair-psk-v1")),
    };
  }

  async function compareCode(h) {
    const digest = await sha256(utf8("compare-v1"), h);
    return String(new DataView(digest.buffer).getUint32(0) % 1000000).padStart(6, "0");
  }

  globalThis.BucinaNoise = { initiator, parseCode, slotAndPsk, fingerprint, compareCode };
})();
