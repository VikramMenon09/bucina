# Cloud access: design and build spec (2026-12-22)

Paths are relative to the repository root.

---

# 1. Options

| | A. Pairwise Noise sessions, device lists sent by the first computer | B. One shared group key | C. Sign and HPKE-encrypt each message |
|---|---|---|---|
| How | Each phone-computer pair runs a fresh `Noise_IKpsk2_25519_AESGCM_SHA256` handshake per connection | All devices hold one AES key | Stateless messages, plus a signed device list |
| Remove a lost phone | Delete its public key; nothing to rotate | Rotate the key to every device, and an offline device blocks this | Delete its key |
| Stolen phone reveals | Its own key plus public keys and names | The key that forges messages from anyone | Its own key |
| Malicious second computer | Cannot send to the first | Full control of the first | Cannot, if roles are enforced |
| Replay | Fresh random keys per session; no clocks or saved counters | Needs saved counters | Needs clocks or saved counters |
| Main risk | Small handshake code on both sides, pinned by published vectors | Unacceptable given the remote-code threat | Home-made composition; browsers have no built-in HPKE |

**Recommendation: A.** It is a published protocol with third-party vectors. Removal is a delete, and a stolen device exposes only itself. I ran the initiator on plain WebCrypto (Node 24) and all 7 checks against the published vector passed: both handshake messages, the handshake hash and 4 transport messages.

**Smaller choices**

| Choice | Picked | Rejected |
|---|---|---|
| Curve | X25519. MDN data: Chrome 133, Firefox 130, Safari 17 | P-256 has older support but no standard Noise suite |
| Python crypto | `cryptography` 51.0.1 (`X25519PrivateKey`, `AESGCM`) | PyNaCl has no AES-GCM match for WebCrypto |
| Mac secret storage | 0600 file, following `claim` in `app/server.py` | Keychain: any script run by the same `python3` could read it too |
| Connector | Thread in `server.py`, given only two functions | A second process using the local API would hold a key that reaches `/api/action` |
| Phone page | Same `index.html`, with one seam and a build step | A second page would duplicate the composer and its retry logic |
| Pairing code | One 32-character code for both QR and typing | Separate formats; a short code needs PAKE, which neither side has |

**Features removed on purpose:** pause (off means wipe), device renaming, recovery, multiple owners, offline message queue, diffs, compression, computers viewing each other, stored lists on the relay.

---

# 2. Topology, identities, keys

- **Owner:** the computer that turned cloud on. Only it adds or removes devices.
- **Host:** a further computer. It serves its own sessions and trusts the owner's phone list.
- **Viewer:** a phone or any browser. It may view and send only.
- **Allowed links:** viewer-host, viewer-owner, host-owner. Never viewer-viewer. **Computers never accept `send` from a computer.**

| Holder | Secrets | Public data |
|---|---|---|
| Computer | X25519 static private key, relay token | gid, own id, device list |
| Phone | X25519 private key as a **non-extractable CryptoKey** in IndexedDB, relay token | gid, own id, each computer's id, name and public key |
| Relay | None. SHA-256 of each relay token | gid, device id, role, frames sent today, online times, sizes, IP addresses |

- Device id: 16 lowercase hex characters, random. The founder makes its own; the owner assigns the rest.
- Relay token: 32 random bytes, base64url, made by the device. It only gates relay use and gives no power over a computer.
- gid: 64-hex Durable Object id. It is an identifier, not a secret.

**Pairing code (QR and join code are the same)**
```
S    = 12 random bytes
fp   = SHA256("host-key-v1" || owner_static_pub)[:8]
code = base32(S || fp)            32 chars, A-Z2-7, no padding, shown in groups of 4
slot = HMAC-SHA256(S, "pair-slot-v1")[:16] as hex    sent to the relay
psk  = HMAC-SHA256(S, "pair-psk-v1")                 never sent
URL  = https://<relay>/#p=<code>    only for a code that adds a phone
```
Input is upper-cased with spaces and dashes removed. The page reads the fragment, then immediately calls `history.replaceState` to clear it. It only fills in the code. Anyone can make such a link, so pairing starts when the user taps a button that says the code is from their own computer. Until then nothing is stored and the relay is not contacted.

The fingerprint matters: without it, someone with a QR photo **and** control of the relay could sit in the middle and grind the 6-digit comparison code.

**Mac file:** `~/Library/Application Support/bucina/cloud.db`, SQLite, created with `O_CREAT|O_NOFOLLOW` 0600 and the same owner and mode checks as `claim`. Do not log its contents. Backups will include it.
```sql
meta(k TEXT PRIMARY KEY, v BLOB)     -- relay, gid, my_id, my_name, role, static_priv, token, owner_id, owner_name, owner_pub
device(id TEXT PRIMARY KEY, name TEXT, role TEXT, pub BLOB, token_hash TEXT, last_send REAL)
sent(device TEXT, send_id TEXT, digest TEXT, reply TEXT, at REAL, PRIMARY KEY(device, send_id))
```
On a non-owner, `device` holds the viewers received from the owner. Hold an `flock` on `cloud.lock` so a second server never starts a second connector.

---

# 3. Protocol

## 3.1 Noise
`Noise_IKpsk2_25519_AESGCM_SHA256` exactly as in the spec. The joiner, phone, or non-owner computer initiates. The browser implements only the initiator; Python implements both.

- `psk`: the pairing psk when pairing, **32 zero bytes** otherwise.
- Both handshake payloads are empty. Reject anything else.
- Transport associated data is empty. Context is bound by the prologue.
- AES-GCM nonce: 4 zero bytes plus a 64-bit big-endian counter, per direction, from 0.
- Prologue, UTF-8 joined with `\n`:
  - pairing: `bucina-v1`, `pair`, slot
  - session: `bucina-v1`, `session`, gid, initiator id, responder id, sid
- Comparison code: `uint32_be(SHA256("compare-v1" || h)[:4]) % 1000000`, six digits shown as `237 742`.
- Implement Noise HKDF as HMAC calls (spec 4.3), so nothing imports an empty key.
- Any failed decrypt destroys that session. Never skip a counter.

## 3.2 Relay frames (JSON text, max 90,000 characters)
```
device -> relay  {"to":"<id>","s":"<16 hex sid>","k":"1"|"2"|"m","d":"<base64>"}
relay -> device  {"from":"<id>","s":..,"k":..,"d":..}
relay -> device  {"t":"here","ids":[..]}      permitted peers online, on connect and on change
relay -> device  {"t":"gone","id":".."}
owner -> relay   {"t":"devices","devices":[{"id","role","hash"}]}   replaces the whole list -> {"t":"ok"}
owner -> relay   {"t":"delete"}
```
`k`: 1 and 2 are handshake messages, `m` is transport. The relay sets `from` itself.

## 3.3 Encrypted payloads (UTF-8 JSON, max 65,519 bytes)
```
initiator -> responder  {"t":"hello","v":1}                       first frame; proves key possession
viewer -> computer      {"t":"ping"}   -> {"t":"pong"}
computer -> viewer      {"t":"sessions","data":{generatedAt,sources,sessions,truncated}}
viewer -> computer      {"t":"send","sendId":"<uuid>","at":<integer>,"text":"..","targets":[{"tool","id"}]}
                        at: whole milliseconds since the phone's hello. tool: one of the five known names
computer -> viewer      {"t":"sent","sendId":"..","status":200,"reply":{"results":[..]}}     408: it came too late
owner -> viewer         {"t":"roster","hosts":[{"id","name","pub"}]}     includes the owner
owner -> host           {"t":"roster","viewers":[{"id","name","pub"}]}
pairing: joiner -> owner {"t":"join","v":1,"role":"viewer"|"host","name":"..","hash":"<sha256 of token>"}
         owner -> joiner {"t":"grant","gid":"..","id":"..","owner":{"id","name"}} or {"t":"denied"}
                         or {"t":"role"}: the code was made for the other kind of device
```
Unknown `t`, wrong type, extra size or wrong role: close the session, take no action. A `v` other than 1: reply `{"t":"old"}` and show "Update both sides."

**Session row allowlist:** `tool, id, title (200 chars), project (100), model, status, inferred, lastActivity, subagents, canMessage`. Never `cwd`, `openUrl`, `startedAt`, `actions` or socket paths. Send live rows plus the newest 50 saved. Drop from the end until it fits 60,000 bytes and set `truncated`.

## 3.4 Replay, delay, order
- **Across reconnects and restarts:** each session has fresh keys from both sides, so old frames cannot decrypt. No saved counters.
- **Replayed message 1:** creates only a *pending* session. It replaces the live one only after a valid `hello`. Keep at most one pending and one live per peer, and allow 10 handshakes per minute per peer.
- **A `send` held back by the relay:** the computer accepts it at most 75 s after the phone sent it. Silence alone does not bound this: a relay can store the phone's pings and release one every 74 s, so the session never looks silent while a `send` behind them is hours late. So each `send` carries `at`, the time since the phone's `hello`, and the computer compares it with its own time since it answered message 1.
  - More than 75 s apart: status 408, "Nothing was sent.", and nothing is recorded or delivered. A repeat of a `sendId` that is already recorded still gets its recorded result, because that is the true one.
  - `at` must be an integer, not negative, and at most 75 s ahead of the computer's count. Otherwise the session closes.
  - **Delaying message 2 or the `hello` gains nothing.** The computer starts counting before the phone can, so every such delay makes later sends look later and shortens the 75 s.
  - The relay cannot change `at`: it is inside the encrypted message.
  - Not covered: time a message waits on the computer itself after it was accepted, behind other messages.
- **What a relay can still delay:** session lists, and the owner's list of phones for another computer. So it can show a phone an old list, or hide a removal from another computer, for as long as it keeps feeding old frames.
- **Clocks.** Computer: `time.clock_gettime(time.CLOCK_MONOTONIC)`, which runs during sleep and is never set. On macOS Python's `time.monotonic()` stops during sleep, so a session could look fresh after waking. Phone: `performance.now()`, which is never set but may stop during sleep. Stopping makes a send look late, never fresh, so it is the safe way to be wrong. To avoid refusing honest sends after a nap, the phone starts a new session when `Date.now()` and `performance.now()` differ by over 5 s, and after any 408. `Date.now()` is used for nothing else in this check.
- **A session the computer has forgotten:** a send without an answer for 20 s also ends the phone's session, so the retry uses a new one.
- The computer drops a viewer session after 75 s without a valid frame; the phone pings every 25 s.
- Host-to-owner sessions: ping every 10 minutes, drop after 25.

## 3.5 sendId end to end
This is **at most once, with doubt reported**. True exactly-once is impossible because the agent sockets give no acknowledgement (see `deliver` in `app/server.py`).

The in-memory `_sends` in `app/server.py` is lost on restart, so a phone retry could deliver twice. The connector therefore keeps the `sent` table:
1. Compute the digest of canonical `[text, targets]`.
2. If the row exists with a different digest: 409.
3. If it exists with a reply: return that reply.
4. If it exists without a reply and is not in flight: return 200 with every target `ok:false` and the server's `UNCLEAR` text. Never resend.
5. Otherwise insert and commit the row, re-check that the device is still listed, call `send(body)`, then store the reply.

Rows are kept for at least 7 days. Older ones are deleted only when a new send from any phone is recorded, so without new sends they stay longer; removing the device or turning cloud off deletes them too. The phone forgets a pending send after 24 hours. No message text is stored. Limit 10 new sends per minute per phone. Only the newest 100 replies of each phone are kept. An older row stays without its reply, so a repeat gets `UNCLEAR` and is never delivered again.

---

# 4. Pairing, step by step

1. On the owner the user chooses **Add phone** (role `viewer`: a phone, or a browser on any computer) or **Add computer** (role `host`). The connector makes S and opens `/ws/pair/<slot>/host`. Only when the relay has let it in does it show the code and a 5-minute timer, plus the QR and link for a phone.
2. The phone scans, or the second computer's user enters the code. The joiner opens `/ws/pair/<slot>/join`. The relay tells the owner `{"t":"joined"}`.
3. The owner sends `{"k":"key","d":<static pub>}`. **The joiner checks `fp` and stops if it differs.**
4. The Noise handshake runs with the psk. The joiner sends `join`. If its role is not the one the code was made for, the owner answers `{"t":"role"}` and stops. The code is used up and nothing is added.
5. The first handshake attempt, valid or not, **burns the code**. A failure needs a new code.
6. Both screens show the comparison code. The computer shows who asks, what approving allows (a phone: see and message the sessions on every computer in the group; a computer: show its sessions on the phones, and nothing here), the number, and **It matches** and **Reject**. The approve call includes the code that was on screen.
7. On approval the owner saves the device, sends `devices` to the relay, waits up to 10 s for `ok`, then sends `grant`. If `ok` never comes it deletes the device and reports failure.
8. The joiner saves its state and connects to the group. The owner sends new rosters to connected devices. A new computer learns the phones only from its first roster, so after sending that the owner sends the phones their roster once more, and they try the silent computer again at once. An unknown device still gets no answer.

- **Expiry:** 5 minutes to start, 10 minutes in total. The owner enforces it; the relay alarm is only cleanup.
- **Names:** at most 40 characters, with control and bidirectional characters removed, always rendered with `textContent`.
- **Second computer warning, before joining:** "Phones paired with that computer will be able to message sessions here."
- **What the role check cannot do:** a program on a computer can still call itself a phone when the user made a code for a phone. That is the same as pairing a browser there, which is allowed, and the approval text says what it will be able to do.
- **Why a malicious relay cannot join:** it sees `slot` but not the psk, and cannot match `fp`. It also needs the user's approval.
- **QR photo:** the thief must be first within 5 minutes *and* the user must approve a code that does not match their own phone.

---

# 5. Relay

| Route | Purpose |
|---|---|
| `POST /api/groups` `{id, hash}` | Creates a group -> `{gid}` |
| `GET /ws/group/<gid>` | Device socket |
| `GET /ws/pair/<slot>/host` and `/join` | Pairing socket |
| `GET /` and the other files in `relay/dist` | The phone page, served before the Worker runs |
| anything else | 404, or 429 over the rate limit |

**Authentication:** WebSocket subprotocols `["bucina-v1", "auth.<deviceId>.<token>"]`; the reply echoes only the first. This keeps the token out of the URL. The object compares SHA-256 with `crypto.subtle.timingSafeEqual`. If auth fails, plain-`accept()` and close with 4003, because browsers cannot read a failed upgrade's status. `Origin` must be absent or the relay's own.

**`Group` object**, created with `newUniqueId()`. `idFromString()` throws on ids not made in this namespace, so guessed gids never start an object.
- Table `device(id, role, hash)`, at most 20 rows with exactly one owner, and `used(id, day, frames)`, one row for the group (`id` is empty) and at most one for each device. A removed device's row is deleted, and its frames stay in the group's. Nothing else is stored: no frames, names, presence or IP addresses.
- Accept with `ctx.acceptWebSocket(server, [deviceId])` and attachment `{id, role, day, n}`.
- One socket per device: a new one closes the old with 4001. Do not announce `gone` if a newer open socket exists.
- `devices`: replace the table and close removed sockets with 4003.
- Alarm: delete the group 1 hour after creation if the owner never connects, otherwise 90 days after the owner's last connection. Use `deleteAll()`.
- An object with no table answers 4004 and must not write anything.

**`Pair` object**, `idFromName(slot)`: two sockets, no table, 10-minute alarm, at most 8 frames of 4,096 characters each way. No host present, or a side already taken: close with 4009. When either side leaves, close both.

**Hibernation:** no `setTimeout`, no `setInterval`, no standard `accept()` for real sessions. All per-socket state lives in the attachment. The 120-frames-per-minute counter (close 4029) may live in memory: it resets only after 10 quiet seconds, which a flooder does not have. Deploys drop sockets, so clients must reconnect.

**Abuse limits:** rate-limit binding, per minute and address: 5 group creations, and 30 of everything else that reaches the Worker, unknown paths included. An IPv6 address counts by its /64, and an IPv4-mapped one as its IPv4 address. It is per location and approximate, and shared networks share it. Static files are served before the Worker and are not limited. On a custom domain also use the one free WAF rate rule on `/api/groups`. A group creation must declare a `Content-Length` of at most 200, and reading stops there whatever was declared.

**Daily limits, for each UTC day**

| Who | Frames |
|---|---|
| The whole group | 200,000 |
| One device other than the owner | 50,000 of those |
| The owner, once the group is over its limit | 2,000 more |

Over a limit, sockets close with 4030 and new ones are refused with 4030 until 00:00 UTC. A computer then tries every 15 minutes; the phone says so and waits for a reload.
- Measured on 2026-12-22 with `wrangler dev`, two computers and two phones for 2 minutes, every list changing all the time: 134 frames, so 16.75 a minute for each phone and computer pair (12 lists, about 2.4 pings and 2.4 pongs).
- Very heavy use: 2 phones open on 3 computers for 16 hours with lists that never stand still: 2 x 3 x 16.75 x 60 x 16 = 96,480. That is under half of the limit. Lists are sent only while a phone has the page on screen.
- The most a group can cost is 202,000 / 20 = 10,100 billed object requests, about a tenth of the free plan's day. Each frame that is refused also counts, at most one for each open socket.
- **Why one device has a share:** at the 120-a-minute limit it could send 172,800 a day, nearly all of the group's. In the very heavy day above, a further computer sends 2 x 14.4 x 60 x 16 = 27,648, about half of its share, and a phone much less.
- **Why the owner has more:** only the owner can remove a device. It has no share of its own, and 2,000 is enough to connect every minute all day and send the device list each time. Nobody else can connect by then, so nobody else can use this up. When it is gone, the owner is refused too; removing a device still locks it out at the owner at once, and the relay learns of it the next day.
- **What the share does not stop:** several devices together can still reach the group's limit. The replies that a device causes count for the computer that sends them: by the limits in `cloud.py` at most about 58 a minute from each computer (12 lists, 6 pongs, 30 for 10 new sessions, 10 answers). So one hostile phone can cause more than its share, by my sum up to about 175,000 frames a day with three computers, and with many computers it could reach the group's limit. The owner can still remove it.
- Each socket counts its frames in its attachment, which survives hibernation and is no storage write. The count goes to `used` once, when the socket goes, so it survives reconnecting. A crash of the object can lose the count of open sockets, so the limits are approximate.
- The limit for each address still applies to the owner. A device on the same network that keeps reconnecting can use it up and hold back a new connection of the owner.

**Logs:** set `"observability": {"enabled": false}`, because new Workers log by default. No `console.log` of ids or frames. Cloudflare itself still sees IP addresses and traffic.

**Free plan (documented limits)**

| Limit | Meaning here |
|---|---|
| 100,000 Worker requests and 100,000 object requests a day; incoming socket messages count 20:1 | One phone watching one busy computer: at most about 16 messages a minute, or 48 requests an hour. Roughly 2,000 viewing hours a day |
| 13,000 GB-s a day | Hibernation-eligible time is not billed |
| 100,000 rows written a day, 5 GB | A few rows per group |
| Over the limit | Cloud stops until 00:00 UTC. The local app is unaffected |

A flood can use up the free quota for everyone: the daily limits are for each group, and anyone can make more groups. This cannot be fully fixed on the free plan.

**Traffic rule:** with no live viewer the connector never calls `snapshot()`. With one, it checks every 5 s and sends only if a digest changed. The digest ignores `generatedAt` and rounds `lastActivity` to the minute. The phone closes its socket when hidden, unless a send is waiting.

---

# 6. Local connector

```python
# app/cloud.py - must NOT import server
class CloudError(Exception): ...            # text safe to show
class Cloud:
    def __init__(self, snapshot, send, folder, relay): ...
        # snapshot(max_age: float) -> dict ; send(body: dict) -> (int, dict)
    def start(self) -> None                 # no-op unless already set up
    def stop(self) -> None
    def status(self) -> dict                # GET /api/cloud
    def command(self, body: dict) -> dict   # POST /api/cloud; raises CloudError
def project(snapshot: dict) -> dict         # pure; allowlist and size cap
def handle(self, peer, message)             # literal if/elif on "t"
```
```python
# app/noise.py - pure, no I/O
class Initiator:  __init__(self, s, rs, psk, prologue, e=None); write() -> bytes; read(msg) -> Channel
class Responder:  __init__(self, s, psk, prologue, e=None); read(msg) -> bytes  # initiator static key
                  write() -> tuple[bytes, Channel]
class Channel:    h: bytes; encrypt(data) -> bytes; decrypt(data) -> bytes      # raises NoiseError
def pairing_code(secret, pub) -> str; def parse_code(text) -> tuple[bytes, bytes]
def slot_and_psk(secret) -> tuple[str, bytes]; def compare_code(h) -> str
```
After `Responder.read`, the caller **must** check that the returned key equals the stored key for the frame's `from` id before calling `write`.

- **Cannot reach stop, resume or archive:** `Cloud` receives only `snapshot` and `send`, has no import of `server`, and has no branch for actions. An AST test enforces this.
- **Threads:** one socket reader, one 5 s list loop, a 2-worker send pool (a send can block over 5 s), and one short-lived pairing thread. One lock covers encrypt-then-send so counters stay ordered.
- **Reconnect:** own loop using `stop_event.wait(delay)`: 1, 2, 4 up to 60 s, plus jitter, reset after 60 s connected. Use `with websockets.sync.client.connect(..., compression=None, max_size=100_000) as ws`. Its default 20 s ping and timeout detect sleep and dead links, and Cloudflare answers those pings without waking the object.
- **Owner on every connect:** send the full `devices` list. A removal made offline is therefore applied later without extra code.
- Relay URL must be `https://`, except `http://127.0.0.1` for tests.

**Dependencies**, in `app/requirements-cloud.txt`, with exact versions and the SHA-256 of every file for Apple silicon; the base app stays standard-library only:
```
cryptography==51.0.1   (brings cffi==2.1.1 and pycparser==3.12, listed too)
websockets==17.4
segno==1.6.6
```
- **Pinned with hashes:** the documented install, `pip install -r requirements-cloud.txt`. pip and uv refuse any other file.
- **Pinned by version only:** `<repo>[cloud]`. The same five versions are in `pyproject.toml`, but an extra cannot carry hashes, so this trusts PyPI to serve the right files. To check hashes there too, install the plain package, then run `uv pip install --python <its Python> -r requirements-cloud.txt`.
- **Not pinned:** `hatchling`, which builds the package from the repository, and what it needs.
- To update, change the versions in both files and take the hashes from `https://pypi.org/pypi/<name>/<version>/json`.
- **websockets 17 needs Python 3.11+.** If it is older or a package is missing, status is `unavailable` with the exact install command. For an older Python that is `uv tool install --python 3.15 "<repo>[cloud]"`, with the folder filled in when the app runs from its repository. Everything local keeps working.
- **cryptography 51.0.1 lists only Apple silicon Mac wheels.** Intel Macs would need a compiler. State "Apple silicon only" for cloud v1.
- Install into a venv: `python3 -m venv .venv && .venv/bin/pip install -r requirements-cloud.txt`.

**Changes to `app/server.py`**
- `--relay URL` argument and `DEFAULT_RELAY = ""`.
- `load_cloud()`: import `cloud` lazily inside try/except. Call `start()` only if `cloud.db` exists. Set `server.cloud`.
- `GET /api/cloud` and `POST /api/cloud`, behind the **same** token, Origin, Host and content-type checks (`Handler` in `app/server.py`). Do not add exceptions.
- Nothing else. `snapshot()` and `send()` stay unchanged.

**Local API**
```
GET /api/cloud -> {"state":"unavailable|off|connecting|on","why":null,"relay":"..","role":"owner|host|null",
  "me":"..","owner":"..","devices":[{"id","name","role","online","lastSend"}],
  "pair":null|{"stage":"starting|waiting|confirm|joining|done|failed","code","url","qr":["0101.."],
               "expiresIn":212,"name","role","compare","error"}}
POST /api/cloud {"action":"on","name"} | {"action":"pair","role":"viewer|host"} | {"action":"cancel"}
  | {"action":"approve","compare":"237742"} | {"action":"reject"}
  | {"action":"remove","id"} | {"action":"join","code","name"} | {"action":"off"}
```
Success returns the same shape as GET. Failure returns `{"ok":false,"error"}` with 4xx.

---

# 7. The page

**One `index.html`, two builds.** Locally it is served as today. `relay/build.mjs` inlines `noise.js` and `remote.js` before the main script.

Seam in `app/index.html`:
```js
const api = window.remoteApi || ((path, init) => fetch(path, init));   // returns a Response
```
Every request of the page goes through `api(`. `remote.js` answers `/api/sessions` from memory and `/api/send` over the link, and refuses everything else with 404. The render and retry code stays as it is.

- **Several computers:** `remote.js` returns ids as `<hostId>.<uuid>` and adds `computer`. `about()` shows it when there is more than one. It fills `openUrl:null, actions:[], cwd:null, folderMissing:false, startedAt:null`.
- **Send:** split targets by computer, use the same `sendId` for each, and merge results in the original order. If any computer gives no answer within 20 s, throw. The existing "Send again to retry the same message" flow then repeats it safely. A 4xx from one computer becomes a per-target error ending "Nothing was sent.", which matches the `NOT_DELIVERED` pattern.
- **Wording:** messages that mention `python3 server.py` need remote versions.
- **Local-only panel:** "Phone access", with setup, QR drawn from `qr` using `createElementNS`, approval, device list, remove and turn off. Hidden when `window.remoteApi` exists.
- **On close 4030:** say that the relay's daily limit was reached and when it starts again.
- **On close 4003:** say "This phone was removed, or the relay refused it." Never erase keys because of it; the relay could fake it.
- **Storage:** call `navigator.storage.persist()`. Safari deletes site storage after 7 days of Safari use without interaction, so the phone may need pairing again. A Home Screen app has its own counter; assume it also has separate storage and pair *inside* it with the typed code.

**CSP**, generated into `_headers` by the build:
```
default-src 'none'; script-src 'sha256-..' ..; style-src 'sha256-..'; connect-src 'self';
base-uri 'none'; form-action 'none'; frame-ancestors 'none'
```
Plus `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`. `'self'` also covers `wss://` on the same host in every browser this page supports: Firefox since 55, Chrome since about 2018, and WebKit since a fix in April 2022, over a year before Safari 17. So no host name is needed, and the build is the same for every relay. **Nothing else may share this origin**, including the marketing site.

**Honest limit; put this in the docs and on the setup screen:**
> The relay cannot read your sessions or messages. But the phone page is served by whoever runs the relay. If they, or someone who hacked them, served a changed page, it could read what you see and send messages as you. To remove that trust, run your own relay.

Cheapest real mitigations, both included:
1. **Self-hosting with one command** (`npm run deploy`) and `--relay`.
2. **One published hash.** The page is a single file, identical for every relay, so `curl -s https://<relay>/ | shasum -a 256` can be compared with the release. This detects a general change, not one aimed at a single visitor.

Non-extractable keys stop a bad page copying the key, but not using it while open.

---

# 8. Removal, off, loss

- **Remove a device (owner only):** delete it locally, drop its sessions, send `devices`, send new rosters. The owner locks it out at once even if the relay is malicious. Other computers lock it out when they get the roster; an honest relay disconnects it immediately everywhere. This also works when the group is over its daily limit (section 5). Remove waits up to 5 s for a message from that device that is already being handed to a session here. If one is still on its way after that, the page says that it may still arrive.
- **A removal that could not be saved** (a full disk) locks the device out only until that dashboard restarts, and both kinds of computer say so. A further computer keeps saying it until a later roster was saved.
- **Turning on** waits at most 10 s in all for the relay to make the group. Turning off and quitting end that wait at once.
- **Turn cloud off:** stop, send `delete` if connected, erase `cloud.db`. Local keys go first in effect, so no phone works again even if the relay is unreachable. The confirmation says every device must be paired again.
- **On a further computer:** off wipes only itself. The owner's list shows it offline until removed.
- **Phone "Forget":** erases its IndexedDB; the computer still lists it.
- **Owner lost or stolen:** turn cloud off on every other computer, because the owner can add phones to them. Then start again.
- **Everything lost:** there is no recovery, and nothing readable to recover. Turn cloud on again.

---

# 9. Threats

| Threat | Outcome | Mitigation | Remaining risk |
|---|---|---|---|
| Stolen unlocked phone | Thief can view and message until removed | View and send only; remove on the owner; last send shown per device | **Real harm is possible before removal** |
| Lost QR photo | Useless after 5 minutes or first use | One-time code, approval, comparison code | User approves without comparing |
| Malicious relay, traffic only | Sees ids, roles, times, sizes, IPs; can block or delay | End-to-end encryption, code fingerprint, `at` in every `send` (3.4) | Metadata, outage, a message up to 75 s late, old lists. Can hide a removal from another computer while the thief cooperates |
| Malicious relay, page | **Can act as the phone** | Self-host, published hash, CSP | Targeted page swap is not prevented |
| Malicious website | Nothing | Phone: browser origin isolation, Origin check. Mac: Host, Origin and token checks, and a page address nobody can guess | Browser bugs |
| Someone else's pairing link | Nothing until the user taps | The button says to use only a code from your own computer | User taps anyway: that phone then trusts the other computer, and shows it what is sent there |
| Another account or program on a localhost port | Cannot open the dashboard, now or in a later run | No cookie; host name, port, login code, page address and token are new for each run; a login code works once, within 2 minutes; no framing, no opener | A tab left open after Bucina stops can be fed invented sessions, and what is typed there can be read. Before macOS 26 the host is `127.0.0.1`: a program that got the browser to visit very many ports beforehand, or the one given with `--port`, can have a service worker there that gets the login code and can act as the page |
| Another account on the Mac | Cannot read keys or messages | 0600 files; links and Codex text go through standard input, not a command line | It can see that Bucina runs, and on which port |
| Malware as the same user | Full access | None possible; it can already run code | Accepted |
| Replay | Rejected | Fresh session keys, strict counters, `sent` table | None known |
| Malicious second computer | Can show fake sessions and read text sent to it | Cannot send to or list other computers; names come from the owner | User is fooled by its fake sessions |
| Denial of service | Cloud stops | Rate limits, daily limits for each group and device, frames kept for the owner, small caps, backoff | Free quota can be exhausted; local use unaffected |

---

# 10. Tests

**Shared vectors: `docs/cloud-vectors.json`**
- Copy the `Noise_IKpsk2_25519_AESGCM_SHA256` entry from cacophony.
- App vector, for `S = 000102030405060708090a0b` and owner public key `31e0303fd6418d2f8c0e78b91f22e8caed0fbe48656dcf4767e4834f701b8f62`:
```
fp   b42e5136795db192
code AAAQEAYEAUDAOCAJBIF3ILSRGZ4V3MMS
slot c9408ecd8cbc713ec72dd61789c803b3
psk  fd59dc3211c1a7bc389cf7a873b65a5590439a93841e2d5558472d0d942b3dcd
compare code for h = 48c3f1eb397c797af6b139032c6074cb41282ff033ee25d5aee4a4badd3a2c3f : 237742
```

**`app/test_noise.py`**
- `test_published_vector_both_roles`, `test_app_vectors`
- `test_any_flipped_byte_is_rejected`, `test_wrong_psk_prologue_or_responder_key_fails`
- `test_replayed_or_skipped_frame_fails`, `test_all_zero_public_key_is_rejected`

**`app/test_cloud.py`** (in-process fake relay with `websockets.sync.server`; extend `Base` from `app/test_server.py`)
- `test_off_by_default_opens_no_socket_and_imports_nothing`
- `test_relay_sees_no_plaintext`: put canary strings in title, project, names and text; none appears in any recorded frame, raw or base64-decoded
- `test_connector_cannot_reach_actions`: AST shows no `server` import and no action names; `action`, `stop`, `resume` and `archive` payloads call nothing
- `test_projection_has_only_allowed_fields_and_fits`
- `test_removed_device_cannot_handshake_or_send_even_if_relay_forwards_it`, `test_removal_between_receipt_and_delivery_blocks_send`
- `test_computer_role_cannot_send`, `test_device_id_with_another_key_is_refused`
- `test_recorded_session_replayed_after_restart_does_nothing`, `test_replayed_first_message_keeps_live_session`
- `test_retry_after_restart_delivers_once`, `test_crash_mid_send_reports_unclear_and_never_resends`, `test_same_send_id_other_text_is_409`
- `test_silent_session_expires_including_sleep` (fake clock)
- `test_code_is_single_use_and_expires`, `test_wrong_host_key_stops_joiner`, `test_nothing_is_granted_before_approval`, `test_approve_with_stale_compare_code_is_refused`
- `test_message_that_took_over_75_seconds_is_refused_before_anything_is_recorded`, `test_a_delayed_handshake_or_hello_gains_the_relay_nothing`
- `test_code_works_only_for_the_kind_of_device_it_was_made_for`, `test_code_is_shown_only_once_the_relay_has_let_this_computer_in`
- `test_removal_waits_for_a_message_on_its_way_or_says_that_it_may_arrive`, `test_relay_that_drips_its_answer_holds_nothing_up`
- `test_no_snapshot_without_viewer`, `test_list_sent_only_on_change`
- `test_database_is_private_and_symlink_refused`, `test_off_erases_keys`

**`app/test_server.py`:** `/api/cloud` obeys every existing guard; a missing package gives `unavailable` and the rest still works.

**`relay/test/relay.test.js`** (`@cloudflare/vitest-plugin`)
- wrong token closes 4003; unknown gid starts no object; foreign Origin refused
- viewer-viewer refused; relay overwrites a forged `from`; only the owner may send `devices` or `delete`
- removed device is closed and cannot return; second socket closes the first with 4001 and no false `gone`
- oversized frame and frame flood close the socket; third pairing side refused
- addresses are limited by IPv4 or by IPv6 /64, in every spelling; unknown paths are limited; bodies over 200 bytes or without a size are refused
- the daily limit holds across eviction and reconnects, starts again the next day, and costs no write for a frame
- a noisy device stops at its own share while another phone and the owner go on; over the group's limit the owner can still connect and remove a device; the frames kept for the owner run out too
- storage after traffic contains only id, role, hash and today's frame counts; both alarms erase everything; state survives eviction

**`relay/test/page.test.mjs`** (`node --test`): vectors through `noise.js`; built page has no `__TOKEN__` or `__NONCE__`; CSP hashes match; two builds are byte-identical; multi-computer send merges in order and retries with the same `sendId`; a link only offers its code; every `send` carries `at`.

**`relay/test/e2e.mjs`:** `wrangler dev` plus real `cloud.py` with fake `snapshot` and `send`. Pair, approve, list, send, drop the socket mid-send, retry, assert one delivery, remove, assert refusal.

---

# 11. Files, owners, order

| Order | Agent | Files | Depends on |
|---|---|---|---|
| 0 | Manager | `docs/cloud-protocol.md` (sections 2-5 and the local API), `docs/cloud-vectors.json` | - |
| 1a | specialist | `app/noise.py`, `app/test_noise.py`, `relay/page/noise.js` | 0 |
| 1b | builder | `relay/src/index.js`, `relay/wrangler.jsonc`, `relay/package.json`, `relay/test/relay.test.js` | 0 |
| 2a | specialist | `app/cloud.py`, `app/test_cloud.py`, `app/requirements-cloud.txt`, then the small `app/server.py` change and its tests | 1a |
| 2b | specialist | `relay/page/remote.js`, `relay/build.mjs`, `relay/test/page.test.mjs` | 1a |
| 3 | frontend | `app/index.html`: seam, wording, `computer`, Phone access panel | 2a, 2b |
| 4 | tester | `relay/test/e2e.mjs`, real-browser check at 375 px | all |
| 5 | specialist | Fresh security review of `noise.*`, `cloud.py`, `remote.js`, relay | 4 |

1a and 1b can run together, as can 2a and 2b.

```js
// relay/page/noise.js - classic script, sets globalThis.BucinaNoise, usable from Node tests
BucinaNoise = { initiator({privateKey, publicKey, remote, psk, prologue, ephemeral?}) -> {write(), read(msg)},
               parseCode(text), slotAndPsk(secret), fingerprint(pub), compareCode(h) }   // all async
// read() -> { h, encrypt(bytes), decrypt(bytes) }; calls on one channel must be queued in order
```
`wrangler.jsonc`: assets directory `./dist`, `new_sqlite_classes: ["Group","Pair"]`, a current compatibility date (after 2026-02-24, `deleteAll()` also clears alarms), two `ratelimits`, observability off.

**Patterns to follow:** plain-English errors via `Problem` in `app/server.py`; private file checks in `claim`; request guards in `Handler`; test doubles and guarded `os.kill` in `Base` in `app/test_server.py`; text rendered with `textContent` through `make` and `set` in `app/index.html`.

**Do not touch:** the three original files one folder up, `site/`, the readers, `act`, `send` and `snapshot`.

**Done check**
```
cd app && python3 -m unittest -v test_server                      # plain Python, no packages installed
cd app && .venv/bin/python -m unittest -v test_noise test_cloud test_server
cd relay && npm ci && npm test && npm run build && node test/e2e.mjs
```
Then on a real iPhone and an Android phone: pair, view, send, lock and unlock, remove.

---

# Verified

**Code read for the first design:** in `app/server.py` `snapshot`, `act`, `send`, `load_key` (since replaced by `claim`), `Handler` and `main`; parts of `app/index.html` and `app/test_server.py`; the API contract, which matches `docs/local-api.md`. I did not read the individual tool readers in detail.

**Run here:** the WebCrypto initiator against the published vector (all pass). Python's base32 gives the same pairing code.

**Docs checked 2026-12-22**
- Cloudflare Durable Objects: https://developers.cloudflare.com/durable-objects/best-practices/websockets/ , `/platform/pricing/`, `/platform/limits/`, `/concepts/durable-object-lifecycle/`, `/api/state/`, `/api/id/`, `/api/namespace/`, `/api/alarms/`, `/api/sqlite-storage-api/` under the same docs root
- Cloudflare Workers: https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/ , https://developers.cloudflare.com/workers/runtime-apis/web-crypto/ , https://developers.cloudflare.com/workers/static-assets/headers/ , https://developers.cloudflare.com/workers/observability/logs/workers-logs/ , https://developers.cloudflare.com/workers/testing/vitest-integration/ , https://developers.cloudflare.com/waf/rate-limiting-rules/
- Noise: https://noiseprotocol.org/noise.html ; vectors: https://raw.githubusercontent.com/mcginty/snow/main/tests/vectors/cacophony.txt (the cacophony repo's own copy has the same entry)
- Python: https://pypi.org/project/cryptography/ (51.0.1), https://pypi.org/project/websockets/ (17.4), https://pypi.org/project/segno/ (1.6.6), https://websockets.readthedocs.io/en/stable/reference/sync/client.html
- Browsers: https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto , MDN browser-compat-data, https://webkit.org/blog/10218/full-third-party-cookie-blocking-and-more/ ; `'self'` and `wss:`: https://bugzilla.mozilla.org/show_bug.cgi?id=1345615 , https://bugs.webkit.org/show_bug.cgi?id=235873 , https://bugs.webkit.org/show_bug.cgi?id=201591
- Service worker left on the dashboard's port: tried on 2026-12-22 with the demo in Chromium. It received the key from a newly opened key link. Tried again the same day after the change to a random name: the worker, on the same port, received nothing. With `127.0.0.1` and a fixed port it still received the login code
- `*.localhost` on macOS: https://bugs.webkit.org/show_bug.cgi?id=160504 (fails on 15.7, works on 26.0), and tried on macOS 27.0.1 in WebKit, which connected over ::1
- Clock behaviour: local `man clock_gettime`

# Not verified / risks

1. **Storing a non-extractable X25519 key in IndexedDB on a real iPhone.** Test this first; the design depends on it. If it fails, stop and report. Do not fall back to an extractable key.
2. Whether an iOS Home Screen app shares storage with Safari. The design assumes not.
3. The Python Noise side, `websockets` against Cloudflare, and subprotocol echo were not run. The `X25519PrivateKey` page itself was not opened.
4. No "Deploy to Cloudflare" button page was found at the URL I tried, so the spec uses a command.
5. The free-plan viewing-hours figure is my arithmetic, not a measurement.
6. The composition around Noise (pairing, rosters) is ours and needs the step 5 review before launch.

**Accepted for v1:** cloud needs Python 3.11+ and Apple silicon; phones are added only on the first computer; computers do not show each other's sessions; turning cloud off erases all pairings.

Skipped: pause, recovery, renaming, list diffs, page pinning by service worker.
Biggest risk to tell users: an unlocked stolen phone, or a tampered relay page, can message agents that run code.
