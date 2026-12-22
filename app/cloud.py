"""The computer side of the encrypted cloud link. It may read the session list and send messages, and nothing else.

Everything that comes from the relay is hostile until it decrypts. See docs/cloud-protocol.md.
"""
import base64
import contextlib
import fcntl
import hashlib
import hmac
import importlib.util
import json
import logging
import os
import random
import re
import secrets
import socket
import sqlite3
import ssl
import stat as st
import threading
import time
import traceback
import unicodedata
import urllib.error
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

import noise
from noise import NoiseError

for _name in ("websockets", "segno"):  # both load only once cloud is used
    if not importlib.util.find_spec(_name):
        raise ImportError(f"No module named {_name!r}", name=_name)

PROTOCOL = "bucina-v1"
NO_PSK = bytes(32)
ID = re.compile(r"[0-9a-f]{16}")
HEX64 = re.compile(r"[0-9a-f]{64}")
UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
RELAY = re.compile(r"https://[A-Za-z0-9.-]+(:[0-9]{1,5})?|http://127\.0\.0\.1(:[0-9]{1,5})?")
MAX_DEVICES = 20  # the relay's limit, and it counts the owner
MAX_FRAME = 100_000
MAX_LIST = 60_000
VIEWER_SILENCE = 75
COMPUTER_SILENCE = 25 * 60
COMPUTER_PING = 10 * 60
LIST_EVERY = 5
LIST_SPACING = 1.5  # seconds between lists for each viewer, so the lists alone stay near 40 frames a minute
LIST_BUDGET = 80  # lists wait once this many frames left in a minute; the relay cuts the link at 120
RETRY, MAX_RETRY = 1, 60
DAILY_RETRY = 15 * 60
START_WITHIN, PAIR_WITHIN = 5 * 60, 10 * 60
OK_WITHIN = 10
SEND_WITHIN = 10
CREATE_WITHIN = 10
MAX_LATE = 75  # seconds a message may take from the phone to here
REMOVE_WAIT = 5
KEEP_SENT = 7 * 24 * 3600
KEEP_REPLIES = 100  # for each phone; an older send keeps its row, so it is still never delivered twice
TOOLS = ("claude", "codex", "antigravity", "gemini", "grok")
ROW_KEYS = ("tool", "id", "title", "project", "model", "status", "inferred", "lastActivity", "subagents", "canMessage")
SOURCE_KEYS = ("tool", "ok", "total", "note")
# The same words as in the local server, which this file must not import.
UNCLEAR = "It is not clear whether this session got the message. Check it before sending again."
OLD = "The two sides run different versions. Update both sides."

_silent = logging.Logger("bucina-cloud")  # its debug lines would hold the relay token
_silent.disabled = True


class CloudError(Exception):
    """A failure whose message is safe and useful to show on the page."""


class _PairFailed(Exception):
    """Ends one pairing. The text is safe to show."""


def now():
    # Not time.monotonic(): on macOS that stops while the Mac sleeps, and a silent session would look fresh.
    return time.clock_gettime(time.CLOCK_MONOTONIC)


def _dump(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "replace")


def _parse(data):
    """The JSON object in data, or None."""
    try:
        value = json.loads(data)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _b64(data):
    return base64.b64encode(data).decode()


def _unb64(text):
    try:
        return base64.b64decode(text, validate=True)
    except ValueError:
        return None


def _is(pattern, value):
    return isinstance(value, str) and bool(pattern.fullmatch(value))


def _clean(name):
    """At most 40 characters, without control, bidirectional and other invisible ones."""
    kind = unicodedata.category
    kept = "".join(c for c in name[:400] if kind(c)[0] != "C" and kind(c) not in ("Zl", "Zp"))
    return kept.strip()[:40].strip() or "Unnamed"


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()  # of the text as sent, not of the bytes it stands for


def _public(private):
    return X25519PrivateKey.from_private_bytes(private).public_key().public_bytes_raw()


def _prologue(*parts):
    return "\n".join((PROTOCOL,) + parts).encode()


def _is_new(message, kind):
    return message.get("t") == kind and type(message.get("v")) is int and message["v"] != 1


def _results(targets, error):
    return {"results": [{"tool": t["tool"], "id": t["id"], "ok": False, "error": error} for t in targets]}


def _tls():
    context = ssl.create_default_context()
    # Python from python.org starts with no certificates at all; macOS keeps its own list here.
    if not context.cert_store_stats()["x509_ca"] and os.path.exists("/etc/ssl/cert.pem"):
        context.load_verify_locations("/etc/ssl/cert.pem")
    return context


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def _create_group(relay, my_id, token):
    handlers = [_NoRedirect] + ([urllib.request.HTTPSHandler(context=_tls())] if relay.startswith("https:") else [])
    request = urllib.request.Request(relay + "/api/groups", _dump({"id": my_id, "hash": _hash(token)}),
                                     {"Content-Type": "application/json", "User-Agent": "bucina"})
    try:
        with urllib.request.build_opener(*handlers).open(request, timeout=10) as response:
            gid = (_parse(response.read(1000)) or {}).get("gid")
    except urllib.error.HTTPError as e:
        e.close()
        raise CloudError("The relay is busy. Try again in a minute." if e.code == 429
                         else f"The relay refused to set this up (status {int(e.code)}).") from None
    except Exception:
        raise CloudError("The relay cannot be reached. Check the internet connection.") from None
    if not _is(HEX64, gid):
        raise CloudError("The relay gave an answer that makes no sense.")
    return gid


@contextlib.contextmanager
def _connect(relay, path, *protocols):
    from websockets.sync.client import connect
    options = {"ssl": _tls()} if relay.startswith("https:") else {}
    with connect("ws" + relay[4:] + path, subprotocols=[PROTOCOL, *protocols], compression=None, max_size=MAX_FRAME,
                 user_agent_header="bucina", close_timeout=2, logger=_silent, **options) as ws:
        yield ws


@contextlib.contextmanager
def _cut_after(ws, seconds):
    """Otherwise a relay that stops reading would block a send, and everyone who waits for it, for ever."""
    def cut():
        with contextlib.suppress(OSError):
            socket.socket.shutdown(ws.socket, socket.SHUT_RDWR)  # not SSLSocket's own, which is not safe during a send
    timer = threading.Timer(seconds, cut)
    timer.daemon = True
    timer.start()
    try:
        yield
    finally:
        timer.cancel()


def _qr(url):
    import segno
    return ["".join("1" if cell else "0" for cell in row) for row in segno.make_qr(url, error="m").matrix]


def project(snapshot):
    """What a phone may see: named fields only, live rows and the newest 50 saved, cut to fit one message."""
    out = {"generatedAt": snapshot["generatedAt"],
           "sources": [{k: s.get(k) for k in SOURCE_KEYS} for s in snapshot["sources"]], "sessions": [], "truncated": False}
    size, saved = len(_dump(out)), 0
    for full in snapshot["sessions"]:
        if full["status"] == "recent":
            saved += 1
            if saved > 50:
                continue
        row = {k: full.get(k) for k in ROW_KEYS}
        row["title"], row["project"] = (row["title"] or "")[:200], (row["project"] or "")[:100]
        size += len(_dump(row)) + 1
        if size > MAX_LIST:
            out["truncated"] = True
            break
        out["sessions"].append(row)
    return out


def _digest(data):
    rows = [dict(r, lastActivity=int((r["lastActivity"] or 0) // 60)) for r in data["sessions"]]
    return hashlib.sha256(_dump([data["sources"], rows, data["truncated"]])).digest()


class _Session:
    def __init__(self, peer, device, sid, channel=None, handshake=None):
        self.peer, self.role, self.pub, self.sid = peer, device["role"], device["pub"], sid
        self.channel, self.handshake = channel, handshake
        self.began = self.seen = self.pinged = now()
        self.ponged = float("-inf")
        self.listed = None  # digest of the last list sent
        self.closed = False

    def silent(self):
        return now() - self.seen > (VIEWER_SILENCE if self.role == "viewer" else COMPUTER_SILENCE)


class _Pairing:
    def __init__(self, stage, role=None, within=PAIR_WITHIN):
        self.stage, self.role = stage, role
        self.until = now() + within
        self.code = self.url = self.qr = self.name = self.compare = self.error = None
        self.approved = None
        self.cancelled = threading.Event()


class Cloud:
    """Lock order: _commands, then _out, then _lock. Nothing waits for the network while it holds _lock."""

    def __init__(self, snapshot, send, folder, relay):
        self._snapshot, self._send = snapshot, send
        self._folder, self._relay = folder, relay.rstrip("/")
        self._path = os.path.join(folder, "cloud.db")
        self._commands = threading.Lock()  # one start, stop or command at a time
        self._out = threading.Lock()  # encrypt then send, so frames leave in counter order
        self._lock = threading.RLock()  # everything below
        self._acked = threading.Condition(self._lock)
        self._me = self._db = self._ws = self._pair = self._lockfile = None
        self._broken = self._why = None
        self._linked = False
        self._devices = {}  # {id: name, role, pub, hash, last}; on a host this includes the owner
        self._live, self._pending, self._online = {}, {}, set()
        self._fresh = set()  # computers added since the start that have not said hello yet
        self._busy = {}  # {(device, sendId): the session that wants the reply}
        self._sending = []  # the device behind each message that is being handed to its session right now
        self._sent = threading.Condition(self._lock)
        self._unsaved = None
        self._hurry = threading.Event()  # set to stop waiting for the relay to make a group
        self._hits = {}
        self._frames = deque(maxlen=LIST_BUDGET)
        self._lists_sent = self._lists_ok = 0
        self._listed_at = self._dialed_at = float("-inf")
        self._redial = False
        self._stop, self._wake, self._pool, self._threads = threading.Event(), threading.Event(), None, []

    # ---------- the outside: the local server calls these ----------

    def start(self):
        with self._commands:
            if self._me or not os.path.lexists(self._path):
                return
            try:
                self._open()
            except CloudError as e:
                self._broken = str(e)
                self._release()
            else:
                if self._me:
                    self._go()

    def stop(self):
        self._hurry.set()
        with self._commands:
            self._halt()

    def status(self):
        with self._lock:
            me, p = self._me or {}, self._pair
            return {
                "state": "unavailable" if self._broken else "off" if not me else "on" if self._linked else "connecting",
                "why": self._broken or self._unsaved or self._why, "command": None, "relay": me.get("relay", self._relay), "role": me.get("role"),
                "me": me.get("my_name"), "owner": me.get("owner_name", me.get("my_name")),
                "devices": [{"id": i, "name": d["name"], "role": d["role"], "online": i in self._online,
                             "lastSend": d["last"]} for i, d in self._devices.items() if d["role"] != "owner"],
                "pair": p and {"stage": p.stage, "code": p.code, "url": p.url, "qr": p.qr,
                               "expiresIn": max(0, int(p.until - now())), "name": p.name, "role": p.role,
                               "compare": p.compare, "error": p.error}}

    def command(self, body):
        kind = body.get("action")
        work = {"on": self._turn_on, "off": self._turn_off, "pair": self._add, "join": self._join,
                "cancel": self._cancel, "approve": self._approve, "reject": self._reject,
                "remove": self._remove}.get(kind if isinstance(kind, str) else None)
        if not work:
            raise CloudError("That request was not understood.")
        if kind == "off":
            self._hurry.set()
        with self._commands:
            if self._broken and kind != "off":
                raise CloudError(self._broken)
            try:
                work(body)
            finally:
                if not self._me:
                    self._release()
        return self.status()

    # ---------- commands ----------

    def _turn_on(self, body):
        name = self._own_name(body)
        self._need_off()
        relay, my_id, token = self._checked_relay(), secrets.token_hex(8), secrets.token_urlsafe(32)
        self._acquire()  # before the relay is asked for anything
        gid = self._new_group(relay, my_id, token)
        self._create({"relay": relay, "gid": gid, "my_id": my_id, "my_name": name, "role": "owner",
                      "static_priv": secrets.token_bytes(32), "token": token})
        self._go()

    def _new_group(self, *args):
        """_create_group with one limit for the whole call: urllib's own starts again with every byte that drips in."""
        self._hurry = done = threading.Event()
        answer = []

        def run():
            try:
                answer.append((_create_group(*args), None))
            except CloudError as e:
                answer.append((None, e))
            done.set()
        threading.Thread(target=run, daemon=True).start()
        in_time = done.wait(CREATE_WITHIN)
        if not answer:  # if the relay still makes the group, it deletes it within an hour
            raise CloudError("Cancelled." if in_time else "The relay took too long to answer. Try again.")
        gid, error = answer[0]
        if error:
            raise error
        return gid

    def _turn_off(self, body):
        if not self._me and not self._broken:
            raise CloudError("Cloud access is already off.")
        self._acquire()
        with self._lock:  # first, so nobody gets in from here on, whatever the relay does
            owner = self._me and self._me["role"] == "owner"
            self._drop_all()
            self._devices.clear()
            if self._db:
                self._db.close()
                self._db = None
            erased = self._erase()
        if owner:
            with self._out:
                self._write({"t": "delete"})
        self._halt()
        self._why = None
        self._broken = None if erased else f"The keys could not be erased. Delete this file yourself: {self._path}"
        if not erased:
            raise CloudError(self._broken)

    def _add(self, body):
        if body.get("role") not in ("viewer", "host"):
            raise CloudError("That request was not understood.")
        self._need_owner()
        if not self._linked:
            raise CloudError("The relay is not connected yet. Try again in a moment.")
        if len(self._devices) >= MAX_DEVICES - 1:
            raise CloudError(f"At most {MAX_DEVICES - 1} phones and computers can be added. Remove one first.")
        self._need_no_pairing()
        self._begin(_Pairing("starting", body["role"], START_WITHIN), self._pair_owner, secrets.token_bytes(12))

    def _join(self, body):
        name, code = self._own_name(body), body.get("code")
        self._need_off()
        self._need_no_pairing()
        relay = self._checked_relay()
        try:
            secret, _ = noise.parse_code(code if isinstance(code, str) else "")
        except NoiseError:
            raise CloudError("That is not a pairing code. It has 32 letters and digits.") from None
        self._begin(_Pairing("joining", "host"), self._pair_join, secret, re.sub(r"[\s-]", "", code).upper(), name, relay)

    def _cancel(self, body=None):
        with self._lock:
            if self._pair:
                self._pair.cancelled.set()
                self._pair = None

    def _approve(self, body):
        compare = body.get("compare")
        with self._lock:
            p = self._pair
            if not p or p.stage != "confirm" or p.approved is not None or now() > p.until:
                raise CloudError("Nothing is waiting to be approved.")
            if not isinstance(compare, str) or not hmac.compare_digest(compare.encode("utf-8", "replace"), p.compare.encode()):
                raise CloudError("The number has changed. Compare it again.")
            p.stage, p.approved = "joining", True

    def _reject(self, body):
        with self._lock:
            if not self._pair or self._pair.stage != "confirm":
                raise CloudError("Nothing is waiting to be approved.")
            self._pair.approved = False

    def _remove(self, body):
        self._need_owner()
        device = body.get("id")
        if not isinstance(device, str) or device not in self._devices:
            raise CloudError("That device is not in the list any more.")
        problems = []
        try:
            self._take_out(device)
        except CloudError as e:
            problems.append(str(e))
        with self._lock:  # it is locked out by now, so nothing new can start
            if not self._sent.wait_for(lambda: device not in self._sending, REMOVE_WAIT):
                problems.append("The device was removed, but a message it sent before that is still on its way "
                                "and may still arrive.")
        if problems:
            raise CloudError(" ".join(problems))

    def _own_name(self, body):
        if not isinstance(body.get("name"), str) or not body["name"].strip():
            raise CloudError("Give this computer a name.")
        return _clean(body["name"])

    def _need_off(self):
        if self._me:
            raise CloudError("Cloud access is already on. Turn it off first.")
        if self._pair and self._pair.stage == "joining":
            raise CloudError("This computer is joining another one. Cancel that first.")

    def _need_owner(self):
        if not self._me or self._me["role"] != "owner":
            raise CloudError("Only the computer that turned cloud access on can do that.")

    def _need_no_pairing(self):
        if self._pair and self._pair.stage not in ("done", "failed"):
            raise CloudError("A device is already being added. Cancel that first.")

    def _checked_relay(self):
        if not self._relay:
            raise CloudError("No relay is set. Start the dashboard with --relay https://your-relay")
        if not RELAY.fullmatch(self._relay):
            raise CloudError("The relay address must look like https://relay.example.com")
        return self._relay

    # ---------- the private file ----------

    def _acquire(self):
        """Only one dashboard on this Mac may run the link."""
        if self._lockfile is not None:
            return
        try:
            os.makedirs(self._folder, mode=0o700, exist_ok=True)
            fd = os.open(os.path.join(self._folder, "cloud.lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError:
            raise CloudError(f"The folder {self._folder} cannot be used.") from None
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            raise CloudError("Another dashboard on this Mac is already running cloud access.") from None
        self._lockfile = fd

    def _release(self):
        if self._lockfile is not None:
            os.close(self._lockfile)
            self._lockfile = None

    def _open(self):
        self._acquire()
        db = None
        try:
            fd = os.open(self._path, os.O_RDWR | os.O_NOFOLLOW)
            info = os.fstat(fd)
            os.close(fd)
            if not st.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise CloudError("Other accounts may know this computer's cloud keys. "
                                 "Turn cloud access off and set it up again.")
            db = sqlite3.connect(self._path, check_same_thread=False)
            with db:
                db.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v BLOB)")
                db.execute("CREATE TABLE IF NOT EXISTS device(id TEXT PRIMARY KEY, name TEXT, role TEXT, pub BLOB, "
                           "token_hash TEXT, last_send REAL)")
                db.execute("CREATE TABLE IF NOT EXISTS sent(device TEXT, send_id TEXT, digest TEXT, reply TEXT, at REAL, "
                           "PRIMARY KEY(device, send_id))")
            me = dict(db.execute("SELECT k, v FROM meta"))
            if not me:  # the first setup was cut short
                db.close()
                self._erase()
                return self._release()
            devices = {i: {"name": name, "role": role, "pub": pub, "hash": hash_, "last": last}
                       for i, name, role, pub, hash_, last in
                       db.execute("SELECT id, name, role, pub, token_hash, last_send FROM device ORDER BY rowid")}
            if me["role"] != "owner":
                devices[me["owner_id"]] = {"name": me["owner_name"], "role": "owner", "pub": me["owner_pub"],
                                           "hash": None, "last": None}
        except (OSError, sqlite3.Error, KeyError):
            if db:
                db.close()
            raise CloudError(f"The cloud settings file cannot be used: {self._path}") from None
        with self._lock:
            self._db, self._me, self._devices = db, me, devices

    def _create(self, me):
        self._acquire()
        try:
            # Fails if a file is there: it may hold the keys of a dashboard that has quit since this one started.
            os.close(os.open(self._path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
        except OSError:
            self._release()
            raise CloudError(f"The cloud settings file cannot be made: {self._path}. "
                             "If it exists, restart the dashboard.") from None
        try:
            with contextlib.closing(sqlite3.connect(self._path)) as db, db:
                db.execute("CREATE TABLE meta(k TEXT PRIMARY KEY, v BLOB)")
                db.executemany("INSERT INTO meta VALUES (?, ?)", me.items())
            self._open()
        except (sqlite3.Error, CloudError):
            self._erase()
            self._release()
            raise CloudError("The cloud settings could not be saved. Free some disk space.") from None

    def _erase(self):
        for end in ("", "-journal", "-wal", "-shm"):
            try:
                os.unlink(self._path + end)
            except FileNotFoundError:
                pass
            except OSError:
                return False
        return True

    # ---------- threads ----------

    def _go(self):
        self._stop, self._wake = threading.Event(), threading.Event()
        self._pool = ThreadPoolExecutor(2, thread_name_prefix="cloud-send")
        self._threads = [threading.Thread(target=self._keep_connected, args=(self._stop, self._me), daemon=True),
                         threading.Thread(target=self._keep_listing, args=(self._stop, self._wake), daemon=True)]
        for thread in self._threads:
            thread.start()

    def _halt(self):
        self._cancel()
        self._stop.set()
        self._wake.set()
        with self._lock:
            ws = self._ws
            self._drop_all()
        if ws:
            with _cut_after(ws, SEND_WITHIN):
                ws.close()
        if self._pool:
            self._pool.shutdown(wait=False, cancel_futures=True)
        for thread in self._threads:
            thread.join(3)
        with self._lock:
            if self._db:
                self._db.close()
            self._me = self._db = self._ws = self._pool = self._unsaved = None
            self._devices, self._threads, self._linked = {}, [], False
            self._online.clear()
            self._fresh.clear()
        self._release()

    def _keep_connected(self, stop, me):
        from websockets.exceptions import InvalidStatus
        delay = RETRY
        while not stop.is_set():
            began, ws, code = now(), None, None
            try:
                with _connect(me["relay"], f"/ws/group/{me['gid']}", f"auth.{me['my_id']}.{me['token']}") as ws:
                    try:
                        with self._lock:
                            if stop.is_set():
                                break
                            self._ws, self._lists_sent, self._lists_ok = ws, 0, 0
                            self._dialed_at = float("-inf")
                        self._push_devices()  # also applies a removal that was made offline
                        while True:
                            self._receive(ws.recv(decode=False))
                    finally:
                        with self._lock:
                            if self._ws is ws:
                                self._ws, self._linked = None, False
                                self._online.clear()
                                self._drop_all()
                                self._acked.notify_all()
            except InvalidStatus as e:
                code = e.response.status_code
            except Exception as e:
                code = ws and ws.close_code
                self._odd(e)
            if stop.is_set():
                break
            if code == 4001:  # the relay lets one in at a time, so trying again would only throw the other out
                self._broken = ("Another computer is using this computer's cloud identity. "
                                "Restart the dashboard to take it back.")
                break
            if now() - began >= 60:
                delay = RETRY
            self._why = {4003: "The relay refused this computer. It may have been removed.",
                         4004: "The relay no longer knows this group. Turn cloud access off and set it up again.",
                         4029: "The relay is limiting this computer. Trying again in a minute.",
                         4030: "Your devices reached the relay's daily limit. It starts again at 00:00 UTC.",
                         429: "The relay is busy. Trying again in a minute."}.get(code)
            if self._why:
                delay = DAILY_RETRY if code == 4030 else MAX_RETRY
            else:
                self._why = "The relay cannot be reached. Trying again."
            stop.wait(delay * (1 + random.random() / 4))
            delay = min(delay * 2, MAX_RETRY)

    @staticmethod
    def _odd(e):
        """Prints where an unexpected error happened, without its words, which could hold something private."""
        from websockets.exceptions import WebSocketException
        if not isinstance(e, (OSError, EOFError, WebSocketException)):
            traceback.print_tb(e.__traceback__)

    def _keep_listing(self, stop, wake):
        while not stop.is_set():
            try:
                self._tick()
            except Exception as e:
                self._odd(e)
            wake.wait(LIST_EVERY)
            wake.clear()

    def _tick(self):
        with self._lock:
            for s in [*self._live.values(), *self._pending.values()]:
                if s.silent():
                    self._drop(s)
            viewers = [s for s in self._live.values() if s.role == "viewer"]
            ping = [s for s in self._live.values() if s.role == "owner" and now() - s.pinged >= COMPUTER_PING]
            for s in ping:
                s.pinged = now()
            if now() - self._listed_at >= max(LIST_EVERY, LIST_SPACING * len(viewers)) - 0.5:
                self._listed_at = now()
            else:
                viewers = [s for s in viewers if s.listed is None]
        self._dial()
        for s in ping:
            self._tell(s, {"t": "ping"})
        if not viewers:
            return
        data = project(self._snapshot(1.0))
        digest = _digest(data)
        for s in viewers:
            if s.listed != digest and self._may_list() and self._tell(s, {"t": "sessions", "data": data}):
                s.listed = digest

    def _may_list(self):
        with self._lock:
            return len(self._frames) < LIST_BUDGET or now() - self._frames[0] >= 60

    # ---------- frames out ----------

    def _write(self, frame):
        """Call with _out held. False if the frame did not leave, or may not have."""
        with self._lock:
            ws = self._ws
            self._frames.append(now())
        if not ws:
            return False
        try:
            with _cut_after(ws, SEND_WITHIN):
                ws.send(json.dumps(frame))
            return True
        except Exception:  # the reader sees the broken link too, and starts again
            return False

    def _tell(self, session, message):
        """message may be a function: it then runs in sending order, so an older list can never follow a newer one."""
        with self._out:
            if session.closed:
                return False
            try:
                data = session.channel.encrypt(_dump(message() if callable(message) else message))
            except NoiseError:
                return False
            return self._write({"to": session.peer, "s": session.sid, "k": "m", "d": _b64(data)})

    def _push_devices(self, wait=0):
        """Gives the relay the whole device list. True if it left, and with wait only once the relay has said ok."""
        with self._out:
            with self._lock:
                ws = self._ws
                if not ws or not self._me or self._me["role"] != "owner":
                    return False
                rows = [{"id": self._me["my_id"], "role": "owner", "hash": _hash(self._me["token"])}]
                rows += [{"id": i, "role": d["role"], "hash": d["hash"]} for i, d in self._devices.items()]
                self._lists_sent += 1
                mine = self._lists_sent
            if not self._write({"t": "devices", "devices": rows}):
                return False
        with self._lock:
            return not wait or self._acked.wait_for(lambda: self._ws is not ws or self._lists_ok >= mine, wait) \
                and self._ws is ws

    def _roster(self, role):
        """For a viewer, every computer. For a further computer, every viewer."""
        with self._lock:
            me = self._me
            if not me:
                raise NoiseError("cloud is off")
            wanted = "host" if role == "viewer" else "viewer"
            rows = [{"id": i, "name": d["name"], "pub": _b64(d["pub"])}
                    for i, d in self._devices.items() if d["role"] == wanted]
            if role == "host":
                return {"t": "roster", "viewers": rows}
            mine = {"id": me["my_id"], "name": me["my_name"], "pub": _b64(_public(me["static_priv"]))}
            return {"t": "roster", "hosts": [mine] + rows}

    def _tell_rosters(self, roles=("viewer", "host")):
        with self._lock:
            sessions = [s for s in self._live.values() if s.role in roles]
        for s in sessions:
            self._tell(s, lambda s=s: self._roster(s.role))

    # ---------- frames in: everything here is hostile until it decrypts ----------

    def _receive(self, raw):
        frame = _parse(raw)
        if frame is None:
            return
        kind, peer = frame.get("t"), frame.get("from")
        if kind == "here" and isinstance(frame.get("ids"), list):
            with self._lock:
                self._online = {i for i in frame["ids"] if isinstance(i, str) and i in self._devices}
                self._linked, self._why = True, None
                self._redial = True  # the owner may have restarted, and then it no longer knows the session
            self._dial()
        elif kind == "gone" and isinstance(frame.get("id"), str):
            with self._lock:
                self._online.discard(frame["id"])
                self._drop(self._live.get(frame["id"]))
                self._drop(self._pending.get(frame["id"]))
        elif kind == "ok":
            with self._lock:
                self._lists_ok = min(self._lists_ok + 1, self._lists_sent)
                self._acked.notify_all()
        elif set(frame) == {"from", "s", "k", "d"} and _is(ID, peer) and _is(ID, frame["s"]) and isinstance(frame["d"], str):
            data = _unb64(frame["d"])
            if data is None or peer not in self._devices:
                return
            if frame["k"] == "1":
                self._answer_handshake(peer, frame["s"], data)
            elif frame["k"] == "2":
                self._finish_handshake(peer, frame["s"], data)
            elif frame["k"] == "m":
                self._decrypt(peer, frame["s"], data)

    def _answer_handshake(self, peer, sid, data):
        with self._lock:
            device, live = self._devices.get(peer), self._live.get(peer)
            if not device or device["role"] == "owner" or len(data) != 96 or live and live.sid == sid \
                    or not self._allow("handshake", peer, 10):
                return
            shake = noise.Responder(self._me["static_priv"], NO_PSK,
                                    _prologue("session", self._me["gid"], peer, self._me["my_id"], sid))
            try:
                if not hmac.compare_digest(shake.read(data), device["pub"]):
                    return
                reply, channel = shake.write()
            except NoiseError:
                return
            # Only pending: this may be a recording. The first hello that decrypts is the proof that it is not.
            self._drop(self._pending.get(peer))
            self._pending[peer] = _Session(peer, device, sid, channel)
        with self._out:
            self._write({"to": peer, "s": sid, "k": "2", "d": _b64(reply)})

    def _dial(self):
        """A further computer opens the session with the owner."""
        with self._lock:
            if not self._ws or not self._me or self._me["role"] != "host":
                return
            owner = self._me["owner_id"]
            if owner not in self._online or now() - self._dialed_at < 10 or owner in self._live and not self._redial:
                return
            self._dialed_at, self._redial = now(), False
            device, sid = self._devices[owner], secrets.token_hex(8)
            shake = noise.Initiator(self._me["static_priv"], device["pub"], NO_PSK,
                                    _prologue("session", self._me["gid"], self._me["my_id"], owner, sid))
            self._drop(self._pending.get(owner))
            self._pending[owner] = _Session(owner, device, sid, handshake=shake)
            first = shake.write()
        with self._out:
            self._write({"to": owner, "s": sid, "k": "1", "d": _b64(first)})

    def _finish_handshake(self, peer, sid, data):
        with self._lock:
            s = self._pending.get(peer)
            if not s or not s.handshake or s.sid != sid:
                return
            try:
                if s.silent() or len(data) != 48:
                    raise NoiseError("too late or wrong size")
                s.channel = s.handshake.read(data)
            except NoiseError:
                return self._drop(s)
            s.handshake = None
            self._promote(s)
        self._tell(s, {"t": "hello", "v": 1})

    def _promote(self, s):
        self._pending.pop(s.peer)
        self._drop(self._live.get(s.peer))
        self._live[s.peer] = s

    def _decrypt(self, peer, sid, data):
        with self._lock:
            s = next((s for s in (self._live.get(peer), self._pending.get(peer)) if s and s.sid == sid and s.channel), None)
            if not s:
                return
            if s.silent():  # held back by the relay, or this Mac slept: too old to act on
                return self._drop(s)
            try:
                message = _parse(s.channel.decrypt(data))
            except NoiseError:
                message = None
            if message is None:
                return self._drop(s)
            s.seen = now()
            known = self._live.get(peer) is s
            hello = not known and message == {"t": "hello", "v": 1} and type(message["v"]) is int
            if hello:
                self._promote(s)
            owner = self._me["role"] == "owner"
        if known:
            self.handle(s, message)
        elif hello:
            if owner:
                self._tell(s, lambda: self._roster(s.role))
                if peer in self._fresh:  # it knows the phones only from this moment, so they should try it again now
                    self._fresh.discard(peer)
                    self._tell_rosters(("viewer",))
            self._wake.set()
        else:
            if _is_new(message, "hello"):
                self._tell(s, {"t": "old"})
            self._drop(s)

    def handle(self, peer, message):
        """One decrypted message from a live session. Anything unexpected closes the session and does nothing else."""
        t = message.get("t")
        if t == "ping" and len(message) == 1 and peer.role != "owner":
            if now() - peer.ponged >= 10:  # one phone must not be able to use up the relay's limit for all
                peer.ponged = now()
                self._tell(peer, {"t": "pong"})
        elif t == "pong" and len(message) == 1 and peer.role == "owner":
            pass
        elif t == "send" and peer.role == "viewer":
            self._take_message(peer, message)
        elif t == "roster" and peer.role == "owner":
            self._take_roster(peer, message)
        elif t == "old" and len(message) == 1 and peer.role == "owner":
            self._drop(peer)
            self._why = OLD
        else:
            self._drop(peer)

    # ---------- sessions and devices ----------

    def _drop(self, s):
        with self._lock:
            if s:
                s.closed = True
                for table in (self._live, self._pending):
                    if table.get(s.peer) is s:
                        del table[s.peer]

    def _drop_all(self):
        for s in [*self._live.values(), *self._pending.values()]:
            self._drop(s)

    def _allow(self, what, peer, limit):
        """At most limit times a minute for each device."""
        times = self._hits.setdefault((what, peer), deque(maxlen=limit))
        if len(times) == limit and now() - times[0] < 60:
            return False
        times.append(now())
        return True

    def _lock_out(self, device):
        self._devices.pop(device, None)
        self._online.discard(device)
        self._fresh.discard(device)
        self._drop(self._live.get(device))
        self._drop(self._pending.get(device))
        for key in [k for k in self._hits if k[1] == device]:
            del self._hits[key]

    def _forget(self, device):
        self._db.execute("DELETE FROM device WHERE id = ?", (device,))
        self._db.execute("DELETE FROM sent WHERE device = ?", (device,))

    def _take_out(self, device):
        with self._lock:
            if not self._db:
                return
            self._lock_out(device)  # before the disk, which may be full
            try:
                with self._db:
                    self._forget(device)
                saved = True
            except sqlite3.Error:
                saved = False
        self._push_devices()
        self._tell_rosters()
        if not saved:
            raise CloudError("The device is locked out, but only until this dashboard restarts: that could not be saved. "
                             "Free some disk space, or turn cloud access off.")

    def _take_roster(self, peer, message):
        rows, found = message.get("viewers"), {}
        good = set(message) == {"t", "viewers"} and isinstance(rows, list) and len(rows) < MAX_DEVICES
        for row in rows if good else ():
            shaped = isinstance(row, dict) and set(row) == {"id", "name", "pub"} and all(isinstance(v, str) for v in row.values())
            pub = _unb64(row["pub"]) if shaped else None
            if not pub or len(pub) != 32 or not ID.fullmatch(row["id"]) or row["id"] in found \
                    or row["id"] in (self._me["my_id"], self._me["owner_id"]):
                good = False
                break
            found[row["id"]] = {"name": _clean(row["name"]), "role": "viewer", "pub": pub, "hash": None, "last": None}
        if not good:
            return self._drop(peer)
        with self._lock:
            if peer.closed or not self._db:
                return
            old = {i: d for i, d in self._devices.items() if d["role"] == "viewer"}
            gone = [i for i, d in old.items() if i not in found or not hmac.compare_digest(found[i]["pub"], d["pub"])]
            for i in gone:
                self._lock_out(i)
            for i, d in found.items():
                d["last"] = self._devices.get(i, d)["last"]
                self._devices[i] = d
            try:
                with self._db:
                    stored = [i for i, in self._db.execute("SELECT id FROM device")]
                    for i in {*gone, *(i for i in stored if i not in found)}:  # also what an earlier save missed
                        self._forget(i)
                    self._db.executemany("INSERT OR REPLACE INTO device VALUES (?, ?, 'viewer', ?, NULL, ?)",
                                         [(i, d["name"], d["pub"], d["last"]) for i, d in found.items()])
                self._unsaved = None
            except sqlite3.Error:
                if gone:
                    self._unsaved = ("A phone was removed, but that could not be saved here. It is locked out only until "
                                     "this dashboard restarts. Free some disk space, or turn cloud access off.")
                elif not self._unsaved:
                    self._unsaved = "The list of phones could not be saved. Free some disk space."

    # ---------- messages to sessions ----------

    def _take_message(self, peer, message):
        send_id, at, text, targets = (message.get(k) for k in ("sendId", "at", "text", "targets"))
        # at counts from the phone's hello, which came after began. So a relay that delays anything only adds to this.
        since = int((now() - peer.began) * 1000)
        if set(message) != {"t", "sendId", "at", "text", "targets"} or not _is(UUID, send_id) or not isinstance(text, str) \
                or type(at) is not int or not 0 <= at <= since + MAX_LATE * 1000 \
                or not isinstance(targets, list) or not 1 <= len(targets) <= 100 \
                or not all(isinstance(t, dict) and set(t) == {"tool", "id"} and t["tool"] in TOOLS
                           and _is(UUID, t["id"]) for t in targets):
            return self._drop(peer)
        targets = [{"tool": t["tool"], "id": t["id"]} for t in targets]
        digest = hashlib.sha256(json.dumps([text, [[t["tool"], t["id"]] for t in targets]]).encode()).hexdigest()
        key = (peer.peer, send_id)
        with self._lock:
            if not self._listed(peer):
                return
            if not self._allow("message", peer.peer, 30):  # repeats count here too, or their replies could flood the relay
                return self._drop(peer)
            try:
                row = self._db.execute("SELECT digest, reply FROM sent WHERE device = ? AND send_id = ?", key).fetchone()
                if row and row[0] != digest:
                    status, reply = 409, {"ok": False, "error": "That send was already used for a different message."}
                elif row and row[1]:
                    status, reply = json.loads(row[1])
                elif row and key in self._busy:
                    self._busy[key] = peer  # the phone reconnected: the answer goes to its new session
                    return
                elif row:
                    status, reply = 200, _results(targets, UNCLEAR)
                elif since - at > MAX_LATE * 1000:
                    status, reply = 408, {"ok": False, "error": "The message took too long to arrive. Nothing was sent."}
                elif len(self._busy) >= 20 or not self._allow("new message", peer.peer, 10):
                    status, reply = 429, {"ok": False, "error": "Too many messages at once. Wait a minute. Nothing was sent."}
                else:
                    with self._db:  # on disk before anything is sent, so a crash can never lead to a second delivery
                        self._db.execute("DELETE FROM sent WHERE at < ?", (time.time() - KEEP_SENT,))
                        self._db.execute("INSERT INTO sent VALUES (?, ?, ?, NULL, ?)", (*key, digest, time.time()))
                    job = self._pool.submit(self._deliver, peer, send_id, text, targets)
                    self._busy[key] = peer
                    job.add_done_callback(lambda job: job.cancelled() and self._busy.pop(key, None))
                    return
            except (sqlite3.Error, RuntimeError):  # RuntimeError: the pool has just been shut down
                status, reply = 500, {"ok": False, "error": "This computer could not save the message. Nothing was sent."}
        self._tell(peer, {"t": "sent", "sendId": send_id, "status": status, "reply": reply})

    def _listed(self, peer):
        """Call with _lock held. Whether this phone may still send, by the list as it is now."""
        device = self._devices.get(peer.peer)
        return bool(self._db and not self._stop.is_set() and device and device["role"] == "viewer"
                    and hmac.compare_digest(device["pub"], peer.pub))

    def _deliver(self, peer, send_id, text, targets):
        key = (peer.peer, send_id)
        try:
            answer = self._attempt(peer, send_id, text, targets)
        except Exception as e:
            traceback.print_tb(e.__traceback__)  # without the exception, whose words could include the message
            answer = 200, _results(targets, UNCLEAR)
        with self._lock:
            peer = self._busy.pop(key, peer)
            try:
                if self._db:
                    with self._db:
                        if answer:
                            self._db.execute("UPDATE sent SET reply = ? WHERE device = ? AND send_id = ?",
                                             (json.dumps(answer), *key))
                            self._db.execute("UPDATE sent SET reply = NULL WHERE device = ?1 AND reply IS NOT NULL AND rowid NOT IN "
                                             "(SELECT rowid FROM sent WHERE device = ?1 ORDER BY rowid DESC LIMIT ?2)",
                                             (peer.peer, KEEP_REPLIES))
                        else:
                            self._db.execute("DELETE FROM sent WHERE device = ? AND send_id = ?", key)
            except sqlite3.Error:
                pass  # the row stays without a reply, so a repeat is told that it is not clear
        if answer:
            self._tell(peer, {"t": "sent", "sendId": send_id, "status": answer[0], "reply": answer[1]})

    def _attempt(self, peer, send_id, text, targets):
        """(status, reply), or None if the phone was removed in the meantime and nothing was sent."""
        try:
            open_ = {(r["tool"], r["id"]) for r in self._snapshot(1.0)["sessions"] if r.get("canMessage") is True}
        except Exception as e:
            traceback.print_tb(e.__traceback__)
            return 200, _results(targets, "The sessions could not be read. Nothing was sent.")
        good = [t for t in targets if (t["tool"], t["id"]) in open_]
        reply = _results(targets, "This session cannot receive messages. Nothing was sent.")
        with self._lock:
            if not self._listed(peer):
                return None
            if good:
                self._devices[peer.peer]["last"] = time.time()
                try:
                    with self._db:
                        self._db.execute("UPDATE device SET last_send = ? WHERE id = ?", (time.time(), peer.peer))
                except sqlite3.Error:
                    pass  # only for show
                self._sending.append(peer.peer)
        if good:
            try:
                status, answer = self._send({"sendId": send_id, "text": text, "targets": good})
            finally:
                with self._lock:
                    self._sending.remove(peer.peer)
                    self._sent.notify_all()
            if status != 200:
                return status, answer
            done = {(r["tool"], r["id"]): r for r in answer["results"]}
            reply = {"results": [done.get((r["tool"], r["id"]), r) for r in reply["results"]]}
        return 200, reply

    # ---------- pairing: one straight line, and any surprise ends it and burns the code ----------

    def _begin(self, p, work, *args):
        def run():
            try:
                return work(p, *args)
            except (_PairFailed, CloudError) as e:
                error = str(e)
            except sqlite3.Error:
                error = "The new device could not be saved. Free some disk space, then start again with a new code."
            except Exception as e:
                self._odd(e)
                error = "The connection was cut. Start again with a new code."
            with self._lock:
                p.stage, p.error, p.code, p.url, p.qr, p.compare = "failed", error, None, None, None, None
        self._pair = p
        threading.Thread(target=run, daemon=True).start()

    @staticmethod
    def _pair_frame(ws, p):
        """The next frame, or None once the user has decided. Raises when the time is up or it was cancelled."""
        while True:
            if p.cancelled.is_set():
                raise _PairFailed("Cancelled.")
            if now() > p.until:
                raise _PairFailed("The time is up. Start again with a new code.")
            try:
                return _parse(ws.recv(timeout=0.2, decode=False)) or {}
            except TimeoutError:
                if p.approved is not None:
                    return None

    def _pair_data(self, ws, p, kind):
        frame = self._pair_frame(ws, p)
        data = _unb64(frame["d"]) if set(frame) == {"k", "d"} and frame["k"] == kind and isinstance(frame["d"], str) else None
        if data is None:
            raise _PairFailed("The other side sent something unexpected. Start again with a new code.")
        return data

    def _pair_owner(self, p, secret):
        slot, psk = noise.slot_and_psk(secret)
        with self._lock:
            if not self._me:
                raise _PairFailed("Cancelled.")
            relay, private = self._me["relay"], self._me["static_priv"]
        code = noise.pairing_code(secret, _public(private))
        url = f"{relay}/#p={code}" if p.role == "viewer" else None  # a computer cannot join with a link
        qr = url and _qr(url)
        with _connect(relay, f"/ws/pair/{slot}/host") as ws:
            with self._lock:  # only now, because the relay turns a code away until this side is waiting there
                p.stage, p.code, p.url, p.qr, p.until = "waiting", code, url, qr, now() + START_WITHIN

            def tell(kind, data):
                ws.send(json.dumps({"k": kind, "d": _b64(data)}))

            if self._pair_frame(ws, p) != {"t": "joined"}:
                raise _PairFailed("The relay did something unexpected. Start again with a new code.")
            tell("key", _public(private))
            first = self._pair_data(ws, p, "1")
            with self._lock:  # one attempt, good or bad, and the code is used up
                p.code = p.url = p.qr = None
                p.until += PAIR_WITHIN - START_WITHIN
            wrong = "The other side did not have the right code. Start again with a new code."
            shake = noise.Responder(private, psk, _prologue("pair", slot))
            try:
                key = shake.read(first)
                reply, channel = shake.write()
                tell("2", reply)
                # Until this decrypts, the other side has not shown that it knows the code.
                join = _parse(channel.decrypt(self._pair_data(ws, p, "m"))) or {}
            except NoiseError:
                raise _PairFailed(wrong) from None

            def whisper(message):
                tell("m", channel.encrypt(_dump(message)))

            if _is_new(join, "join"):
                whisper({"t": "old"})
                raise _PairFailed(OLD)
            if set(join) != {"t", "v", "role", "name", "hash"} or join["t"] != "join" or type(join["v"]) is not int \
                    or join["role"] not in ("viewer", "host") or not isinstance(join["name"], str) \
                    or not _is(HEX64, join["hash"]):
                raise _PairFailed(wrong)
            if join["role"] != p.role:
                whisper({"t": "role"})
                raise _PairFailed("That code was for a phone, but a computer used it. Nothing was added. "
                                  "Choose Add computer for that." if p.role == "viewer" else
                                  "That code was for a computer, but a phone or browser used it. Nothing was added. "
                                  "Choose Add phone for that.")
            with self._lock:
                p.name, p.compare = _clean(join["name"]), noise.compare_code(channel.h)
                p.stage = "confirm"
            if self._pair_frame(ws, p) is not None:
                raise _PairFailed("The other side sent something unexpected. Start again with a new code.")
            if not p.approved:
                whisper({"t": "denied"})
                raise _PairFailed("You rejected that device.")
            self._grant(p, key, join["hash"], whisper)

    def _grant(self, p, key, token_hash, whisper):
        device = secrets.token_hex(8)
        with self._lock:
            if self._pair is not p or not self._db:
                raise _PairFailed("Cancelled.")
            with self._db:
                self._db.execute("INSERT INTO device VALUES (?, ?, ?, ?, ?, NULL)", (device, p.name, p.role, key, token_hash))
            self._devices[device] = {"name": p.name, "role": p.role, "pub": key, "hash": token_hash, "last": None}
            if p.role == "host":
                self._fresh.add(device)
            grant = {"t": "grant", "gid": self._me["gid"], "id": device,
                     "owner": {"id": self._me["my_id"], "name": self._me["my_name"]}}
        try:
            if not self._push_devices(OK_WITHIN):
                raise _PairFailed("The relay did not accept the new device. Try again.")
            if p.cancelled.is_set():
                raise _PairFailed("Cancelled.")
            whisper(grant)
        except Exception:
            self._take_out(device)
            raise
        with self._lock:
            p.stage = "done"
        self._tell_rosters()

    def _pair_join(self, p, secret, code, name, relay):
        from websockets.exceptions import ConnectionClosed
        slot, psk = noise.slot_and_psk(secret)
        private, token = secrets.token_bytes(32), secrets.token_urlsafe(32)
        with _connect(relay, f"/ws/pair/{slot}/join") as ws:
            try:
                owner_pub = self._pair_data(ws, p, "key")
            except ConnectionClosed:
                raise _PairFailed("That code is wrong, used or too old. Get a new one.") from None
            if len(owner_pub) != 32 or not hmac.compare_digest(noise.pairing_code(secret, owner_pub), code):
                raise _PairFailed("The computer that answered is not the one that made this code. Nothing was shared.")
            shake = noise.Initiator(private, owner_pub, psk, _prologue("pair", slot))
            ws.send(json.dumps({"k": "1", "d": _b64(shake.write())}))
            try:
                channel = shake.read(self._pair_data(ws, p, "2"))
                join = {"t": "join", "v": 1, "role": "host", "name": name, "hash": _hash(token)}
                ws.send(json.dumps({"k": "m", "d": _b64(channel.encrypt(_dump(join)))}))
                with self._lock:
                    p.compare = noise.compare_code(channel.h)
                answer = _parse(channel.decrypt(self._pair_data(ws, p, "m"))) or {}
            except NoiseError:
                raise _PairFailed("The other side did not have the right code. Start again with a new code.") from None
        if answer == {"t": "denied"}:
            raise _PairFailed("The other computer said no.")
        if answer == {"t": "old"}:
            raise _PairFailed(OLD)
        if answer == {"t": "role"}:
            raise _PairFailed("That code is for a phone. On the other computer, choose Add computer and use that code here.")
        owner = answer.get("owner")
        if set(answer) != {"t", "gid", "id", "owner"} or answer["t"] != "grant" or not _is(HEX64, answer["gid"]) \
                or not _is(ID, answer["id"]) or not isinstance(owner, dict) or set(owner) != {"id", "name"} \
                or not _is(ID, owner["id"]) or owner["id"] == answer["id"] or not isinstance(owner["name"], str):
            raise _PairFailed("The other side sent something unexpected. Start again with a new code.")
        with self._commands:
            if self._pair is not p or self._me:
                raise _PairFailed("Cancelled.")
            self._create({"relay": relay, "gid": answer["gid"], "my_id": answer["id"], "my_name": name, "role": "host",
                          "static_priv": private, "token": token, "owner_id": owner["id"],
                          "owner_name": _clean(owner["name"]), "owner_pub": owner_pub})
            with self._lock:
                p.stage, p.name = "done", _clean(owner["name"])
            self._go()
