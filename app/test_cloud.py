"""Tests for cloud.py. Run: .venv/bin/python -m unittest -v test_cloud

The relay is a fake on 127.0.0.1 that enforces the real one's formats. Sessions and sends are invented.
"""
import ast
import base64
import hashlib
import io
import json
import os
import random
import re
import secrets
import socket
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import unittest
from contextlib import redirect_stderr
from unittest import mock

from websockets.exceptions import ConnectionClosed
from websockets.sync.client import connect
from websockets.sync.server import serve

import cloud
import noise
from test_server import Base, uid

P = cloud.PROTOCOL
REAL_NOW = cloud.now
HERE = os.path.dirname(os.path.abspath(__file__))


def until(check, message="timed out", timeout=5):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = check()
        if value:
            return value
        time.sleep(0.005)
    raise AssertionError(message)


def b64(data):
    return base64.b64encode(data).decode()


def row(n, **extra):
    return {"tool": "claude", "id": uid(n), "title": f"Title {n}", "project": "proj", "cwd": "/secret/cwd", "model": "m",
            "status": "idle", "inferred": False, "lastActivity": 6000.0, "startedAt": 1.0, "subagents": 0,
            "openUrl": "claude://secret", "folderMissing": False, "canMessage": True, "actions": ["stop"]} | extra


class Relay:
    """The relay's routes and rules, with every frame kept, and ways to misbehave."""

    def __init__(self):
        self.seen, self.groups, self.pairs, self.opened = [], {}, {}, []
        self.lock = threading.RLock()
        self.say_ok = True
        self.meddle = None  # (sender id, frame) -> True to swallow it
        self.meddle_pair = None  # (side, text) -> replacement text
        self.drip = False  # answer a new group one byte at a time, for ever
        self.gate = threading.Event()  # cleared: new sockets have to wait
        self.gate.set()
        self.server = serve(self.handle, "127.0.0.1", 0, compression=None, max_size=200_000, close_timeout=0.5,
                            select_subprotocol=lambda ws, offered: P if self.gate.wait(10) and P in offered else None)
        websocket = self.server.handler
        self.server.handler = lambda sock, addr: (self.create if sock.recv(4, socket.MSG_PEEK) == b"POST" else websocket)(sock, addr)
        self.url = "http://127.0.0.1:%d" % self.server.socket.getsockname()[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.thread.join(5)

    def create(self, sock, addr):
        with sock, sock.makefile("rb") as f:
            assert f.readline() == b"POST /api/groups HTTP/1.1\r\n"
            size = 0
            for line in iter(f.readline, b"\r\n"):
                if line.lower().startswith(b"content-length:"):
                    size = int(line.split(b":")[1])
            raw = f.read(size).decode()
            self.seen.append(raw)
            try:
                while self.drip:
                    sock.sendall(b"H")
                    time.sleep(0.05)
            except OSError:
                pass
            body = json.loads(raw)
            assert set(body) == {"id", "hash"} and re.fullmatch("[0-9a-f]{16}", body["id"]) and re.fullmatch("[0-9a-f]{64}", body["hash"])
            gid = secrets.token_hex(32)
            self.groups[gid] = {"devices": {body["id"]: {"role": "owner", "hash": body["hash"]}}, "socks": {}}
            reply = json.dumps({"gid": gid}).encode()
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(reply), reply))
        self.server.handler_threads.discard(threading.current_thread())  # or its shutdown() waits for this one for ever

    def handle(self, ws):
        offered = [p.strip() for p in ws.request.headers["Sec-WebSocket-Protocol"].split(",")]
        path = ws.request.path
        self.opened.append(path)
        self.seen.append(path)
        try:
            if path.startswith("/ws/group/"):
                self.group(ws, self.groups.get(path[10:]), offered)
            else:
                assert offered == [P]
                self.pair(ws, *re.fullmatch("/ws/pair/([0-9a-f]{32})/(host|join)", path).groups())
        except ConnectionClosed:
            pass

    def push(self, ws, frame):
        text = frame if isinstance(frame, (str, bytes)) else json.dumps(frame)
        if isinstance(text, str):
            self.seen.append(text)
        try:
            ws.send(text)
        except ConnectionClosed:
            pass

    def here(self, group, me):
        role = group["devices"][me]["role"]
        self.push(group["socks"][me], {"t": "here", "ids": [i for i in group["socks"] if group["devices"][i]["role"] != role]})

    def group(self, ws, group, offered):
        if group is None:
            return ws.close(4004)
        auth = re.fullmatch(r"auth\.([0-9a-f]{16})\.([A-Za-z0-9_-]{43})", offered[1]) if offered[0] == P and len(offered) == 2 else None
        me = auth and auth[1]
        if not me or group["devices"].get(me, {}).get("hash") != hashlib.sha256(auth[2].encode()).hexdigest():
            return ws.close(4003)
        role, count = group["devices"][me]["role"], 0
        with self.lock:
            old = group["socks"].get(me)
            group["socks"][me] = ws
            for i in [me] + [i for i in group["socks"] if group["devices"][i]["role"] != role]:
                self.here(group, i)
        if old:
            old.close(4001)
        try:
            for text in ws:
                self.seen.append(text)
                count += 1
                if count > 120:
                    return ws.close(4029)
                if len(text) > 90_000:
                    return ws.close(1009)
                frame = json.loads(text)
                if set(frame) == {"to", "s", "k", "d"}:
                    if not (re.fullmatch("[0-9a-f]{16}", frame["to"]) and re.fullmatch("[0-9a-f]{16}", frame["s"]) and frame["k"] in ("1", "2", "m")):
                        return ws.close(1008)
                    if self.meddle and self.meddle(me, frame):
                        continue
                    if frame["to"] not in group["devices"]:
                        continue
                    if group["devices"][frame["to"]]["role"] == role:
                        return ws.close(1008)
                    self.forward(group, me, frame)
                elif role == "owner" and set(frame) == {"t", "devices"} and frame["t"] == "devices":
                    new = {d["id"]: {"role": d["role"], "hash": d["hash"]} for d in frame["devices"]}
                    assert all(set(d) == {"id", "role", "hash"} for d in frame["devices"]) and len(new) == len(frame["devices"]) <= 20
                    assert [i for i, d in new.items() if d["role"] == "owner"] == [me]
                    if not self.say_ok:
                        continue
                    with self.lock:
                        gone = [group["socks"].pop(i) for i in list(group["socks"]) if new.get(i) != group["devices"][i]]
                        group["devices"] = new
                    for sock in gone:
                        sock.close(4003)
                    self.push(ws, {"t": "ok"})
                elif role == "owner" and frame == {"t": "delete"}:
                    self.groups = {g: v for g, v in self.groups.items() if v is not group}
                    for sock in list(group["socks"].values()):
                        sock.close(4004)
                    return
                else:
                    return ws.close(1008)
        except ConnectionClosed:
            pass
        finally:
            with self.lock:
                if group["socks"].get(me) is ws:
                    del group["socks"][me]
                    for i, sock in list(group["socks"].items()):
                        if group["devices"][i]["role"] != role:
                            self.push(sock, {"t": "gone", "id": me})

    def forward(self, group, me, frame):
        target = group["socks"].get(frame["to"])
        if target:
            self.push(target, {"from": me, "s": frame["s"], "k": frame["k"], "d": frame["d"]})

    def pair(self, ws, slot, side):
        sides = self.pairs.setdefault(slot, {})
        if side in sides or side == "join" and "host" not in sides:
            return ws.close(4009)
        sides[side] = ws
        if side == "join":
            self.push(sides["host"], {"t": "joined"})
        count = 0
        try:
            for text in ws:
                self.seen.append(text)
                count += 1
                frame = json.loads(text)
                if count > 8 or len(text) > 4096 or set(frame) != {"k", "d"} or frame["k"] not in ("key", "1", "2", "m"):
                    return ws.close(1008)
                if self.meddle_pair:
                    text = self.meddle_pair(side, text)
                if "join" in sides and "host" in sides:
                    self.push(sides["join" if side == "host" else "host"], text)
        except ConnectionClosed:
            pass
        finally:
            self.pairs.pop(slot, None)
            for other in sides.values():
                other.close()


class Phone:
    """A separate, minimal initiator, so cloud.py is not tested against itself."""

    def __init__(self, relay, role="viewer", name="Phone"):
        self.relay, self.role, self.name = relay, role, name
        self.private, self.token = secrets.token_bytes(32), secrets.token_urlsafe(32)
        self.pub = cloud._public(self.private)
        self.ws = self.pair_ws = self.gid = self.id = None
        self.links = {}

    def close(self):
        for ws in (self.ws, self.pair_ws):
            if ws:
                ws.close()

    def link(self, path, *protocols):
        return connect("ws" + self.relay.url[4:] + path, subprotocols=[P, *protocols], compression=None, close_timeout=0.5, legacy=True)

    # ----- pairing -----

    def begin(self, code, psk=None):
        secret, _ = noise.parse_code(code)
        slot, real = noise.slot_and_psk(secret)
        self.pair_ws = self.link(f"/ws/pair/{slot}/join")
        self.owner_pub = self.pair_get("key")
        self.shake = noise.Initiator(self.private, self.owner_pub, psk or real, f"{P}\npair\n{slot}".encode())
        self.pair_put("1", self.shake.write())
        self.second = self.pair_get("2")

    def pair_get(self, kind):
        frame = json.loads(self.pair_ws.recv(timeout=5))
        assert set(frame) == {"k", "d"} and frame["k"] == kind, frame
        return base64.b64decode(frame["d"])

    def pair_put(self, kind, data):
        self.pair_ws.send(json.dumps({"k": kind, "d": b64(data)}))

    def join(self, **changes):
        self.pair_channel = self.shake.read(self.second)
        message = {"t": "join", "v": 1, "role": self.role, "name": self.name,
                   "hash": hashlib.sha256(self.token.encode()).hexdigest()} | changes
        self.pair_put("m", self.pair_channel.encrypt(json.dumps(message).encode()))
        return noise.compare_code(self.pair_channel.h)

    def answer(self):
        return json.loads(self.pair_channel.decrypt(self.pair_get("m")))

    def granted(self):
        grant = self.answer()
        assert grant["t"] == "grant", grant
        self.gid, self.id, self.owner = grant["gid"], grant["id"], grant["owner"]
        return self

    # ----- the group -----

    def online(self):
        if self.ws:
            self.ws.close()
        self.links, self.inbox = {}, []
        self.ws = self.link(f"/ws/group/{self.gid}", f"auth.{self.id}.{self.token}")
        return self

    def put(self, to, s, k, data):
        self.ws.send(json.dumps({"to": to, "s": s, "k": k, "d": b64(data)}))

    def get(self, want, timeout=5):
        """The first frame that want() accepts; others are kept."""
        end = time.monotonic() + timeout
        while True:
            for i, frame in enumerate(self.inbox):
                if want(frame):
                    return self.inbox.pop(i)
            self.inbox.append(json.loads(self.ws.recv(timeout=max(0.001, end - time.monotonic()))))

    def shake_with(self, to, pub, private=None, sid=None):
        sid = sid or secrets.token_hex(8)
        shake = noise.Initiator(private or self.private, pub, bytes(32), "\n".join([P, "session", self.gid, self.id, to, sid]).encode())
        self.put(to, sid, "1", shake.write())
        return sid, shake

    def open(self, to=None, pub=None, hello=None):
        to, pub = to or self.owner["id"], pub or self.owner_pub
        self.get(lambda f: f.get("t") == "here" and to in f["ids"])
        sid, shake = self.shake_with(to, pub)
        reply = self.get(lambda f: f.get("s") == sid and f["k"] == "2")
        self.links[to] = sid, shake.read(base64.b64decode(reply["d"]))
        self.say(hello or {"t": "hello", "v": 1}, to)
        return self

    def say(self, message, to=None):
        to = to or self.owner["id"]
        sid, channel = self.links[to]
        self.put(to, sid, "m", channel.encrypt(message if isinstance(message, bytes) else json.dumps(message).encode()))

    def hear(self, kind, to=None, timeout=5):
        sid, channel = self.links[to or self.owner["id"]]
        while True:
            frame = self.get(lambda f: f.get("s") == sid and f["k"] == "m", timeout)
            message = json.loads(channel.decrypt(base64.b64decode(frame["d"])))
            if message["t"] == kind:
                return message

    def alive(self, to=None):
        self.say({"t": "ping"}, to)
        return self.hear("pong", to) == {"t": "pong"}


def message(n=1, text="hello there", ids=(1,), **extra):
    return {"t": "send", "sendId": uid(n), "at": 0, "text": text, "targets": [{"tool": "claude", "id": uid(i)} for i in ids]} | extra


class CloudBase(Base):
    def setUp(self):
        super().setUp()
        self.skew = 0
        for name, value in (("now", lambda: REAL_NOW() + self.skew), ("RETRY", 0.05), ("LIST_EVERY", 0.05), ("LIST_SPACING", 0.0)):
            self.patch(name, value)
        os.environ["NO_PROXY"] = "127.0.0.1"
        self.relay = Relay()
        self.addCleanup(self.relay.close)
        self.rows, self.sent, self.snapshots = [row(1), row(2)], [], 0
        self.on_send = self.on_snapshot = None
        self.a = self.make("a")

    def patch(self, name, value):
        patch = mock.patch.object(cloud, name, value)
        patch.start()
        self.addCleanup(patch.stop)

    def snapshot(self, max_age):
        self.snapshots += 1
        if self.on_snapshot:
            self.on_snapshot()
        return {"generatedAt": time.time(), "sources": [{"tool": "claude", "ok": True, "total": 2, "note": None}],
                "sessions": [dict(r) for r in self.rows]}

    def send(self, body):
        self.sent.append(body)
        if self.on_send:
            self.on_send()
        return 200, {"results": [{"tool": t["tool"], "id": t["id"], "ok": True, "error": None} for t in body["targets"]]}

    def make(self, folder, relay=None):
        c = cloud.Cloud(self.snapshot, self.send, os.path.join(self.tmp, folder), self.relay.url if relay is None else relay)
        self.addCleanup(c.stop)
        return c

    def restart(self, folder="a"):
        self.a.stop()
        self.a = self.make(folder)
        self.a.start()
        self.connected(self.a)

    def connected(self, c):
        until(lambda: c.status()["state"] == "on", "never connected")

    def on(self):
        self.a.command({"action": "on", "name": "Desk"})
        self.connected(self.a)

    def stage(self, wanted, c=None):
        c = c or self.a
        until(lambda: (c.status()["pair"] or {}).get("stage") == wanted, f"never {wanted}: {c.status()['pair']}")
        return c.status()["pair"]

    def code(self, role="viewer"):
        self.a.command({"action": "pair", "role": role})
        return self.stage("waiting")["code"]

    def phone(self, role="viewer", **extra):
        phone = Phone(self.relay, role, **extra)
        self.addCleanup(phone.close)
        return phone

    def paired(self, role="viewer", **extra):
        if not self.a.status()["role"]:
            self.on()
        phone = self.phone(role, **extra)
        phone.begin(self.code(role))
        compare = phone.join()
        self.assertEqual(self.stage("confirm")["compare"], compare)
        self.a.command({"action": "approve", "compare": compare})
        phone.granted()
        self.stage("done")
        return phone

    def ready(self, role="viewer"):
        phone = self.paired(role).online().open()
        until(lambda: phone.id in self.a._live)
        return phone

    def inject(self, frame, c=None):
        c = c or self.a
        self.relay.push(self.relay.groups[c._me["gid"]]["socks"][c._me["my_id"]], frame)

    def db(self, folder="a"):
        return os.path.join(self.tmp, folder, "cloud.db")


class Setup(CloudBase):
    def test_off_by_default_opens_no_socket_and_imports_nothing(self):
        script = ("import socket, sys, threading, cloud\n"
                  "def no(*a, **k): raise AssertionError('socket')\n"
                  "socket.socket = socket.create_connection = no\n"
                  "c = cloud.Cloud(no, no, sys.argv[1], 'https://relay.example')\n"
                  "c.start()\n"
                  "print(c.status()['state'], threading.active_count(), [m for m in ('websockets', 'segno', 'server') if m in sys.modules])\n"
                  "c.stop()\n")
        folder = os.path.join(self.tmp, "none")
        out = subprocess.run([sys.executable, "-B", "-c", script, folder], cwd=HERE, capture_output=True, text=True)
        self.assertEqual((out.stdout, out.stderr), ("off 1 []\n", ""))
        self.assertFalse(os.path.exists(folder))

    def test_connector_cannot_reach_actions(self):
        with open(cloud.__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        imported, words = set(), set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module.split(".")[0])
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                words.add(node.value)
            elif isinstance(node, ast.Name):
                self.assertNotIn(node.id, ("exec", "eval", "__import__", "compile", "globals"))
        self.assertFalse(imported & {"server", "subprocess", "importlib_metadata", "ctypes", "runpy"})
        self.assertFalse(words & {"stop", "resume", "archive", "server", "actions", "cwd", "openUrl", "/api/action"})
        for kind in ("action", "stop", "resume", "archive"):
            phone = self.ready()
            phone.say({"t": kind, "tool": "claude", "id": uid(1), "action": "stop"})
            until(lambda: phone.id not in self.a._live, "the session stayed open")
        self.assertEqual(self.sent, [])

    def test_projection_has_only_allowed_fields_and_fits(self):
        rows = [row(1, title="t" * 500, project="p" * 500)] + [row(n, status="recent", title="\u4e2d" * 300) for n in range(2, 90)]
        out = cloud.project({"generatedAt": 1.0, "sources": [{"tool": "x", "ok": True, "total": 1, "note": None, "path": "/secret"}],
                             "sessions": rows})
        self.assertEqual(len(out["sessions"]), 51)
        self.assertFalse(out["truncated"])
        self.assertEqual({k for r in out["sessions"] for k in r}, set("tool id title project model status inferred lastActivity subagents canMessage".split()))
        self.assertEqual((len(out["sessions"][0]["title"]), len(out["sessions"][0]["project"])), (200, 100))
        self.assertNotIn(b"secret", cloud._dump(out))
        out = cloud.project({"generatedAt": 1.0, "sources": [], "sessions": [row(n, title="\u4e2d\ud800" * 100) for n in range(300)]})
        self.assertTrue(out["truncated"])
        self.assertGreater(len(out["sessions"]), 50)
        self.assertLessEqual(len(cloud._dump(out)), 60_000)
        self.assertEqual([r["id"] for r in out["sessions"]], [uid(n) for n in range(len(out["sessions"]))])

    def test_database_is_private_and_symlink_refused(self):
        self.on()
        self.assertEqual(stat.S_IMODE(os.stat(self.db()).st_mode), 0o600)
        self.a.stop()
        os.chmod(self.db(), 0o644)
        c = self.make("a")
        c.start()
        self.assertEqual(c.status()["state"], "unavailable")
        with self.assertRaises(cloud.CloudError):
            c.command({"action": "pair", "role": "viewer"})
        os.chmod(self.db(), 0o600)
        os.mkdir(os.path.join(self.tmp, "b"))
        os.symlink(self.db(), self.db("b"))
        b = self.make("b")
        b.start()
        self.assertEqual(b.status()["state"], "unavailable")
        opened = len(self.relay.opened)
        with self.assertRaises(cloud.CloudError):
            b.command({"action": "on", "name": "x"})
        self.assertEqual(len(self.relay.opened), opened)

    def test_existing_settings_are_never_overwritten(self):
        self.on()
        self.a.stop()
        with open(self.db(), "rb") as f:
            before = f.read()
        late = self.make("a")  # its start() ran before the other dashboard set cloud up
        with self.assertRaises(cloud.CloudError):
            late.command({"action": "on", "name": "x"})
        with open(self.db(), "rb") as f:
            self.assertEqual(f.read(), before)

    def test_off_erases_keys(self):
        phone = self.ready()
        with open(self.db(), "rb") as f:
            self.assertIn(self.a._me["static_priv"], f.read())
        self.a.command({"action": "off"})
        self.assertEqual(os.listdir(os.path.join(self.tmp, "a")), ["cloud.lock"])
        self.assertEqual((self.a.status()["state"], self.a._me, self.a._devices), ("off", None, {}))
        until(lambda: not self.relay.groups, "the relay kept the group")
        with self.assertRaises(ConnectionClosed):
            phone.hear("pong", timeout=3)
        self.on()
        self.assertEqual(self.a.status()["devices"], [])

    def test_status_has_the_same_fields_in_every_state(self):
        fields = {"state", "why", "command", "relay", "role", "me", "owner", "devices", "pair"}
        off = self.a.status()
        self.on()
        second = self.make("a")
        second.start()
        for state, status in (("off", off), ("on", self.a.status()), ("unavailable", second.status())):
            self.assertEqual((status["state"], set(status), status["command"]), (state, fields, None))

    def test_only_one_dashboard_runs_the_link(self):
        self.on()
        second = self.make("a")
        second.start()
        self.assertEqual(second.status()["state"], "unavailable")
        with self.assertRaises(cloud.CloudError):
            second.command({"action": "off"})
        self.assertTrue(os.path.exists(self.db()))
        self.assertEqual(self.a.status()["state"], "on")

    def test_relay_address_must_be_https(self):
        for url in ("", "http://relay.example", "https://a.example/path", "https://u:p@a.example", "ftp://x", "http://127.0.0.1.evil.example"):
            with self.subTest(url=url), self.assertRaises(cloud.CloudError):
                self.make("c", url).command({"action": "on", "name": "x"})
        self.assertFalse(os.path.exists(self.db("c")))

    def test_token_hash_is_of_the_text_as_sent(self):
        phone = self.ready()
        me = self.a._me
        self.assertRegex(me["token"], r"\A[\w-]{43}\Z")
        first = json.loads(self.relay.seen[0])
        self.assertEqual(first, {"id": me["my_id"], "hash": hashlib.sha256(me["token"].encode("ascii")).hexdigest()})
        listed = [json.loads(t) for t in self.relay.seen if t.startswith('{"t": "devices"')][-1]["devices"]
        self.assertEqual(listed, [{"id": me["my_id"], "role": "owner", "hash": first["hash"]},
                                  {"id": phone.id, "role": "viewer", "hash": hashlib.sha256(phone.token.encode()).hexdigest()}])

    def test_replaced_connection_is_not_fought_over(self):
        self.on()
        until(lambda: self.relay.groups[self.a._me["gid"]]["socks"])
        opened = len(self.relay.opened)
        self.relay.groups[self.a._me["gid"]]["socks"][self.a._me["my_id"]].close(4001)
        until(lambda: self.a.status()["state"] == "unavailable")
        time.sleep(0.3)
        self.assertEqual(len(self.relay.opened), opened)
        self.assertTrue(os.path.exists(self.db()))

    def test_refusal_by_the_relay_erases_nothing_and_backs_off(self):
        self.on()
        opened = len(self.relay.opened)
        self.relay.groups[self.a._me["gid"]]["socks"][self.a._me["my_id"]].close(4003)
        until(lambda: "removed" in (self.a.status()["why"] or ""))
        time.sleep(0.3)
        self.assertEqual((len(self.relay.opened), self.a.status()["state"]), (opened, "connecting"))
        self.assertTrue(os.path.exists(self.db()))

    def test_lost_connection_comes_back(self):
        phone = self.ready()
        self.relay.groups[self.a._me["gid"]]["socks"][self.a._me["my_id"]].close(1012)
        until(lambda: self.relay.opened.count("/ws/group/" + self.a._me["gid"]) >= 3)
        self.connected(self.a)
        self.assertTrue(phone.online().open().alive())

    def test_a_relay_that_stops_reading_cannot_block_for_ever(self):
        self.patch("SEND_WITHIN", 0.3)
        gate = threading.Event()
        deaf = serve(lambda ws: gate.wait(20), "127.0.0.1", 0, compression=None, ping_interval=None, close_timeout=0.2)
        thread = threading.Thread(target=deaf.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(deaf.shutdown)
        self.addCleanup(gate.set)
        with cloud._connect("http://127.0.0.1:%d" % deaf.socket.getsockname()[1], "/x") as self.a._ws:
            begun = time.monotonic()
            while self.a._write({"d": "x" * 80_000}):
                self.assertLess(time.monotonic() - begun, 10)
            self.assertLess(time.monotonic() - begun, 10)
        self.a._ws = None


    def test_relay_that_drips_its_answer_holds_nothing_up(self):
        self.relay.drip = True
        self.addCleanup(setattr, self.relay, "drip", False)
        self.patch("CREATE_WITHIN", 0.5)
        begun = time.monotonic()
        with self.assertRaisesRegex(cloud.CloudError, "too long"):
            self.a.command({"action": "on", "name": "x"})
        self.assertLess(time.monotonic() - begun, 3)

        self.patch("CREATE_WITHIN", 30)
        for leave in (lambda: self.a.command({"action": "off"}), self.a.stop):
            errors, seen = [], len(self.relay.seen)

            def turn_on():
                try:
                    self.a.command({"action": "on", "name": "x"})
                except cloud.CloudError as e:
                    errors.append(str(e))
            thread = threading.Thread(target=turn_on, daemon=True)
            thread.start()
            until(lambda: len(self.relay.seen) > seen)
            begun = time.monotonic()
            try:
                leave()
            except cloud.CloudError as e:
                self.assertIn("already off", str(e))
            thread.join(5)
            self.assertLess(time.monotonic() - begun, 3)
            self.assertEqual((errors, self.a.status()["state"]), (["Cancelled."], "off"))
        self.assertFalse(os.path.exists(self.db()))

    def test_daily_limit_is_named_and_waited_out(self):
        self.on()
        opened = len(self.relay.opened)
        self.relay.groups[self.a._me["gid"]]["socks"][self.a._me["my_id"]].close(4030)
        until(lambda: "daily limit" in (self.a.status()["why"] or ""))
        time.sleep(0.3)
        self.assertEqual((len(self.relay.opened), self.a.status()["state"]), (opened, "connecting"))


class Privacy(CloudBase):
    def test_relay_sees_no_plaintext(self):
        words = ["canary-title", "canary-project", "canary-phone", "canary-desk", "canary-text", "canary-laptop", "canary-model"]
        self.rows = [row(1, title=words[0], project=words[1], model=words[6])]
        self.a.command({"action": "on", "name": words[3]})
        self.connected(self.a)
        phone = self.paired(name=words[2]).online().open()
        self.assertEqual(phone.hear("sessions")["data"]["sessions"][0]["title"], words[0])
        phone.say(message(text=words[4]))
        self.assertEqual(phone.hear("sent")["reply"]["results"][0]["ok"], True)
        self.assertEqual(self.sent[0]["text"], words[4])
        self.assertEqual(self.a.status()["devices"][0]["name"], words[2])
        b = self.make("b")
        b.command({"action": "join", "code": self.code("host"), "name": words[5]})
        self.a.command({"action": "approve", "compare": self.stage("confirm")["compare"]})
        self.stage("done", b)
        self.assertGreater(len(self.relay.seen), 15)
        for text in list(self.relay.seen):
            parts = [text.encode()]
            if text.startswith("{") and "d" in json.loads(text):
                parts.append(base64.b64decode(json.loads(text)["d"]))
            for word in words + [uid(1)]:
                for part in parts:
                    self.assertNotIn(word.encode(), part)

    def test_secrets_stay_out_of_status_and_repr(self):
        phone = self.ready()
        code = self.code()
        self.assertEqual(json.dumps(self.a.status()).count(code), 2)  # the code and its link
        other = self.phone()
        other.begin(code)
        other.join()
        self.stage("confirm")
        me = self.a._me
        shown = json.dumps(self.a.status()) + repr(self.a) + repr(self.a._live) + repr(self.a._pair)
        for secret in (code, me["token"], me["static_priv"].hex(), b64(me["static_priv"]), phone.token, me["gid"]):
            self.assertNotIn(secret, shown)

    def test_unexpected_errors_print_no_words(self):
        phone = self.ready()

        def fail():
            raise ValueError("private-words")
        self.on_send = fail
        with redirect_stderr(io.StringIO()) as err:
            phone.say(message(text="private-text"))
            self.assertEqual(phone.hear("sent")["reply"]["results"][0]["error"], cloud.UNCLEAR)
        self.assertNotIn("private-words", re.sub('raise ValueError.*', "", err.getvalue()))
        self.assertNotIn("private-text", err.getvalue())


class Access(CloudBase):
    def test_removed_device_cannot_handshake_or_send_even_if_relay_forwards_it(self):
        phone = self.ready()
        self.assertTrue(phone.alive())
        group = self.relay.groups[self.a._me["gid"]]
        keep = dict(group["devices"])
        sid, channel = phone.links[phone.owner["id"]]
        self.a.command({"action": "remove", "id": phone.id})
        self.assertEqual((self.a.status()["devices"], self.a._live), ([], {}))
        until(lambda: phone.id not in group["devices"])
        group["devices"] = keep
        self.inject({"from": phone.id, "s": sid, "k": "m", "d": b64(channel.encrypt(json.dumps(message()).encode()))})
        phone.online()
        phone.shake_with(phone.owner["id"], phone.owner_pub)
        with self.assertRaises(TimeoutError):
            phone.get(lambda f: f.get("k") == "2", 0.3)
        self.assertEqual((self.sent, self.a._pending, self.a._live), ([], {}, {}))
        self.restart()
        self.assertEqual(self.a.status()["devices"], [])

    def test_removal_between_receipt_and_delivery_blocks_send(self):
        phone = self.ready()
        checked = threading.Event()

        def remove():
            if threading.current_thread().name.startswith("cloud-send"):
                self.on_snapshot = None
                self.a.command({"action": "remove", "id": phone.id})
                checked.set()
        self.on_snapshot = remove
        phone.say(message())
        self.assertTrue(checked.wait(5))
        until(lambda: not self.a._busy)
        self.assertEqual(self.sent, [])

    def test_removal_that_cannot_be_saved_still_locks_out(self):
        phone = self.ready()
        self.a._db.execute("PRAGMA query_only = 1")
        with self.assertRaisesRegex(cloud.CloudError, "could not be saved"):
            self.a.command({"action": "remove", "id": phone.id})
        self.assertEqual((self.a._live, self.a._devices), ({}, {}))

    def test_removal_waits_for_a_message_on_its_way_or_says_that_it_may_arrive(self):
        for wait, words in ((5, None), (0.2, "may still arrive")):
            with self.subTest(wait=wait):
                self.patch("REMOVE_WAIT", wait)
                phone, release, events = self.ready(), threading.Event(), []
                self.addCleanup(release.set)

                def deliver():
                    release.wait(10)
                    events.append("delivered")
                self.on_send, before = deliver, len(self.sent)
                phone.say(message())
                until(lambda: len(self.sent) > before)
                if words is None:
                    threading.Timer(0.3, release.set).start()
                try:
                    self.a.command({"action": "remove", "id": phone.id})
                    self.assertIsNone(words)
                except cloud.CloudError as e:
                    self.assertIn(words or "nothing", str(e))
                events.append("reported")
                self.assertNotIn(phone.id, self.a._devices)
                release.set()
                until(lambda: not self.a._busy)
                self.assertEqual(events, ["delivered", "reported"] if words is None else ["reported", "delivered"])

    def test_computer_role_cannot_send(self):
        host = self.ready("host")
        self.assertTrue(host.alive())
        host.say(message())
        until(lambda: host.id not in self.a._live, "the session stayed open")
        self.assertEqual(self.sent, [])

    def test_viewer_cannot_change_the_roster(self):
        phone = self.ready()
        phone.say({"t": "roster", "viewers": []})
        until(lambda: phone.id not in self.a._live)
        self.assertEqual(len(self.a.status()["devices"]), 1)

    def test_device_id_with_another_key_is_refused(self):
        first, second = self.paired(), self.paired()
        first.online()
        first.get(lambda f: f.get("t") == "here")
        first.shake_with(first.owner["id"], first.owner_pub, private=second.private)
        first.shake_with(first.owner["id"], first.owner_pub, private=secrets.token_bytes(32))
        with self.assertRaises(TimeoutError):
            first.get(lambda f: f.get("k") == "2", 0.3)
        self.assertEqual((self.a._live, self.a._pending), ({}, {}))
        self.assertTrue(first.online().open().alive())  # the right key still works

    def test_recorded_session_replayed_after_restart_does_nothing(self):
        phone = self.ready()
        phone.say(message())
        phone.hear("sent")
        recorded = [json.loads(t) for t in self.relay.seen if '"from": "%s"' % phone.id in t]
        self.assertGreaterEqual(len(recorded), 3)
        self.a._me and self.assertEqual(len(self.sent), 1)
        phone.close()
        self.restart()
        with sqlite3.connect(self.db()) as db:  # so that only the fresh keys can stop it
            db.execute("DELETE FROM sent")
        db.close()
        for frame in recorded:
            self.inject(frame)
        until(lambda: phone.id not in self.a._pending and ("handshake", phone.id) in self.a._hits)
        self.assertEqual((len(self.sent), self.a._live), (1, {}))

    def test_replayed_first_message_keeps_live_session(self):
        phone = self.ready()
        live = self.a._live[phone.id]
        first = next(json.loads(t) for t in self.relay.seen if '"from": "%s"' % phone.id in t and '"k": "1"' in t)
        self.inject(first)
        other = phone.shake_with(phone.owner["id"], phone.owner_pub)[0]
        until(lambda: phone.id in self.a._pending)
        self.assertEqual(self.a._pending[phone.id].sid, other)
        self.assertTrue(phone.alive())
        self.assertIs(self.a._live[phone.id], live)

    def test_handshakes_are_limited(self):
        phone = self.paired().online()
        for _ in range(14):
            phone.shake_with(phone.owner["id"], phone.owner_pub)
        for _ in range(10):
            phone.get(lambda f: f.get("k") == "2")
        with self.assertRaises(TimeoutError):
            phone.get(lambda f: f.get("k") == "2", 0.3)

    def test_silent_session_expires_including_sleep(self):
        with mock.patch("time.clock_gettime", return_value=5.0) as clock:
            self.assertEqual(REAL_NOW(), 5.0)
        clock.assert_called_with(time.CLOCK_MONOTONIC)
        self.patch("LIST_EVERY", 100)  # so that the frame itself is checked, not the sweep
        phone = self.ready()
        self.skew = 74
        self.assertTrue(phone.alive())
        self.skew += 76
        phone.say(message())
        until(lambda: phone.id not in self.a._live)
        self.assertEqual(self.sent, [])
        phone.online().open()
        until(lambda: phone.id in self.a._live)
        self.skew += 76
        self.a._tick()
        self.assertEqual(self.a._live, {})

    def test_held_hello_is_too_old(self):
        phone = self.paired().online()
        phone.get(lambda f: f.get("t") == "here")
        sid, shake = phone.shake_with(phone.owner["id"], phone.owner_pub)
        phone.links[phone.owner["id"]] = sid, shake.read(base64.b64decode(phone.get(lambda f: f.get("k") == "2")["d"]))
        self.skew = 76
        phone.say({"t": "hello", "v": 1})
        until(lambda: phone.id not in self.a._pending)
        self.assertEqual(self.a._live, {})

    def test_wrong_messages_close_the_session_and_do_nothing(self):
        bad = [b"[]", b"nonsense", b"\xff", {"t": "nope"}, {"t": ["send"]}, {"t": "hello", "v": 1}, {"t": "ping", "x": 1}, {"t": "pong"},
               message(extra=1), message(sendId="x"), message(sendId=uid(1).upper() + "A"), message(text=None), message(targets=[]),
               message(targets={}), message(targets=[{"tool": "claude", "id": uid(1), "cwd": "/"}]), message(targets=[["claude", uid(1)]]),
               message(targets=[{"tool": 1, "id": uid(1)}]), message(targets=[{"tool": "claude", "id": "../x"}]),
               message(targets=[{"tool": "claude", "id": uid(1)}, {"tool": "nope", "id": uid(2)}]), message(targets=[{"tool": ["claude"], "id": uid(1)}]),
               *(message(at=at) for at in (None, "0", True, 0.0, -1, 10**30, 200_000, [])),
               {k: v for k, v in message().items() if k != "at"},
               message(ids=range(101)), {"t": "roster", "viewers": []}, {"t": "old"}]
        phone = self.paired()
        for item in bad:
            with self.subTest(item=str(item)[:80]):
                self.a._hits.clear()
                phone.online().open()
                until(lambda: phone.id in self.a._live)
                phone.say(item)
                until(lambda: phone.id not in self.a._live, "the session stayed open")
        self.assertEqual(self.sent, [])

    def test_newer_protocol_is_told_to_update(self):
        phone = self.paired().online().open(hello={"t": "hello", "v": 2})
        self.assertEqual(phone.hear("old"), {"t": "old"})
        self.assertEqual(self.a._live, {})


class Messages(CloudBase):
    def ask(self, phone, **extra):
        phone.say(message(**extra))
        reply = phone.hear("sent")
        self.assertEqual((set(reply), reply["sendId"]), ({"t", "sendId", "status", "reply"}, uid(extra.get("n", 1))))
        return reply["status"], reply["reply"]

    def test_send_passes_only_checked_fields_and_reachable_rows(self):
        self.rows = [row(1), row(2, canMessage=False), row(3, canMessage="yes")]
        phone = self.ready()
        status, reply = self.ask(phone, ids=(2, 1, 3, 4))
        self.assertEqual(self.sent, [{"sendId": uid(1), "text": "hello there", "targets": [{"tool": "claude", "id": uid(1)}]}])
        self.assertEqual((status, [r["id"] for r in reply["results"]], [r["ok"] for r in reply["results"]]),
                         (200, [uid(2), uid(1), uid(3), uid(4)], [False, True, False, False]))
        self.assertTrue(all(r["ok"] or r["error"].endswith("Nothing was sent.") for r in reply["results"]))
        self.assertAlmostEqual(self.a.status()["devices"][0]["lastSend"], time.time(), delta=5)
        self.ask(phone, n=2, ids=(2,))
        self.assertEqual(len(self.sent), 1)

    def test_retry_after_restart_delivers_once(self):
        phone = self.ready()
        first = self.ask(phone)
        self.assertEqual(self.ask(phone), first)
        self.restart()
        phone.online().open()
        self.assertEqual(self.ask(phone), first)
        self.assertEqual(len(self.sent), 1)
        with open(self.db(), "rb") as f:
            self.assertNotIn(b"hello there", f.read())

    def test_crash_mid_send_reports_unclear_and_never_resends(self):
        phone, release = self.ready(), threading.Event()
        self.addCleanup(release.set)
        self.on_send = lambda: release.wait(10)
        phone.say(message())
        until(lambda: self.sent)
        self.restart()
        self.on_send = None
        phone.online().open()
        for _ in range(2):
            self.assertEqual(self.ask(phone), (200, {"results": [{"tool": "claude", "id": uid(1), "ok": False, "error": cloud.UNCLEAR}]}))
        self.assertEqual(len(self.sent), 1)

    def test_retry_while_still_sending_gets_the_one_answer(self):
        phone, release = self.ready(), threading.Event()
        self.addCleanup(release.set)
        self.on_send = lambda: release.wait(10)
        phone.say(message())
        until(lambda: self.sent)
        phone.online().open()
        until(lambda: phone.id in self.a._live)
        phone.say(message())
        until(lambda: self.a._busy.get((phone.id, uid(1))) is self.a._live[phone.id])
        release.set()
        self.assertTrue(phone.hear("sent")["reply"]["results"][0]["ok"])
        self.assertEqual(len(self.sent), 1)

    def test_same_send_id_other_text_is_409(self):
        phone = self.ready()
        self.ask(phone)
        self.assertEqual(self.ask(phone, text="other")[0], 409)
        self.assertEqual(self.ask(phone, ids=(2,))[0], 409)
        self.assertEqual(len(self.sent), 1)

    def test_message_that_took_over_75_seconds_is_refused_before_anything_is_recorded(self):
        self.patch("LIST_EVERY", 100)
        phone = self.ready()

        def rows():
            return self.a._db.execute("SELECT count(*) FROM sent").fetchone()[0]
        for n, late, status in ((1, 70, 200), (2, 80, 408), (3, 7200, 408)):
            with self.subTest(late=late):
                sid, channel = phone.links[phone.owner["id"]]
                at = int((cloud.now() - self.a._live[phone.id].began) * 1000)
                held = channel.encrypt(json.dumps(message(n, at=at)).encode())
                for _ in range(late // 60):  # the relay lets the phone's older frames through slowly, so the session never looks silent
                    self.skew += 60
                    self.a._live[phone.id].seen = cloud.now()
                self.skew += late % 60
                before = rows()
                self.inject({"from": phone.id, "s": sid, "k": "m", "d": b64(held)})
                reply = phone.hear("sent")
                self.assertEqual((reply["sendId"], reply["status"]), (uid(n), status))
                self.assertEqual(rows() - before, status == 200)
        self.assertEqual(reply["reply"]["error"], "The message took too long to arrive. Nothing was sent.")
        self.assertEqual([b["sendId"] for b in self.sent], [uid(1)])
        self.assertEqual(self.ask(phone, n=1, at=0)[0], 200)  # a late repeat still gets the true, recorded result
        self.assertEqual(len(self.sent), 1)

    def test_a_delayed_handshake_or_hello_gains_the_relay_nothing(self):
        self.patch("LIST_EVERY", 100)
        phone = self.paired().online()
        phone.get(lambda f: f.get("t") == "here")
        sid, shake = phone.shake_with(phone.owner["id"], phone.owner_pub)
        second = phone.get(lambda f: f.get("k") == "2")  # held for 70 s on its way to the phone, whose count starts only then
        self.skew += 70
        phone.links[phone.owner["id"]] = sid, shake.read(base64.b64decode(second["d"]))
        phone.say({"t": "hello", "v": 1})
        until(lambda: phone.id in self.a._live)
        self.assertEqual(self.ask(phone, at=0)[0], 200)
        self.skew += 10  # so only 5 more seconds are left for a message, not 75
        self.assertEqual(self.ask(phone, n=2, at=0)[0], 408)
        self.assertEqual(len(self.sent), 1)

    def test_only_the_newest_replies_are_kept_and_an_old_send_is_never_repeated(self):
        self.patch("KEEP_REPLIES", 3)
        phone, other = self.ready(), self.ready()
        self.ask(other)
        first = [self.ask(phone, n=n) for n in range(1, 7)]
        kept = self.a._db.execute("SELECT send_id FROM sent WHERE reply IS NOT NULL AND device = ?", (phone.id,)).fetchall()
        self.assertEqual(sorted(kept), [(uid(n),) for n in (4, 5, 6)])
        self.assertEqual(self.ask(phone, n=6), first[5])
        self.assertEqual(self.ask(phone, n=1)[1]["results"][0]["error"], cloud.UNCLEAR)
        self.assertEqual(self.ask(other)[1]["results"][0]["ok"], True)
        self.assertEqual(len(self.sent), 7)

    def test_nothing_is_sent_when_it_cannot_be_recorded(self):
        phone = self.ready()
        self.a._db.execute("PRAGMA query_only = 1")
        status, reply = self.ask(phone)
        self.assertEqual((status, self.sent), (500, []))
        self.assertTrue(reply["error"].endswith("Nothing was sent."))

    def test_new_messages_are_limited(self):
        phone = self.ready()
        self.assertEqual([self.ask(phone, n=n)[0] for n in range(1, 13)], [200] * 10 + [429] * 2)
        self.skew = 61
        self.assertEqual(self.ask(phone, n=12)[0], 200)
        self.assertEqual(len(self.sent), 11)


class Lists(CloudBase):
    def test_no_snapshot_without_viewer(self):
        host = self.ready("host")
        time.sleep(0.3)
        self.assertEqual(self.snapshots, 0)
        phone = self.ready()
        phone.hear("sessions")
        phone.close()
        until(lambda: phone.id not in self.a._live)
        time.sleep(0.1)
        count = self.snapshots
        time.sleep(0.3)
        self.assertEqual(self.snapshots, count)
        self.assertTrue(host.alive())

    def test_list_sent_only_on_change(self):
        phone = self.ready()
        phone.hear("sessions")
        count = self.snapshots
        self.rows[0]["lastActivity"] += 59  # the same minute
        until(lambda: self.snapshots > count + 3)
        with self.assertRaises(TimeoutError):
            phone.hear("sessions", timeout=0.1)
        self.rows[0]["status"] = "working"
        self.assertEqual(phone.hear("sessions")["data"]["sessions"][0]["status"], "working")
        self.rows[0]["lastActivity"] += 1
        phone.hear("sessions")

    def test_computer_stays_under_the_relays_frame_limit(self):
        """19 phones, a list that changes all the time, five minutes on a fake clock."""
        self.a._ws, frames = mock.Mock(), []
        self.a._me = {"role": "owner"}
        self.a._ws.send = lambda text: frames.append(cloud.now())
        self.patch("LIST_EVERY", 5)
        self.patch("LIST_SPACING", 1.5)
        clock = [0.0]
        self.patch("now", lambda: clock[0])
        phones = []
        for n in range(19):
            shake = noise.Initiator(secrets.token_bytes(32), cloud._public(b"o" * 32), bytes(32), b"")
            other = noise.Responder(b"o" * 32, bytes(32), b"")
            other.read(shake.write())
            phones.append(cloud._Session("%016x" % n, {"role": "viewer", "pub": bytes(32)}, "0" * 16, other.write()[1]))
        self.a._live = {p.peer: p for p in phones}
        for second in range(0, 300, 5):
            clock[0] = float(second)
            self.rows[0]["title"] = str(second)
            for p in phones:
                p.seen = clock[0]
                if second % 25 == 0:
                    self.a.handle(p, {"t": "ping"})
            self.a._tick()
            before = len(frames)
            self.a._tell(phones[0], {"t": "sent"})  # a reply is never held back
            self.assertEqual(len(frames), before + 1)
        busiest = max(sum(t <= f < t + 60 for f in frames) for t in range(300))
        self.assertLess(busiest, 115)
        self.assertTrue(all(p.listed for p in phones))
        self.a._ws = self.a._me = None

    def test_budget_holds_lists_but_not_replies(self):
        phone = self.ready()
        phone.hear("sessions")
        with self.a._lock:
            self.a._frames.extend([cloud.now()] * cloud.LIST_BUDGET)
        self.rows[0]["title"] = "new"
        phone.say(message())
        self.assertTrue(phone.hear("sent")["reply"]["results"][0]["ok"])
        with self.assertRaises(TimeoutError):
            phone.hear("sessions", timeout=0.2)
        self.skew = 61
        self.assertEqual(phone.hear("sessions")["data"]["sessions"][0]["title"], "new")


class Pairing(CloudBase):
    def test_code_is_single_use_and_expires(self):
        self.on()
        code = self.code()
        pair = self.a.status()["pair"]
        self.assertEqual((pair["url"], pair["compare"]), (f"{self.relay.url}/#p={code}", None))
        self.assertTrue(290 < pair["expiresIn"] <= 300)
        self.assertEqual({len(r) for r in pair["qr"]}, {len(pair["qr"])})
        self.assertLessEqual(set("".join(pair["qr"])), {"0", "1"})
        bad = self.phone()
        bad.begin(code, psk=bytes(32))
        self.assertIsNone(self.a.status()["pair"]["code"])  # used up by the first attempt
        bad.pair_put("m", bytes(40))
        self.assertIsNone(self.stage("failed")["code"])
        with self.assertRaises(ConnectionClosed):
            self.phone().begin(code)
        self.code()
        self.skew = 301
        self.assertIn("time is up", self.stage("failed")["error"])

    def test_code_is_shown_only_once_the_relay_has_let_this_computer_in(self):
        self.on()
        self.relay.gate.clear()
        self.addCleanup(self.relay.gate.set)
        for role in ("viewer", "host"):
            pair = self.a.command({"action": "pair", "role": role})["pair"]
            time.sleep(0.2)
            for pair in (pair, self.a.status()["pair"]):
                self.assertEqual([pair[k] for k in ("stage", "role", "code", "url", "qr")], ["starting", role, None, None, None])
            self.relay.gate.set()
            pair = self.stage("waiting")
            slot = noise.slot_and_psk(noise.parse_code(pair["code"])[0])[0]
            self.assertIn("host", self.relay.pairs[slot])
            self.assertEqual((bool(pair["url"]), bool(pair["qr"])), (role == "viewer",) * 2)
            self.a.command({"action": "cancel"})
            self.relay.gate.clear()

    def test_code_works_only_for_the_kind_of_device_it_was_made_for(self):
        self.on()
        for body in ({}, {"role": None}, {"role": "owner"}, {"role": ["viewer"]}):
            with self.assertRaisesRegex(cloud.CloudError, "not understood"):
                self.a.command({"action": "pair"} | body)
        for made_for, joins_as in (("viewer", "host"), ("host", "viewer")):
            with self.subTest(made_for=made_for):
                code = self.code(made_for)
                self.assertEqual(self.a.status()["pair"]["role"], made_for)
                other = self.phone(joins_as)
                other.begin(code)
                other.join()
                self.assertEqual(other.answer(), {"t": "role"})
                pair = self.stage("failed")
                self.assertIn("Nothing was added", pair["error"])
                self.assertEqual((pair["code"], self.a._devices), (None, {}))
                with self.assertRaises(cloud.CloudError):
                    self.a.command({"action": "approve", "compare": noise.compare_code(other.pair_channel.h)})
                with self.assertRaises(ConnectionClosed):
                    self.phone(made_for).begin(code)  # burned, also for the right kind
        b = self.make("b")
        b.command({"action": "join", "code": self.code("viewer"), "name": "Laptop"})
        self.assertIn("Add computer", self.stage("failed", b)["error"])
        self.assertFalse(os.path.exists(self.db("b")))

    def test_approval_window_is_ten_minutes_in_all(self):
        self.on()
        phone = self.phone()
        phone.begin(self.code())
        compare = phone.join()
        self.stage("confirm")
        self.skew = 601
        with self.assertRaises(cloud.CloudError):
            self.a.command({"action": "approve", "compare": compare})
        self.stage("failed")
        self.assertEqual(self.a._devices, {})

    def test_wrong_host_key_stops_joiner(self):
        self.on()
        other = b64(cloud._public(secrets.token_bytes(32)))
        self.relay.meddle_pair = lambda side, text: json.dumps({"k": "key", "d": other}) if '"key"' in text else text
        b = self.make("b")
        b.command({"action": "join", "code": self.code("host"), "name": "Laptop"})
        self.assertIn("not the one that made this code", self.stage("failed", b)["error"])
        self.assertFalse(any('"k": "1"' in t for t in self.relay.seen))
        self.assertFalse(os.path.exists(self.db("b")))

    def test_comparison_code_is_hidden_until_the_join_decrypts(self):
        self.on()
        phone = self.phone()
        phone.begin(self.code(), psk=secrets.token_bytes(32))  # knows the slot, not the code
        end = time.monotonic() + 0.3
        while time.monotonic() < end:
            pair = self.a.status()["pair"]
            self.assertEqual((pair["stage"], pair["compare"], pair["name"]), ("waiting", None, None))
            time.sleep(0.01)
        phone.pair_put("m", secrets.token_bytes(60))
        self.assertIsNone(self.stage("failed")["compare"])

    def test_nothing_is_granted_before_approval(self):
        self.on()
        phone = self.phone(name="\u202eevil\x00\n" + "x" * 60)
        phone.begin(self.code())
        phone.join()
        pair = self.stage("confirm")
        self.assertEqual(pair["name"], "evil" + "x" * 36)
        with self.assertRaises(TimeoutError):
            phone.pair_ws.recv(timeout=0.4)
        self.assertEqual(self.a._devices, {})
        self.a.command({"action": "reject"})
        self.assertEqual(phone.answer(), {"t": "denied"})
        self.stage("failed")
        self.assertEqual(self.a._devices, {})

    def test_approve_with_stale_compare_code_is_refused(self):
        self.on()
        phone = self.phone()
        phone.begin(self.code())
        compare = phone.join()
        self.stage("confirm")
        for wrong in (None, "", 237742, "%06d" % ((int(compare) + 1) % 10**6), compare + "0", "\u0661" * 6):
            with self.subTest(wrong=wrong), self.assertRaises(cloud.CloudError):
                self.a.command({"action": "approve", "compare": wrong})
        self.assertEqual((self.a._devices, self.a.status()["pair"]["stage"]), ({}, "confirm"))

    def test_malformed_join_ends_the_pairing(self):
        self.on()
        for change in ({"role": "owner"}, {"hash": "x"}, {"name": 5}, {"v": True}, {"extra": 1}, {"t": "hello"}):
            with self.subTest(change=change):
                phone = self.phone()
                phone.begin(self.code())
                phone.join(**change)
                self.stage("failed")
        phone = self.phone()
        phone.begin(self.code())
        phone.join(v=2)
        self.assertEqual(phone.answer(), {"t": "old"})
        self.assertEqual(self.a._devices, {})

    def test_no_grant_without_the_relays_ok(self):
        self.on()
        self.patch("OK_WITHIN", 0.2)
        self.relay.say_ok = False
        phone = self.phone()
        phone.begin(self.code())
        self.inject({"t": "ok"})  # one too many must not count for the next list
        compare = phone.join()
        self.stage("confirm")
        self.a.command({"action": "approve", "compare": compare})
        self.assertIn("did not accept", self.stage("failed")["error"])
        with self.assertRaises(ConnectionClosed):
            phone.pair_get("m")
        self.assertEqual(self.a._devices, {})
        self.a.stop()
        with sqlite3.connect(self.db()) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM device").fetchone(), (0,))
        db.close()

    def test_cancel_ends_it(self):
        self.on()
        phone = self.phone()
        phone.begin(self.code())
        phone.join()
        self.stage("confirm")
        self.a.command({"action": "cancel"})
        with self.assertRaises(ConnectionClosed):
            phone.pair_get("m")
        self.assertEqual((self.a.status()["pair"], self.a._devices), (None, {}))


class TwoComputers(CloudBase):
    def join(self):
        if not self.a.status()["role"]:
            self.on()
        b = self.make("b")
        code = self.code("host")
        b.command({"action": "join", "code": " ".join(re.findall("....", code.lower())), "name": "Laptop"})
        pair = self.stage("confirm")
        self.assertEqual((pair["name"], pair["role"]), ("Laptop", "host"))
        self.assertEqual(until(lambda: b.status()["pair"]["compare"]), pair["compare"])
        self.a.command({"action": "approve", "compare": pair["compare"]})
        self.stage("done", b)
        self.connected(b)
        until(lambda: self.a._live and b._live, "the computers never linked")
        return b

    def test_further_computer_serves_the_owners_phones_and_nobody_else(self):
        b = self.join()
        self.assertEqual((b.status()["role"], b.status()["owner"], b.status()["me"]), ("host", "Desk", "Laptop"))
        for action in ({"action": "pair", "role": "viewer"}, {"action": "remove", "id": self.a._me["my_id"]}):
            with self.assertRaises(cloud.CloudError):
                b.command(action)
        phone = self.paired()
        until(lambda: phone.id in b._devices, "the roster never arrived")
        phone.online().open()
        hosts = phone.hear("roster")["hosts"]
        self.assertEqual([h["name"] for h in hosts], ["Desk", "Laptop"])
        phone.inbox.append({"t": "here", "ids": [hosts[1]["id"]]})
        phone.open(hosts[1]["id"], base64.b64decode(hosts[1]["pub"]))
        phone.hear("sessions", hosts[1]["id"])
        phone.say(message(), hosts[1]["id"])
        self.assertTrue(phone.hear("sent", hosts[1]["id"])["reply"]["results"][0]["ok"])
        self.assertEqual(len(self.sent), 1)

        self.a.command({"action": "remove", "id": phone.id})
        until(lambda: phone.id not in b._devices, "the other computer kept the phone")
        self.assertNotIn(phone.id, b._live)
        b.stop()
        with sqlite3.connect(self.db("b")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM device").fetchone(), (0,))
        db.close()

    def test_phones_hear_again_about_a_new_computer_once_it_knows_them(self):
        self.on()
        phone = self.ready()
        phone.hear("roster")
        order, forward = [], self.relay.forward

        def watch(group, me, frame):
            order.append((me, frame["to"], frame["k"]))
            forward(group, me, frame)
        self.relay.forward = watch
        b = self.join()
        for _ in range(2):  # at approval, and after the new computer got its own list
            self.assertEqual([h["name"] for h in phone.hear("roster")["hosts"]], ["Desk", "Laptop"])
        me, new = self.a._me["my_id"], b._me["my_id"]
        self.assertLess(order.index((me, new, "m")), len(order) - 1 - order[::-1].index((me, phone.id, "m")))
        until(lambda: phone.id in b._devices)
        b.stop()
        b = self.make("b")
        b.start()  # later connections of the same computer are not announced
        until(lambda: new in self.a._live and b._live)
        self.assertTrue(phone.alive())
        self.assertFalse(any(json.loads(phone.links[me][1].decrypt(base64.b64decode(f["d"])))["t"] == "roster"
                             for f in phone.inbox if f.get("k") == "m"))

    def test_removal_that_the_other_computer_cannot_save_says_so_until_it_is_saved(self):
        b, phone, keep = self.join(), self.paired(), self.paired()
        until(lambda: len(b._devices) == 3)
        b._db.execute("PRAGMA query_only = 1")
        self.a.command({"action": "remove", "id": phone.id})
        until(lambda: phone.id not in b._devices)
        until(lambda: "only until this dashboard restarts" in (b.status()["why"] or ""))
        b._ws.close()  # a new connection must not hide it
        until(lambda: b.status()["state"] != "on")
        self.connected(b)
        self.assertIn("only until this dashboard restarts", b.status()["why"])
        b._db.execute("PRAGMA query_only = 0")
        b.handle(until(lambda: b._live.get(b._me["owner_id"])), self.a._roster("host"))
        self.assertIsNone(b.status()["why"])
        self.assertEqual(b._db.execute("SELECT id FROM device").fetchall(), [(keep.id,)])

    def test_removal_made_while_the_other_computer_is_offline_arrives_later(self):
        b, phone = self.join(), self.paired()
        until(lambda: phone.id in b._devices)
        b.stop()
        self.a.command({"action": "remove", "id": phone.id})
        b = self.make("b")
        b.start()
        self.assertIn(phone.id, b._devices)
        until(lambda: phone.id not in b._devices)

    def test_owner_restart_is_noticed(self):
        b = self.join()
        old = b._live[self.a._me["my_id"]]
        self.skew = 11
        self.restart()
        until(lambda: self.a._live and b._live and old.closed)

    def test_computers_never_take_messages_from_each_other(self):
        b = self.join()
        owner = b._live[self.a._me["my_id"]]
        self.assertTrue(b._tell(owner, message()))
        until(lambda: not self.a._live or self.a._live[b._me["my_id"]].sid != owner.sid)
        b.handle(owner, message())
        self.assertTrue(owner.closed)
        self.assertEqual(self.sent, [])

    def test_bad_roster_changes_nothing(self):
        b, phone = self.join(), self.paired()
        until(lambda: phone.id in b._devices)
        good = {"id": "1" * 16, "name": "n", "pub": b64(bytes(32))}
        before = dict(b._devices)
        for rows in (None, {}, [1], [good, good], [good | {"pub": "x"}], [good | {"id": b._me["my_id"]}], [good | {"id": b._me["owner_id"]}],
                     [good | {"x": 1}], [good | {"name": None}], [good | {"id": "%016x" % n} for n in range(20)]):
            with self.subTest(rows=str(rows)[:60]):
                peer = cloud._Session(b._me["owner_id"], b._devices[b._me["owner_id"]], "0" * 16)
                b.handle(peer, {"t": "roster", "viewers": rows})
                self.assertTrue(peer.closed)
                self.assertEqual(b._devices, before)

    def test_changed_key_ends_that_phones_session(self):
        b, phone = self.join(), self.paired()
        until(lambda: phone.id in b._devices)
        live = b._live[phone.id] = cloud._Session(phone.id, b._devices[phone.id], "0" * 16)
        live.channel = mock.Mock(encrypt=mock.Mock(side_effect=noise.NoiseError))  # the list loop may try to use it
        peer = b._live[b._me["owner_id"]]
        b.handle(peer, {"t": "roster", "viewers": [{"id": phone.id, "name": "x", "pub": b64(phone.pub)}]})
        self.assertFalse(live.closed)
        b.handle(peer, {"t": "roster", "viewers": [{"id": phone.id, "name": "x", "pub": b64(b"9" * 32)}]})
        self.assertTrue(live.closed)

    def test_ping_keeps_the_computers_linked(self):
        b = self.join()
        owner, host = b._live[self.a._me["my_id"]], self.a._live[b._me["my_id"]]
        for _ in range(4):
            self.skew += 601
            until(lambda: host.seen > cloud.now() - 60 and owner.seen > cloud.now() - 60, "no ping")
        self.assertFalse(owner.closed or host.closed)
        self.patch("COMPUTER_PING", 10**9)
        self.skew += 25 * 60 + 1
        until(lambda: owner.closed and host.closed, "never dropped")


class HostileRelay(CloudBase):
    def test_fuzzed_frames_never_raise_and_change_nothing(self):
        phone, rng = self.paired(), random.Random(7)
        self.a.stop()
        c = self.a = self.make("a")
        c._open()  # everything but the network
        me, frames = c._me["my_id"], []
        c._ws = mock.Mock()
        c._ws.send = frames.append
        before = {i: dict(d) for i, d in c._devices.items()}
        junk = [None, True, 0, -1.5, 10**400, "", "x", "1", "m", "\ud800", [], [[]], {}, {"a": 1}, phone.id, me, "0" * 16, "A" * 16,
                "0" * 17 + "\n", b64(bytes(48)), b64(bytes(96)), b64(bytes(32)), "=", "AA=A", "\u00e9", "A" * 80_000, ["ids"], [phone.id, [1], None]]
        raws = [b"", b"\xff\xfe", b"\x00" * 50, b"null", b"[]", b"{", b"[" * 90_000, b'{"a":' * 15_000, b"1" * 90_000, b'"' * 9, "text", "\ud800",
                b'{"t":"here"}', b'{"t":"here","ids":[{}]}', b'{"t":"ok"}' * 2, b'{"from":"x","from":"y"}', b"x" * 100_000]
        fields = ["from", "s", "k", "d", "t", "id", "ids", "devices", "to"]
        for _ in range(6000):
            if rng.random() < 0.6:  # nearly right, so the deeper checks are reached
                frame = {"from": rng.choice([phone.id, phone.id, me, "0" * 16]), "s": "%016x" % rng.randrange(4), "k": rng.choice("12m"),
                         "d": b64(rng.randbytes(rng.choice([0, 1, 16, 32, 48, 80, 96, 96, 97, 200])))}
                for key in rng.sample(sorted(frame), rng.choice([0, 0, 1])):
                    frame[key] = rng.choice(junk)
            else:
                frame = {k: rng.choice(junk) for k in rng.sample(fields, rng.randrange(6))}
                if rng.random() < 0.6:
                    frame["t"] = rng.choice(["here", "gone", "ok", "joined", "devices", "delete", "send"])
            raws.append(json.dumps(frame))
        for raw in raws:
            c._receive(raw)
        for shape in (phone.id, "0" * 16):
            for n in range(500):  # real first messages from a key that is not on the list
                sid = "%016x" % n
                shake = noise.Initiator(secrets.token_bytes(32), cloud._public(c._me["static_priv"]), bytes(32),
                                        "\n".join([P, "session", c._me["gid"], shape, me, sid]).encode())
                c._receive(json.dumps({"from": shape, "s": sid, "k": "1", "d": b64(shake.write())}))
                self.skew += 7
        self.assertEqual((self.sent, self.snapshots, frames), ([], 0, []))
        self.assertEqual((c._live, c._pending, c._busy, c._devices), ({}, {}, {}, before))
        self.assertLessEqual(len(c._hits), 3)
        self.assertLessEqual(c._online, {phone.id})
        c._ws = None

    def test_tampered_or_reordered_frames_close_only_that_session(self):
        phone, other = self.ready(), self.ready()
        count = 0
        for change in ("flip", "drop", "twice"):
            phone.online().open()
            self.assertTrue(phone.alive())
            sid, channel = phone.links[phone.owner["id"]]
            count += 1
            good = [channel.encrypt(json.dumps(message(n)).encode()) for n in (count * 10, count * 10 + 1)]
            frames = {"flip": [good[0][:-1] + bytes([good[0][-1] ^ 1]), good[1]], "drop": [good[1]], "twice": [good[0], good[0]]}[change]
            for data in frames:
                self.inject({"from": phone.id, "s": sid, "k": "m", "d": b64(data)})
            until(lambda: phone.id not in self.a._live)
        self.assertTrue(other.alive())
        until(lambda: not self.a._busy)
        self.assertEqual([b["sendId"] for b in self.sent], [uid(30)])  # the one good frame of the last round

    def test_frame_under_another_devices_name_is_useless(self):
        phone, other = self.ready(), self.ready()
        sid, channel = phone.links[phone.owner["id"]]
        self.inject({"from": other.id, "s": sid, "k": "m", "d": b64(channel.encrypt(json.dumps(message()).encode()))})
        self.assertTrue(other.alive())
        self.assertEqual(self.sent, [])

    def test_live_junk_and_oversized_frames_are_survived(self):
        phone = self.ready()
        for raw in (b"\xff\xff", b"[" * 50_000, "{}", '{"t":"here","ids":5}', '{"t":"joined"}'):
            self.inject(raw)
        self.assertTrue(phone.alive())
        opened = len(self.relay.opened)
        self.inject("x" * 100_001)
        until(lambda: len(self.relay.opened) > opened, "never reconnected")
        self.connected(self.a)
        self.assertTrue(phone.online().open().alive())

    def test_group_answer_is_checked(self):
        for gid in ('"x"', "5", '"%s"' % ("0" * 64 + "/"), "null"):
            with self.subTest(gid=gid), mock.patch("urllib.request.OpenerDirector.open") as open_:
                open_.return_value.__enter__.return_value.read.return_value = ('{"gid":%s}' % gid).encode()
                with self.assertRaises(cloud.CloudError):
                    self.a.command({"action": "on", "name": "x"})
        self.assertFalse(os.path.exists(self.db()))



if __name__ == "__main__":
    unittest.main()
