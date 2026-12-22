#!/usr/bin/env python3
"""Local dashboard for the AI coding agent sessions on this Mac. Run: python3 server.py [--port N] [--no-open] [--demo] [--relay URL]"""
import argparse
import calendar
import errno
import fcntl
import glob
import hmac
import http.client
import importlib.util
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import sqlite3
import stat as st
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

SAVED_LIMIT = 100
CHUNK = 64 * 1024
MAX_BODY = 4096
MAX_TEXT = 10_000  # characters
MAX_TARGETS = 100
MAX_SEND_BODY = 160_000  # a character can take 12 bytes as JSON, a target about 90
SEND_TIMEOUT = 5
NAME = "bucina"  # also in pyproject.toml
DEFAULT_RELAY = ""  # where cloud access connects when --relay is not given
CODE_LIFE = 120  # seconds a login link can wait to be opened
UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
INDEX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html")


class Problem(Exception):
    """A failure whose message is safe and useful to show on the page."""


def home(*parts):
    return os.path.join(os.path.expanduser("~"), *parts)


# ---------- shared helpers ----------

def processes():
    """{pid: (start time as ps prints it in UTC, command path)}, or None when ps cannot run."""
    try:
        out = subprocess.run(["/bin/ps", "-axo", "pid=,lstart=,comm="], capture_output=True, text=True, errors="replace",
                             timeout=10, check=True, env={"TZ": "UTC", "LC_ALL": "C"}).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    rows = (line.split(None, 6) for line in out.splitlines())
    return {int(r[0]): (" ".join(r[1:6]), r[6]) for r in rows if len(r) == 7}


def start_epoch(text):
    return calendar.timegm(time.strptime(text, "%a %b %d %H:%M:%S %Y"))


def to_epoch(value):
    """Epoch seconds from s/ms/us/ns numbers or ISO-like text; None when it is not a usable time."""
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        m = re.match(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?", str(value))
        if not m:
            return None
        try:
            # Python before 3.11 only accepts offsets written as +hh:mm.
            offset = "+00:00" if m[4] in (None, "Z") else f"{m[4][:3]}:{m[4][-2:]}"
            parsed = datetime.fromisoformat(f"{m[1]}T{m[2]}{offset}")
            number = parsed.timestamp() + float(m[3] or 0)
        except (ValueError, OverflowError):
            return None
    while 1e11 < number < float("inf"):
        number /= 1000
    return number if 0 < number <= 1e11 else None


def json_lines(data):
    for line in data.split(b"\n"):
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(record, dict):
            yield record


def read_ends(path, size):
    with open(path, "rb") as f:
        head = f.read(CHUNK)
        if size <= CHUNK:
            return head, head
        f.seek(size - CHUNK)
        return head, f.read(CHUNK)


_parsed = {}


def cached(path, stat, parse):
    key = (stat.st_mtime_ns, stat.st_size)
    hit = _parsed.get(path)
    if not hit or hit[0] != key:
        hit = _parsed[path] = (key, parse(path, stat.st_size))
    return hit[1]


def message_text(content):
    """The words a person typed, without the reminder and command blocks the tools put in front."""
    if isinstance(content, list):
        content = " ".join(b["text"] for b in content if isinstance(b, dict) and isinstance(b.get("text"), str))
    if not isinstance(content, str):
        return ""
    return re.sub(r"<(system-reminder|command-[a-z]+|local-command-[a-z]+)\b[^>]*>.*?(</\1>|\Z)", " ", content,
                  flags=re.S).strip()


def session(tool, sid, titles, cwd, model=None, **fields):
    if not isinstance(sid, str) or not all(isinstance(v, (str, type(None))) for v in (cwd, model)):
        raise ValueError("unexpected field type")
    # Automated prompts open with wrapper tags; the words inside identify the session, the tags do not.
    words = (re.sub(r"</?[A-Za-z][^>]*>", " ", t) if t.lstrip().startswith("<") else t for t in titles if isinstance(t, str))
    title = next((t for t in (" ".join(w.split()) for w in words) if t), "Untitled session")
    if not cwd or "/scratch-workspaces/" in cwd:
        project = "No folder"
    else:
        project = os.path.basename(cwd.rstrip("/")) or cwd
    return {"tool": tool, "id": sid, "title": title[:200], "project": project, "cwd": cwd or None, "model": model or None,
            "status": "recent", "inferred": False, "startedAt": None, "subagents": None, "openUrl": None,
            "canMessage": False, "actions": []} | fields


def build_rows(items, build, binary):
    """One row per item. A record that cannot be read is left out and the rest are kept; build may return None to skip."""
    rows, error = [], None
    for item in items:
        try:
            row = build(item)
            if not row:
                continue
            saved = row["status"] == "recent"
            row["folderMissing"] = bool(saved and row["cwd"] and not os.path.isdir(row["cwd"]))
            if saved and binary and row["cwd"] and not row["folderMissing"] and UUID.fullmatch(row["id"]):
                row["actions"].insert(0, "resume")
            rows.append(row)
        except Exception as e:
            error = e
    if error and not rows:
        raise error  # nothing was readable: the format changed, so say so rather than show an empty list
    return rows


def newest(rows):
    """Every live row plus the newest saved ones."""
    rows = sorted(rows, key=lambda r: r["lastActivity"], reverse=True)
    saved = [r for r in rows if r["status"] == "recent"][SAVED_LIMIT:]
    dropped = {r["id"] for r in saved}
    return [r for r in rows if r["id"] not in dropped]


def query(path, *statements):
    """Run SELECTs against a database another program owns, read-only."""
    def run(options):
        db = sqlite3.connect(f"file:{path.replace('%', '%25').replace('?', '%3f').replace('#', '%23')}?{options}",
                             uri=True, timeout=1)
        try:
            db.row_factory = sqlite3.Row
            db.text_factory = lambda raw: raw.decode("utf-8", "replace")
            return [db.execute(s).fetchall() for s in statements]
        finally:
            db.close()
    try:
        return run("mode=ro")
    except sqlite3.OperationalError as e:
        # A WAL-mode file with no -wal beside it cannot be opened read-only; with no -wal nothing is pending.
        if "unable to open" not in str(e) or os.path.exists(path + "-wal"):
            raise
        return run("mode=ro&immutable=1")


# ---------- Claude Code ----------

# Claude reports busy, waiting or idle: https://code.claude.com/docs/en/agent-view
CLAUDE_STATUS = {"busy": "working", "waiting": "waiting"}


def claude_live(procs):
    """Session records whose process is still the one that wrote them (a pid can be reused)."""
    if procs is None:
        raise Problem("Could not list running processes, so live Claude sessions are unknown.")
    live = []
    for path in glob.glob(home(".claude/sessions/*.json")):
        try:
            with open(path, "rb") as f:
                record = json.load(f)
            pid = record["pid"]
            # pid 0 and negative numbers address process groups when signalled.
            if type(pid) is int and pid > 1 and pid in procs and UUID.fullmatch(record["sessionId"]) \
                    and abs(start_epoch(procs[pid][0]) - start_epoch(record["procStart"])) <= 2:
                live.append(record)
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            continue  # half-written, just removed, or not a session record
    return live


def claude_by_id(procs):
    """{session id: its live record}, the most recently updated one when two processes have the same session open."""
    return {r["sessionId"]: r for r in sorted(claude_live(procs), key=lambda r: to_epoch(r.get("updatedAt")) or 0)}


def own_socket(path):
    try:
        info = os.lstat(path)
        return st.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid()
    except (OSError, TypeError, ValueError):
        return False


def last_model(data):
    models = [d["message"].get("model") for d in json_lines(data)
              if d.get("type") == "assistant" and isinstance(d.get("message"), dict)]
    return next((m for m in reversed(models) if m and m != "<synthetic>"), None)


def known_model(path, size):
    """For a transcript whose last 64 KB has no reply: the model seen earlier, else one from the last 1 MB."""
    if path in _parsed and _parsed[path][1]["model"]:
        return _parsed[path][1]["model"]
    with open(path, "rb") as f:
        f.seek(max(0, size - (1 << 20)))
        return last_model(f.read(1 << 20))


def parse_claude(path, size):
    head, tail = read_ends(path, size)
    info = dict.fromkeys(("title", "first", "last", "cwd", "model", "started"))
    for d in json_lines(head):
        info["cwd"] = info["cwd"] or d.get("cwd")
        info["started"] = info["started"] or to_epoch(d.get("timestamp"))
        info["title"] = d.get("customTitle") or info["title"]
        if not info["first"] and d.get("type") == "user" and not d.get("isMeta") and isinstance(d.get("message"), dict):
            info["first"] = message_text(d["message"].get("content"))
    for d in json_lines(tail):
        info["title"] = d.get("customTitle") or info["title"]
        info["last"] = d.get("lastPrompt") or info["last"]
    info["model"] = last_model(tail) or known_model(path, size)
    return info


def count_subagents(folder):
    try:
        return sum(n.startswith("agent-") and n.endswith(".jsonl") for n in os.listdir(folder))
    except OSError:
        return 0


def claude_row(sid, record, file):
    info, activity, subagents = {}, None, 0
    if file:
        path, stat = file
        info = cached(path, stat, parse_claude)
        activity, subagents = stat.st_mtime, count_subagents(os.path.join(path[:-6], "subagents"))
    return session("claude", sid, [info.get("title"), record.get("name"), info.get("first"), info.get("last")],
                   record.get("cwd") or info.get("cwd"), model=info.get("model"), subagents=subagents,
                   status=CLAUDE_STATUS.get(str(record.get("status")), "idle") if record else "recent",
                   lastActivity=activity or to_epoch(record.get("updatedAt")) or 0,
                   startedAt=to_epoch(record.get("startedAt")) or info.get("started"),
                   openUrl=f"claude://resume?session={sid}",
                   canMessage=own_socket(record.get("messagingSocketPath")), actions=["stop"] if record else [])


def read_claude(procs):
    live = claude_by_id(procs)
    files = {}
    for path in glob.glob(home(".claude/projects/*/*.jsonl")):
        sid = os.path.basename(path)[:-6]
        try:
            stat = os.stat(path)
        except OSError:
            continue
        if UUID.fullmatch(sid) and (sid not in files or stat.st_mtime > files[sid][1].st_mtime):
            files[sid] = (path, stat)
    saved = sorted((s for s in files if s not in live), key=lambda s: files[s][1].st_mtime, reverse=True)

    def build(sid):
        record = live.get(sid, {})
        try:
            return claude_row(sid, record, files.get(sid))
        except Exception:
            if not record:
                raise
            return claude_row(sid, record, None)  # a running session stays listed when its transcript is bad

    total = len(files.keys() | live.keys())
    rows = build_rows([*live, *saved[:SAVED_LIMIT]], build, shutil.which("claude"))
    return total, None if total else "No Claude Code sessions on this Mac yet.", rows


# ---------- Codex ----------

_turns = {}


def turn_running(path):
    """True when the last turn event in a rollout is task_started. Reads backwards, only over what is new."""
    size = os.path.getsize(path)
    done, event = _turns.get(path, (0, None))
    if size < done:
        done, event = 0, None
    pos, rest, end, found = size, b"", None, None
    with open(path, "rb") as f:
        while pos > done and not found:
            step = min(1 << 20, pos - done)
            pos -= step
            f.seek(pos)
            block = f.read(step) + rest
            if end is None and b"\n" in block:
                end = pos + block.rfind(b"\n") + 1  # the text after it is a line still being written
            rest, *lines = block.split(b"\n")
            if pos == done:
                lines.insert(0, rest)
            for line in reversed(lines):
                if b'"event_msg"' not in line[:300]:
                    continue
                payload = next(json_lines(line), {}).get("payload")
                kind = payload.get("type") if isinstance(payload, dict) else None
                if kind in ("task_started", "task_complete", "turn_aborted"):
                    found = kind
                    break
    event = found or event
    _turns[path] = (end or done, event)
    return event == "task_started"


def lock_held(path):
    """True while a tool has the file locked. F_GETLK only asks, so it can never take the tool's own lock."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return False
    try:
        # macOS struct flock: start, length, pid, type, whence. It reports flock() locks as well as fcntl() ones.
        answer = fcntl.fcntl(fd, fcntl.F_GETLK, struct.pack("qqihh", 0, 0, 0, fcntl.F_WRLCK, 0))
        return struct.unpack("qqihh", answer)[3] != fcntl.F_UNLCK
    except OSError:
        return False
    finally:
        os.close(fd)


def codex_status(thread):
    if not lock_held(home(".codex/thread-writer-locks", thread["id"] + ".lock")):
        return "recent"
    try:
        return "working" if turn_running(thread["rollout_path"]) else "idle"
    except (OSError, TypeError, ValueError):
        return "idle"


def read_codex(procs):
    path = home(".codex/state_5.sqlite")
    if not os.path.exists(path):
        return 0, "No Codex data found on this Mac.", []
    threads, edges = query(
        path,
        """SELECT id, rollout_path, cwd, name, title, preview, first_user_message, model,
                  COALESCE(created_at_ms, created_at * 1000) AS created, COALESCE(updated_at_ms, updated_at * 1000) AS updated
           FROM threads WHERE archived = 0 AND COALESCE(thread_source, '') <> 'subagent'
             AND id NOT IN (SELECT child_thread_id FROM thread_spawn_edges)""",
        "SELECT parent_thread_id, COUNT(*) FROM thread_spawn_edges GROUP BY 1")
    children = dict(map(tuple, edges))
    binary = shutil.which("codex")

    def build(t):
        row = session("codex", t["id"], [t["name"], t["title"], t["preview"], t["first_user_message"]], t["cwd"],
                      model=t["model"], status=codex_status(t), inferred=True, subagents=children.get(t["id"], 0),
                      lastActivity=to_epoch(t["updated"]) or 0, startedAt=to_epoch(t["created"]))
        if UUID.fullmatch(t["id"]):
            row["openUrl"] = f"codex://threads/{t['id']}"
            if binary and row["status"] == "recent":
                row["actions"] = ["archive"]
            row["canMessage"] = bool(binary and row["status"] != "recent")
        return row

    return len(threads), None if threads else "No saved Codex sessions yet.", newest(build_rows(threads, build, binary))


# ---------- Antigravity ----------

def workspace_path(value):
    """First folder in a JSON list, a file:// URI or a plain path."""
    try:
        value = json.loads(value)
    except (TypeError, ValueError):
        pass
    while isinstance(value, (list, dict)) and value:
        value = next(iter(value.values() if isinstance(value, dict) else value))
    if isinstance(value, str) and value.startswith("file://"):
        value = unquote(urlsplit(value).path)
    return value if isinstance(value, str) and value.startswith("/") else None


# The app keeps its conversations in the first folder, the agy command line in the second.
ANTIGRAVITY = (".gemini/antigravity", ".gemini/antigravity-cli")


def waiting_for_user(root, sid):
    """True when the newest step has status 9. The step codes are inferred, so anything unreadable means no."""
    try:
        (step,), = query(os.path.join(root, "conversations", sid + ".db"),
                         "SELECT status FROM steps ORDER BY idx DESC LIMIT 1")
        return step["status"] == 9
    except Exception:
        return False


def read_antigravity(procs):
    roots = [r for r in map(home, ANTIGRAVITY) if os.path.exists(os.path.join(r, "conversation_summaries.db"))]
    if not roots:
        return 0, "No Antigravity data found on this Mac.", []
    found = {}  # {id: (modified, folder, row)}, the newest copy when both folders have a conversation
    for root in roots:
        rows, = query(os.path.join(root, "conversation_summaries.db"),
                      """SELECT conversation_id AS id, title, preview, last_modified_time, workspace_uris, status,
                                parent_conversation_id AS parent, not_fully_idle, killed
                         FROM conversation_summaries""")
        for c in rows:
            modified = to_epoch(c["last_modified_time"]) or 0
            if c["id"] and (c["id"] not in found or modified > found[c["id"]][0]):
                found[c["id"]] = modified, root, c
    commands = (os.path.basename(c).lower() for _, c in (procs or {}).values())
    running = any(c == "agy" or "antigravity" in c for c in commands)
    main_rows = [item for item in found.values() if not item[2]["parent"]]

    def build(item):
        modified, root, c = item
        sid = c["id"]
        in_progress = c["status"] == "CASCADE_RUN_STATUS_RUNNING"
        # The lock file stays behind after agy exits; only a lock somebody holds means the conversation is open.
        live = bool(UUID.fullmatch(sid)) and any(lock_held(os.path.join(r, "presence", sid + ".lock")) for r in roots)
        live = live or bool(running and not c["killed"] and (in_progress or c["not_fully_idle"]))
        status = "recent"
        if live:
            status = "idle" if not in_progress else "waiting" if waiting_for_user(root, sid) else "working"
        return session("antigravity", sid, [c["title"], c["preview"]], workspace_path(c["workspace_uris"]),
                       status=status, inferred=live, lastActivity=modified,
                       subagents=sum(o["parent"] == sid for _, _, o in found.values()))

    return (len(main_rows), None if main_rows else "No saved conversations yet.",
            newest(build_rows(main_rows, build, shutil.which("agy"))))


# ---------- Gemini CLI ----------

def parse_gemini(path, size):
    head, tail = read_ends(path, size)
    first = next(json_lines(head), {})
    texts = (message_text(d.get("content")) for d in json_lines(head) if d.get("type") == "user")
    info = {"id": first.get("sessionId"), "kind": first.get("kind", "main"), "started": to_epoch(first.get("startTime")),
            "title": next((t for t in texts if t), None), "model": None, "updated": None}
    for d in json_lines(tail):
        update = d.get("$set") if isinstance(d.get("$set"), dict) else d
        info["updated"] = to_epoch(update.get("lastUpdated") or d.get("timestamp")) or info["updated"]
        info["model"] = d.get("model") or info["model"]
    return info


def gemini_row(path):
    stat = os.stat(path)
    info = cached(path, stat, parse_gemini)
    if info["kind"] != "main":
        return None
    try:
        with open(os.path.join(os.path.dirname(os.path.dirname(path)), ".project_root"), encoding="utf-8") as f:
            cwd = f.read().strip()
    except (OSError, ValueError):
        cwd = None
    return session("gemini", info["id"], [info["title"]], cwd, model=info["model"], startedAt=info["started"],
                   lastActivity=info["updated"] or stat.st_mtime)


def read_gemini(procs):
    binary = shutil.which("gemini")
    found = build_rows(glob.glob(home(".gemini/tmp/*/chats/session-*.jsonl")), gemini_row, binary)
    rows = {r["id"]: r for r in found}
    note = "Gemini CLI only. The Gemini app's chats are not stored on this Mac in a readable form."
    if not binary:
        note += " The Gemini CLI is not installed, so its sessions cannot be resumed."
    return len(rows), note, newest(rows.values())


# ---------- Grok ----------

# Read from Grok's source, not tried against a real install, so anything unexpected is skipped.
GROK_TAIL = 256 * 1024  # Grok itself looks no further back for an unfinished turn


def grok_home():
    return os.environ.get("GROK_HOME") or home(".grok")


def parse_grok(path, size):
    with open(path, "rb") as f:
        return json.load(f)


def grok_status(path):
    """The state of an open session, from the end of its events.jsonl."""
    turn, asked = False, 0
    try:
        with open(path, "rb") as f:
            f.seek(max(0, os.fstat(f.fileno()).st_size - GROK_TAIL))
            tail = f.read(GROK_TAIL)
    except OSError:
        return "idle"
    for d in json_lines(tail):
        kind = d.get("type")
        if kind in ("turn_started", "turn_ended"):
            turn, asked = kind == "turn_started", 0
        elif kind == "permission_requested":
            asked += 1
        elif kind == "permission_resolved":
            asked = max(0, asked - 1)
    return "waiting" if asked else "working" if turn else "idle"


def grok_command(path):
    name = os.path.basename(path)  # the installer links both "grok" and "agent" to a grok-<platform> binary
    return name in ("grok", "agent", "xai-grok-pager") or name.startswith("grok-")


def grok_open(procs):
    """Ids in active_sessions.json whose process is a running grok. A crash leaves rows behind."""
    try:
        with open(os.path.join(grok_home(), "active_sessions.json"), "rb") as f:
            rows = json.load(f)
        rows = [(r.get("session_id"), r.get("pid")) for r in rows if isinstance(r, dict)]
    except (OSError, ValueError, TypeError, RecursionError):
        return set()
    if rows and procs is None:
        raise Problem("Could not list running processes, so live Grok sessions are unknown.")
    return {sid for sid, pid in rows
            if isinstance(sid, str) and type(pid) is int and pid in procs and grok_command(procs[pid][1])}


def read_grok(procs):
    root = os.path.join(grok_home(), "sessions")
    if not os.path.isdir(root):
        return 0, "No Grok data found on this Mac.", []
    live = grok_open(procs)

    def build(path):
        stat = os.stat(path)
        data = cached(path, stat, parse_grok)
        if data.get("hidden") is True or str(data.get("session_kind") or "").startswith("subagent"):
            return None
        sid, cwd = data["info"]["id"], data["info"].get("cwd")
        model = data.get("current_model_id")
        status = grok_status(os.path.join(os.path.dirname(path), "events.jsonl")) if sid in live else "recent"
        return session("grok", sid, [data.get("generated_title"), data.get("session_summary")], cwd,
                       model=model if isinstance(model, str) else None, status=status, inferred=status != "recent",
                       lastActivity=to_epoch(data.get("last_active_at")) or to_epoch(data.get("updated_at")) or 0,
                       startedAt=to_epoch(data.get("created_at")))

    found = build_rows(glob.glob(os.path.join(glob.escape(root), "*", "*", "summary.json")), build, shutil.which("grok"))
    rows = {r["id"]: r for r in sorted(found, key=lambda r: r["lastActivity"])}
    return len(rows), None if rows else "No saved Grok sessions yet.", newest(rows.values())


# ---------- demo ----------

_demo = None  # {(tool, id): row} of invented sessions while running with --demo; nothing on this Mac is then read

DEMO_SESSIONS = (  # tool, state, minutes since it was last active, title, project, model
    ("claude", "waiting", 2, "Add dark mode to the settings page", "weather-app", "claude-example"),
    ("claude", "working", 0, "Write tests for the date parser", "todo-list", "claude-example"),
    ("claude", "recent", 190, "Explain the build script", "weather-app", "claude-example"),
    ("codex", "working", 1, "Speed up the image upload", "photo-gallery", "gpt-example"),
    ("codex", "idle", 14, "Rename the config options", "todo-list", "gpt-example"),
    ("codex", "recent", 2900, "Fix the broken footer links", "sample-website", "gpt-example"),
    ("antigravity", "waiting", 6, "Draft the onboarding screens", "recipe-box", "gemini-example"),
    ("antigravity", "recent", 1500, "Try a new color palette", "recipe-box", None),
    ("gemini", "recent", 400, "Summarize last week's changes", "sample-website", "gemini-example"),
    ("grok", "working", 0, "Cache the search results", "recipe-box", "grok-example"),
    ("grok", "idle", 33, "Add a CSV export button", "budget-tracker", "grok-example"),
    ("grok", "recent", 8000, "Sketch a plan for offline mode", "old-prototype", "grok-example"),
)


def demo_actions(tool, status):
    if status == "recent":
        return ["resume", "archive"] if tool == "codex" else ["resume"]
    return ["stop"] if tool == "claude" else []


def demo_rows():
    now, rows = time.time(), {}
    for n, (tool, status, minutes, title, project, model) in enumerate(DEMO_SESSIONS, 1):
        sid = f"00000000-0000-4000-8000-{n:012d}"
        gone = project == "old-prototype"  # one saved session whose folder has been deleted
        rows[tool, sid] = session(
            tool, sid, [title], "/demo/" + project, model=model, status=status, folderMissing=gone,
            lastActivity=now - minutes * 60, startedAt=now - (minutes + 25) * 60,
            inferred=status != "recent" and tool not in ("claude", "gemini"),
            subagents=2 if n == 2 else 0, actions=[] if gone else demo_actions(tool, status),
            canMessage=status != "recent" and tool in ("claude", "codex"))
    return rows


def demo_act(row, action):
    """What act() does in place of the real action: change the invented row only."""
    key = row["tool"], row["id"]
    if action == "archive":
        del _demo[key]
        return "Archived"
    status = "recent" if action == "stop" else "idle"
    _demo[key].update(status=status, actions=demo_actions(row["tool"], status), lastActivity=time.time(),
                      canMessage=status != "recent" and row["tool"] in ("claude", "codex"),
                      inferred=status != "recent" and row["tool"] not in ("claude", "gemini"))
    return "Session stopped. Its conversation is saved." if action == "stop" else "Demo: nothing was opened."


def demo_snapshot():
    rows = sorted((dict(r) for r in list(_demo.values())), key=lambda r: r["lastActivity"], reverse=True)
    sources = [{"tool": t, "ok": True, "total": sum(r["tool"] == t for r in rows), "note": None} for t in READERS]
    return {"generatedAt": time.time(), "demo": True, "sources": sources, "sessions": rows}


# ---------- snapshot ----------

READERS = {"claude": read_claude, "codex": read_codex, "antigravity": read_antigravity, "gemini": read_gemini,
           "grok": read_grok}
_lock = threading.Lock()
_latest = (0.0, None)


def snapshot(max_age=1.0):
    global _latest
    if _demo is not None:
        return demo_snapshot()
    with _lock:
        if _latest[1] and time.monotonic() - _latest[0] < max_age:
            return _latest[1]
        procs = processes()
        sources, rows = [], []
        for tool, reader in READERS.items():
            try:
                total, note, found = reader(procs)
                sources.append({"tool": tool, "ok": True, "total": total, "note": note})
                rows += found
            except Exception as e:  # one broken source must not hide the others
                locked = isinstance(e, sqlite3.OperationalError) and "locked" in str(e)
                if not locked and not isinstance(e, Problem):
                    traceback.print_exc()
                note = str(e) if isinstance(e, Problem) else \
                    "Its database is busy. Trying again shortly." if locked else \
                    "Its saved data could not be read. It may have changed format in an update."
                sources.append({"tool": tool, "ok": False, "total": 0, "note": note})
        rows.sort(key=lambda r: r["lastActivity"], reverse=True)
        _latest = (time.monotonic(), {"generatedAt": time.time(), "sources": sources, "sessions": rows})
        return _latest[1]


# ---------- actions ----------

RESUME = {"claude": ["claude", "--resume"], "codex": ["codex", "resume"],
          "antigravity": ["agy", "--conversation"], "gemini": ["gemini", "--resume"], "grok": ["grok", "-r"]}


def resume(row):
    name, flag = RESUME[row["tool"]]
    binary = shutil.which(name)
    if not binary:
        raise Problem(f"The {name} command was not found.")
    if not os.path.isdir(row["cwd"]):
        raise Problem("That session's folder no longer exists.")
    folder = tempfile.mkdtemp(prefix="agent-resume-")
    path = os.path.join(folder, "resume.command")
    q = shlex.quote
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700), "w", encoding="utf-8") as f:
        f.write(f"#!/bin/sh\nrm -f -- {q(path)}; rmdir -- {q(folder)}\n"
                f"cd -- {q(row['cwd'])} || exit 1\nexec {q(binary)} {flag} {q(row['id'])}\n")
    try:
        subprocess.run(["open", "-a", "Terminal", path], capture_output=True, timeout=15, check=True)
    except (OSError, subprocess.SubprocessError):
        shutil.rmtree(folder, ignore_errors=True)
        raise Problem("Terminal could not be opened.")
    return "Opened in Terminal"


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return False  # someone else's process now holds this pid


def stop(row):
    # `claude stop` wants the short id that `claude --bg` prints, which the session record is not known to hold,
    # so background sessions get SIGTERM too.
    pids = [r["pid"] for r in claude_live(processes()) if r["sessionId"] == row["id"]]
    if not pids:
        raise Problem("That session is no longer running.")
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except PermissionError:
            raise Problem("macOS did not allow stopping that session.")
    deadline = time.monotonic() + 5
    while any(map(alive, pids)):
        if time.monotonic() > deadline:
            raise Problem("The session was asked to stop but is still running after 5 seconds.")
        time.sleep(0.1)
    return "Session stopped. Its conversation is saved."


def run_codex(purpose, timeout, *args):
    binary = shutil.which("codex")
    if not binary:
        raise Problem("The codex command was not found.")
    try:
        done = subprocess.run([binary, *args], capture_output=True, text=True, errors="replace", timeout=timeout,
                              stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise Problem(f"Codex took too long to {purpose}. Check it before trying again.")
    except OSError:
        raise Problem("The codex command could not be run.")
    if done.returncode:
        lines = (done.stderr.strip() or done.stdout.strip()).splitlines()
        raise Problem(f"Codex could not {purpose}: " + (lines[-1][:200] if lines else "no reason given"))


def queue_codex(sid, text):
    """What `codex queue` does, but with the text on stdin: any account can read a command line with ps."""
    binary = shutil.which("codex")
    if not binary:
        raise Problem("The codex command was not found.")
    params = {"threadId": sid, "clientUserMessageId": secrets.token_hex(16), "input": [{"type": "text", "text": text}]}
    lines = ({"id": 1, "method": "initialize", "params": {"clientInfo": {"name": NAME, "version": "1"},
                                                          "capabilities": {"experimentalApi": True}}},
             {"method": "initialized"}, {"id": 2, "method": "thread/queue/add", "params": params})
    with tempfile.TemporaryFile() as errors:
        try:
            proc = subprocess.Popen([binary, "app-server"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors)
        except OSError:
            raise Problem("The codex command could not be run.")
        answer = None
        timer = threading.Timer(SEND_TIMEOUT, proc.kill)
        timer.start()
        try:
            with proc:
                proc.stdin.write("".join(json.dumps(line) + "\n" for line in lines).encode())
                proc.stdin.flush()
                # stdin stays open until the answer is here: codex drops what it has not finished when stdin closes.
                for line in proc.stdout:
                    reply = json.loads(line)
                    if reply.get("id") == 2 and "method" not in reply:
                        answer = reply
                        break
        except (OSError, ValueError, AttributeError):
            pass  # answer says whether it got that far
        finally:
            timer.cancel()
        errors.seek(0)
        said = errors.read().decode("utf-8", "replace").strip().splitlines()
    if answer and "result" in answer:
        return
    if not answer and proc.returncode <= 0:  # killed for taking too long, or it left without a word
        raise Problem("Codex took too long to queue the message. Check it before trying again."
                      if proc.returncode else UNCLEAR)
    why = str((answer.get("error") or {}).get("message")) if answer else said[-1] if said else "no reason given"
    # Exit code 2 is a codex that does not know the app-server command.
    if "unknown variant" in why or not answer and proc.returncode == 2:
        raise Problem("This version of Codex cannot take messages. Update Codex, then try again. Nothing was sent.")
    raise Problem("Codex could not queue the message: " + why[:200])


def archive(row):
    run_codex("archive the session", 30, "archive", row["id"])
    return "Archived"


ACTIONS = {"resume": resume, "stop": stop, "archive": archive}


def valid_target(tool, sid):
    return isinstance(tool, str) and tool in READERS and isinstance(sid, str) and bool(UUID.fullmatch(sid))


def act(body):
    """(HTTP status, reply) for one action request. The client's id only looks up a row the server listed itself."""
    global _latest
    tool, sid, action = (body.get(k) for k in ("tool", "id", "action"))
    if not valid_target(tool, sid) or not isinstance(action, str) or action not in ACTIONS:
        return 400, {"ok": False, "error": "That request was not understood."}
    row = next((r for r in snapshot(0)["sessions"] if r["tool"] == tool and r["id"] == sid), None)
    if not row:
        return 404, {"ok": False, "error": "That session is not in the list any more."}
    if action == "resume" and row["folderMissing"]:
        return 409, {"ok": False, "error": "That session's folder no longer exists."}
    if action not in row["actions"]:
        return 409, {"ok": False, "error": f"This session cannot do that right now (it is {row['status']})."}
    try:
        return 200, {"ok": True, "message": ACTIONS[action](row) if _demo is None else demo_act(row, action)}
    except Problem as e:
        return 500, {"ok": False, "error": str(e)}
    finally:
        with _lock:
            _latest = (0.0, None)


# ---------- messages ----------

UNCLEAR = "It is not clear whether this session got the message. Check it before sending again."
_sends = {}  # {sendId: ((text, targets), Future of the results)}, the newest 200
_sends_lock = threading.Lock()


def send_claude(record, text):
    """Success means sent, not read: the socket gives no answer, and a session may hold or drop it under its own settings."""
    # https://code.claude.com/docs/en/cross-session-messaging.md
    path = record.get("messagingSocketPath")
    line = json.dumps({"type": "user", "message": {"role": "user", "content": text}}).encode() + b"\n"
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(SEND_TIMEOUT)
        try:
            if not own_socket(path):
                raise OSError
            sock.connect(path)
            # macOS SOL_LOCAL, LOCAL_PEERPID: the path may have changed hands since the record was checked.
            if sock.getsockopt(0, 2) != record["pid"]:
                raise OSError
        except OSError:
            raise Problem("That session is not accepting messages. Nothing was sent.")
        try:
            sock.sendall(line)
        except OSError:
            raise Problem(UNCLEAR)


# These lose a message sent from another app without saying so.
NO_SEND = {tool: f"{name} can lose messages sent from another app, so open it to reply. Nothing was sent."
           for tool, name in (("antigravity", "Antigravity"), ("grok", "Grok"))}


def deliver(target, rows, live, text):
    tool, sid = target
    row, error = rows.get(target), None
    try:
        if not row:
            raise Problem("That session is not in the list any more.")
        if tool not in ("claude", "codex"):
            raise Problem(NO_SEND.get(tool, "Messages can only be sent to Claude Code and Codex sessions."))
        if tool == "claude" and live is None:
            raise Problem("Could not list running processes. Nothing was sent.")
        if row["status"] == "recent" or tool == "claude" and sid not in live:
            raise Problem("That session is no longer running.")
        if not row["canMessage"]:
            raise Problem("This session cannot receive messages.")
        if _demo is not None:
            _demo[target].update(status="working", actions=demo_actions(tool, "working"), lastActivity=time.time())
        elif tool == "claude":
            send_claude(live[sid], text)
        else:
            queue_codex(sid, text)
    except Problem as e:
        error = str(e)
    except Exception as e:
        traceback.print_tb(e.__traceback__)  # without the exception, whose words could include the message
        error = UNCLEAR
    return {"tool": tool, "id": sid, "ok": error is None, "error": error}


def deliver_all(targets, text):
    rows = {(r["tool"], r["id"]): r for r in snapshot(0)["sessions"]}
    if _demo is None:
        procs = processes()
        live = None if procs is None else claude_by_id(procs)
    else:
        live = {sid for (tool, sid), row in rows.items() if tool == "claude" and row["status"] != "recent"}
    with ThreadPoolExecutor(len(targets)) as pool:
        return {"results": list(pool.map(lambda t: deliver(t, rows, live, text), targets))}


def send(body):
    """(HTTP status, reply) for one message to many sessions. A repeated sendId gets the first answer, never a resend."""
    send_id, text, targets = (body.get(k) for k in ("sendId", "text", "targets"))
    if not isinstance(send_id, str) or not UUID.fullmatch(send_id) or not isinstance(text, str) \
            or not isinstance(targets, list) \
            or not all(isinstance(t, dict) and valid_target(t.get("tool"), t.get("id")) for t in targets):
        return 400, {"ok": False, "error": "That request was not understood."}
    targets = [(t["tool"], t["id"]) for t in targets]
    if not 1 <= len(targets) <= MAX_TARGETS or len(set(targets)) != len(targets):
        return 400, {"ok": False, "error": f"Choose 1 to {MAX_TARGETS} different sessions."}
    if not text.strip():
        return 400, {"ok": False, "error": "The message is empty."}
    if len(text) > MAX_TEXT:
        return 400, {"ok": False, "error": f"The message is longer than {MAX_TEXT:,} characters."}
    if re.search("[\0\ud800-\udfff]", text):  # NUL and half of a character pair cannot be passed to a program
        return 400, {"ok": False, "error": "The message contains a character that cannot be sent."}
    with _sends_lock:
        first = send_id not in _sends
        if first:
            _sends[send_id] = ((text, targets), Future())
            if len(_sends) > 200:
                del _sends[next(iter(_sends))]
        request, answer = _sends[send_id]
    if request != (text, targets):
        return 409, {"ok": False, "error": "That send was already used for a different message."}
    if first:
        try:
            answer.set_result(deliver_all(targets, text))
        except BaseException as e:
            answer.set_exception(e)  # or a repeat would wait for ever
    return 200, answer.result()


# ---------- access ----------

# Any account on this Mac can reach the port, and can take it once Bucina stops. So everything a browser gets is made new
# for each run and dies with it: the host name and port (its origin), the login link, the page's address and the token.
# The random name is what keeps a service worker planted earlier away from the next run: ports are few enough to cover all.
# shortcut: before macOS 26 such names do not open in Safari, so the page is at 127.0.0.1 and only the port is random
# There is no cookie, because browsers send cookies to every port on a host, whoever runs the server there.

_codes_lock = threading.Lock()


class Server6(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def listen(port):
    """A server on both loopback addresses: a browser may try either, so another account must not hold the other one."""
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    try:
        six = Server6(("::1", server.server_address[1]), Handler)
    except OSError as e:
        if e.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):  # no IPv6 here, for anyone
            return server
        server.server_close()
        raise
    six.process_request = server.process_request  # so handlers see one server
    threading.Thread(target=six.serve_forever, daemon=True).start()
    return server


def listen_anywhere():
    for _ in range(50):
        try:
            return listen(20000 + secrets.randbelow(45536))
        except OSError as e:
            if e.errno != errno.EADDRINUSE:
                raise
    raise OSError(errno.EADDRINUSE, "no free port was found")


def pick_host():
    """A name nobody can guess, or 127.0.0.1 where a browser might not find it."""
    # macOS 26 (Darwin 25) began to answer these names itself: https://bugs.webkit.org/show_bug.cgi?id=160504
    # Older ones ask a DNS server, which must not learn the name.
    if sys.platform == "darwin" and int(os.uname().release.split(".")[0]) >= 25:
        name = f"{secrets.token_hex(16)}.localhost"
        try:
            found = {info[4][0] for info in socket.getaddrinfo(name, None)}
        except OSError:
            found = set()
        if found and found <= {"127.0.0.1", "::1"}:
            return name
    return "127.0.0.1"


def claim():
    """(file, None) when no other copy runs, with the file locked until this process ends, or (None, the other's record)."""
    folder = home("Library/Application Support", NAME)
    path = os.path.join(folder, "running")
    try:
        os.makedirs(folder, mode=0o700, exist_ok=True)
        f = open(os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "r+", encoding="ascii")
        info = os.fstat(f.fileno())
        if not st.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            sys.exit(f"Other accounts may be able to read this file. Delete it and start again: {path}")
        deadline = time.monotonic() + 5  # the other copy may still be starting or stopping
        while True:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                f.seek(0)
                f.truncate()
                return f, None
            except BlockingIOError:
                pass
            f.seek(0)
            try:
                run = json.loads(f.read())
            except ValueError:
                run = None
            if run and answers(run):
                f.close()
                return None, run
            if time.monotonic() > deadline:
                sys.exit("Bucina is already running but does not answer. Quit it, then start it again.")
            time.sleep(0.1)
    except OSError as e:
        sys.exit(f"Cannot use the file {path} ({e.strerror or e}).")


def signed(run, text):
    return hmac.new(run["secret"].encode(), text.encode(), "sha256").hexdigest()


def proof(run, nonce):
    """Shows that a server on this port knows the secret, without showing the secret."""
    return signed(run, f"{run['port']}:{nonce}")


def answers(run):
    nonce = secrets.token_hex(16)
    conn = http.client.HTTPConnection("127.0.0.1", run["port"], timeout=3)
    try:
        conn.request("GET", f"/api/proof?{nonce}", headers={"Host": f"{run['host']}:{run['port']}"})
        return hmac.compare_digest(conn.getresponse().read(100), proof(run, nonce).encode())
    except (OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()


def login_code(run):
    """A code that opens the page once. A second launch makes its own, so it never has to ask the port for one."""
    body = f"{int(time.time()) + CODE_LIFE}-{secrets.token_hex(16)}"
    return f"{body}-{signed(run, 'login:' + body)}"


def command():
    name = os.path.basename(sys.argv[0])  # the installed command's name, when there is one
    if name.endswith(".py") or " " in name or not name:
        name = "python3 server.py"
    return name + (" --demo" if _demo is not None else "")


def show(run, browser):
    url = f"http://{run['host']}:{run['port']}/"
    # Anything but a terminal may be a log file, where the address must not end up. A demo only opens invented data.
    if sys.stdout.isatty() or _demo is not None:
        print(f"Bucina: {url}?code={login_code(run)}\nThis link works once, within {CODE_LIFE // 60} minutes. "
              f"For a new one, run {command()} again.", flush=True)
    else:
        print(f"Bucina is running. To open it, run {command()} in a terminal.", flush=True)
    if browser:
        # Not webbrowser.open: it puts the URL in a command line, which every account can read with ps.
        try:
            subprocess.run(["/usr/bin/osascript"], input=f'open location "{url}?code={login_code(run)}"', text=True,
                           capture_output=True, timeout=15, check=True)
        except (OSError, subprocess.SubprocessError):
            print(f"The browser could not be opened. Run {command()} in a terminal and open the link it shows.", flush=True)


# ---------- cloud access ----------

def no_cloud(why, command=None):
    """What GET /api/cloud says when there is no link. command is the one that puts it right, when there is one."""
    return {"state": "unavailable", "why": why, "command": command, "relay": "", "role": None, "me": None, "owner": None,
            "devices": [], "pair": None}


def load_cloud(relay):
    """The link to paired phones, or no_cloud(). The link gets snapshot and send, and no way to reach act."""
    if _demo is not None:
        return no_cloud("Cloud access is off in the demo.")
    here, q = os.path.dirname(os.path.abspath(__file__)), shlex.quote
    if sys.version_info < (3, 11):
        why = (f"Cloud access needs Python 3.11 or newer, and this is {sys.version_info[0]}.{sys.version_info[1]}. "
               f"Quit the dashboard, run this command, then start it with {NAME}.")
        repo = os.path.dirname(here)
        if os.path.exists(os.path.join(repo, "pyproject.toml")):
            repo = q(repo + "[cloud]")
        else:  # installed without its repository, whose address is not known here
            repo = '"<repo>[cloud]"'
            why += " Replace <repo> with the folder or address you installed it from."
        return no_cloud(why, f"uv tool install --python 3.15 {repo}")
    try:
        import cloud
    except ImportError:
        needs = q(os.path.join(here, "requirements-cloud.txt"))
        why = "Cloud access needs three more packages. Quit the dashboard and run the install command."
        if sys.prefix == sys.base_prefix:
            return no_cloud(why, f"cd {q(here)} && python3 -m venv .venv && .venv/bin/pip install -r {needs} "
                                 "&& .venv/bin/python server.py")
        # Already in an environment of its own; those that uv makes have no pip.
        pip = f"{q(sys.executable)} -m pip install" if importlib.util.find_spec("pip") else \
            f"uv pip install --python {q(sys.executable)}"
        return no_cloud(why + " Then start it again.", f"{pip} -r {needs}")
    link = cloud.Cloud(snapshot, send, home("Library/Application Support", NAME), relay)
    link.start()  # does nothing until cloud access has been turned on once
    return link


def cloud_status(link):
    return link if isinstance(link, dict) else link.status()


def cloud_command(link, body):
    if isinstance(link, dict):
        return 409, {"ok": False, "error": link["why"]}
    import cloud
    try:
        return 200, link.command(body)
    except cloud.CloudError as e:
        return 409, {"ok": False, "error": str(e)}


# ---------- HTTP ----------

class Handler(BaseHTTPRequestHandler):
    timeout = 10
    csp = "default-src 'none'; frame-ancestors 'none'"

    def log_message(self, *args):
        pass

    def end_headers(self):
        for name, value in (("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                            ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer"),
                            # A page that had this tab open before cannot keep a handle on it and send it elsewhere.
                            ("Cross-Origin-Opener-Policy", "same-origin"),
                            ("Content-Security-Policy", self.csp)):
            self.send_header(name, value)
        super().end_headers()

    def reply(self, status, data, kind="application/json", **headers):
        payload = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(payload)

    def refuse(self, status, error):
        self.reply(status, {"ok": False, "error": error})

    def handle_safely(self, work):
        try:
            run = self.server.run
            # Only this run's own name: a DNS-rebinding page, or one from an earlier run, comes under another.
            if self.headers.get_all("Host") != [f"{run['host']}:{run['port']}"]:
                return self.refuse(403, self.no_key())
            work()
        except (ConnectionError, TimeoutError):
            self.close_connection = True
        except Exception:
            traceback.print_exc()
            self.refuse(500, "Something went wrong in the server. See its terminal window.")

    def do_GET(self):
        self.handle_safely(self.get)

    def do_POST(self):
        self.handle_safely(self.post)

    def token_ok(self):
        return secrets.compare_digest((self.headers.get("X-Token") or "").encode("utf-8", "replace"),
                                      self.server.token.encode())

    def code_ok(self, code):
        body, _, mac = code.rpartition("-")
        if not secrets.compare_digest(mac.encode("utf-8", "replace"), signed(self.server.run, "login:" + body).encode()) \
                or time.time() > int(body.split("-")[0]):
            return False
        with _codes_lock:
            first = code not in self.server.used
            self.server.used.add(code)
        return first

    def page_ok(self, path):
        return secrets.compare_digest(path.encode("utf-8", "replace"), f"/{self.server.pass_}/".encode())

    def no_key(self):
        return f"Run {command()} again to open the dashboard."

    def get(self):
        path, _, query = self.path.partition("?")
        if path == "/api/proof" and re.fullmatch(r"[0-9a-f]{32}", query):
            self.reply(200, proof(self.server.run, query).encode(), "text/plain")
        elif path == "/" and self.code_ok(parse_qs(query).get("code", [""])[0]):
            self.reply(303, b"", "text/plain", Location=f"/{self.server.pass_}/")
        elif self.page_ok(path):
            nonce = secrets.token_urlsafe(16)
            with open(INDEX, encoding="utf-8") as f:
                page = f.read().replace("__TOKEN__", self.server.token).replace("__NONCE__", nonce)
            self.csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
            self.reply(200, page.encode(), "text/html")
        elif not path.startswith("/api/"):
            self.reply(403, f"This link no longer works. {self.no_key()}".encode(), "text/plain")
        elif not self.token_ok():
            self.refuse(403, self.no_key())  # a page from before a restart also ends here, and its address is gone too
        elif path not in ("/api/sessions", "/api/cloud"):
            self.refuse(404, "Not found.")
        else:
            self.reply(200, snapshot() if path == "/api/sessions" else cloud_status(self.server.cloud))

    def post(self):
        length = self.headers.get("Content-Length") or ""
        if not re.fullmatch(r"[0-9]{1,9}", length) \
                or int(length) > (MAX_SEND_BODY if self.path == "/api/send" else MAX_BODY):
            return self.refuse(413, "The request is too large or has no length.")
        # Read before refusing: closing with unread data resets the connection and can lose the reply.
        raw = self.rfile.read(int(length))
        if not self.token_ok():
            return self.refuse(403, self.no_key())
        # Every browser names the origin of a POST, so one without it did not come from the page.
        if self.headers.get("Origin") != f"http://{self.headers['Host']}":
            return self.refuse(403, "Requests from other sites are not allowed.")
        handler = {"/api/action": act, "/api/send": send,
                   "/api/cloud": lambda body: cloud_command(self.server.cloud, body)}.get(self.path)
        if not handler:
            return self.refuse(404, "Not found.")
        if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
            return self.refuse(415, "The request must be JSON.")
        try:
            body = json.loads(raw)
        except (ValueError, RecursionError):
            body = None
        if not isinstance(body, dict):
            return self.refuse(400, "That request was not understood.")
        self.reply(*handler(body))


def main():
    parser = argparse.ArgumentParser(description="Dashboard for the AI coding agent sessions on this Mac.")
    parser.add_argument("--port", type=int, help="use this port instead of a new random one. "
                        "Before macOS 26, a fixed port lets another account on this Mac prepare for it and get in")
    parser.add_argument("--no-open", action="store_true", help="do not open the browser")
    parser.add_argument("--demo", action="store_true",
                        help="show made-up sessions and read none of yours")
    parser.add_argument("--relay", metavar="URL", default=DEFAULT_RELAY, help="your own relay for cloud access")
    args = parser.parse_args()
    global _demo
    if args.demo:
        _demo = demo_rows()
    record, other = (None, None) if args.demo else claim()  # a demo never touches the real file
    if other:
        return show(other, not args.no_open)
    try:
        server = listen_anywhere() if args.port is None else listen(args.port)
    except (OSError, OverflowError) as e:
        sys.exit(f"Cannot use port {args.port or ''} ({getattr(e, 'strerror', None) or e}). Try another with --port.")
    run = server.run = {"host": pick_host(), "port": server.server_address[1], "secret": secrets.token_urlsafe(32)}
    server.used = set()
    server.token = secrets.token_urlsafe(32)
    server.pass_ = secrets.token_urlsafe(32)  # the page's address
    server.cloud = load_cloud(args.relay)
    print("Starting. Press Ctrl-C to quit.", flush=True)
    # The browser may ask before serve_forever starts; the listening socket holds the request until then.
    if record:
        record.write(json.dumps(run))
        record.flush()
    show(run, not args.no_open)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if not isinstance(server.cloud, dict):
            server.cloud.stop()


if __name__ == "__main__":
    main()
