"""Tests for server.py. Run: python3 -m unittest -v test_server

Every test runs with HOME and PATH pointing into a temp folder of invented data. Terminal is never opened, the
claude/codex/agy/gemini/grok commands are fakes, and os.kill is guarded so only processes started here can be signalled.
"""
import http.client
import io
import json
import os
import re
import shlex
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import quote

import server as s

REAL_RUN = subprocess.run
REAL_KILL = os.kill
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(s.__file__)))


def uid(n):
    return "%08x-0000-4000-8000-000000000000" % n


def jl(*records):
    return "".join(json.dumps(r) + "\n" for r in records)


def event(kind):
    return {"type": "event_msg", "payload": {"type": kind}}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="bucina-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = os.path.join(self.tmp, "bin")
        self.log = os.path.join(self.tmp, "calls.log")
        env = mock.patch.dict(os.environ, {"HOME": self.tmp, "PATH": self.bin})
        env.start()
        self.addCleanup(env.stop)
        for name in ("claude", "codex", "agy"):
            self.fake(name)
        self.children = set()
        self.opened = []
        for patch in (mock.patch("os.kill", self.guarded_kill), mock.patch("subprocess.run", self.guarded_run)):
            patch.start()
            self.addCleanup(patch.stop)
        s._parsed.clear()
        s._turns.clear()
        s._sends.clear()
        s._latest = (0.0, None)

    # ----- safety stubs -----

    def guarded_kill(self, pid, sig):
        if sig != 0 and pid not in self.children:
            raise AssertionError(f"test tried to signal pid {pid}, which it did not start")
        REAL_KILL(pid, sig)

    def guarded_run(self, argv, *args, **kwargs):
        if argv[0] == "open":
            self.opened.append(list(argv))
            return subprocess.CompletedProcess(argv, 0)
        return REAL_RUN(argv, *args, **kwargs)

    # ----- fixtures -----

    def write(self, rel, data):
        path = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data.encode() if isinstance(data, str) else data)
        return path

    def fake(self, name, body=None):
        path = self.write("bin/" + name,
                          "#!/bin/sh\n" + (body or f"echo \"$PWD|{name} $*\" >> '{self.log}'\n"))
        os.chmod(path, 0o755)

    def calls(self):
        try:
            with open(self.log) as f:
                return f.read().splitlines()
        except FileNotFoundError:
            return []

    def folder(self, name="proj"):
        path = os.path.join(self.tmp, "work", name)
        os.makedirs(path, exist_ok=True)
        return path

    def child(self, ignore_term=False):
        script = ('trap "" TERM; ' if ignore_term else "") + "echo ready; exec /bin/sleep 60"
        return self.spawn(["/bin/sh", "-c", script])

    def hold_lock(self, n):
        """Do what a Codex client does while it has a thread open: hold a flock on the lock file."""
        path = self.write(f".codex/thread-writer-locks/{uid(n)}.lock", "")
        return self.spawn([sys.executable, "-I", "-c",
                           "import fcntl, sys, time\nf = open(sys.argv[1])\nfcntl.flock(f, fcntl.LOCK_EX)\n"
                           "print('ready', flush=True)\ntime.sleep(60)", path])

    def spawn(self, argv, **popen):
        """Start a child that prints a line once it is ready, and clean it up after the test."""
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, **popen)
        self.children.add(proc.pid)
        self.assertEqual(proc.stdout.readline(), b"ready\n")
        reaper = threading.Thread(target=proc.wait, daemon=True)  # an unreaped child still answers kill(pid, 0)
        reaper.start()

        def end():
            if proc.poll() is None:
                proc.kill()
            reaper.join(5)
            proc.stdout.close()
        self.addCleanup(end)
        return proc

    def claude_record(self, n, proc, start_offset=0, name="rec.json", **extra):
        text = REAL_RUN(["/bin/ps", "-o", "lstart=", "-p", str(proc.pid)], capture_output=True, text=True, check=True,
                        env={"TZ": "UTC", "LC_ALL": "C"}).stdout.strip()
        start = s.start_epoch(" ".join(text.split())) + start_offset
        record = {"pid": proc.pid, "sessionId": uid(n), "cwd": self.folder(), "status": "busy",
                  "procStart": time.strftime("%a %b %d %H:%M:%S %Y", time.gmtime(start)),
                  "updatedAt": time.time() * 1000} | extra
        return self.write(".claude/sessions/" + name, json.dumps(record))

    def claude_transcript(self, n, data=None, cwd=None):
        if data is None:
            data = jl({"type": "user", "cwd": cwd or self.folder(), "message": {"content": "Fix the parser"}},
                      {"type": "assistant", "message": {"model": "claude-test"}})
        return self.write(f".claude/projects/p/{uid(n)}.jsonl", data)

    def codex_db(self, *threads, edges=()):
        os.makedirs(os.path.join(self.tmp, ".codex"), exist_ok=True)
        db = sqlite3.connect(os.path.join(self.tmp, ".codex/state_5.sqlite"))
        db.execute("create table threads(id, rollout_path, cwd, name, title, preview, first_user_message, model,"
                   " created_at, created_at_ms, updated_at, updated_at_ms, archived, thread_source)")
        db.execute("create table thread_spawn_edges(parent_thread_id, child_thread_id, status)")
        now = int(time.time())
        for t in threads:
            db.execute("insert into threads values (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (t.get("id") or uid(t["n"]), t.get("rollout", "/nonexistent"), t.get("cwd") or self.folder(),
                        t.get("name"), t.get("title", "Codex task"), "", "first words", "gpt-test", now, None,
                        t.get("updated", now), None, t.get("archived", 0), t.get("source", "user")))
        db.executemany("insert into thread_spawn_edges values (?,?,'open')", edges)
        db.commit()
        db.close()

    def codex_thread(self, n, events=(), lock=False):
        rollout = self.write(f".codex/rollouts/{n}.jsonl", jl(*map(event, events)))
        if lock:
            self.hold_lock(n)
        return {"n": n, "rollout": rollout}

    def antigravity_db(self, *rows, root=".gemini/antigravity"):
        os.makedirs(os.path.join(self.tmp, root), exist_ok=True)
        db = sqlite3.connect(os.path.join(self.tmp, root, "conversation_summaries.db"))
        db.execute("create table conversation_summaries(conversation_id, title, preview, last_modified_time,"
                   " workspace_uris, parent_conversation_id, not_fully_idle, killed, status)")
        for r in rows:
            db.execute("insert into conversation_summaries values (?,?,?,?,?,?,?,0,?)",
                       (uid(r["n"]), r.get("title", "Antigravity task"), "preview",
                        r.get("time", "2026-01-02T03:04:05Z"), r.get("uris", json.dumps(["file://" + self.folder()])),
                        uid(r["parent"]) if r.get("parent") else "", r.get("busy", 0),
                        "CASCADE_RUN_STATUS_" + r.get("status", "IDLE")))
        db.commit()
        db.close()

    def gemini_chat(self, n, data=None, root=True):
        if data is None:
            data = jl({"sessionId": uid(n), "kind": "main", "startTime": "2026-01-02T03:00:00Z"},
                      {"type": "user", "content": [{"text": "Explain the build"}]},
                      {"type": "gemini", "model": "gemini-test", "content": "ok"},
                      {"$set": {"lastUpdated": "2026-01-02T03:04:05Z"}})
        self.write(f".gemini/tmp/h{n}/chats/session-{n}.jsonl", data)
        if root:
            self.write(f".gemini/tmp/h{n}/.project_root", self.folder() + "\n")

    def grok_session(self, n, events=None, root=".grok", folder=None, info=None, **summary):
        folder = f"{root}/sessions/enc/{folder or uid(n)}"
        record = {"info": {"id": uid(n), "cwd": self.folder()} if info is None else info, "session_summary": "Grok task",
                  "current_model_id": "grok-test", "created_at": "2026-01-02T03:00:00.000000001Z",
                  "updated_at": "2026-01-02T03:04:05Z"} | summary
        self.write(folder + "/summary.json", json.dumps(record))
        if events is not None:
            self.write(folder + "/events.jsonl", jl(*({"ts": "2026-01-02T03:04:05.000Z", "type": e} for e in events)))
        return os.path.join(self.tmp, folder)

    def grok_active(self, *rows, root=".grok"):
        self.write(root + "/active_sessions.json", json.dumps(
            [{"session_id": uid(n), "pid": pid, "cwd": "/x", "opened_at": "2026-01-02T03:00:00Z"} for n, pid in rows]))

    def grok_process(self, name="grok"):
        """A real child that ps lists under grok's name."""
        return self.spawn([name, "-e", '$| = 1; print "ready\\n"; sleep 60'], executable="/usr/bin/perl")

    def one_of_each(self):
        self.claude_transcript(1)
        self.codex_db({"n": 2})
        self.antigravity_db({"n": 3})
        self.gemini_chat(4)
        self.grok_session(5)

    # ----- reading -----

    def snap(self):
        snap = s.snapshot(0)
        return {x["tool"]: x for x in snap["sources"]}, {(r["tool"], r["id"]): r for r in snap["sessions"]}

    def row(self, tool, n):
        return self.snap()[1][(tool, uid(n))]

    def assertFields(self, row, **expected):
        self.assertEqual({k: row[k] for k in expected}, expected)


class ValidFixtures(Base):
    def test_claude_saved_session_has_title_project_subagents_and_resume(self):
        self.claude_transcript(1)
        self.write(f".claude/projects/p/{uid(1)}/subagents/agent-a.jsonl", "{}\n")
        self.write(f".claude/projects/p/{uid(1)}/subagents/agent-b.jsonl", "{}\n")
        self.write(f".claude/projects/p/{uid(1)}/subagents/agent-a.meta.json", "{}")
        self.assertFields(self.row("claude", 1), title="Fix the parser", project="proj", status="recent",
                          subagents=2, actions=["resume"], model="claude-test")

    def test_claude_live_session_is_working_and_only_stoppable(self):
        self.claude_transcript(1)
        self.claude_record(1, self.child())
        self.assertFields(self.row("claude", 1), status="working", actions=["stop"], title="Fix the parser")

    def test_claude_title_skips_injected_reminder_blocks(self):
        self.claude_transcript(1, jl({"type": "user", "cwd": self.folder(), "message": {
            "content": "<system-reminder>secret</system-reminder> ship   it"}}))
        self.assertEqual(self.row("claude", 1)["title"], "ship it")

    def test_codex_saved_thread_counts_children_and_hides_them(self):
        self.codex_db({"n": 2, "name": "Refactor auth"}, {"n": 3}, {"n": 4, "source": "subagent"},
                      {"n": 5, "archived": 1}, edges=[(uid(2), uid(3))])
        rows = self.snap()[1]
        self.assertEqual(sorted(rows), [("codex", uid(2))])
        self.assertFields(rows[("codex", uid(2))], title="Refactor auth", project="proj", status="recent",
                          subagents=1, actions=["resume", "archive"], inferred=True)

    def test_antigravity_conversation_has_project_subagents_and_resume(self):
        self.antigravity_db({"n": 3}, {"n": 30, "parent": 3})
        rows = self.snap()[1]
        self.assertEqual(sorted(rows), [("antigravity", uid(3))])
        self.assertFields(rows[("antigravity", uid(3))], title="Antigravity task", project="proj", status="recent",
                          subagents=1, actions=["resume"])

    def test_antigravity_busy_conversation_is_working_while_agy_runs(self):
        self.antigravity_db({"n": 3, "busy": 1, "status": "RUNNING"})
        with mock.patch.object(s, "processes", return_value={999999: ("x", "/usr/local/bin/agy")}):
            self.assertFields(self.row("antigravity", 3), status="working", actions=[], inferred=True)

    def test_gemini_session_without_cli_is_listed_without_actions(self):
        self.gemini_chat(4)
        sources, rows = self.snap()
        self.assertFields(rows[("gemini", uid(4))], title="Explain the build", project="proj", status="recent",
                          subagents=None, actions=[], model="gemini-test")
        self.assertIn("not installed", sources["gemini"]["note"])

    def test_gemini_session_with_cli_can_resume(self):
        self.fake("gemini")
        self.gemini_chat(4)
        self.assertEqual(self.row("gemini", 4)["actions"], ["resume"])


class BrokenInput(Base):
    def test_empty_home_gives_five_ok_empty_sources(self):
        sources, rows = self.snap()
        self.assertEqual([(t, x["ok"], x["total"]) for t, x in sources.items()],
                         [("claude", True, 0), ("codex", True, 0), ("antigravity", True, 0), ("gemini", True, 0),
                          ("grok", True, 0)])
        self.assertEqual(rows, {})

    def test_claude_garbage_and_truncated_lines_are_skipped(self):
        good = jl({"type": "user", "cwd": self.folder(), "message": {"content": "still readable"}})
        self.claude_transcript(1, b"\x00\xffnot json\n[1,2]\n7\n" + good.encode() + b'{"type": "assist')
        sources, rows = self.snap()
        self.assertTrue(sources["claude"]["ok"])
        self.assertEqual(rows[("claude", uid(1))]["title"], "still readable")

    def test_claude_fully_unreadable_transcript_is_an_untitled_row(self):
        self.claude_transcript(1, '{"type": "us')
        self.assertFields(self.row("claude", 1), title="Untitled session", project="No folder", actions=[])

    def test_claude_broken_session_records_are_ignored(self):
        self.write(".claude/sessions/a.json", "{oops")
        self.write(".claude/sessions/b.json", "[]")
        self.write(".claude/sessions/c.json", "{}")
        self.write(".claude/sessions/d.json", json.dumps({"pid": -1, "sessionId": uid(9), "procStart": "x"}))
        sources, rows = self.snap()
        self.assertEqual((sources["claude"]["ok"], rows), (True, {}))

    def test_claude_live_record_without_transcript_is_still_listed(self):
        self.claude_record(1, self.child(), name="live.json")
        self.assertFields(self.row("claude", 1), status="working", title="Untitled session", subagents=0)

    def test_codex_open_thread_with_missing_rollout_is_idle(self):
        self.hold_lock(2)
        self.codex_db({"n": 2})
        self.assertFields(self.row("codex", 2), status="idle", actions=[])

    def test_codex_open_thread_with_garbage_rollout_is_idle(self):
        thread = self.codex_thread(2, lock=True)
        self.write(".codex/rollouts/2.jsonl", b'\xff"event_msg" {{{\n{"type": "event_msg", "payload": 5}\n{"trunc')
        self.codex_db(thread)
        sources, rows = self.snap()
        self.assertTrue(sources["codex"]["ok"])
        self.assertEqual(rows[("codex", uid(2))]["status"], "idle")

    def test_claude_wrong_typed_cwd_in_one_transcript_drops_only_that_session(self):
        self.claude_transcript(1, jl({"cwd": 5}))
        self.claude_transcript(2)
        sources, rows = self.snap()
        self.assertTrue(sources["claude"]["ok"], sources["claude"])
        self.assertIn(("claude", uid(2)), rows)
        self.assertLessEqual(set(rows), {("claude", uid(1)), ("claude", uid(2))})

    def test_claude_wrong_typed_status_in_one_live_record_spares_the_others(self):
        self.claude_transcript(1)
        self.claude_transcript(2)
        self.claude_record(1, self.child(), status=[1])
        self.claude_record(3, self.child(), name="other.json")
        sources, rows = self.snap()
        self.assertTrue(sources["claude"]["ok"], sources["claude"])
        self.assertEqual(rows[("claude", uid(2))]["status"], "recent")
        self.assertEqual(rows[("claude", uid(3))]["status"], "working")

    def test_claude_live_session_with_a_bad_transcript_is_still_listed(self):
        self.claude_transcript(1, jl({"cwd": 5}))
        self.claude_record(1, self.child(), cwd=None)  # no cwd in the record, so the transcript's is used
        self.assertFields(self.row("claude", 1), status="working", actions=["stop"])

    def assertOnlyFails(self, broken):
        with mock.patch("traceback.print_exc"):
            sources, rows = self.snap()
        self.assertEqual({t: x["ok"] for t, x in sources.items()}, {t: t != broken for t in s.READERS})
        self.assertTrue(sources[broken]["note"])
        self.assertEqual({t for t, _ in rows}, set(s.READERS) - {broken})

    def test_corrupt_codex_database_fails_only_codex(self):
        self.one_of_each()
        self.write(".codex/state_5.sqlite", b"this is not a database" * 100)
        self.assertOnlyFails("codex")

    def test_corrupt_antigravity_database_fails_only_antigravity(self):
        self.one_of_each()
        self.write(".gemini/antigravity/conversation_summaries.db", b"SQLite format 3\x00" + b"\xff" * 4096)
        self.assertOnlyFails("antigravity")

    def test_codex_database_missing_its_tables_fails_only_codex(self):
        self.one_of_each()
        self.write(".codex/state_5.sqlite", "")
        self.assertOnlyFails("codex")

    def test_source_with_no_readable_record_reports_failure_instead_of_an_empty_list(self):
        self.one_of_each()
        self.claude_transcript(1, jl({"cwd": 5}))
        self.assertOnlyFails("claude")

    def test_locked_database_is_reported_as_busy(self):
        self.one_of_each()
        holder = sqlite3.connect(os.path.join(self.tmp, ".codex/state_5.sqlite"))
        self.addCleanup(holder.close)
        holder.execute("begin exclusive")
        self.assertOnlyFails("codex")
        self.assertIn("busy", self.snap()[0]["codex"]["note"])

    def test_antigravity_junk_time_and_workspace_still_listed(self):
        self.antigravity_db({"n": 3, "time": "yesterday-ish", "uris": "{junk"})
        self.assertFields(self.row("antigravity", 3), lastActivity=0, project="No folder", actions=[])

    def test_gemini_garbage_files_are_skipped_and_good_one_kept(self):
        self.gemini_chat(4)
        self.gemini_chat(5, b"\xff\x00garbage\n")
        self.gemini_chat(6, '{"sessionId": "trunc')
        self.gemini_chat(7, "")
        sources, rows = self.snap()
        self.assertTrue(sources["gemini"]["ok"])
        self.assertEqual(sorted(rows), [("gemini", uid(4))])

    def test_gemini_truncated_last_line_keeps_the_session(self):
        self.gemini_chat(4, jl({"sessionId": uid(4)}, {"type": "user", "content": "hi"}) + '{"$set": {"lastUp')
        self.assertEqual(self.row("gemini", 4)["title"], "hi")

    def test_gemini_missing_project_root_means_no_folder(self):
        self.gemini_chat(4, root=False)
        self.assertFields(self.row("gemini", 4), project="No folder", cwd=None, actions=[])


class FolderMissing(Base):
    def test_saved_session_of_every_tool_with_a_deleted_folder_is_flagged(self):
        self.fake("gemini")
        self.one_of_each()
        shutil.rmtree(os.path.join(self.tmp, "work"))
        rows = self.snap()[1]
        self.assertEqual({t: (r["folderMissing"], "resume" in r["actions"]) for (t, _), r in rows.items()},
                         dict.fromkeys(s.READERS, (True, False)))

    def test_saved_session_with_an_existing_folder_is_not_flagged(self):
        self.one_of_each()
        self.assertEqual([r["folderMissing"] for r in self.snap()[1].values()], [False] * 5)

    def test_live_sessions_with_a_deleted_folder_are_not_flagged(self):
        self.claude_record(1, self.child())
        self.codex_db(self.codex_thread(2, events=["task_complete"], lock=True))
        shutil.rmtree(os.path.join(self.tmp, "work"))
        self.assertEqual([r["folderMissing"] for r in self.snap()[1].values()], [False, False])


class CapAndOrder(Base):
    T0 = 1_700_000_000

    def iso(self, t):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))

    def assertNewest100(self, tool, live=None):
        """Sessions 1..105 are saved, newer the higher the number, so 6..105 stay; a live one stays however old."""
        sources, rows = self.snap()
        expected = [uid(n) for n in range(105, 5, -1)] + ([uid(live)] if live else [])
        self.assertEqual([i for t, i in rows if t == tool], expected)
        self.assertEqual(sources[tool]["total"], 105 + bool(live))

    def test_claude_keeps_newest_100_saved_and_every_live_session(self):
        for n in [*range(1, 106), 200]:
            path = self.claude_transcript(n)
            os.utime(path, (self.T0 + (n if n < 200 else -50),) * 2)
        self.claude_record(200, self.child())
        self.assertNewest100("claude", live=200)

    def test_codex_keeps_newest_100_saved_and_every_live_session(self):
        self.hold_lock(200)
        self.codex_db(*[{"n": n, "updated": self.T0 + n} for n in range(1, 106)],
                      {"n": 200, "updated": self.T0 - 50})
        self.assertNewest100("codex", live=200)

    def test_antigravity_keeps_newest_100(self):
        self.antigravity_db(*[{"n": n, "time": self.iso(self.T0 + n)} for n in range(1, 106)])
        self.assertNewest100("antigravity")

    def test_gemini_keeps_newest_100(self):
        for n in range(1, 106):
            self.gemini_chat(n, jl({"sessionId": uid(n)}, {"$set": {"lastUpdated": self.iso(self.T0 + n)}}))
        self.assertNewest100("gemini")

    def test_grok_keeps_newest_100(self):
        for n in range(1, 106):
            self.grok_session(n, updated_at=self.iso(self.T0 + n))
        self.assertNewest100("grok")

    def test_sessions_of_all_tools_are_merged_newest_first(self):
        os.utime(self.claude_transcript(1), (self.T0 + 2,) * 2)
        self.codex_db({"n": 2, "updated": self.T0 + 4})
        self.antigravity_db({"n": 3, "time": self.iso(self.T0 + 1)})
        self.gemini_chat(4, jl({"sessionId": uid(4)}, {"$set": {"lastUpdated": self.iso(self.T0 + 3)}}))
        self.assertEqual([t for t, _ in self.snap()[1]], ["codex", "gemini", "claude", "antigravity"])


class Liveness(Base):
    def test_claude_record_of_an_exited_process_is_not_live(self):
        self.claude_transcript(1)
        proc = self.child()
        self.claude_record(1, proc)
        proc.kill()
        proc.wait()
        self.assertFields(self.row("claude", 1), status="recent", actions=["resume"])

    def test_claude_reused_pid_with_different_start_time_is_not_live(self):
        self.claude_transcript(1)
        self.claude_record(1, self.child(), start_offset=-600)
        self.assertFields(self.row("claude", 1), status="recent", actions=["resume"])

    def codex_status(self, **kwargs):
        self.codex_db(self.codex_thread(2, **kwargs))
        row = self.row("codex", 2)
        return row["status"], row["actions"]

    def test_codex_started_turn_with_held_lock_is_working(self):
        self.assertEqual(self.codex_status(events=["task_started"], lock=True), ("working", []))

    def test_codex_completed_turn_with_held_lock_is_idle(self):
        self.assertEqual(self.codex_status(events=["task_started", "task_complete"], lock=True), ("idle", []))

    def test_codex_aborted_turn_with_held_lock_is_idle(self):
        self.assertEqual(self.codex_status(events=["task_started", "turn_aborted"], lock=True), ("idle", []))

    def test_codex_started_turn_without_lock_file_is_recent(self):
        self.assertEqual(self.codex_status(events=["task_started"]), ("recent", ["resume", "archive"]))

    def test_codex_leftover_unheld_lock_on_an_unfinished_turn_is_recent(self):
        self.write(f".codex/thread-writer-locks/{uid(2)}.lock", "")
        self.assertEqual(self.codex_status(events=["task_started"]), ("recent", ["resume", "archive"]))

    def test_codex_thread_becomes_recent_when_the_lock_holder_exits(self):
        holder = self.hold_lock(2)
        self.codex_db(self.codex_thread(2, events=["task_started"]))
        before = self.row("codex", 2)["status"]
        holder.kill()
        holder.wait()
        self.assertEqual((before, self.row("codex", 2)["status"]), ("working", "recent"))

    def test_codex_status_follows_appends_including_a_half_written_line(self):
        thread = self.codex_thread(2, events=["task_started"], lock=True)
        self.codex_db(thread)
        done = jl(event("task_complete"))
        statuses = [self.row("codex", 2)["status"]]
        for chunk in (done[:20], done[20:], jl(event("task_started"))):
            with open(thread["rollout"], "a") as f:
                f.write(chunk)
            statuses.append(self.row("codex", 2)["status"])
        self.assertEqual(statuses, ["working", "working", "idle", "working"])


class Stop(Base):
    def act(self, action="stop", tool="claude", n=1):
        return s.act({"tool": tool, "id": uid(n), "action": action})

    def test_stop_ends_the_session_process(self):
        proc = self.child()
        self.claude_record(1, proc)
        status, reply = self.act()
        self.assertEqual((status, reply["ok"]), (200, True), reply)
        self.assertEqual(proc.wait(5), -signal.SIGTERM)

    def test_stop_refused_when_start_time_differs(self):
        proc = self.child()
        self.claude_transcript(1)
        self.claude_record(1, proc, start_offset=-600)
        self.assertEqual(self.act()[0], 409)
        self.assertIsNone(proc.poll())

    def assertStopRefusedAfterChange(self, **change):
        proc = self.child()
        self.claude_record(1, proc)
        listed = self.row("claude", 1)
        self.assertEqual(listed["actions"], ["stop"])
        n = change.pop("n", 1)
        self.claude_record(n, proc, **change)
        with self.assertRaisesRegex(s.Problem, "no longer running"):
            s.stop(listed)
        self.assertIsNone(proc.poll())

    def test_stop_refused_when_record_now_names_another_session(self):
        self.assertStopRefusedAfterChange(n=2)

    def test_stop_refused_when_record_start_time_changed_after_listing(self):
        self.assertStopRefusedAfterChange(start_offset=-99)

    def test_stop_reports_a_process_that_ignores_the_signal(self):
        proc = self.child(ignore_term=True)
        self.claude_record(1, proc)
        status, reply = self.act()
        self.assertEqual(status, 500)
        self.assertIn("still running", reply["error"])
        self.assertIsNone(proc.poll())


class Resume(Base):
    NASTY = "it's a \"test\" $(touch PWNED) `touch PWNED`; touch PWNED"

    def act(self, tool, n):
        return s.act({"tool": tool, "id": uid(n), "action": "resume"})

    def test_hostile_folder_name_is_entered_literally_by_every_tool(self):
        self.fake("gemini")
        self.fake("grok")
        cwd = self.folder(self.NASTY)
        self.claude_transcript(1, cwd=cwd)
        self.codex_db({"n": 2, "cwd": cwd})
        self.antigravity_db({"n": 3, "uris": json.dumps([cwd])})
        self.gemini_chat(4, root=False)
        self.write(".gemini/tmp/h4/.project_root", cwd)
        self.grok_session(5, info={"id": uid(5), "cwd": cwd})
        expected = {("claude", 1): "claude --resume", ("codex", 2): "codex resume",
                    ("antigravity", 3): "agy --conversation", ("gemini", 4): "gemini --resume", ("grok", 5): "grok -r"}
        for (tool, n), command in expected.items():
            with self.subTest(tool=tool):
                status, reply = self.act(tool, n)
                self.assertEqual(status, 200, reply)
                argv = self.opened[-1]
                self.assertEqual(argv[:3], ["open", "-a", "Terminal"])
                REAL_RUN([argv[3]], cwd=self.tmp, env={"PATH": "/bin:/usr/bin"}, check=True, timeout=10)
                self.assertEqual(self.calls()[-1], f"{cwd}|{command} {uid(n)}")
                self.assertFalse(os.path.exists(os.path.dirname(argv[3])), "launcher left behind")
        self.assertEqual([p for p, _, files in os.walk(self.tmp) if "PWNED" in files], [])

    def test_resume_refused_when_folder_is_gone(self):
        cwd = self.folder("gone")
        self.claude_transcript(1, cwd=cwd)
        os.rmdir(cwd)
        status, reply = self.act("claude", 1)
        self.assertEqual(status, 409)
        self.assertIn("folder no longer exists", reply["error"])
        self.assertEqual(self.opened, [])

    def test_resume_refused_when_folder_vanishes_after_listing(self):
        cwd = self.folder("gone")
        self.claude_transcript(1, cwd=cwd)
        listed = self.row("claude", 1)
        os.rmdir(cwd)
        with self.assertRaisesRegex(s.Problem, "folder no longer exists"):
            s.resume(listed)
        self.assertEqual(self.opened, [])

    def test_non_uuid_id_in_tool_data_is_never_offered_an_action(self):
        self.codex_db({"id": "x; touch PWNED"})
        row = self.snap()[1][("codex", "x; touch PWNED")]
        self.assertFields(row, actions=[], openUrl=None)

    def test_terminal_failure_is_reported_and_launcher_removed(self):
        self.claude_transcript(1)
        seen = []

        def fail(argv, *args, **kwargs):
            if argv[0] == "open":
                seen.append(argv[3])
                raise subprocess.CalledProcessError(1, argv)
            return REAL_RUN(argv, *args, **kwargs)
        with mock.patch("subprocess.run", fail):
            status, reply = self.act("claude", 1)
        self.assertEqual((status, reply["error"]), (500, "Terminal could not be opened."))
        self.assertFalse(os.path.exists(os.path.dirname(seen[0])))


class Archive(Base):
    def act(self):
        return s.act({"tool": "codex", "id": uid(2), "action": "archive"})

    def test_archive_runs_codex_archive_with_the_id(self):
        self.codex_db({"n": 2})
        self.assertEqual(self.act(), (200, {"ok": True, "message": "Archived"}))
        self.assertEqual([c.split("|")[1] for c in self.calls()], [f"codex archive {uid(2)}"])

    def test_archive_refused_while_working(self):
        self.codex_db(self.codex_thread(2, events=["task_started"], lock=True))
        self.assertEqual(self.act()[0], 409)
        self.assertEqual(self.calls(), [])

    def test_archive_refused_while_open_but_idle(self):
        self.codex_db(self.codex_thread(2, events=["task_complete"], lock=True))
        self.assertEqual(self.act()[0], 409)
        self.assertEqual(self.calls(), [])

    def test_archive_failure_shows_codex_reason(self):
        self.fake("codex", "echo warning >&2\necho 'no such thread' >&2\nexit 1\n")
        self.codex_db({"n": 2})
        status, reply = self.act()
        self.assertEqual(status, 500)
        self.assertTrue(reply["error"].endswith("no such thread"), reply)


class Served(Base):
    """A real Handler on a free port, with a known token, name, secret and page address."""

    def setUp(self):
        super().setUp()
        self.codex_db({"n": 2})  # a real archivable target, so a refusal that leaks through is visible in calls()
        server = ThreadingHTTPServer(("127.0.0.1", 0), s.Handler)
        server.token = "test-token"
        server.run = {"host": "test-name.localhost", "port": server.server_address[1], "secret": "test-key"}
        server.used = set()
        server.pass_ = "test-pass"
        server.cloud = s.no_cloud("Not set up in this test.")
        self.server = server
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()

        def end():
            server.shutdown()
            server.server_close()
            thread.join(5)
        self.addCleanup(end)
        self.port = server.server_address[1]
        self.own = f"test-name.localhost:{self.port}"
        self.origin = f"http://{self.own}"

    def request(self, method, path, headers, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            for name, value in headers.items():
                if value is not None:
                    conn.putheader(name, value)
            conn.endheaders(body)
            reply = conn.getresponse()
            return reply.status, reply.headers, reply.read()
        finally:
            conn.close()



class Http(Served):
    def post(self, body=None, length=None, **override):
        if body is None:
            body = {"tool": "codex", "id": uid(2), "action": "archive"}
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        headers = {"Host": self.own, "Origin": self.origin, "X-Token": "test-token", "Content-Type": "application/json",
                   "Content-Length": str(len(data)) if length is None else length}
        headers |= {k.replace("_", "-"): v for k, v in override.items()}
        status, _, payload = self.request("POST", "/api/action", headers, data if length is None else None)
        return status, json.loads(payload)

    def assertRefused(self, expected, **kwargs):
        status, reply = self.post(**kwargs)
        self.assertEqual((status, reply["ok"]), (expected, False), reply)
        self.assertEqual(self.calls(), [], "the refused request still ran the action")

    def test_good_request_with_own_origin_is_accepted(self):
        status, reply = self.post()
        self.assertEqual((status, reply["ok"]), (200, True), reply)
        self.assertEqual(len(self.calls()), 1)

    def test_missing_token_refused(self):
        self.assertRefused(403, X_Token=None)

    def test_wrong_token_refused(self):
        self.assertRefused(403, X_Token="test-tokex")

    def test_session_list_needs_the_token(self):
        for token in (None, "wrong", "\xe9"):
            with self.subTest(token=token):
                status, _, payload = self.request("GET", "/api/sessions", {"Host": self.own, "X-Token": token})
                self.assertEqual(status, 403)
                self.assertNotIn(b"sessions\":", payload)
        status, _, payload = self.request("GET", "/api/sessions", {"Host": self.own, "X-Token": "test-token"})
        self.assertEqual((status, json.loads(payload)["sessions"][0]["id"]), (200, uid(2)))

    def test_foreign_host_refused_for_page_list_and_action(self):
        for host in ("evil.example", f"evil.example:{self.port}", "127.0.0.1:1", None):
            with self.subTest(host=host):
                for path in ("/test-pass/", "/api/sessions"):
                    status, _, payload = self.request("GET", path, {"Host": host, "X-Token": "test-token"})
                    self.assertEqual(status, 403)
                    self.assertNotIn(b"test-token", payload)
                self.assertRefused(403, Host=host)

    def test_foreign_or_missing_origin_refused(self):
        for origin in ("http://evil.example", "null", f"https://{self.own}", "http://127.0.0.1:1", f"http://localhost:{self.port}", "", None):
            with self.subTest(origin=origin):
                self.assertRefused(403, Origin=origin)

    def test_non_json_content_type_refused(self):
        for kind in ("text/plain", "application/x-www-form-urlencoded", None):
            with self.subTest(kind=kind):
                self.assertRefused(415, Content_Type=kind)

    def test_oversized_body_refused(self):
        valid = json.dumps({"tool": "codex", "id": uid(2), "action": "archive"}).encode()
        self.assertRefused(413, body=valid.ljust(5000))  # would archive if the size limit let it through

    def test_missing_or_bad_length_refused(self):
        for length in ("", "-1", "abc"):
            with self.subTest(length=length):
                self.assertRefused(413, length=length)

    def test_unparseable_or_non_object_body_refused(self):
        for body in (b"[[[", b"[]", b"", b"[" * 4000):
            with self.subTest(body=body[:8]):
                self.assertRefused(400, body=body)

    def test_unknown_id_refused(self):
        self.assertRefused(404, body={"tool": "codex", "id": uid(77), "action": "archive"})

    def test_non_uuid_id_refused(self):
        for sid in ("--help", "../../etc/passwd", uid(2) + "; true", uid(2) + "\n", 5):
            with self.subTest(sid=sid):
                self.assertRefused(400, body={"tool": "codex", "id": sid, "action": "archive"})

    def test_page_carries_the_token_and_the_same_nonce_as_the_policy(self):
        status, headers, page = self.request("GET", "/test-pass/", {"Host": self.own})
        self.assertEqual(status, 200)
        nonce = re.search(r"script-src 'nonce-([\w-]+)'", headers["Content-Security-Policy"])[1]
        self.assertIn(f"style-src 'nonce-{nonce}'", headers["Content-Security-Policy"])
        text = page.decode()
        self.assertIn(f'<script nonce="{nonce}">', text)
        self.assertIn(f'<style nonce="{nonce}">', text)
        self.assertIn('<meta name="token" content="test-token">', text)
        self.assertNotIn("__NONCE__", text)

    def test_each_page_load_gets_a_new_nonce(self):
        policies = {self.request("GET", "/test-pass/", {"Host": self.own})[1]["Content-Security-Policy"] for _ in range(2)}
        self.assertEqual(len(policies), 2)


# A stand-in for a Claude session's message socket. It must listen from inside the process named in the session record,
# because the server checks which process is on the other end.
LISTENER = r"""
import socket, sys, time
path, out, mode = sys.argv[1:]
server = socket.socket(socket.AF_UNIX)
server.bind(path)
server.listen(16)
if mode == "dead":
    server.close()
print("ready", flush=True)
if mode != "ok":
    time.sleep(60)
while True:
    conn, _ = server.accept()
    data = b""
    while chunk := conn.recv(65536):
        data += chunk
    conn.close()
    with open(out, "ab") as f:
        f.write(data)
"""

END = b"end-of-test\n"
NASTY = "--resume it's \"quoted\" $(touch PWNED) `x` \\n\nsecond line\r\n\ttab \u00e9 \U0001f600 \u2028 end  "


class Messaging(Base):
    def setUp(self):
        super().setUp()
        # Not under self.tmp: macOS limits a Unix socket path to about 104 bytes.
        self.socks = tempfile.mkdtemp(prefix="ds-", dir="/tmp")
        self.addCleanup(shutil.rmtree, self.socks, True)
        self.argv = os.path.join(self.tmp, "argv")
        os.mkdir(self.argv)
        self.codex_server()

    def codex_server(self, answer='{"result": {"queuedSubmission": {}}}'):
        self.fake("codex", f"exec '{sys.executable}' -I '{self.write('codex.py', CODEX)}' '{self.argv}' '{answer}' \"$@\"\n")

    def claude(self, n, mode="ok", socket_path=None, start_offset=0, **record):
        own = f"{self.socks}/{n}"
        proc = self.spawn([sys.executable, "-I", "-c", LISTENER, own, own + ".out", mode])
        record.setdefault("messagingSocketPath", socket_path or own)
        self.claude_record(n, proc, start_offset, name=f"{n}.json", **record)
        return proc

    def received(self, n):
        """Every line the fake session got. The listener takes connections in order, so once our own marker is
        written, everything sent before it has been written too."""
        out = f"{self.socks}/{n}.out"

        def read():
            try:
                with open(out, "rb") as f:
                    return f.read()
            except FileNotFoundError:
                return b""

        marks = read().count(END)
        with socket.socket(socket.AF_UNIX) as conn:
            conn.connect(f"{self.socks}/{n}")
            conn.sendall(END)
        deadline = time.monotonic() + 5
        while read().count(END) <= marks:
            self.assertLess(time.monotonic(), deadline, "the fake session stopped answering")
            time.sleep(0.01)
        return [line for line in read().split(b"\n")[:-1] if line + b"\n" != END]

    def texts(self, n):
        return [json.loads(line)["message"]["content"] for line in self.received(n)]

    def codex_calls(self):
        """[[argv, thread, input], ...] of every run of the fake codex."""
        calls = []
        for name in os.listdir(self.argv):
            with open(os.path.join(self.argv, name)) as f:
                calls.append(json.load(f))
        return sorted(calls)

    def body(self, *targets, text="hi", sid=900):
        return {"sendId": uid(sid), "text": text, "targets": [{"tool": t, "id": uid(n)} for t, n in targets]}

    def send(self, *targets, **kwargs):
        return s.send(self.body(*targets, **kwargs))

    def results(self, *targets, **kwargs):
        status, reply = self.send(*targets, **kwargs)
        self.assertEqual(status, 200, reply)
        self.assertEqual([(r["tool"], r["id"]) for r in reply["results"]], [(t, uid(n)) for t, n in targets])
        return [(r["ok"], r["error"]) for r in reply["results"]]


# Like codex app-server: it drops the request if stdin closes before the answer, and sends other messages in between.
CODEX = """import json, os, select, sys
folder, answer, *argv = sys.argv[1:]
data = b""
while data.count(b"\\n") < 3:
    data += os.read(0, 65536)
hello, ready, add = map(json.loads, data.splitlines())
assert hello["method"] == "initialize" and hello["params"]["capabilities"]["experimentalApi"]
assert ready == {"method": "initialized"} and add["method"] == "thread/queue/add"
assert add["params"]["clientUserMessageId"]
print(json.dumps({"id": hello["id"], "result": {}}), flush=True)
print(json.dumps({"method": "status/changed", "params": {}}), flush=True)
if select.select([0], [], [], 0.05)[0]:
    sys.exit()
json.dump([argv, add["params"]["threadId"], add["params"]["input"]], open(f"{folder}/{os.getpid()}", "w"))
print(json.dumps({"id": add["id"], **json.loads(answer)}), flush=True)
sys.stdin.read()
"""
SENT = (True, None)
NOT_ACCEPTING = (False, "That session is not accepting messages. Nothing was sent.")
NOT_RUNNING = (False, "That session is no longer running.")
NOT_LISTED = (False, "That session is not in the list any more.")


class CanMessage(Messaging):
    def can(self):
        return {(tool, int(sid[:8], 16)): row["canMessage"] for (tool, sid), row in self.snap()[1].items()}

    def test_live_claude_needs_a_socket_file_owned_by_this_user(self):
        self.claude(1)
        self.claude_record(2, self.child(), name="2.json")
        self.claude_record(3, self.child(), name="3.json", messagingSocketPath=self.write("plain", "x"))
        self.claude_record(4, self.child(), name="4.json", messagingSocketPath=5)
        self.claude_record(5, self.child(), name="5.json", messagingSocketPath=f"{self.socks}/missing")
        self.claude_transcript(6)
        self.assertEqual(self.can(), {("claude", 1): True, **{("claude", n): False for n in (2, 3, 4, 5, 6)}})

    def test_only_a_live_codex_thread_can_be_messaged(self):
        self.codex_db(self.codex_thread(1, ["task_started"], True), self.codex_thread(2, ["task_complete"], True),
                      {"n": 3})
        self.assertEqual(self.can(), {("codex", 1): True, ("codex", 2): True, ("codex", 3): False})

    def test_live_codex_thread_cannot_be_messaged_without_the_codex_command(self):
        os.remove(os.path.join(self.bin, "codex"))
        self.codex_db(self.codex_thread(1, ["task_complete"], True))
        self.assertEqual(self.can(), {("codex", 1): False})

    def test_antigravity_and_gemini_cannot_be_messaged_even_when_working(self):
        self.antigravity_db({"n": 1, "busy": 1})
        self.gemini_chat(2)
        self.grok_session(3, ["turn_started"])
        self.grok_active((3, self.grok_process().pid))
        with mock.patch.object(s, "processes", return_value={999999: ("x", "/usr/local/bin/agy")}):
            self.assertEqual(self.can(), {("antigravity", 1): False, ("gemini", 2): False, ("grok", 3): False})


class Delivery(Messaging):
    def test_each_target_gets_the_exact_text_once_and_others_get_nothing(self):
        self.claude(1)
        self.claude(2, status="idle")
        self.claude(3)
        self.codex_db(*(self.codex_thread(n, ["task_complete"], True) for n in (4, 5, 6)))
        targets = [("claude", 1), ("codex", 4), ("claude", 2), ("codex", 5)]
        self.assertEqual(self.results(*targets, text=NASTY), [SENT] * 4)
        for n in (1, 2):
            line, = self.received(n)
            self.assertEqual(json.loads(line), {"type": "user", "message": {"role": "user", "content": NASTY}})
        self.assertEqual(self.received(3), [])
        self.assertEqual(self.codex_calls(),
                         [[["app-server"], uid(n), [{"type": "text", "text": NASTY}]] for n in (4, 5)])
        self.assertEqual([p for p, _, files in os.walk(self.tmp) if "PWNED" in files], [])

    def test_partial_failure_reports_each_target_in_order_and_delivers_the_rest(self):
        ended = self.claude(1)
        self.claude_transcript(1)
        ended.kill()
        ended.wait(5)
        self.claude(2, mode="dead")
        self.claude(3, start_offset=-600)  # the record's process id now belongs to a later process
        self.claude_transcript(3)
        self.claude(4)  # the owner of the socket that record 5 wrongly names
        self.claude(5, socket_path=f"{self.socks}/4")
        self.claude(6)
        self.antigravity_db({"n": 7})
        self.codex_db({"n": 8})
        targets = [("claude", 1), ("claude", 2), ("claude", 3), ("claude", 5), ("claude", 6), ("antigravity", 7),
                   ("codex", 8), ("claude", 99)]
        self.assertEqual(self.results(*targets), [
            NOT_RUNNING, NOT_ACCEPTING, NOT_RUNNING, NOT_ACCEPTING, SENT,
            (False, s.NO_SEND["antigravity"]), NOT_RUNNING, NOT_LISTED])
        self.assertEqual(self.texts(6), ["hi"])
        for n in (3, 4, 5):
            self.assertEqual(self.received(n), [], f"session {n} was sent something")
        self.assertEqual(self.codex_calls(), [])

    def test_hanging_session_is_given_up_on_and_does_not_block_a_good_one(self):
        self.claude(1, mode="hang")
        self.claude(2)
        big = "x" * s.MAX_TEXT  # a peer that never reads only blocks the sender once the buffers are full
        with mock.patch.object(s, "SEND_TIMEOUT", 1):
            started = time.monotonic()
            results = self.results(("claude", 1), ("claude", 2), text=big)
            took = time.monotonic() - started
        self.assertEqual(results, [(False, s.UNCLEAR), SENT])
        self.assertLess(took, 4)
        self.assertEqual(self.texts(2), [big])

    def test_codex_failure_shows_its_reason_beside_a_delivered_message(self):
        self.claude(1)
        self.codex_db(self.codex_thread(2, ["task_complete"], True))
        self.fake("codex", "echo warning >&2\necho 'no such thread' >&2\nexit 1\n")
        self.assertEqual(self.results(("codex", 2), ("claude", 1)),
                         [(False, "Codex could not queue the message: no such thread"), SENT])
        self.codex_server('{"error": {"code": -32603, "message": "no rollout found"}}')
        self.assertEqual(self.results(("codex", 2), sid=901), [(False, "Codex could not queue the message: no rollout found")])

    def test_codex_without_the_queue_method_is_told_apart(self):
        self.codex_db(self.codex_thread(1, ["task_complete"], True))
        old = (False, "This version of Codex cannot take messages. Update Codex, then try again. Nothing was sent.")
        self.codex_server('{"error": {"code": -32600, "message": "Invalid request: unknown variant thread/queue/add"}}')
        self.assertEqual(self.results(("codex", 1)), [old])
        self.fake("codex", "echo \"error: unrecognized subcommand\" >&2\nexit 2\n")
        self.assertEqual(self.results(("codex", 1), sid=901), [old])

    def test_codex_that_ends_without_an_answer_is_unclear(self):
        self.codex_db(self.codex_thread(1, ["task_complete"], True))
        for sid, body in ((900, "exit 0\n"), (901, "read a\necho nonsense\n"), (902, "read a\necho 5\n")):
            with self.subTest(body=body):
                self.fake("codex", body)
                self.assertEqual(self.results(("codex", 1), sid=sid), [(False, s.UNCLEAR)])

    def test_codex_that_takes_too_long_is_reported_as_unclear(self):
        self.codex_db(self.codex_thread(1, ["task_complete"], True))
        self.fake("codex", "exec /bin/sleep 30\n")
        # subprocess's own timeout kill goes through os.kill, which the guard would otherwise block.
        with mock.patch("os.kill", REAL_KILL), mock.patch.object(s, "SEND_TIMEOUT", 1):
            self.assertEqual(self.results(("codex", 1)), [
                (False, "Codex took too long to queue the message. Check it before trying again.")])

    def test_unexpected_error_does_not_print_the_message(self):
        self.codex_db(self.codex_thread(1, ["task_complete"], True))

        def explode(argv, *args, **kwargs):
            raise RuntimeError(f"failed: {argv}")
        out = io.StringIO()
        with mock.patch("subprocess.Popen", explode), mock.patch.object(s, "processes", return_value={}), \
                mock.patch.object(s, "snapshot", return_value=s.snapshot(0)), redirect_stderr(out), redirect_stdout(out):
            self.assertEqual(self.results(("codex", 1), text="private-words"), [(False, s.UNCLEAR)])
        self.assertIn("explode", out.getvalue())  # the traceback was captured
        self.assertNotIn("private-words", out.getvalue())


class SendIds(Messaging):
    def setUp(self):
        super().setUp()
        self.claude(1)
        self.codex_db(self.codex_thread(2, ["task_complete"], True))
        self.targets = [("claude", 1), ("codex", 2)]

    def assertDeliveredTimes(self, times):
        self.assertEqual((len(self.received(1)), len(self.codex_calls())), (times, times))

    def test_concurrent_and_later_repeats_deliver_once_and_return_the_same_results(self):
        start, replies = threading.Barrier(8), []

        def go():
            start.wait(5)
            replies.append(self.send(*self.targets))
        threads = [threading.Thread(target=go) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(20)
        replies.append(self.send(*self.targets))
        self.assertEqual(len(replies), 9)
        self.assertEqual(replies, [replies[0]] * 9)
        self.assertEqual([r["ok"] for r in replies[0][1]["results"]], [True, True])
        self.assertDeliveredTimes(1)

    def test_same_send_id_with_other_text_or_targets_is_refused(self):
        self.results(*self.targets)
        for change in ({"text": "other"}, {"targets": self.body(("claude", 1))["targets"]}):
            with self.subTest(change=change):
                status, reply = s.send(self.body(*self.targets) | change)
                self.assertEqual((status, reply["ok"]), (409, False), reply)
        self.assertDeliveredTimes(1)

    def test_new_send_id_sends_the_same_message_again(self):
        self.results(*self.targets)
        self.results(*self.targets, sid=901)
        self.assertEqual(self.texts(1), ["hi", "hi"])
        self.assertEqual(len(self.codex_calls()), 2)


class SendRefusals(Messaging):
    def test_bad_requests_are_refused_and_nothing_is_sent(self):
        self.claude(1)
        good = self.body(("claude", 1))
        target = good["targets"][0]
        changes = [{"text": t} for t in ("", " \n\t ", "a\0b", "\ud800", "x" * 10_001, 5, None, ["hi"])]
        changes += [{"sendId": i} for i in (None, 5, "x", uid(1) + "\n", "ABCDEF00-0000-4000-8000-000000000000")]
        changes += [{"targets": t} for t in (
            [], [target, target], [target] + [{"tool": "claude", "id": uid(i)} for i in range(2, 102)],
            None, {}, "x", [5], [{"tool": "claude"}], [{"id": uid(1)}], [{"tool": "claude", "id": "--help"}],
            [{"tool": "claude", "id": 1}], [{"tool": "vim", "id": uid(1)}], [{"tool": [], "id": uid(1)}],
            [target, {"tool": "claude", "id": "x"}])]
        for change in changes:
            with self.subTest(change=str(change)[:80]):
                status, reply = s.send(good | change)
                self.assertEqual((status, reply["ok"]), (400, False), reply)
        self.assertEqual(self.received(1), [])

    def test_text_of_exactly_10000_characters_is_sent_whole(self):
        self.claude(1)
        text = "\U0001f600" * 10_000
        self.assertEqual(self.results(("claude", 1), text=text), [SENT])
        self.assertEqual(self.texts(1), [text])

    def test_100_targets_are_accepted(self):
        self.assertEqual(self.results(*(("claude", n) for n in range(100))), [NOT_LISTED] * 100)


class SendHttp(Served, Messaging):
    def setUp(self):
        super().setUp()
        self.claude(1)

    def post_send(self, data=None, **override):
        data = json.dumps(self.body(("claude", 1))).encode() if data is None else data
        headers = {"Host": self.own, "Origin": self.origin, "X-Token": "test-token", "Content-Type": "application/json",
                   "Content-Length": str(len(data))}
        headers |= {k.replace("_", "-"): v for k, v in override.items()}
        status, _, payload = self.request("POST", "/api/send", headers, data)
        return status, json.loads(payload)

    def test_good_send_with_own_origin_is_delivered(self):
        status, reply = self.post_send()
        self.assertEqual((status, reply["results"][0]["ok"]), (200, True), reply)
        self.assertEqual(self.texts(1), ["hi"])

    def test_largest_allowed_request_fits_the_body_limit(self):
        targets = [("claude", 1)] + [("antigravity", n) for n in range(99)]
        data = json.dumps(self.body(*targets, text="\U0001f600" * 10_000)).encode()
        status, reply = self.post_send(data)
        self.assertEqual((status, reply["results"][0]["ok"]), (200, True), reply)

    def test_existing_post_guards_apply_to_send(self):
        big = json.dumps(self.body(("claude", 1))).encode().ljust(s.MAX_SEND_BODY + 1)
        for expected, kwargs in ((403, {"X_Token": None}), (403, {"X_Token": "test-tokex"}),
                                 (403, {"Host": "evil.example"}), (403, {"Origin": "http://evil.example"}),
                                 (403, {"Origin": None}), (403, {"X_Token": "test-pass"}),
                                 (415, {"Content_Type": "text/plain"}), (415, {"Content_Type": None}),
                                 (413, {"data": big}), (413, {"Content_Length": "-1"})):
            with self.subTest(expected=expected, kwargs=str(kwargs)[:60]):
                status, reply = self.post_send(**kwargs)
                self.assertEqual((status, reply["ok"]), (expected, False), reply)
        self.assertEqual(self.received(1), [])

    def test_session_list_says_who_can_be_messaged_without_the_socket_path(self):
        status, _, payload = self.request("GET", "/api/sessions", {"Host": self.own, "X-Token": "test-token"})
        self.assertEqual((status, json.loads(payload)["sessions"][0]["canMessage"]), (200, True))
        self.assertNotIn(self.socks.encode(), payload)
        self.assertNotIn(b"messagingSocketPath", payload)


class AccessKey(Served):
    def get(self, path, **headers):
        return self.request("GET", path, {"Host": self.own} | headers)

    def assertTellsNothing(self, reply, status):
        self.assertEqual(reply[0], status)
        for secret in (b"test-key", b"test-pass", b"test-token", b"test-name", uid(2).encode()):
            self.assertNotIn(secret, reply[2] + str(reply[1]).encode())

    def test_what_a_browser_sends_by_itself_opens_nothing(self):
        """A browser gives its cookies for 127.0.0.1 to the server on every other port, which can then use them here."""
        _, headers, _ = self.get("/?code=" + s.login_code(self.server.run))
        cookie = (headers["Set-Cookie"] or "bucina=test-pass").split(";")[0]
        self.assertIsNone(headers["Set-Cookie"])
        action = json.dumps({"tool": "codex", "id": uid(2), "action": "archive"}).encode()
        for path in ("/", "/api/sessions", "/api/cloud", "/api/action", "/other", "/test-pass", "/test-pas/", "/test-pass/x"):
            with self.subTest(path=path):
                self.assertTellsNothing(self.get(path, Cookie=cookie), 403)
        self.assertTellsNothing(self.request("POST", "/api/action", {
            "Host": self.own, "Origin": self.origin, "Cookie": cookie, "Content-Type": "application/json", "Content-Length": str(len(action))}, action), 403)
        self.assertEqual(self.calls(), [])

    def test_login_link_opens_the_page_once_and_the_page_reloads(self):
        code = s.login_code(self.server.run)
        status, headers, _ = self.get("/?code=" + code)
        self.assertEqual((status, headers["Location"], headers["Referrer-Policy"]), (303, "/test-pass/", "no-referrer"))
        used = self.get("/?code=" + code)
        self.assertTellsNothing(used, 403)
        self.assertRegex(used[2], rb"\AThis link no longer works\. Run .+ again to open the dashboard\.\Z")
        self.assertEqual(self.get("/?code=" + s.login_code(self.server.run))[0], 303)
        for _ in range(2):  # a reload, and a second tab
            status, headers, page = self.get("/test-pass/")
            self.assertEqual((status, headers["Referrer-Policy"], headers["Cross-Origin-Opener-Policy"], headers["X-Frame-Options"]),
                             (200, "no-referrer", "same-origin", "DENY"))
            self.assertIn(b"test-token", page)
            self.assertNotIn(b"test-pass", page)  # so nothing on the page can pass its address on
            self.assertNotIn(b"test-key", page)

    def test_a_code_used_by_many_at_once_opens_the_page_for_one(self):
        code, start, got = s.login_code(self.server.run), threading.Barrier(5), []

        def go():
            start.wait(5)
            got.append(self.get("/?code=" + code)[0])
        threads = [threading.Thread(target=go) for _ in range(5)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        self.assertEqual(sorted(got), [303] + [403] * 4)

    def test_old_forged_and_misplaced_codes_are_refused(self):
        run = self.server.run
        with mock.patch.object(s.time, "time", return_value=time.time() - s.CODE_LIFE - 2):
            old = s.login_code(run)
        good = s.login_code(run)
        later = str(int(good.split("-")[0]) + 1) + good[good.index("-"):]
        proven = f"{run['port']}:{'0' * 32}"  # what /api/proof signs for anyone must not pass for a login
        for code in ("", "-", "x", "\xe9", "test-key", "test-pass", old, later, good[:-1], good + "0",
                     f"{proven}-{s.signed(run, proven)}", s.login_code(run | {"secret": "other"})):
            with self.subTest(code=code):
                self.assertTellsNothing(self.get("/?code=" + quote(code)), 403)
        self.assertTellsNothing(self.get("/api/sessions?code=" + good), 403)
        self.assertEqual(self.get("/?code=" + good)[0], 303)  # none of that used it up

    def test_only_this_runs_exact_name_and_port_are_answered(self):
        for host in (f"127.0.0.1:{self.port}", f"localhost:{self.port}", f"other.localhost:{self.port}", f"[::1]:{self.port}",
                     f"x.test-name.localhost:{self.port}", "test-name.localhost", "test-name.localhost:1", "evil.example", None):
            with self.subTest(host=host):
                self.assertTellsNothing(self.get("/?code=" + s.login_code(self.server.run), Host=host), 403)
                self.assertTellsNothing(self.get("/api/proof?" + "0" * 32, Host=host), 403)
                self.assertTellsNothing(self.get("/api/sessions", Host=host, **{"X-Token": "test-token"}), 403)

    def test_page_from_before_a_restart_is_told_how_to_open_a_new_one(self):
        for reply in (self.get("/api/sessions", **{"X-Token": "old"}), self.get("/old-pass/")):
            self.assertEqual(reply[0], 403)
            self.assertIn(b"again to open the dashboard.", reply[2])


class CloudApi(Served):
    """The routes and the loading. The link itself is tested in test_cloud.py, which needs its packages."""

    FIELDS = {"state", "why", "command", "relay", "role", "me", "owner", "devices", "pair"}

    def setUp(self):
        super().setUp()
        self.commands = []
        test = self

        class CloudError(Exception):
            pass

        class Cloud:
            def __init__(self, *args):
                self.args, self.started = args, 0

            def start(self):
                self.started += 1

            def status(self):
                return {"state": "off"}

            def command(self, body):
                test.commands.append(body)
                if body.get("action") != "on":
                    raise CloudError("Plain reason.")
                return {"state": "connecting"}
        self.fake_module = mock.Mock(Cloud=Cloud, CloudError=CloudError)

    def load(self, module, version=(3, 12, 0), relay=""):
        with mock.patch.dict(sys.modules, {"cloud": module}), mock.patch.object(sys, "version_info", version):
            return s.load_cloud(relay)

    def call(self, method="GET", body=b'{"action": "on", "name": "x"}', **changes):
        headers = {"Host": self.own, "X-Token": "test-token"}
        if method == "POST":
            headers.update({"Origin": self.origin, "Content-Type": "application/json", "Content-Length": str(len(body))})
        headers.update({k.replace("_", "-"): v for k, v in changes.items()})
        with mock.patch.dict(sys.modules, {"cloud": self.fake_module}):
            status, _, payload = self.request(method, "/api/cloud", headers, body if method == "POST" else None)
        return status, json.loads(payload)

    def test_every_guard_applies(self):
        self.server.cloud = self.load(self.fake_module)
        bad = [{"X_Token": None}, {"X_Token": "wrong"}, {"X_Token": "test-pass"}, {"Host": "evil.example"}]
        for method, more in (("GET", []), ("POST", [{"Origin": "http://evil.example"}, {"Origin": "null"}, {"Origin": None}])):
            for change in bad + more:
                with self.subTest(method=method, change=change):
                    self.assertEqual(self.call(method, **change)[0], 403)
        self.assertEqual(self.call("POST", Content_Type="text/plain")[0], 415)
        self.assertEqual(self.call("POST", b"[]")[0], 400)
        self.assertEqual(self.call("POST", b"x" * (s.MAX_BODY + 1))[0], 413)
        self.assertEqual(self.commands, [])

    def test_commands_and_their_errors_reach_the_page(self):
        self.server.cloud = self.load(self.fake_module, relay="https://relay.example")
        self.assertEqual(self.server.cloud.args,
                         (s.snapshot, s.send, os.path.join(self.tmp, "Library/Application Support/bucina"), "https://relay.example"))
        self.assertEqual(self.server.cloud.started, 1)
        self.assertEqual(self.call(), (200, {"state": "off"}))
        self.assertEqual(self.call("POST"), (200, {"state": "connecting"}))
        self.assertEqual(self.call("POST", b'{"action": "remove"}'), (409, {"ok": False, "error": "Plain reason."}))

    def test_missing_package_or_old_python_is_unavailable_and_the_rest_works(self):
        for module, version, words in ((None, (3, 12, 0), "three more packages"),
                                       (self.fake_module, (3, 9, 6), "Python 3.11 or newer, and this is 3.9")):
            with self.subTest(version=version):
                self.server.cloud = self.load(module, version)
                status, reply = self.call()
                self.assertEqual((status, reply["state"], set(reply)), (200, "unavailable", self.FIELDS))
                self.assertIn(words, reply["why"])
                self.assertNotIn("pip", reply["why"])
                if module:
                    self.assertEqual(shlex.split(reply["command"]), ["uv", "tool", "install", "--python", "3.15", ROOT + "[cloud]"])
                else:
                    self.assertIn("requirements-cloud.txt", reply["command"])
                self.assertEqual(self.call("POST"), (409, {"ok": False, "error": reply["why"]}))
                self.assertEqual(self.request("GET", "/api/sessions", {"Host": self.own, "X-Token": "test-token"})[0], 200)

    def test_old_python_without_the_repository_gets_the_form_of_the_command(self):
        with mock.patch.object(s, "__file__", os.path.join(self.tmp, "site-packages", "bucina", "server.py")):
            reply = self.load(self.fake_module, (3, 9, 6))
        self.assertEqual(reply["command"], 'uv tool install --python 3.15 "<repo>[cloud]"')
        self.assertIn("Replace <repo>", reply["why"])

    def test_cloud_packages_are_pinned_alike_in_both_places_and_with_hashes(self):
        with open(os.path.join(ROOT, "app", "requirements-cloud.txt"), encoding="utf-8") as f:
            blocks = re.findall(r"^(\S+)((?: \\\n    --hash=sha256:[0-9a-f]{64})+)$", f.read(), re.M)
        with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as f:
            extra = re.findall(r'"([^"]+)"', re.search(r"^cloud = \[(.*)\]$", f.read(), re.M)[1])
        self.assertEqual(len(extra), 5)
        self.assertEqual(sorted(extra), sorted(name for name, _ in blocks))
        for pin in extra:
            self.assertRegex(pin, r"\A[a-z]+==[0-9.]+\Z")

    def test_install_command_fits_the_environment(self):
        for base, pip, words in (("/other", object(), "-m pip install -r "), ("/other", None, "uv pip install --python "),
                                 (sys.prefix, None, "python3 -m venv .venv && ")):
            with self.subTest(words=words), mock.patch.object(sys, "base_prefix", base), \
                    mock.patch("importlib.util.find_spec", return_value=pip):
                self.assertIn(words, self.load(None)["command"])

    def test_demo_never_loads_cloud_or_reads_its_file(self):
        db = self.write("Library/Application Support/bucina/cloud.db", "keys")
        os.chmod(db, 0)  # reading it would fail loudly
        real = __import__

        def watch(name, *args, **kwargs):
            self.assertNotEqual(name, "cloud")
            return real(name, *args, **kwargs)
        with mock.patch.object(s, "_demo", s.demo_rows()), mock.patch("builtins.__import__", watch):
            self.server.cloud = s.load_cloud("https://relay.example")
            status, reply = self.call()
            self.assertEqual((status, reply["state"], reply["why"], reply["command"], set(reply)),
                             (200, "unavailable", "Cloud access is off in the demo.", None, self.FIELDS))
            for action in ("on", "off", "pair", "join"):
                self.assertEqual(self.call("POST", json.dumps({"action": action}).encode())[0], 409)
        os.chmod(db, 0o600)
        with open(db) as f:
            self.assertEqual(f.read(), "keys")
        self.assertEqual(os.listdir(os.path.dirname(db)), ["cloud.db"])


class RunFile(Base):
    def setUp(self):
        super().setUp()
        self.path = os.path.join(self.tmp, "Library/Application Support/bucina/running")

    def claim(self):
        f, other = s.claim()
        if f:
            f.close()
        return other

    def test_file_is_private_and_emptied_for_each_run(self):
        self.addCleanup(os.umask, os.umask(0o022))
        self.assertIsNone(self.claim())
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        self.write(self.path, '{"host": "old", "port": 1, "secret": "old"}')  # a crash leaves its record
        self.assertIsNone(self.claim())
        self.assertEqual(os.path.getsize(self.path), 0)

    def test_file_others_can_read_is_refused(self):
        self.claim()
        for mode in (0o640, 0o604, 0o620):
            with self.subTest(mode=oct(mode)):
                os.chmod(self.path, mode)
                with self.assertRaisesRegex(SystemExit, "Delete it and start again"):
                    s.claim()

    def test_symlinked_file_is_refused_and_its_target_left_alone(self):
        target = self.write("elsewhere", "do not overwrite")
        os.chmod(target, 0o600)
        os.makedirs(os.path.dirname(self.path))
        os.symlink(target, self.path)
        with self.assertRaisesRegex(SystemExit, "Cannot use the file"):
            s.claim()
        with open(target) as f:
            self.assertEqual(f.read(), "do not overwrite")

    def test_a_copy_that_does_not_answer_or_is_not_ours_is_not_opened(self):
        """The lock is taken, but the port in the record belongs to a server that does not know the secret."""
        asked = []

        class Stranger(BaseHTTPRequestHandler):
            def do_GET(self):
                asked.append(self.path + str(self.headers))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"0" * 64)

            def log_message(self, *args):
                pass
        stranger = ThreadingHTTPServer(("127.0.0.1", 0), Stranger)
        self.addCleanup(stranger.server_close)
        self.addCleanup(stranger.shutdown)
        threading.Thread(target=stranger.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        held, _ = s.claim()
        self.addCleanup(held.close)
        for record in ("", '{"host": "x.localhost", "port": %d, "secret": "the-secret"}' % stranger.server_address[1]):
            with self.subTest(record=record), mock.patch.object(s.time, "monotonic", side_effect=[0, 6]):
                self.write(self.path, record)
                with self.assertRaisesRegex(SystemExit, "already running but does not answer"):
                    s.claim()
        self.assertEqual(len(asked), 1)
        self.assertNotIn("the-secret", asked[0])


class Address(Base):
    def test_name_is_random_and_used_only_where_the_system_finds_it_on_this_mac(self):
        def found(*addresses):
            return mock.patch.object(s.socket, "getaddrinfo", return_value=[(0, 0, 0, "", (a, 0)) for a in addresses])
        mac = mock.patch.object(s.sys, "platform", "darwin")

        def darwin(release):
            return mock.patch.object(s.os, "uname", return_value=mock.Mock(release=release))
        with mac, darwin("25.0.0"):
            with found("::1", "127.0.0.1"):
                names = {s.pick_host() for _ in range(20)}
                self.assertEqual(len(names), 20)
                for name in names:
                    self.assertRegex(name, r"\A[0-9a-f]{32}\.localhost\Z")
            for addresses in ((), ("192.0.2.1",), ("127.0.0.1", "192.0.2.1")):
                with self.subTest(addresses=addresses), found(*addresses):
                    self.assertEqual(s.pick_host(), "127.0.0.1")
            with mock.patch.object(s.socket, "getaddrinfo", side_effect=socket.gaierror):
                self.assertEqual(s.pick_host(), "127.0.0.1")
        with mac, darwin("24.6.0"), found("127.0.0.1") as asked:
            self.assertEqual(s.pick_host(), "127.0.0.1")
            asked.assert_not_called()  # it would go to a DNS server

    def test_both_loopback_addresses_are_held_or_the_port_is_not_used(self):
        def close(server):
            server.server_close()
        server = s.listen_anywhere()
        self.addCleanup(close, server)
        port = server.server_address[1]
        for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1"), (socket.AF_INET6, "::ffff:127.0.0.1")):
            for option in (None, socket.SO_REUSEADDR, socket.SO_REUSEPORT):
                with self.subTest(address=address, option=option), socket.socket(family) as other:
                    if option:
                        other.setsockopt(socket.SOL_SOCKET, option, 1)
                    if family == socket.AF_INET6:
                        other.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                    with self.assertRaises(OSError):
                        other.bind((address, port))
        for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            with self.subTest(taken=address), socket.socket(family) as other:
                other.bind((address, 0))
                other.listen()
                taken = other.getsockname()[1]
                with self.assertRaises(OSError):
                    s.listen(taken)
                with mock.patch.object(s.secrets, "randbelow", side_effect=[taken - 20000, port - 20000, *range(21000, 21040)]):
                    chosen = s.listen_anywhere()
                self.addCleanup(close, chosen)
                self.assertIn(chosen.server_address[1], range(41000, 41040))

    def test_link_goes_to_the_browser_on_stdin_and_only_a_terminal_shows_one(self):
        run = {"host": "test-name.localhost", "port": 1, "secret": "test-key"}
        for tty in (True, False):
            out = io.StringIO()
            out.isatty = lambda: tty
            with self.subTest(tty=tty), mock.patch.object(s.subprocess, "run") as ran, redirect_stdout(out):
                s.show(run, True)
                self.assertEqual(ran.call_args[0], (["/usr/bin/osascript"],))
                opened = re.fullmatch(r'open location "http://test-name\.localhost:1/\?code=([\w-]+)"', ran.call_args[1]["input"])[1]
                if tty:
                    printed = re.search(r"http://test-name\.localhost:1/\?code=([\w-]+)\n", out.getvalue())[1]
                    self.assertNotEqual(printed, opened)  # so the printed one still works after the browser used its own
                else:
                    self.assertNotIn("test-name", out.getvalue())
                    self.assertNotIn("code", out.getvalue())


class RealServer(Messaging):
    """server.py run as its own process on a free port, with the temp home and fake commands."""

    def start(self, *args, **popen):
        server = subprocess.Popen([sys.executable, "-B", "-u", s.__file__, "--no-open", *args],
                                  **{"stdout": subprocess.PIPE, "stderr": subprocess.STDOUT} | popen,
                                  env={"HOME": self.tmp, "PATH": self.bin})
        self.children.add(server.pid)
        if server.stdout:
            self.addCleanup(server.stdout.close)
        self.addCleanup(server.wait, 5)
        self.addCleanup(server.kill)
        return server

    def launch(self, *args):
        server = self.start(*args)
        # The second line is printed after the record is written, so requests can follow it at once.
        output = server.stdout.readline() + server.stdout.readline()
        self.assertIn(b"Bucina is running.", output)
        self.run_ = self.record()
        self.assertNotIn(self.run_["port"], (4711, 4712))
        return server, output

    def record(self):
        with open(os.path.join(self.tmp, "Library/Application Support/bucina/running")) as f:
            return json.load(f)

    def fetch(self, method, path, body=None, address="127.0.0.1", **headers):
        own = f"{self.run_['host']}:{self.run_['port']}"
        if method == "POST":
            headers["Origin"] = f"http://{own}"
        conn = http.client.HTTPConnection(address, self.run_["port"], timeout=20)
        try:
            conn.request(method, path, body, {"Host": own} | {k.replace("_", "-"): v for k, v in headers.items()})
            reply = conn.getresponse()
            return reply.status, reply.headers, reply.read()
        finally:
            conn.close()

    def sign_in(self):
        """The page's address, as a login link gives it."""
        status, headers, _ = self.fetch("GET", "/?code=" + s.login_code(self.run_))
        self.assertEqual(status, 303)
        self.assertRegex(headers["Location"], r"\A/[\w-]{43}/\Z")
        return headers["Location"]

    def token(self, page):
        return re.search(rb'name="token" content="([\w-]+)"', self.fetch("GET", page)[2])[1].decode()

    def stand_in(self, port):
        """Another account's program on the port, on both addresses. Returns the list of all it is sent."""
        got = []

        class Other(BaseHTTPRequestHandler):
            def do_GET(self):
                got.append(f"{self.path}\n{self.headers}")
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        class Other6(ThreadingHTTPServer):
            address_family = socket.AF_INET6
        servers = [ThreadingHTTPServer(("127.0.0.1", port), Other), Other6(("::1", port), Other)]

        def end():
            for server in servers:
                server.shutdown()
                server.server_close()
            servers.clear()
        for server in servers:
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(end)
        return got, end

    def test_nothing_taken_on_the_old_port_works_against_the_next_run(self):
        self.write("Library/Application Support/bucina/key", "an older version's key")
        self.codex_db({"n": 2})
        server, _ = self.launch("--port", "0")
        old, page = self.run_, self.sign_in()
        token, unused = self.token(page), s.login_code(old)
        self.assertEqual(self.fetch("GET", "/api/sessions", address="::1", X_Token=token)[0], 200)
        server.kill()  # a crash: the record stays behind
        server.wait(5)
        self.assertEqual(self.record(), old)
        got, end = self.stand_in(old["port"])
        # An open tab goes on asking, and someone opens the unused link. All of it reaches the stand-in.
        self.fetch("GET", "/api/sessions", X_Token=token)
        self.fetch("GET", page)
        self.fetch("GET", "/?code=" + unused)
        self.assertEqual(len(got), 3)
        for args in ((), ("--port", str(old["port"]))):  # a new port, and the same one again
            if args:
                end()
            with self.subTest(args=args):
                server, _ = self.launch(*args)
                new = self.run_
                self.assertNotEqual(new["secret"], old["secret"])
                self.assertEqual(new["port"] == old["port"], bool(args))
                if old["host"] != "127.0.0.1":  # before macOS 26 the name cannot change
                    self.assertNotEqual(new["host"], old["host"])
                action = json.dumps({"tool": "codex", "id": uid(2), "action": "archive"})
                nonce = "0" * 32
                for status, _, payload in (self.fetch("GET", "/api/sessions", X_Token=token), self.fetch("GET", page),
                                           self.fetch("GET", "/?code=" + unused), self.fetch("GET", "/?code=" + old["secret"]),
                                           self.fetch("POST", "/api/action", action, X_Token=token, Content_Type="application/json")):
                    self.assertEqual(status, 403)
                    self.assertNotIn(b"sessions\":", payload)
                self.assertNotEqual(self.fetch("GET", "/api/proof?" + nonce)[2].decode(), s.proof(old, nonce))
                self.assertEqual(self.codex_calls(), [])
                self.assertEqual(self.fetch("GET", self.sign_in())[0], 200)
                server.terminate()
                server.wait(5)
        self.assertEqual(len(got), 3, "a later start sent something to the old port")

    def test_second_launch_opens_the_running_copy_with_a_new_link(self):
        self.launch()
        first = self.run_
        ours, theirs = os.openpty()
        self.addCleanup(os.close, ours)
        second = self.start("--port", "0", stdout=theirs, stderr=theirs)
        os.close(theirs)
        shown = b""
        while b"For a new one" not in shown:
            shown += os.read(ours, 4096)
        self.assertEqual(second.wait(10), 0)
        self.assertNotIn(b"Starting", shown)
        host, port, code = re.search(rb"Bucina: http://([\w.]+):(\d+)/\?code=([\w-]+)", shown).groups()
        self.assertEqual((host.decode(), int(port), self.record()), (first["host"], first["port"], first))
        self.assertEqual(self.fetch("GET", "/?code=" + code.decode())[0], 303)
        self.assertEqual(self.fetch("GET", "/?code=" + code.decode())[0], 403)

    def test_two_first_starts_at_once_leave_one_running(self):
        both = [self.start(), self.start()]
        output = [server.stdout.readline() for server in both]
        self.assertEqual(sorted(output), [b"Bucina is running. To open it, run python3 server.py in a terminal.\n",
                                          b"Starting. Press Ctrl-C to quit.\n"])
        loser = both[output.index(min(output))]
        self.assertEqual(loser.wait(10), 0)
        self.run_ = self.record()
        self.sign_in()

    def test_port_held_by_another_on_either_address_is_not_used(self):
        for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            with self.subTest(address=address), socket.socket(family) as other:
                other.bind((address, 0))
                other.listen()
                server = self.start("--port", str(other.getsockname()[1]))
                self.assertIn(b"Cannot use port", server.communicate(timeout=10)[0])
                self.assertEqual(server.returncode, 1)

    def test_cloud_is_off_until_it_is_turned_on(self):
        self.launch()
        token = self.token(self.sign_in())
        status, _, payload = self.fetch("GET", "/api/cloud", X_Token=token)
        self.assertEqual(status, 200)
        self.assertIn(json.loads(payload)["state"], ("off", "unavailable"))  # by whether the packages are installed
        self.assertEqual(os.listdir(os.path.join(self.tmp, "Library/Application Support/bucina")), ["running"])

    def test_link_page_address_and_message_text_never_appear_in_server_output(self):
        self.claude(1)
        self.codex_db(self.codex_thread(2, ["task_complete"], True))
        self.fake("codex", "exit 1\n")
        server, output = self.launch()
        code, address = s.login_code(self.run_), self.sign_in()
        self.assertEqual(self.fetch("GET", "/?code=" + code + "x")[0], 403)
        page = self.fetch("GET", address)[2]
        for method in ("HEAD", "OPTIONS", "PUT", "POST"):  # none of these may repeat the address
            status, headers, payload = self.fetch(method, address, "{}")
            self.assertNotIn(address.strip("/").encode(), str(headers).encode() + payload, method)
            self.assertNotEqual(status, 200)
        token = re.search(rb'name="token" content="([\w-]+)"', page)[1].decode()
        data = json.dumps(self.body(("claude", 1), ("codex", 2), text="private-words"))
        status, _, payload = self.fetch("POST", "/api/send", data, X_Token=token, Content_Type="application/json")
        self.assertEqual((status, [r["ok"] for r in json.loads(payload)["results"]]), (200, [True, False]), payload)
        self.fetch("POST", "/api/send", "{private-words", X_Token=token, Content_Type="application/json")
        server.terminate()
        output += server.communicate(timeout=10)[0]
        for secret in (code, self.run_["host"], self.run_["secret"], address.strip("/"), token, "private-words"):
            self.assertNotIn(secret.encode(), output)


class Antigravity(Base):
    CLI = ".gemini/antigravity-cli"

    def lock(self, n, root=CLI, call="flock"):
        """A child holding the presence lock, the way an open conversation does."""
        path = self.write(f"{root}/presence/{uid(n)}.lock", "")
        return self.spawn([sys.executable, "-I", "-c",
                           f"import fcntl, sys, time\nf = open(sys.argv[1], 'r+')\nfcntl.{call}(f, fcntl.LOCK_EX)\n"
                           "print('ready', flush=True)\ntime.sleep(60)", path])

    def steps(self, n, *statuses, root=CLI):
        path = self.write(f"{root}/conversations/{uid(n)}.db", "")
        db = sqlite3.connect(path)
        db.execute("create table steps(idx integer primary key, status integer)")
        db.executemany("insert into steps values (?,?)", reversed(list(enumerate(statuses))))
        db.commit()
        db.close()

    def state(self, n=3):
        row = self.row("antigravity", n)
        return row["status"], row["actions"]

    def test_both_folders_are_read_and_a_conversation_in_both_is_listed_once(self):
        self.antigravity_db({"n": 1}, {"n": 2, "title": "old copy", "time": "2026-01-01T00:00:00Z"})
        self.antigravity_db({"n": 2, "title": "new copy"}, {"n": 3, "title": ""}, root=self.CLI)
        sources, rows = self.snap()
        self.assertEqual(sorted(i for _, i in rows), [uid(1), uid(2), uid(3)])
        self.assertEqual(sources["antigravity"]["total"], 3)
        self.assertEqual(rows["antigravity", uid(2)]["title"], "new copy")
        self.assertEqual(rows["antigravity", uid(3)]["title"], "preview")

    def test_only_the_command_line_folder_is_enough(self):
        self.antigravity_db({"n": 3}, root=self.CLI)
        self.assertEqual(self.state(), ("recent", ["resume"]))

    def test_a_really_held_lock_means_open_whichever_kind_of_lock_it_is(self):
        self.antigravity_db({"n": 3}, {"n": 4}, root=self.CLI)
        self.lock(3)
        self.lock(4, call="lockf")
        self.assertEqual((self.state(3), self.state(4)), (("idle", []), ("idle", [])))

    def test_a_leftover_lock_file_means_nothing(self):
        self.antigravity_db({"n": 3}, root=self.CLI)
        self.write(f"{self.CLI}/presence/{uid(3)}.lock", "")
        self.assertEqual(self.state(), ("recent", ["resume"]))

    def test_running_status_without_a_lock_or_agy_is_not_open(self):
        self.antigravity_db({"n": 3, "status": "RUNNING", "busy": 1}, root=self.CLI)
        with mock.patch.object(s, "processes", return_value={}):
            self.assertEqual(self.state(), ("recent", ["resume"]))

    def test_not_fully_idle_while_agy_runs_is_open_and_idle(self):
        self.antigravity_db({"n": 3, "busy": 1}, root=self.CLI)
        with mock.patch.object(s, "processes", return_value={999999: ("x", "/usr/local/bin/agy")}):
            self.assertEqual(self.state(), ("idle", []))

    def test_waiting_only_when_the_highest_step_has_status_9(self):
        self.antigravity_db({"n": 3, "status": "RUNNING"}, {"n": 4, "status": "RUNNING"}, {"n": 5}, root=self.CLI)
        for n, statuses in ((3, (3, 3, 9)), (4, (9, 3)), (5, (9,))):
            self.steps(n, *statuses)
            self.lock(n)
        self.assertEqual([self.state(n)[0] for n in (3, 4, 5)], ["waiting", "working", "idle"])

    def test_unreadable_steps_fall_back_to_working(self):
        rows = [{"n": n, "status": "RUNNING"} for n in (3, 4, 5, 6)]
        self.antigravity_db(*rows, root=self.CLI)
        for n in (3, 4, 5, 6):
            self.lock(n)
        self.write(f"{self.CLI}/conversations/{uid(4)}.db", b"not a database" * 100)
        self.write(f"{self.CLI}/conversations/{uid(5)}.db", "")  # no steps table
        self.steps(6)  # no steps yet
        self.assertEqual([self.state(n)[0] for n in (3, 4, 5, 6)], ["working"] * 4)

    def test_resume_is_refused_for_an_open_conversation_and_agy_is_never_run(self):
        self.antigravity_db({"n": 3}, root=self.CLI)
        self.lock(3)
        status, reply = s.act({"tool": "antigravity", "id": uid(3), "action": "resume"})
        self.assertEqual((status, reply["ok"]), (409, False), reply)
        self.assertEqual((self.opened, self.calls()), ([], []))


class Grok(Base):
    def state(self, events=None, process=True):
        self.grok_session(5, events)
        if process:
            self.grok_active((5, self.grok_process().pid))
        row = self.row("grok", 5)
        return row["status"], row["actions"]

    def test_saved_session_fields_and_resume(self):
        self.fake("grok")
        self.grok_session(5, generated_title="  Cache the   results  ", last_active_at="2026-02-03T04:05:06.5Z")
        self.assertFields(self.row("grok", 5), title="Cache the results", project="proj", status="recent",
                          model="grok-test", actions=["resume"], canMessage=False, inferred=False,
                          lastActivity=s.to_epoch("2026-02-03T04:05:06.5Z"),
                          startedAt=s.to_epoch("2026-01-02T03:00:00Z"))

    def test_fallbacks_for_title_and_activity(self):
        self.grok_session(5, generated_title="   ")
        self.assertFields(self.row("grok", 5), title="Grok task",
                          lastActivity=s.to_epoch("2026-01-02T03:04:05Z"), actions=[])

    def test_grok_home_moves_the_whole_folder(self):
        self.grok_session(5, root="elsewhere")
        self.grok_session(6)
        with mock.patch.dict(os.environ, {"GROK_HOME": os.path.join(self.tmp, "elsewhere")}):
            self.assertEqual([i for _, i in self.snap()[1]], [uid(5)])

    def test_id_comes_from_the_summary_and_a_folder_without_one_is_ignored(self):
        self.grok_session(5, folder="some-folder-name")
        self.write(f".grok/sessions/enc/{uid(6)}/events.jsonl", "{}\n")
        sources, rows = self.snap()
        self.assertEqual(([i for _, i in rows], sources["grok"]["total"]), ([uid(5)], 1))

    def test_hidden_and_subagent_sessions_are_not_listed(self):
        self.grok_session(1, hidden=True)
        self.grok_session(2, session_kind="subagent")
        self.grok_session(3, session_kind="subagent_fork")
        self.grok_session(4, session_kind="fork", hidden=False)
        self.assertEqual([i for _, i in self.snap()[1]], [uid(4)])

    def test_malformed_summaries_are_skipped_and_the_good_one_kept(self):
        self.grok_session(5)
        for name, data in (("a", "{oops"), ("b", "[]"), ("c", "{}"), ("d", '{"info": 5}'), ("e", b"\xff\x00"),
                           ("f", '{"info": {"id": 5, "cwd": "/x"}}'), ("g", "")):
            self.write(f".grok/sessions/enc/{name}/summary.json", data)
        sources, rows = self.snap()
        self.assertTrue(sources["grok"]["ok"], sources["grok"])
        self.assertEqual([i for _, i in rows], [uid(5)])

    def test_open_without_events_is_idle(self):
        self.assertEqual(self.state(), ("idle", []))

    def test_open_with_an_unfinished_turn_is_working(self):
        self.assertEqual(self.state(["turn_started", "turn_ended", "turn_started", "tool_started"]), ("working", []))

    def test_open_with_a_finished_turn_is_idle(self):
        self.assertEqual(self.state(["turn_started", "permission_requested", "turn_ended"]), ("idle", []))

    def test_open_with_an_unanswered_permission_is_waiting(self):
        self.assertEqual(self.state(["turn_started", "permission_requested"]), ("waiting", []))

    def test_open_with_an_answered_permission_is_working(self):
        self.assertEqual(self.state(["turn_started", "permission_requested", "permission_resolved"]), ("working", []))

    def test_only_the_tail_of_events_is_read_and_bad_lines_are_skipped(self):
        folder = self.grok_session(5)
        with open(folder + "/events.jsonl", "wb") as f:
            f.write(jl({"type": "permission_requested"}).encode() + b"x" * s.GROK_TAIL + b"\n\xff{bad\n[1]\n"
                    + b'{"type": ["x"]}\n' + jl({"type": "turn_started"}).encode() + b'{"type": "turn_en')
        self.grok_active((5, self.grok_process().pid))
        self.assertEqual(self.row("grok", 5)["status"], "working")

    def test_the_installed_binary_names_count_as_grok(self):
        for name in ("agent", "grok-macos-aarch64", "/somewhere/.grok/bin/grok"):
            with self.subTest(name):
                self.grok_session(5)
                self.grok_active((5, self.grok_process(name).pid))
                self.assertEqual(self.row("grok", 5)["status"], "idle")

    def test_a_stale_pid_is_not_open(self):
        self.fake("grok")
        proc = self.grok_process()
        proc.kill()
        proc.wait()
        self.grok_active((5, proc.pid))
        self.assertEqual(self.state(["turn_started"], process=False), ("recent", ["resume"]))

    def test_a_pid_now_used_by_another_program_is_not_open(self):
        self.fake("grok")
        self.grok_active((5, self.child().pid))
        self.assertEqual(self.state(["turn_started"], process=False), ("recent", ["resume"]))

    def test_a_malformed_active_file_is_ignored(self):
        self.fake("grok")
        for data in ("{oops", "5", "{}", '[5, {}, {"session_id": [1], "pid": "7"}]', ""):
            with self.subTest(data=data):
                self.write(".grok/active_sessions.json", data)
                self.assertEqual(self.state(process=False), ("recent", ["resume"]))

    def test_without_a_process_list_open_sessions_are_not_guessed_at(self):
        self.grok_session(5)
        self.grok_active((5, 4242))
        with mock.patch.object(s, "processes", return_value=None):
            sources, rows = self.snap()
        self.assertEqual((sources["grok"]["ok"], rows), (False, {}))

    def test_resume_is_refused_for_an_open_session(self):
        self.fake("grok")
        self.state()
        status, reply = s.act({"tool": "grok", "id": uid(5), "action": "resume"})
        self.assertEqual((status, reply["ok"], self.opened), (409, False, []), reply)


class NoSend(Messaging):
    def test_a_hand_made_send_to_an_open_antigravity_or_grok_session_is_refused(self):
        self.antigravity_db({"n": 1, "status": "RUNNING"}, root=Antigravity.CLI)
        path = self.write(f"{Antigravity.CLI}/presence/{uid(1)}.lock", "")
        self.spawn([sys.executable, "-I", "-c", "import fcntl, sys, time\nf = open(sys.argv[1])\n"
                    "fcntl.flock(f, fcntl.LOCK_EX)\nprint('ready', flush=True)\ntime.sleep(60)", path])
        self.grok_session(2, ["turn_started"])
        self.grok_active((2, self.grok_process().pid))
        self.fake("grok")
        results = self.results(("antigravity", 1), ("grok", 2))
        self.assertEqual(results, [(False, s.NO_SEND["antigravity"]), (False, s.NO_SEND["grok"])])
        self.assertIn("Grok can lose messages", results[1][1])
        self.assertEqual((self.calls(), self.codex_calls()), ([], []))


_audit = None  # a list while a demo test is watching what gets opened or started


def watch(event, args):
    if _audit is not None and event in ("open", "subprocess.Popen", "socket.connect", "os.kill", "os.posix_spawn"):
        _audit.append((event, str(args[0])))


sys.addaudithook(watch)


class Demo(Base):
    def setUp(self):
        super().setUp()
        self.one_of_each()
        patch = mock.patch.object(s, "_demo", s.demo_rows())
        patch.start()
        self.addCleanup(patch.stop)

    def watched(self):
        global _audit
        seen = _audit = []

        def end():
            global _audit
            _audit = None
        self.addCleanup(end)
        return seen

    def find(self, tool, status):
        return next(r for r in s.snapshot(0)["sessions"] if (r["tool"], r["status"]) == (tool, status))

    def act(self, row, action):
        return s.act({"tool": row["tool"], "id": row["id"], "action": action})

    def test_every_tool_and_state_is_shown(self):
        snap = s.snapshot(0)
        self.assertTrue(snap["demo"])
        self.assertEqual([x["tool"] for x in snap["sources"]], list(s.READERS))
        self.assertGreaterEqual(len(snap["sessions"]), 10)
        self.assertEqual({r["tool"] for r in snap["sessions"]}, set(s.READERS))
        self.assertEqual({r["status"] for r in snap["sessions"]}, {"working", "waiting", "idle", "recent"})
        self.assertTrue(any(r["folderMissing"] for r in snap["sessions"]))
        self.assertTrue(all(r["openUrl"] is None and r["cwd"].startswith("/demo/") for r in snap["sessions"]))

    def test_rows_have_the_same_fields_as_real_ones(self):
        demo = s.snapshot(0)["sessions"][0]
        with mock.patch.object(s, "_demo", None):
            snap = s.snapshot(0)
        self.assertNotIn("demo", snap)
        self.assertEqual(set(demo) - {"folderMissing"}, set(snap["sessions"][0]) - {"folderMissing"})

    def test_actions_and_sends_change_only_the_invented_data_and_touch_nothing(self):
        seen = self.watched()
        self.assertEqual(self.act(self.find("claude", "working"), "stop")[1],
                         {"ok": True, "message": "Session stopped. Its conversation is saved."})
        gemini = self.find("gemini", "recent")
        self.assertEqual(self.act(gemini, "resume")[0], 200)
        self.assertEqual(self.act(gemini, "resume")[0], 409)  # it is open now
        codex = self.find("codex", "recent")
        self.assertEqual(self.act(codex, "archive"), (200, {"ok": True, "message": "Archived"}))
        self.assertEqual(self.act(codex, "archive")[0], 404)
        targets = [self.find("claude", "waiting"), self.find("codex", "idle"), self.find("grok", "idle")]
        status, reply = s.send({"sendId": uid(901), "text": "hi",
                                "targets": [{"tool": r["tool"], "id": r["id"]} for r in targets]})
        self.assertEqual((status, [(r["ok"], r["error"]) for r in reply["results"]]),
                         (200, [(True, None), (True, None), (False, s.NO_SEND["grok"])]))
        self.assertEqual(self.find("codex", "working")["actions"], [])
        touched = list(seen)  # before reading the calls log, which is itself an open
        self.assertEqual((touched, self.opened, self.calls()), ([], [], []))

class DemoServer(Messaging):
    """--demo run as its own process, with real-looking data in its home that it must not show."""

    def test_demo_serves_invented_sessions_at_its_own_address(self):
        self.claude_transcript(1)
        self.claude(2)
        own = os.path.join(self.tmp, "Library/Application Support/bucina/running")
        self.write(own, "the real dashboard's")
        servers = [subprocess.Popen([sys.executable, "-B", "-u", s.__file__, "--demo", "--no-open"],
                                    stdout=subprocess.PIPE, env={"HOME": self.tmp, "PATH": self.bin}) for _ in range(2)]
        found = []
        for server in servers:  # two at once, each with its own address
            self.children.add(server.pid)
            self.addCleanup(server.stdout.close)
            self.addCleanup(server.wait, 5)
            self.addCleanup(server.kill)
            output = server.stdout.readline() + server.stdout.readline()
            found.append(re.search(rb"http://([\w.]+):(\d+)/\?code=([\w-]+)", output).groups())
        (host, port, code), other = [[part.decode() for part in link] for link in found]
        self.assertNotEqual(port, other[1])

        def get(path, **headers):
            conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=10)
            try:
                conn.request("GET", path, headers={"Host": f"{host}:{port}"} | headers)
                reply = conn.getresponse()
                return reply.status, reply.headers, reply.read()
            finally:
                conn.close()
        self.assertEqual(get("/?code=" + other[2])[0], 403)
        status, headers, _ = get("/?code=" + code)
        self.assertEqual((status, headers["Set-Cookie"]), (303, None))
        self.assertEqual((get("/")[0], get("/api/sessions")[0]), (403, 403))
        page = get(headers["Location"])[2]
        token = re.search(rb'name="token" content="([\w-]+)"', page)[1].decode()
        status, _, payload = get("/api/sessions", **{"X-Token": token})
        self.assertEqual(status, 200)
        reply = json.loads(payload)
        self.assertTrue(reply["demo"])
        self.assertNotIn(b"Fix the parser", payload)
        self.assertNotIn(self.tmp.encode(), payload)
        with open(own) as f:
            self.assertEqual(f.read(), "the real dashboard's")
        self.assertEqual(os.listdir(os.path.dirname(own)), ["running"])
        self.assertEqual(self.calls(), [])


class Titles(unittest.TestCase):
    def test_wrapper_tags_are_stripped_only_when_a_title_starts_with_them(self):
        for candidates, expected in ((['<wake reason="m"> <p id="c">Check the build</p>'], "Check the build"),
                                     (["<a><b/></a>", "next one"], "next one"),
                                     (["Fix a < b and <div> bug"], "Fix a < b and <div> bug"),
                                     (["<x>", None, ""], "Untitled session")):
            with self.subTest(candidates):
                self.assertEqual(s.session("claude", "x", candidates, None)["title"], expected)


if __name__ == "__main__":
    unittest.main()
