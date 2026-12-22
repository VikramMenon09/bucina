"""One computer for e2e.mjs: the real cloud.py with a fake snapshot and a send that only records. JSON lines on stdio.

argv: app_dir folder relay rows_json [start_within_seconds]
"""
import json
import sys
import threading

sys.path.insert(0, sys.argv[1])
import cloud  # noqa: E402

folder, relay, rows = sys.argv[2], sys.argv[3], json.loads(sys.argv[4])
if len(sys.argv) > 5:
    cloud.START_WITHIN = int(sys.argv[5])  # five real minutes are too long for a test

out = threading.Lock()
free = threading.Event()
free.set()


def say(message):
    with out:
        print(json.dumps(message), flush=True)


def snapshot(max_age):
    return {"generatedAt": 1797920000.0, "sessions": rows,
            "sources": [{"tool": "claude", "ok": True, "total": len(rows), "note": None}]}


def send(body):
    say({"event": "send", "body": body})  # this is the delivery
    free.wait(60)
    return 200, {"results": [{**t, "ok": True, "error": None} for t in body["targets"]]}


link = cloud.Cloud(snapshot, send, folder, relay)
link.start()
for line in sys.stdin:
    q = json.loads(line)
    try:
        if q["op"] == "command":
            answer = link.command(q["body"])
        elif q["op"] == "hold":
            answer = free.clear()
        elif q["op"] == "release":
            answer = free.set()
        else:
            answer = link.status()
        say({"n": q["n"], "value": answer})
    except cloud.CloudError as e:
        say({"n": q["n"], "error": str(e)})
free.set()
link.stop()
