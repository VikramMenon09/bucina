# Contract between server.py and index.html (both sides follow this exactly)

Server: `python3 server.py [--port N] [--no-open] [--demo]`, binds 127.0.0.1 and ::1 only. Installed with
`uv tool install <repo>` (or `<repo>[cloud]`, which needs Python 3.11 or later) it is the command `bucina`,
with the same flags.

## Demo (`--demo`)
Invented sessions of all five tools in every state. No session file or `running` file is read and no agent program is started:
send, stop, resume and archive only change the invented rows in memory, and reply in the same shapes as real ones.
It has its own address and secret, so it can run beside the real dashboard. Its link is printed even when the output is
not a terminal. It opens the browser unless `--no-open` is given.

## Access
Other accounts on this Mac can reach the port, and can take it once the server stops. So everything that opens the
dashboard is made at each start and dies with the process: the host name, the port, the login codes, the page's address
and the token.
- Address: `http://<32 hex digits>.localhost:<port>/`. The random name gives each run its own browser origin, so a service
  worker that another program left on some port never sees this run. A random port alone is not enough: in Chromium, one
  visited page left workers on 200 ports in 3.4 seconds.
- Such names need macOS 26 or later, where the system answers them itself (https://bugs.webkit.org/show_bug.cgi?id=160504).
  On an older one, or if the system does not resolve the name to this Mac, the host is `127.0.0.1`.
- The port is random from 20000 up, or `--port N`. The server holds it on both 127.0.0.1 and ::1, and does not use a port
  that is taken on either, because a browser may try either one.
- Only a request whose Host is exactly this run's name and port is answered. Any other -> 403.
- `~/Library/Application Support/bucina/running` (mode 0600) holds `{"host", "port", "secret"}`. The server keeps an `flock`
  on it until it ends, so a free lock means that a record is stale. A second `python3 server.py` finds the lock taken, checks
  that the server at that port knows the secret (`GET /api/proof?<32 hex digits>`, internal), and opens the page with a code
  it makes itself. It ignores its own `--port` and `--relay`. If there is no such answer within 5 seconds, it says so and ends.
- GET /?code=<valid> -> 303 to `/<pass>/`, the page. A code is `<expiry>-<32 hex digits>-<HMAC-SHA256 with the secret>`, works
  once, and expires after 2 minutes. The browser gets its link through the standard input of `osascript`, never a command line.
  A terminal also shows a link, with a code of its own. Other output, such as a log file, gets neither name nor code.
- The page's address works until the server stops, for reloads and more tabs.
- There is no cookie. Browsers send cookies to every port on a host, so any local server the user visits would get one.
- The page's address is a secret: do not log it or put it in a link. No answer but the redirect contains it, and
  `Referrer-Policy: no-referrer` keeps it from other sites. `Cross-Origin-Opener-Policy: same-origin` and a ban on framing
  keep other pages from holding on to this one.
- Any other page address, and a used or old code -> 403 with one line of plain text:
  "This link no longer works. Run python3 server.py again to open the dashboard."
  The API without the right X-Token -> 403 `{"ok": false, "error": "Run python3 server.py again to open the dashboard."}`.
  Both name the installed command, and `--demo`, when those were used.
- Every POST also needs the header `Origin: http://<the Host>`, which browsers send by themselves. Without it -> 403.
- What this cannot stop:
  - A tab left open after the server stops keeps asking its old address. A program that takes that port gets a dead token,
    but it can show invented sessions in the tab and read what is typed there.
  - Where the host is `127.0.0.1`, a program that got the browser to visit very many ports beforehand can have a service
    worker on the one that is picked. With `--port` it needs only that one. The worker gets the login code and can act as the page.

## GET /<pass>/
Returns index.html with the literal string `__TOKEN__` replaced by a per-launch random token.
The page carries `<meta name="token" content="__TOKEN__">` and sends it as header `X-Token` on every /api call.

## GET /api/sessions   (header X-Token)
{
  "generatedAt": 1797920905.0,            // epoch seconds, like every time below
  "demo": true,                            // only present with --demo
  "sources": [                             // always all five, in this order
    {"tool": "claude|codex|antigravity|gemini|grok", "ok": true, "total": 623, "note": null}
    // ok=false: note is a plain-English reason this reader failed. ok=true may still carry a note
    // (e.g. "No saved conversations yet"). total = all main sessions on disk.
  ],
  "sessions": [{
    "tool": "claude", "id": "<uuid>",
    "title": "...",                        // never empty; server falls back to first prompt, then "Untitled session"
    "project": "folder name", "cwd": "/full/path" /* or null */,
    "model": "claude-opus-5-6" /* or null */,
    "status": "working|waiting|idle|recent",
        // working: a turn is running. waiting: blocked on the user's answer. idle: process alive, no turn (not Gemini).
        // recent: saved, not running.
    "inferred": false,                     // true when status is deduced, not reported by the tool (Codex, Antigravity, Grok)
    "lastActivity": 1797920905.0,
    "startedAt": 1797918314.2,             // or null
    "subagents": 3,                        // or null when unknown
    "openUrl": "claude://resume?session=<uuid>",  // or null; codex: "codex://threads/<uuid>"
    "folderMissing": false,                // true for a saved session whose folder is gone (it cannot be resumed)
    "canMessage": true,                    // POST /api/send can reach it: live Claude or live Codex only
    "actions": ["resume", "stop", "archive"]      // only those valid right now
  }]
}
Antigravity is read from `~/.gemini/antigravity` and `~/.gemini/antigravity-cli`, one row per id. It is open when
`presence/<id>.lock` is locked (the file alone means nothing), or it is marked running or not fully idle while agy
runs. Working: status RUNNING. Waiting: RUNNING and the newest step has status 9 (inferred; unreadable means working).
Grok is read from `$GROK_HOME` or `~/.grok`. It is open when `active_sessions.json` names it with the pid of a running
grok; the state then comes from the last 256 KB of `events.jsonl`. Hidden and subagent sessions are left out.

Sorted by lastActivity, newest first. All live sessions, plus the newest 100 saved per tool. Subagent threads are not
rows; they only count in "subagents".

## POST /api/action   (headers X-Token, Content-Type: application/json)
Body {"tool": "...", "id": "...", "action": "resume|stop|archive"}
200 {"ok": true, "message": "Opened in Terminal"}   4xx/5xx {"ok": false, "error": "plain-English reason"}

- resume: opens Terminal in the session's folder running the tool's resume command (`grok -r <id>` for Grok). Offered
  only when not live.
- stop: Claude only, live only. Ends the process; the conversation is kept.
- archive: Codex only, and only when it is not live (neither working nor idle). Undo is `codex unarchive <id>`.
403 = bad token, because the server was restarted. The page's own address is gone too, so reloading does not help: show the
error, which says how to open a new page.

## POST /api/send   (headers X-Token, Content-Type: application/json)
Body {"sendId": "<lower-case uuid, new for each send; crypto.randomUUID()>", "text": "...",
      "targets": [{"tool": "claude", "id": "<uuid>"}, ...]}
200 {"results": [{"tool": "claude", "id": "<uuid>", "ok": true, "error": null}, ...]}   // in target order
4xx/5xx {"ok": false, "error": "plain-English reason"}   // nothing was sent for a 4xx

- 200 does not mean every send worked: check each `ok`. `ok: true` means sent, not read. Claude reads it at once when
  idle, or between steps when busy (one that skips permission prompts holds it for approval and may drop it); Codex within about 10 s when idle, or after its turn.
  Codex gets the text on the standard input of `codex app-server` (experimental method `thread/queue/add`), because other
  accounts can read a command line. A Codex without that method -> an error for that session, and nothing is sent.
- Antigravity and Grok lose messages sent from another app without saying so, so they are never `canMessage` and a
  send to one fails with "<tool> can lose messages sent from another app, so open it to reply. Nothing was sent."
- text: not blank, at most 10,000 characters, sent exactly as typed. No NUL. (JavaScript's .length never counts fewer
  than the server does.) targets: 1 to 100, no duplicates.
- Retry with the same sendId after a lost reply: it returns the first call's results and never sends again. The same
  sendId with other text or targets -> 409. To send again on purpose, use a new sendId.
- When an error says "not clear" or "took too long", the message may have arrived. Never resend by itself.
- Usually takes under 2 s. A stuck session is given up on after 5 s, so allow at least 20 s before timing out.

## GET /api/cloud   (header X-Token)
{
  "state": "unavailable|off|connecting|on",
      // unavailable: always the case with --demo, on Python older than 3.11, and when packages are missing. It can also
      // mean a problem with this Mac's cloud settings, which POST "off" may fix. "why" says which.
  "why": null,                             // or plain English
  "command": null,                         // or the install command, when Python is too old or packages are missing
      // For an old Python outside its repository it contains "<repo>", which the user replaces; "why" says so.
  "relay": "https://...",                  // "" when none is set (start with --relay URL)
  "role": "owner|host",                    // or null when off. Only the owner adds and removes devices.
  "me": "Desk", "owner": "Desk",           // names of this computer and of the owner, or null
  "devices": [{"id": "<16 hex>", "name": "...", "role": "viewer|host", "online": true, "lastSend": 1797920905.0 /* or null */}],
  "pair": null /* or */ {
    "stage": "starting|waiting|confirm|joining|done|failed",
        // starting: waiting for the relay, nothing to show yet. waiting: show code, url and qr; code is null once a
        // device has used it. confirm: show name, role and compare, and ask. joining: approved and being
        // saved, or, on the computer that joins, waiting for the owner (compare appears once there is one).
    "code": "32 letters and digits, no spaces",            // only while waiting, else null
    "url": "...", "qr": ["0101...", ...],                  // the same, and only for the role viewer
    "expiresIn": 212, "name": "...", "role": "viewer|host", "compare": "237742", "error": "..."   // each may be null, not expiresIn
  }
}
Names come from other devices: show them as text only.

## POST /api/cloud   (headers X-Token, Content-Type: application/json)
{"action": "on", "name": "Desk"} | {"action": "pair", "role": "viewer|host"} | {"action": "cancel"} | {"action": "approve", "compare": "237742"}
| {"action": "reject"} | {"action": "remove", "id": "..."} | {"action": "join", "code": "...", "name": "..."} | {"action": "off"}
200 the same object as GET   409 {"ok": false, "error": "plain-English reason"}

- pair makes a code for one kind of device: viewer is a phone or a browser, host is a computer. The other kind is refused,
  and the code is used up.
- remove can take some seconds. A 409 can also mean that the device was removed but something is left to say: a message it
  sent may still arrive, or the removal could not be saved. Show the error and read the status again.
- approve must carry the compare number that was on screen. pair, join and approve return at once: poll GET to follow them.
- "on" can take 10 s, and "off" ends that wait. "off" erases this computer's keys; on the owner, every device must then be paired again.
