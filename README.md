# Bucina

Bucina is a free, open-source Mac dashboard that lists your coding agent sessions in one place and sends a message to many of them at once.

![The Bucina session list under the heading "See every coding agent in one place". Two sessions under Needs you, from Claude Code and Antigravity, sit above the sessions that are working.](docs/hero.png)

## What you can do

| Agent | See sessions | Send messages |
|---|---|---|
| Claude Code | Yes | Yes, to open sessions |
| Codex | Yes | Yes, to open sessions |
| Gemini | Yes | No, view only |
| Antigravity | Yes | No, view only |
| Grok | Yes | No, view only |

On the Mac you can also resume a saved session in Terminal, stop a Claude Code session, and archive a saved Codex session.

## Install and run

You need a Mac and Python 3.9 or newer. Installing with `uv tool` needs [uv](https://docs.astral.sh/uv/getting-started/installation/).

```sh
uv tool install git+https://github.com/VikramMenon09/bucina
bucina
```

Or run it from the repository, with nothing to install:

```sh
git clone https://github.com/VikramMenon09/bucina
cd bucina
python3 app/server.py
```

Bucina opens in your browser, at a new random address on this Mac each time it starts. Terminal shows the link too. A link works once, within 2 minutes. While Bucina runs, you can reload the page or open its address in a second tab. To open it again later, run `bucina` again: if it is already running, that opens the running copy. Bookmarks stop working when Bucina quits.

To try it with invented sessions, run `bucina --demo` or `python3 app/server.py --demo`. The demo does not read your sessions, and it can run beside the real one.

Other flags: `--port` uses a fixed port instead of a random one (before macOS 26, this is less safe on a shared Mac, see Known limits), `--no-open` leaves the browser closed, and `--relay URL` sets the relay for phone access.

**Stop it:** press Ctrl-C in its Terminal window.

**Uninstall:** if phone access is on, turn it off. Quit Bucina, then run:

```sh
uv tool uninstall bucina
rm -r "$HOME/Library/Application Support/bucina"
```

If you ran it from the repository, delete the folder you cloned instead of running `uv tool uninstall`.

## Sending a message

Pick the open Claude Code and Codex sessions, write the message once, and send. A message can be up to 10,000 characters and can go to up to 100 sessions. Each session reports its own success or failure.

**Sent does not mean read.**

- Claude Code reads it at once when idle, or between steps when busy.
- A Claude Code session that skips permission prompts holds the message for approval and may drop it.
- Codex reads it within about 10 seconds when idle, or after its current turn. Sending to Codex needs the `codex` command.
- If an error says the outcome is not clear or took too long, the message may have arrived. Check the session before you send it again.

**A message cannot answer a permission prompt.** Open the session on the Mac to answer it.

A message can make an agent run code, so write it with that in mind.

## Phone access (optional)

Phone access is off until you turn it on. A paired phone can view sessions and send messages. It cannot stop, resume or archive.

### What you need

- An Apple silicon Mac with Python 3.11 or newer. The Mac has to be awake with Bucina running.
- A relay. None is built in. These steps run your own on Cloudflare.
- Node.js 22.19.0 or newer, npm, and a Cloudflare account to deploy. Cloudflare may charge you, depending on your plan and use.
- A phone browser with X25519 support: Chrome 133, Firefox 130 or Safari 17, or newer.

### 1. Get the extra packages

First run `python3 --version`. The one that comes with macOS is 3.9, which is too old for phone access. If yours is older than 3.11, install a newer Python and use its command, such as `python3.13`, in the second line below.

From the repository:

```sh
cd app
python3 -m venv .venv
.venv/bin/pip install -r requirements-cloud.txt
```

This is a separate copy from the `uv tool` install. If you use the installed `bucina` command, its Phone access panel shows the command for the missing packages.

### 2. Test the relay on your Mac

In a second Terminal window, from the repository:

```sh
cd relay
npm ci
npm run build
npm run dev -- --ip 127.0.0.1 --port 8787
```

Quit any running copy of Bucina, then, back in `app`:

```sh
.venv/bin/python server.py --relay http://127.0.0.1:8787
```

Your phone cannot reach this address. To test, open `http://127.0.0.1:8787` in a browser on the Mac and pair it as if it were a phone (see Pair a phone). When you are done, choose Turn off in Phone access, then quit Bucina and the relay. Bucina remembers the relay it was turned on with, so turn it off before you switch to another.

### 3. Deploy

From `relay`:

```sh
npx wrangler login
npm run deploy
```

Copy the `https://` address that wrangler prints. `relay/wrangler.jsonc` sets two rate limit `namespace_id` values, 1001 and 1002. Change them if your account already uses those.

### 4. Point Bucina at your relay

From `app`:

```sh
.venv/bin/python server.py --relay https://your-relay-address
```

Use this command when you start Bucina for phone access.

### Pair a phone

1. In Bucina, choose Phone access, enter a name for this computer, and choose Turn on.
2. Choose Add phone. Scan the QR code, or open the relay address on the phone and type the code. The code lasts 5 minutes and works once.
3. On the phone, choose Pair.
4. Check that the phone and the Mac show the same number. Then choose It matches on the Mac. If the numbers differ, choose Reject.

You can also add a second computer with Add computer. Phones paired with the group can then see and message its sessions.

### Remove a phone or turn it off

- **Remove a phone:** in Phone access, choose Remove next to it. A message it already sent may still arrive.
- **On the phone:** Forget this phone erases its keys. The Mac still lists it until you remove it there.
- **Turn it off:** choose Turn off in Phone access. This erases this computer's keys. On the computer that turned phone access on, every device must be paired again afterward. The relay stays in your Cloudflare account until you delete it there.

### Limits of the relay

Session lists and messages are end-to-end encrypted, and the relay cannot read them. But:

- Whoever runs the relay also serves the phone page. If they, or someone who hacked them, changed that page, it could read what you see and send messages as you. To remove that trust, run your own relay.
- The relay sees IP addresses, times and message sizes. It can also block or delay traffic.
- Someone holding your unlocked phone can view and message your sessions until you remove it.

The full design is in [docs/cloud-protocol.md](docs/cloud-protocol.md).

## Your data on the Mac

Bucina reads the session files your agents already keep. Its own files are in `~/Library/Application Support/bucina/`:

- `running`: the address of the running copy and the secret that makes its links. It is new each time Bucina starts. A `key` file from an older version is no longer used.
- `cloud.db`: phone access keys and paired devices, once you turn it on. Backups of your Mac will include it.

To delete them, turn off phone access, quit Bucina, and run:

```sh
rm -r "$HOME/Library/Application Support/bucina"
```

This does not delete your agents' sessions.

## Known limits

- Mac only. Phone access needs Apple silicon and Python 3.11 or newer.
- Gemini, Antigravity and Grok cannot be messaged yet. Antigravity and Grok can lose messages sent from another app without saying so.
- For Codex, Antigravity and Grok, Bucina works out a running session's status. The agent does not report it.
- Messages to Codex go through an interface that Codex calls experimental, so a Codex update could break them.
- Close Bucina's tab when you quit Bucina. A program from another account could take the old port, show made-up sessions in that tab and read what you type there. It cannot use anything from the tab to get into Bucina.
- Before macOS 26, Safari cannot open Bucina's random address, so Bucina uses `127.0.0.1` and only the port is random. A program from another account that prepared your browser for very many ports, by getting you to open its page, could then still get in. With `--port` it needs to prepare only one. Keep this in mind on a shared Mac.

## Development

The app's tests. The server tests need no extra packages:

```sh
cd app
python3 -m unittest -v test_server
```

With the packages from `requirements-cloud.txt` installed in `app/.venv`:

```sh
cd app
.venv/bin/python -m unittest -v test_noise test_cloud test_server
```

The relay and phone page. The last command is an end-to-end test that also needs `app/.venv` and local ports:

```sh
cd relay
npm ci
npm test
npm run build
node test/e2e.mjs
```

The local API is described in [docs/local-api.md](docs/local-api.md).

## Reporting a security problem

Report security problems privately at https://github.com/VikramMenon09/bucina/security/advisories/new. For anything else, open an issue: https://github.com/VikramMenon09/bucina/issues

## License

[MIT](LICENSE). Not affiliated with Anthropic, OpenAI, Google or xAI.
