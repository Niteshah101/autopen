# AutoPen

A dark, local web app for AI-assisted penetration testing of **targets you are authorized to test**.
Claude suggests commands, you approve, edit or reject them, and HexStrike runs them.

| Page | What it does |
|---|---|
| Overview | Live dashboard: CPU/Mem/Disk ring gauges with sparklines, KPI tiles, task donut, recent activity, running commands, API keys, scope, installed tools |
| Assistant | Chat with Claude. Proposed commands wait for your decision |
| Network scan | Enter a target and get a guided scan with an HTML report |
| Web test | Pick what to look for; Claude drives a web app test and writes an HTML report |
| Console | Run a command yourself and read past output |
| Reports | Links to open or download every saved report, across all scopes |
| Settings (top right) | Choose the AI model and effort, manage API keys, and create/edit scopes |

The bar at the top of every page shows live CPU, memory and disk use of the HexStrike machine, and the
total Claude tokens AutoPen has used with the active API key (hover for the breakdown). The total is
updated after every reply and command. It cannot include use of the same key outside AutoPen.

Press **Ctrl/⌘ K** (or the Search button) anywhere for the **command palette**: jump to any page,
start a scan / web test / chat, switch scope, or change the look. A **theme toggle** (light/dark) sits
in the bar; accent colour and a compact layout are in the palette. These preferences are saved in your
browser only. You can also type **g** then a letter (s scan, w web test, r reports, c console, a
assistant, o overview, , settings) to navigate.

**Auto-approve** in the same bar runs Claude's commands without a click, one after another, until
Claude is done or you turn it off. Commands the scope guard refuses still wait for you. It is off
each time AutoPen starts.

## Run

1. Put your Anthropic key in `.secret_key.md` (one key per line, optionally `name: key`).
2. Start HexStrike: `python3 hexstrike_server.py` (port 8888).
3. `./start.sh`, then open http://localhost:8100

Then open Settings and add your lab targets. Model, ports and similar options are in `.env`.

## How it fits together

```
React app ── /api ──> FastAPI (backend/main.py) ──> Claude API
                                                └─> HexStrike REST API (:8888)
```

- `backend/main.py`: every API route
- `backend/chat.py`: Claude conversation and the approval flow
- `backend/scan.py`, `backend/report.py`: the network scan and its HTML report
- `backend/condense.py`: shrinks command output before Claude reads it
- `backend/hexstrike.py`: HexStrike client and command history
- `backend/store.py`: scope folders and saved history
- `backend/scope.py`: the command guard
- `backend/keys.py`: reads `.secret_key.md`; the browser only sees masked keys

AutoPen calls HexStrike's REST server directly. `hexstrike_mcp.py` is only an adapter for
MCP clients such as Claude Desktop and is not needed.

## Scopes and history

Each scope is a folder. Commands and chats are checked against the scope they belong to and saved
only there:

```
history/
  usage.json       Claude tokens used per API key, all scopes
  Default lab/
    scope.json     name and allowed targets
    commands/      one file per command, with its output
    chats/         one file per chat
    scans/         one .html report and one .json per network scan, named after the target
```

Renaming a scope renames its folder. To delete a scope, stop AutoPen and delete the folder.
`history/` is ignored by git because scan results are sensitive.


## Network scan

Enter an IP address, a network up to /24 or a hostname from the scope. Six steps run one after another,
with a time estimate that corrects itself: connection, open ports, services and their CVEs, safe tests
for known weaknesses, explanations by Claude, and the report.

- Starting a scan approves all of its commands. They are fixed nmap commands, not written by Claude,
  and each one passes the scope guard. One scan runs at a time, and it continues if you leave the page.
- CVEs and scores come from nmap's `vulners` script, which sends program names and versions to
  vulners.com. They are matched by version, so treat them as possible. Claude cannot add CVEs.
- Findings are sent to Claude once. If Claude is unavailable, the report has general advice instead.

## Web test

A web test is for one web application you are authorized to test (for example a Metasploitable VM or a
PortSwigger lab). Unlike the network scan, **Claude drives it**: you choose a target and tick the
vulnerability classes to look for (SQL injection, XSS, broken authentication, LFI, path traversal,
command injection, content/misconfiguration), optionally add a custom check and test credentials, and
Claude then chooses and runs the right web tools itself.

- It uses the same engine as the Assistant: Claude proposes each command, the scope guard checks it,
  and it runs after you approve it or while auto-approve is on. Nothing bypasses that gate.
- Credentials (a cookie or `user:pass`) are optional, for authenticated testing. Claude passes them to
  tools that accept them, and they are saved with the test in `history/`.
- When you are done, press **Save report**. Claude summarises the findings into an HTML report saved in
  `history/<scope>/webtests/`. Severities are Claude's assessment; any CVE it names that is not in the
  tool output is removed, and a possible finding still needs confirming by hand.

## Saving tokens

Everything in a chat is sent again with each step, so AutoPen keeps it small from the start:

- Output is condensed on this computer first: web pages become their text, links, forms, scripts and
  comments. The result is cut to `MAX_TOOL_OUTPUT_CHARS`, and a repeated result becomes one line.
- The full output stays in `history/`. Claude can search it with `read_output`, which returns only the
  matching lines. This sends nothing to the target and needs no approval.
- Claude is told which wordlists exist, and to take facts from output instead of guessing.

Start a new chat for each new task. For simple work, `CLAUDE_EFFORT=low` in `.env` saves more.

## Safety

- The backend refuses commands with out-of-scope hosts, shell operators, or programs that are not
  on the allowed list. It finds hosts by reading the command text, so it is a guardrail, not a
  sandbox: read each command before approving it.
- With auto-approve on, that guardrail is the only check. It does not limit which local files a
  tool reads or writes, so use auto-approve only against lab targets you trust.
- AutoPen listens on 127.0.0.1 only and has no login. Do not expose it to a network.

## Develop

```
.venv/bin/uvicorn backend.main:app --port 8100 --reload
cd frontend && npm run dev              # http://localhost:3100
.venv/bin/python -m unittest            # scope guard tests
```
