# CLAUDE.md — AutoPen project context

This file orients Claude Code. Read it before changing anything.

## What AutoPen is

AutoPen is a web app that runs an **AI-assisted, human-approved** penetration
test against an **authorized** target. The operator picks an engagement mode,
enters a target, and an AI (Claude) proposes each next step. A human approves /
edits / rejects every step before it runs. Approved commands execute on a
**HexStrike** tool server; the output flows back to the AI for the next step.

**Course context:** this is a student HCI project (CMPS 4200). The whole point is
the human-in-the-loop interaction, not full autonomy.

## Non-negotiable safety rules (do not weaken these)

- **Authorized targets only.** Lab VMs, PortSwigger Web Security Academy labs,
  CTFs the operator controls. Never general internet targets.
- **Scope allowlist is enforced server-side** in `backend/app/scope.py`, driven
  by `ALLOWED_SCOPE` in `.env`. The UI check is convenience only; the real gate
  is the backend. Keep it.
- **Human approval gate stays.** The backend `/api/next-step` only *proposes*;
  nothing executes until `/api/approve`. Do not add an auto-run path that
  bypasses the operator.
- **Output is truncated** before being sent to the model
  (`MAX_TOOL_OUTPUT_CHARS`) — keep this to control latency and cost.

## Architecture (how the pieces connect)

```
Browser (UI)
   │
   ▼
Node/Express frontend  (frontend/, port 3000)  — serves UI, proxies /api + /ws
   │
   ▼
FastAPI backend  (backend/, port 8000)  — the hub: scope, state, approval gate
   ├──► Claude API            — decides the next step + writes the report
   └──► HexStrike REST (:8888) — runs the approved command on the target
```

### IMPORTANT: HexStrike is REST here, not MCP

HexStrike ships two parts:
- `hexstrike_server.py` — a REST API on `127.0.0.1:8888` (endpoint
  `POST /api/command`, body `{"command": "..."}`). **This is what AutoPen uses.**
- `hexstrike_mcp.py` — an MCP adapter that only exists so MCP clients like
  **Claude Desktop** can reach the REST server.

AutoPen's backend is itself the client and calls the REST server directly over
HTTP. **`hexstrike_mcp.py` is NOT in AutoPen's path and is not needed.** The MCP
config file used for Claude Desktop is irrelevant to AutoPen. Only
`hexstrike_server.py` needs to be running. (The UI label "HexStrike via MCP" is
just a name.)

## Directory map

```
autopen/
├── .env.example          # copy to .env; single source of config
├── README.md             # full setup instructions
├── start-all.sh          # dev launcher for both servers
├── backend/              # FastAPI
│   ├── requirements.txt
│   └── app/
│       ├── main.py          # endpoints + /ws live output; in-memory engagement store
│       ├── config.py        # loads root .env; MODE_LABEL, PHASES, OWASP_2021
│       ├── scope.py         # is_in_scope() allowlist — SAFETY
│       ├── hexstrike.py     # run_command() -> POST :8888/api/command (defensive parse)
│       └── claude_client.py # propose_next_step() + generate_report()
└── frontend/             # Node/Express
    ├── server.js            # serves public/, proxies /api + /ws (pathFilter, v3)
    └── public/              # index.html, styles.css, app.js (the whole UI)
```

## How to run

- **Config:** `cp .env.example .env`, edit it. `SIMULATE=true` runs the whole UI
  with canned data (no key, no HexStrike). `SIMULATE=false` is a real engagement.
- **Backend:** `cd backend && python3 -m venv .venv && source .venv/bin/activate
  && pip install -r requirements.txt && uvicorn app.main:app --port 8000 --reload`
- **Frontend:** `cd frontend && npm install && npm start` → http://localhost:3000
- **Real runs also need:** `python3 hexstrike_server.py` (the :8888 REST server),
  `ANTHROPIC_API_KEY` set, and `SIMULATE=false`.

## Known gotchas / decisions already made

- **Model:** `CLAUDE_MODEL=claude-haiku-4-5-20251001` is confirmed working and
  cheap. `claude-sonnet-5-5` also works. Set in `.env`.
- **Decision engine returns JSON.** `claude_client.py` prompts for a strict JSON
  object and prefills `{` to force it. `_extract_json()` tolerates code fences and
  surrounding prose. On a parse failure it logs the raw reply to the backend
  terminal — check there first when debugging a "did not return a usable step"
  error. Don't revert to a naive `json.loads`.
- **nmap is slow by nature** (`-sV` = per-port version detection on 1000 ports).
  Prefer fast lab flags where appropriate: `-T4 -F -Pn` or `--top-ports`. The
  operator can also Edit a command before approving. `HEXSTRIKE_TIMEOUT` (default
  320s) caps how long the backend waits for one command.
- **HexStrike output field names vary by build.** `hexstrike.py::_extract_output`
  checks several keys (`stdout`/`output`/`result`/…). If a real run returns empty
  output, inspect the actual JSON from `:8888` and extend that function.
- **Engagement state is in-memory** (single-user lab tool). A backend restart
  drops active engagements — fine for now; swap for a store if you add users.
- **Frontend↔backend is same-origin via the Node proxy** using
  `http-proxy-middleware` v3 `pathFilter` (NOT an Express mount path — v3 strips
  mount prefixes and breaks `/api/...`). Keep `pathFilter`.

## Conventions

- One root `.env`; both servers load it. Never hardcode secrets.
- Keep the model-specific logic inside `claude_client.py` only — to switch
  providers (e.g. a local Ollama model, Gemini free tier), rewrite
  `propose_next_step()` / `generate_report()` and nothing else.
- Keep the UI's AutoPen look (dark, teal→violet). The design lives in
  `frontend/public/styles.css`.

## Good next tasks (if asked to extend)

- Settings page to edit model + scope live.
- Dockerfile / docker-compose for one-command startup.
- Persist engagements + reports to disk/DB.
- Tune the decision prompt to propose faster default scan flags.
