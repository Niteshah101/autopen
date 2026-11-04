# AutoPen — AI-assisted penetration testing (full stack)

A web app that runs an **AI-assisted, human-approved** penetration test against an
**authorized** target. Claude proposes each step; a human approves/edits/rejects it;
the approved command runs on your **HexStrike** tool server; the output flows back to
Claude for the next step.

> **Authorized targets only.** Use this against machines you own or are explicitly
> permitted to test (isolated lab VMs, PortSwigger Web Security Academy labs, CTFs).
> A **scope allowlist** in the backend refuses anything outside it.

```
Browser (UI)  ──►  Node/Express (frontend, serves UI + proxies /api, /ws)
                      │
                      ▼
               FastAPI backend  ──►  Claude API      (decides the next step + report)
                      │
                      └──────────►  HexStrike REST    (runs the approved command)
```

## What's inside

```
autopen/
├── .env.example          # copy to .env and add your API key + scope
├── backend/              # FastAPI: Claude ↔ HexStrike loop, scope, WebSocket
│   ├── app/
│   │   ├── main.py          # endpoints + /ws live output
│   │   ├── claude_client.py # decision engine + report generator
│   │   ├── hexstrike.py     # POSTs approved commands to HexStrike REST
│   │   ├── scope.py         # server-side allowlist (safety)
│   │   └── config.py
│   ├── requirements.txt
│   └── run.sh
└── frontend/             # Node/Express: UI + proxy
    ├── server.js
    ├── package.json
    └── public/ (index.html, styles.css, app.js)
```

## Quick start

### 0. Configure
```bash
cd autopen
cp .env.example .env
#  edit .env  →  set ANTHROPIC_API_KEY, ALLOWED_SCOPE, and SIMULATE
```
`SIMULATE=true` (the default) lets you click through the **entire UI with no API
key and no HexStrike** — perfect for the demo. Set `SIMULATE=false` for real runs.

### 1. Backend (FastAPI)
```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
#   (or: ./run.sh)
```
Backend runs on http://localhost:8000 — interactive docs at `/docs`.

### 2. Frontend (Node)
```bash
cd frontend
npm install
npm start
```
Open **http://localhost:3000**.

### 3. Real engagement
1. Start your HexStrike server (`python3 hexstrike_server.py`, default `:8888`).
2. In `.env`: set `ANTHROPIC_API_KEY`, confirm `HEXSTRIKE_URL`, set `SIMULATE=false`.
3. Restart the backend. Pick a mode, enter an **in-scope** target, and approve steps.

## How the loop works (and the guardrails)

- **Propose → approve → run.** `POST /api/next-step` asks Claude for the next command;
  nothing runs until you hit **Approve** (or **Edit**). This human gate is the core of
  the design.
- **Scope allowlist.** `POST /api/engagement/start` rejects any target outside
  `ALLOWED_SCOPE`, and it's re-checked before every command — enforced server-side,
  not just in the UI.
- **Output truncation.** Tool output is trimmed before being sent to Claude
  (`MAX_TOOL_OUTPUT_CHARS`) to control latency and cost.
- **Live output.** The approved command streams to the browser over a WebSocket
  (`/ws/{engagement_id}`) so a multi-minute scan reads as *working*, not frozen.

## API reference (backend)

| Method | Path | Purpose |
|---|---|---|
| GET  | `/api/health` | status: simulate flag, model, HexStrike reachability |
| GET  | `/api/config` | modes, phases, OWASP list, scope summary |
| POST | `/api/engagement/start` | `{mode, target}` → scope check, new engagement |
| POST | `/api/next-step` | ask Claude for the next step (`choice?`, `feedback?`) |
| POST | `/api/approve` | run the approved command via HexStrike |
| POST | `/api/reject` | discard the proposal |
| POST | `/api/report` | Claude-generated Markdown report |
| WS   | `/ws/{id}` | live tool output + status |

## HexStrike notes

The backend calls `POST {HEXSTRIKE_URL}/api/command` with `{"command": "..."}` and reads
the output defensively (handles `stdout` / `output` / `result` keys). If your HexStrike
build names things differently, adjust `_extract_output()` in `backend/app/hexstrike.py`.

## Switching the model / going free

`CLAUDE_MODEL` in `.env` picks the model (`claude-sonnet-5-5` default,
`claude-haiku-4-5-20251001` cheapest). The decision engine lives in one file
(`claude_client.py`) — swap it for another provider (e.g. a local Ollama model) by
rewriting `propose_next_step()` / `generate_report()` only.
