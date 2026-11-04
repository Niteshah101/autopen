"""AutoPen backend — FastAPI.

Endpoints
    GET  /api/health                 service + hexstrike + mode status
    GET  /api/config                 modes, phases, OWASP list, scope summary
    POST /api/engagement/start       {mode, target}  -> {engagement_id, phases}
    POST /api/next-step              {engagement_id, choice?, feedback?}
    POST /api/approve                {engagement_id, command}  (runs via HexStrike)
    POST /api/reject                 {engagement_id}
    POST /api/report                 {engagement_id} -> markdown
    WS   /ws/{engagement_id}         live tool output + status

The human-approval gate lives between /api/next-step (propose) and
/api/approve (execute). Scope is enforced here, server-side.
"""
import asyncio
import uuid
from typing import Dict, List, Optional, Set

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from . import config, hexstrike, claude_client
from .scope import is_in_scope, scope_summary

app = FastAPI(title="AutoPen API", version="1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],          # dev convenience; tighten for production
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---- in-memory engagement store (single-user lab tool) --------------------
ENGAGEMENTS: Dict[str, dict] = {}
WS_CLIENTS: Dict[str, Set[WebSocket]] = {}


# ---- request models --------------------------------------------------------
class StartReq(BaseModel):
    mode: str
    target: str


class NextReq(BaseModel):
    engagement_id: str
    choice: Optional[str] = None
    feedback: Optional[str] = None


class ApproveReq(BaseModel):
    engagement_id: str
    command: str


class IdReq(BaseModel):
    engagement_id: str


# ---- websocket helpers -----------------------------------------------------
async def ws_send(engagement_id: str, message: dict):
    for ws in list(WS_CLIENTS.get(engagement_id, set())):
        try:
            await ws.send_json(message)
        except Exception:
            WS_CLIENTS.get(engagement_id, set()).discard(ws)


# ---- basic info ------------------------------------------------------------
@app.get("/api/health")
async def health():
    return {
        "ok": True,
        "simulate": config.SIMULATE,
        "model": config.CLAUDE_MODEL,
        "has_api_key": bool(config.ANTHROPIC_API_KEY),
        "hexstrike_url": config.HEXSTRIKE_URL,
        "hexstrike_reachable": await hexstrike.ping(),
    }


@app.get("/api/config")
async def get_config():
    return {
        "modes": [{"id": k, "label": v, "phases": config.PHASES[k]}
                  for k, v in config.MODE_LABEL.items()],
        "owasp": [{"id": i, "name": n} for i, n in config.OWASP_2021],
        "scope": scope_summary(),
        "simulate": config.SIMULATE,
    }


# ---- engagement lifecycle --------------------------------------------------
@app.post("/api/engagement/start")
async def start(req: StartReq):
    if req.mode not in config.PHASES:
        return {"ok": False, "error": f"unknown mode '{req.mode}'"}
    target = req.target.strip()
    if not target:
        return {"ok": False, "error": "target is required"}
    if not is_in_scope(target):
        return {
            "ok": False,
            "error": f"'{target}' is OUT OF SCOPE. Allowed: {scope_summary()}",
            "out_of_scope": True,
        }
    eid = uuid.uuid4().hex[:12]
    ENGAGEMENTS[eid] = {
        "mode": req.mode,
        "target": target,
        "history": [],            # list of {phase, command, output}
        "pending": None,          # last proposed step awaiting approval
        "phase": config.PHASES[req.mode][0],
        "terminated": False,
    }
    return {"ok": True, "engagement_id": eid,
            "phases": config.PHASES[req.mode],
            "mode": req.mode, "target": target}


@app.post("/api/next-step")
async def next_step(req: NextReq):
    eng = ENGAGEMENTS.get(req.engagement_id)
    if not eng:
        return {"ok": False, "error": "unknown engagement"}
    if eng.get("terminated"):
        return {"ok": False, "error": "engagement was terminated", "state": "terminated"}
    try:
        decision = claude_client.propose_next_step(
            eng["mode"], eng["target"], eng["history"],
            choice=req.choice, feedback=req.feedback,
        )
    except Exception as e:
        return {"ok": False, "error": str(e), "state": "error"}

    eng["phase"] = decision.get("current_phase", eng["phase"])
    eng["pending"] = decision.get("next_command")

    if decision.get("engagement_complete"):
        state = "complete"
    elif decision.get("error"):
        state = "error"
    elif decision.get("uncertain"):
        state = "uncertain"
    else:
        state = "success"

    return {
        "ok": True,
        "state": state,
        "command": decision.get("next_command"),
        "reason": decision.get("reason", ""),
        "phase": eng["phase"],
        "options": decision.get("options", []),
        "owasp_update": decision.get("owasp_update", {}),
        "engagement_complete": decision.get("engagement_complete", False),
    }


async def _run_and_stream(eid: str, command: str, phase: str):
    """Execute an approved command via HexStrike and stream to the UI."""
    await ws_send(eid, {"type": "status", "state": "running",
                        "phase": phase, "command": command})
    result = await hexstrike.run_command(command)
    eng = ENGAGEMENTS.get(eid)
    if eng is not None and eng.get("terminated"):
        return  # operator terminated the engagement while this step was running
    output = result.get("output", "")
    if eng is not None:
        eng["history"].append({"phase": phase, "command": command, "output": output})
        eng["pending"] = None
    await ws_send(eid, {"type": "output", "text": output})
    await ws_send(eid, {"type": "done", "ok": result.get("ok", True),
                        "meta": result.get("meta", {})})


@app.post("/api/approve")
async def approve(req: ApproveReq):
    eng = ENGAGEMENTS.get(req.engagement_id)
    if not eng:
        return {"ok": False, "error": "unknown engagement"}
    if eng.get("terminated"):
        return {"ok": False, "error": "engagement was terminated"}
    command = (req.command or "").strip()
    if not command:
        return {"ok": False, "error": "no command to run"}
    # Server-side scope re-check: the engagement target must stay in scope.
    if not is_in_scope(eng["target"]):
        return {"ok": False, "error": "engagement target is out of scope"}
    asyncio.create_task(_run_and_stream(req.engagement_id, command, eng["phase"]))
    return {"ok": True, "started": True}


@app.post("/api/reject")
async def reject(req: IdReq):
    eng = ENGAGEMENTS.get(req.engagement_id)
    if eng:
        eng["pending"] = None
    return {"ok": True}


@app.post("/api/engagement/terminate")
async def terminate(req: IdReq):
    """Operator-initiated abort. Marks the engagement so any in-flight step is
    discarded on completion and no further steps are proposed or run."""
    eng = ENGAGEMENTS.get(req.engagement_id)
    if not eng:
        return {"ok": False, "error": "unknown engagement"}
    eng["terminated"] = True
    eng["pending"] = None
    await ws_send(req.engagement_id, {"type": "status", "state": "terminated"})
    return {"ok": True}


@app.post("/api/report")
async def report(req: IdReq):
    eng = ENGAGEMENTS.get(req.engagement_id)
    if not eng:
        return {"ok": False, "error": "unknown engagement"}
    try:
        md = claude_client.generate_report(eng["mode"], eng["target"], eng["history"])
    except Exception as e:
        return {"ok": False, "error": str(e)}
    return {"ok": True, "markdown": md}


# ---- websocket -------------------------------------------------------------
@app.websocket("/ws/{engagement_id}")
async def ws_endpoint(ws: WebSocket, engagement_id: str):
    await ws.accept()
    WS_CLIENTS.setdefault(engagement_id, set()).add(ws)
    try:
        await ws.send_json({"type": "status", "state": "connected"})
        while True:
            await ws.receive_text()   # keep-alive; client may ping
    except WebSocketDisconnect:
        pass
    finally:
        WS_CLIENTS.get(engagement_id, set()).discard(ws)


@app.get("/")
async def root():
    return {"service": "AutoPen API", "docs": "/docs", "simulate": config.SIMULATE}
