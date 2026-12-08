"""AutoPen API: every HTTP request the web app makes is handled in this file."""
import json
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import anthropic
import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import chat, hexstrike, keys, report, scan, settings, store
from .config import DEV_PORT, DIST_DIR, PORT
from .scope import check_command

ALLOWED_ORIGINS = {f"http://{h}:{p}" for h in ("localhost", "127.0.0.1") for p in (PORT, DEV_PORT)}


async def same_origin(request: Request) -> None:
    """Stop other websites open in the browser from driving this local API."""
    origin = request.headers.get("origin")
    if origin and origin not in ALLOWED_ORIGINS:
        raise HTTPException(403, "Requests from other sites are not allowed.")


@asynccontextmanager
async def lifespan(_: FastAPI):
    store.load()
    settings.load()
    yield
    await hexstrike.close()


app = FastAPI(title="AutoPen", lifespan=lifespan, dependencies=[Depends(same_origin)])
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])


# --- Overview ---------------------------------------------------------------

@app.get("/api/status")
async def get_status():
    key = keys.active_key()
    return {
        "hexstrike": await hexstrike.status(),
        "scope": store.public(store.active()),
        "model": settings.model(),
        "tokens": {"key": key.name, **store.tokens_for(key.id)} if key else None,
        "auto_approve": chat.auto_approve,
        "scanning": scan.running() is not None,
        "webtesting": any(
            c["busy"] and c.get("kind") == "webtest" for s in store.scopes.values() for c in s["chats"].values()
        ),
    }


@app.get("/api/tools")
async def get_tools(refresh: bool = False):
    try:
        return await hexstrike.tools(refresh)
    except (httpx.HTTPError, ValueError, KeyError):
        raise HTTPException(502, "Could not read the tool list from HexStrike.")


@app.post("/api/processes/{pid}/terminate")
async def terminate_process(pid: int):
    try:
        await hexstrike.terminate(pid)
    except httpx.HTTPError:
        raise HTTPException(502, "HexStrike could not stop this process. It may have already finished.")
    return {"ok": True}


# --- Scopes -----------------------------------------------------------------

class ScopeBody(BaseModel):
    name: str = Field(max_length=100)
    rules: list[str] = Field(max_length=200)


def _find_scope(scope_id: str) -> dict:
    scope = store.scopes.get(scope_id)
    if scope is None:
        raise HTTPException(404, "This scope no longer exists.")
    return scope


@app.get("/api/scopes")
async def get_scopes():
    ordered = sorted(store.scopes.values(), key=lambda s: s["name"].lower())
    return [store.public(s) for s in ordered]


@app.post("/api/scopes", status_code=201)
async def create_scope(body: ScopeBody):
    try:
        return store.public(store.create(body.name, body.rules))
    except ValueError as problem:
        raise HTTPException(400, str(problem))
    except OSError as error:
        raise HTTPException(500, f"Could not create the folder: {error.strerror}.")


@app.put("/api/scopes/{scope_id}")
async def update_scope(scope_id: str, body: ScopeBody):
    scope = _find_scope(scope_id)
    try:
        store.update(scope, body.name, body.rules)
    except ValueError as problem:
        raise HTTPException(400, str(problem))
    except OSError as error:
        raise HTTPException(500, f"Could not save the folder: {error.strerror}.")
    return store.public(scope)


@app.post("/api/scopes/{scope_id}/activate")
async def activate_scope(scope_id: str):
    scope = _find_scope(scope_id)
    store.activate(scope)
    return store.public(scope)


# --- API keys ---------------------------------------------------------------

def _find_key(key_id: str) -> keys.ApiKey:
    key = keys.get_key(key_id)
    if key is None:
        raise HTTPException(404, "This key is no longer in .secret_key.md.")
    if key.provider != "Anthropic":
        raise HTTPException(400, "Only Anthropic keys can be used here.")
    return key


class NewKeyBody(BaseModel):
    key: str = Field(min_length=20, max_length=200)
    name: str = Field(default="", max_length=60)


class SettingsBody(BaseModel):
    model: str | None = Field(default=None, max_length=100)
    effort: str | None = Field(default=None, max_length=20)


@app.get("/api/keys")
async def get_keys():
    return keys.public_keys()


@app.post("/api/keys", status_code=201)
async def add_key(body: NewKeyBody):
    """Save a new key to .secret_key.md. Only masked keys are ever returned to the browser."""
    try:
        key = keys.add_key(body.name, body.key)
    except ValueError as problem:
        raise HTTPException(400, str(problem))
    if key.provider == "Anthropic":
        keys.set_active(key.id)  # the operator added it to use it
    return keys.public_keys()


@app.get("/api/settings")
async def get_settings():
    return settings.public()


@app.put("/api/settings")
async def put_settings(body: SettingsBody):
    if body.model is not None and body.model not in settings.model_ids():
        raise HTTPException(400, "That model is not one of the available options.")
    if body.effort is not None and body.effort not in settings.EFFORTS:
        raise HTTPException(400, "Effort must be low, medium or high.")
    settings.update(body.model, body.effort)
    return settings.public()


@app.post("/api/keys/{key_id}/activate")
async def activate_key(key_id: str):
    keys.set_active(_find_key(key_id).id)
    return keys.public_keys()


@app.post("/api/keys/{key_id}/verify")
async def verify_key(key_id: str):
    """Looks up the configured model, which is free and proves the key works."""
    key = _find_key(key_id)
    try:
        async with anthropic.AsyncAnthropic(api_key=key.secret, timeout=15, max_retries=1) as client:
            model = await client.models.retrieve(settings.model())
        return {"ok": True, "message": f"Valid. {model.display_name} is available."}
    except anthropic.AuthenticationError:
        return {"ok": False, "message": "Rejected by Anthropic."}
    except anthropic.NotFoundError:
        return {"ok": False, "message": f"Key works, but {settings.model()} is not available to it."}
    except anthropic.APIStatusError as error:
        return {"ok": False, "message": f"Anthropic returned HTTP {error.status_code}."}
    except anthropic.APIConnectionError:
        return {"ok": False, "message": "Could not reach Anthropic."}


# --- Console ----------------------------------------------------------------

class CommandBody(BaseModel):
    command: str = Field(max_length=4000)


@app.get("/api/scopes/{scope_id}/runs")
async def get_runs(scope_id: str):
    """Every command run under this scope, without output to keep polling light."""
    return [{k: v for k, v in r.items() if k != "output"} for r in _find_scope(scope_id)["runs"]]


@app.get("/api/runs/{run_id}")
async def get_run(run_id: str):
    run = store.find_run(run_id)
    if run is None:
        raise HTTPException(404, "This command is not in the history.")
    return run


@app.post("/api/scopes/{scope_id}/runs", status_code=201)
async def create_run(scope_id: str, body: CommandBody):
    """Run a command the operator typed. Same scope check as Claude's proposals."""
    try:
        run, _ = hexstrike.start(body.command, "console", _find_scope(scope_id))
    except PermissionError as refusal:
        raise HTTPException(403, str(refusal))
    return run


@app.post("/api/scopes/{scope_id}/check")
async def check(scope_id: str, body: CommandBody):
    return check_command(body.command, _find_scope(scope_id)["rules"]).public()


# --- Network scan -----------------------------------------------------------

class ScanBody(BaseModel):
    target: str = Field(max_length=300)


def _find_scan(scan_id: str) -> dict:
    found = store.find_scan(scan_id)
    if found is None:
        raise HTTPException(404, "This scan is not in the history.")
    return found


@app.get("/api/scopes/{scope_id}/scans")
async def get_scans(scope_id: str):
    return [scan.summary(s) for s in _find_scope(scope_id)["scans"]]


@app.post("/api/scopes/{scope_id}/scans", status_code=201)
async def start_scan(scope_id: str, body: ScanBody):
    scope = _find_scope(scope_id)
    if current := scan.running():
        raise HTTPException(409, f"A scan of {current['target']} is still running. Wait for it or stop it first.")
    try:
        return scan.public(scan.start(scope, body.target))
    except ValueError as problem:
        raise HTTPException(400, str(problem))
    except PermissionError as refusal:
        raise HTTPException(403, str(refusal))


@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str):
    return scan.public(_find_scan(scan_id))


@app.post("/api/scans/{scan_id}/stop")
async def stop_scan(scan_id: str):
    found = _find_scan(scan_id)
    await scan.stop(found)
    return scan.public(found)


@app.get("/api/scans/{scan_id}/report")
async def get_report(scan_id: str, download: bool = False):
    path = store.report_path(_find_scan(scan_id))
    if not path.is_file():
        raise HTTPException(404, "This scan has no report.")
    # The report quotes text from targets, so it may not run scripts even if escaping failed.
    policy = "default-src 'none'; style-src 'unsafe-inline'; sandbox allow-popups allow-popups-to-escape-sandbox"
    return FileResponse(
        path, media_type="text/html", headers={"Content-Security-Policy": policy, "Cache-Control": "no-cache"},
        filename=path.name, content_disposition_type="attachment" if download else "inline")


@app.delete("/api/scans/{scan_id}/report", status_code=204)
async def remove_scan_report(scan_id: str):
    """Delete a network scan's saved report, keeping the scan itself."""
    store.delete_scan_report(_find_scan(scan_id))


# --- Assistant --------------------------------------------------------------

class AutoApproveBody(BaseModel):
    enabled: bool


@app.put("/api/auto-approve")
async def set_auto_approve(body: AutoApproveBody):
    """While on, Claude's in-scope proposals run without /decision. See chat._advance()."""
    chat.auto_approve = body.enabled
    return {"auto_approve": chat.auto_approve}


class MessageBody(BaseModel):
    text: str = Field(min_length=1, max_length=50_000)


class DecisionBody(BaseModel):
    tool_use_id: str
    approve: bool
    command: str = Field(default="", max_length=4000)
    note: str = Field(default="", max_length=2000)


def _find_chat(chat_id: str) -> dict:
    conversation = store.find_chat(chat_id)
    if conversation is None:
        raise HTTPException(404, "This chat no longer exists.")
    return conversation


def _idle_chat(chat_id: str) -> dict:
    conversation = _find_chat(chat_id)
    if conversation["busy"]:
        raise HTTPException(409, "This chat is still working on the previous step.")
    return conversation


def _stream(events: AsyncIterator[dict]) -> StreamingResponse:
    """One JSON object per line."""
    async def lines():
        async for event in events:
            yield json.dumps(event) + "\n"

    return StreamingResponse(lines(), media_type="application/x-ndjson")


@app.get("/api/scopes/{scope_id}/chats")
async def get_chats(scope_id: str):
    chats = _find_scope(scope_id)["chats"].values()
    return [chat.summary(c) for c in reversed(chats) if c["items"] and c.get("kind", "assistant") != "webtest"]


@app.post("/api/scopes/{scope_id}/chats", status_code=201)
async def create_chat(scope_id: str):
    return chat.public(await chat.create(_find_scope(scope_id)))


@app.get("/api/chats/{chat_id}")
async def get_chat(chat_id: str):
    return chat.public(_find_chat(chat_id))


@app.delete("/api/chats/{chat_id}", status_code=204)
async def delete_chat(chat_id: str):
    conversation = _idle_chat(chat_id)
    store.delete_chat(store.scopes[conversation["scope_id"]], conversation)


@app.post("/api/chats/{chat_id}/messages")
async def send_message(chat_id: str, body: MessageBody):
    conversation = _idle_chat(chat_id)
    if chat.pending(conversation):
        raise HTTPException(409, "Approve or reject the proposed command first.")
    if not body.text.strip():
        raise HTTPException(422, "The message is empty.")
    return _stream(chat.send(conversation, body.text.strip()))


@app.post("/api/chats/{chat_id}/decision")
async def decide(chat_id: str, body: DecisionBody):
    """The approval gate: runs or rejects a proposal that is waiting for the operator."""
    conversation = _idle_chat(chat_id)
    item = chat.pending(conversation)
    if item is None or item["tool_use_id"] != body.tool_use_id:
        raise HTTPException(409, "This command was already decided.")
    command = body.command.strip()
    if body.approve:
        verdict = check_command(command, store.scopes[conversation["scope_id"]]["rules"])
        if not verdict.ok:
            raise HTTPException(403, verdict.reason)
    return _stream(chat.decide(conversation, body.approve, command, body.note.strip()))


# --- Web application test ---------------------------------------------------
# Claude drives this one (it chooses and runs the tools), so it reuses the chat engine above.
# Every command still passes the scope guard in hexstrike.start() and the same approval loop.

class WebTestBody(BaseModel):
    target: str = Field(max_length=300)
    checks: list[str] = Field(default_factory=list, max_length=20)
    custom: str = Field(default="", max_length=1000)
    cookie: str = Field(default="", max_length=400)
    basic_auth: str = Field(default="", max_length=200)


@app.get("/api/scopes/{scope_id}/webtests")
async def get_webtests(scope_id: str):
    chats = _find_scope(scope_id)["chats"].values()
    tests = (c for c in chats if c.get("kind") == "webtest")
    return [chat.webtest_summary(c) for c in sorted(tests, key=lambda c: -c["created_at"])]


@app.post("/api/scopes/{scope_id}/webtests")
async def start_webtest(scope_id: str, body: WebTestBody):
    scope = _find_scope(scope_id)
    try:
        config = chat.clean_webtest(scope, body.model_dump())
    except ValueError as problem:
        raise HTTPException(400, str(problem))
    except PermissionError as refusal:
        raise HTTPException(403, str(refusal))
    conversation = await chat.create_webtest(scope, config)
    return _stream(chat.send(conversation, chat.WEBTEST_KICKOFF))


@app.post("/api/chats/{chat_id}/report")
async def make_web_report(chat_id: str):
    conversation = _idle_chat(chat_id)
    if conversation.get("kind") != "webtest":
        raise HTTPException(400, "Only a web test can produce this report.")
    if not any(i["type"] == "command" and i.get("run") for i in conversation["items"]):
        raise HTTPException(400, "Run at least one command before saving a report.")
    scope = store.scopes[conversation["scope_id"]]
    try:
        doc = await chat.summarize_findings(conversation)
    except chat.ClaudeError as error:
        raise HTTPException(502, str(error))
    html = report.render_web(conversation, doc, scope["name"])
    try:
        path = store.save_web_report(scope, conversation, html)
    except OSError as error:
        raise HTTPException(500, f"The report could not be saved: {error.strerror}.")
    conversation["report"] = {
        "created_at": time.time(), "file": path.name, "overview": doc["overview"],
        "severities": report.count_web(doc["findings"]),
    }
    store.save_chat(scope, conversation)
    return chat.webtest_summary(conversation)


@app.get("/api/chats/{chat_id}/report")
async def get_web_report(chat_id: str, download: bool = False):
    conversation = _find_chat(chat_id)
    if not conversation.get("report"):
        raise HTTPException(404, "This web test has no report yet.")
    path = store.web_report_path(conversation)
    if not path.is_file():
        raise HTTPException(404, "This web test has no report yet.")
    # The report quotes text from the target, so it may not run scripts even if escaping failed.
    policy = "default-src 'none'; style-src 'unsafe-inline'; sandbox allow-popups allow-popups-to-escape-sandbox"
    return FileResponse(
        path, media_type="text/html", headers={"Content-Security-Policy": policy, "Cache-Control": "no-cache"},
        filename=path.name, content_disposition_type="attachment" if download else "inline")


@app.delete("/api/chats/{chat_id}/report", status_code=204)
async def remove_web_report(chat_id: str):
    """Delete a web test's saved report, keeping the test (chat) itself."""
    conversation = _find_chat(chat_id)
    if conversation.get("kind") != "webtest":
        raise HTTPException(400, "Only a web test has a report.")
    store.delete_web_report(conversation)


# --- Web app (built by Vite) ------------------------------------------------

@app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "DELETE"], include_in_schema=False)
async def unknown_api(path: str):
    raise HTTPException(404, "Unknown API route.")


app.mount("/assets", StaticFiles(directory=DIST_DIR / "assets", check_dir=False), name="assets")


@app.get("/{path:path}", include_in_schema=False)
async def web_app(path: str):
    index = DIST_DIR / "index.html"
    if not index.exists():
        raise HTTPException(503, "The web app is not built yet. Run ./start.sh.")
    return FileResponse(index, headers={"Cache-Control": "no-cache"})
