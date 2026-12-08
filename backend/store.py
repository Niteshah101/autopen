"""Scope folders. Everything done under a scope is saved in that scope's folder:

    history/
      usage.json                                Claude tokens used per API key, all scopes
      Default lab/
        scope.json                              name and allowed targets
        commands/20261206-202340_nmap_1a2b.json one file per command, with output
        chats/20261206-202312_3c4d.json         one file per chat
        scans/192.168.56.10_20261206-2030_5e6f  one .json and one .html report per network scan
        webtests/192.168.56.101_...._7a8b.html  one .html report per saved web test (the test itself
                                                 is a chat in chats/, with kind "webtest")

All data is loaded at startup and kept in memory; changes are written at once.
"""
import json
import logging
import os
import re
import time
import uuid
from pathlib import Path

from .config import ALLOWED_SCOPE, HISTORY_DIR
from .scope import clean_rules

log = logging.getLogger("uvicorn.error")
_ACTIVE_FILE = HISTORY_DIR / "active.json"

# id -> {id, name, rules, created_at, folder, runs and scans (newest first), chats (by id)}
scopes: dict[str, dict] = {}
_active_id = ""

TOKEN_KINDS = ("input", "output", "cache_read", "cache_write")
tokens: dict[str, dict] = {}  # API key id (a hash, never the key) -> count per kind


# --- Files ------------------------------------------------------------------

def _write(path: Path, data: dict) -> None:
    """Write to a temporary file first, so a crash cannot leave half a file."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2, ensure_ascii=False))
    os.replace(temporary, path)


def _stamp(timestamp: float) -> str:
    return time.strftime("%Y%m%d-%H%M%S", time.localtime(timestamp))


def _run_path(scope: dict, run: dict) -> Path:
    tool = run["command"].split()[0]
    return HISTORY_DIR / scope["folder"] / "commands" / f"{_stamp(run['started_at'])}_{tool}_{run['id']}.json"


def _chat_path(scope: dict, chat: dict) -> Path:
    return HISTORY_DIR / scope["folder"] / "chats" / f"{_stamp(chat['created_at'])}_{chat['id']}.json"


def _save_scope(scope: dict) -> None:
    fields = ("id", "name", "rules", "created_at")
    _write(HISTORY_DIR / scope["folder"] / "scope.json", {k: scope[k] for k in fields})


def save_run(scope: dict, run: dict) -> None:
    try:
        _write(_run_path(scope, run), run)
    except OSError as error:
        log.error("Could not save command %s: %s", run["id"], error)


def save_chat(scope: dict, chat: dict) -> None:
    if not chat["items"] or chat["id"] not in scope["chats"]:
        return
    try:
        _write(_chat_path(scope, chat), chat)
    except OSError as error:
        log.error("Could not save chat %s: %s", chat["id"], error)


def _scan_path(scope: dict, scan: dict, suffix: str) -> Path:
    target = re.sub(r"[^\w.-]", "-", scan["target"])[:80]
    return HISTORY_DIR / scope["folder"] / "scans" / f"{target}_{_stamp(scan['started_at'])}_{scan['id']}{suffix}"


def save_scan(scope: dict, scan: dict) -> None:
    try:
        _write(_scan_path(scope, scan, ".json"), scan)
    except OSError as error:
        log.error("Could not save scan %s: %s", scan["id"], error)


def report_path(scan: dict) -> Path:
    scope = next(s for s in scopes.values() if scan in s["scans"])
    return _scan_path(scope, scan, ".html")


def save_report(scope: dict, scan: dict, html: str) -> Path:
    path = _scan_path(scope, scan, ".html")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(html)
    return path


def delete_scan_report(scan: dict) -> None:
    """Remove a network scan's HTML report, keeping the scan record itself."""
    scope = next(s for s in scopes.values() if scan in s["scans"])
    _scan_path(scope, scan, ".html").unlink(missing_ok=True)
    scan["has_report"] = False
    save_scan(scope, scan)


def _web_report_path(scope: dict, chat: dict) -> Path:
    target = re.sub(r"[^\w.-]", "-", chat.get("target", "web"))[:80] or "web"
    return HISTORY_DIR / scope["folder"] / "webtests" / f"{target}_{_stamp(chat['created_at'])}_{chat['id']}.html"


def web_report_path(chat: dict) -> Path:
    scope = next(s for s in scopes.values() if chat["id"] in s["chats"])
    return _web_report_path(scope, chat)


def save_web_report(scope: dict, chat: dict, html: str) -> Path:
    path = _web_report_path(scope, chat)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(html)
    return path


def delete_web_report(chat: dict) -> None:
    """Remove a web test's HTML report, keeping the test (chat) itself."""
    scope = scopes[chat["scope_id"]]
    _web_report_path(scope, chat).unlink(missing_ok=True)
    chat["report"] = None
    save_chat(scope, chat)


def delete_chat(scope: dict, chat: dict) -> None:
    _chat_path(scope, chat).unlink(missing_ok=True)
    if chat.get("kind") == "webtest":
        _web_report_path(scope, chat).unlink(missing_ok=True)
    del scope["chats"][chat["id"]]


def tokens_for(key_id: str) -> dict:
    return tokens.get(key_id) or dict.fromkeys(TOKEN_KINDS, 0)


def add_tokens(key_id: str, used: dict) -> None:
    """Kept apart from the chats, so deleting a chat does not lower the total."""
    total = tokens_for(key_id)
    tokens[key_id] = {kind: total[kind] + used[kind] for kind in TOKEN_KINDS}
    try:
        _write(HISTORY_DIR / "usage.json", tokens)
    except OSError as error:
        log.error("Could not save the token count: %s", error)


# --- Loading ----------------------------------------------------------------

def _read_all(folder: Path) -> list[dict]:
    found = []
    for path in sorted(folder.glob("*.json"), reverse=True):  # newest first
        try:
            found.append(json.loads(path.read_text()))
        except (OSError, ValueError) as error:
            log.warning("Skipped unreadable file %s: %s", path, error)
    return found


def _repair_chat(chat: dict, scope: dict, runs: dict[str, dict]) -> None:
    """Bring a chat that was cut off by a shutdown back to a usable state."""
    chat["busy"] = False
    chat["scope_id"] = scope["id"]
    chat.setdefault("kind", "assistant")
    chat.setdefault("report", None)
    for item in chat["items"]:
        if "run" in item:
            item["run"] = runs.get(item["run"]["id"], item["run"])
            if item["run"]["status"] == "running":
                item["run"]["status"] = "interrupted"
    last = chat["messages"][-1] if chat["messages"] else None
    if last and last["role"] == "assistant" and isinstance(last["content"], list):
        call = next((b for b in last["content"] if b["type"] == "tool_use"), None)
        if call and chat["items"][-1].get("state") != "pending":
            chat["messages"].append({"role": "user", "content": [{
                "type": "tool_result", "tool_use_id": call["id"], "is_error": True,
                "content": "AutoPen was restarted before the output was collected.",
            }]})


def _load_tokens() -> None:
    tokens.clear()
    try:
        saved = json.loads((HISTORY_DIR / "usage.json").read_text())
        tokens.update({key: {kind: int(used[kind]) for kind in TOKEN_KINDS} for key, used in saved.items()})
    except FileNotFoundError:
        pass
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        log.warning("Token count starts at zero, usage.json is unreadable: %s", error)


def load() -> None:
    global _active_id
    scopes.clear()
    HISTORY_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    _load_tokens()
    for path in sorted(HISTORY_DIR.glob("*/scope.json")):
        try:
            saved = json.loads(path.read_text())
            scope = {
                "id": saved["id"],
                "name": saved["name"],
                "rules": clean_rules(saved["rules"]),
                "created_at": saved["created_at"],
                "folder": path.parent.name,
            }
        except (OSError, ValueError, KeyError, TypeError) as error:
            log.warning("Skipped scope folder %s: %s", path.parent, error)
            continue
        if scope["id"] in scopes:  # a folder copied by hand
            scope["id"] = uuid.uuid4().hex[:12]
            _save_scope(scope)
        scope["runs"] = _read_all(path.parent / "commands")
        for run in scope["runs"]:
            if run["status"] == "running":
                run["status"] = "interrupted"
                save_run(scope, run)
        scope["scans"] = sorted(_read_all(path.parent / "scans"), key=lambda s: -s["started_at"])
        for scan in scope["scans"]:
            if scan["status"] == "running":
                scan["status"] = "interrupted"
                for step in scan["steps"]:
                    if step["status"] == "running":
                        step["status"] = "interrupted"
                save_scan(scope, scan)
        runs = {run["id"]: run for run in scope["runs"]}
        chats = reversed(_read_all(path.parent / "chats"))
        scope["chats"] = {chat["id"]: chat for chat in chats}
        for chat in scope["chats"].values():
            _repair_chat(chat, scope, runs)
        scopes[scope["id"]] = scope

    if not scopes:
        create("Default lab", ALLOWED_SCOPE)
    try:
        _active_id = json.loads(_ACTIVE_FILE.read_text())["id"]
    except (OSError, ValueError, KeyError, TypeError):
        _active_id = ""
    if _active_id not in scopes:
        _active_id = next(iter(scopes))


# --- Scopes -----------------------------------------------------------------

def _clean_name(name: str, own_id: str = "") -> tuple[str, str]:
    """The folder has the scope's name, without characters that are unsafe in paths."""
    name = " ".join(name.split())
    folder = re.sub(r"[^\w .-]", "-", name).strip(" .")[:60].strip(" .")
    if not re.search(r"\w", folder):
        raise ValueError("Give the scope a name with letters or numbers.")
    own = scopes.get(own_id)
    renamed = own is None or own["folder"].lower() != folder.lower()
    taken = any(s["folder"].lower() == folder.lower() for s in scopes.values() if s is not own)
    if taken or (renamed and (HISTORY_DIR / folder).exists()):
        raise ValueError(f'A scope folder named "{folder}" already exists.')
    return name, folder


def create(name: str, rules: list[str]) -> dict:
    name, folder = _clean_name(name)
    scope = {
        "id": uuid.uuid4().hex[:12], "name": name, "rules": clean_rules(rules),
        "created_at": time.time(), "folder": folder, "runs": [], "chats": {}, "scans": [],
    }
    _save_scope(scope)
    scopes[scope["id"]] = scope
    return scope


def update(scope: dict, name: str, rules: list[str]) -> None:
    rules = clean_rules(rules)
    name, folder = _clean_name(name, scope["id"])
    if folder != scope["folder"]:
        (HISTORY_DIR / scope["folder"]).rename(HISTORY_DIR / folder)
    scope.update(name=name, folder=folder, rules=rules)
    _save_scope(scope)


def active() -> dict:
    return scopes[_active_id]


def activate(scope: dict) -> None:
    global _active_id
    _active_id = scope["id"]
    _write(_ACTIVE_FILE, {"id": _active_id})


def _results(scope: dict) -> dict:
    """Exit code 0 is a success. Failed, timed out, stopped and interrupted are not."""
    statuses = [run["status"] for run in scope["runs"]]
    successful, running = statuses.count("done"), statuses.count("running")
    return {
        "successful": successful,
        "unsuccessful": len(statuses) - successful - running,
        "running": running,
    }


def public(scope: dict) -> dict:
    return {
        "id": scope["id"],
        "name": scope["name"],
        "rules": scope["rules"],
        "path": f"{HISTORY_DIR.name}/{scope['folder']}",
        "active": scope["id"] == _active_id,
        "commands": len(scope["runs"]),
        "results": _results(scope),
        "chats": sum(1 for chat in scope["chats"].values() if chat["items"]),
    }


def find_run(run_id: str) -> dict | None:
    return next((r for s in scopes.values() for r in s["runs"] if r["id"] == run_id), None)


def find_scan(scan_id: str) -> dict | None:
    return next((n for s in scopes.values() for n in s["scans"] if n["id"] == scan_id), None)


def find_chat(chat_id: str) -> dict | None:
    return next((s["chats"][chat_id] for s in scopes.values() if chat_id in s["chats"]), None)
