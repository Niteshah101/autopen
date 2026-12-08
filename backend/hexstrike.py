"""Client for the HexStrike REST server. Every command is saved in its scope folder."""
import asyncio
import re
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from . import store
from .config import HEXSTRIKE_TIMEOUT, HEXSTRIKE_URL
from .scope import check_command

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_client = httpx.AsyncClient(base_url=HEXSTRIKE_URL, timeout=10, trust_env=False)

_tasks: set[asyncio.Task] = set()
_tools: dict | None = None
_tools_lock = asyncio.Lock()


def _explain(error: Exception) -> str:
    if isinstance(error, httpx.ConnectError):
        return f"Cannot reach HexStrike at {HEXSTRIKE_URL}. Is hexstrike_server.py running?"
    if isinstance(error, httpx.TimeoutException):
        return "HexStrike did not answer in time."
    if isinstance(error, httpx.HTTPStatusError):
        return f"HexStrike returned HTTP {error.response.status_code}."
    return f"Unexpected reply from HexStrike ({type(error).__name__})."


async def _get(path: str, **kwargs) -> dict:
    response = await _client.get(path, **kwargs)
    response.raise_for_status()
    return response.json()


async def close() -> None:
    await _client.aclose()


async def status() -> dict:
    """Cheap enough to poll.

    Uses /processes/dashboard because /processes/list fails with a 500 whenever
    a process is running (it tries to serialize the process handle).
    """
    try:
        telemetry, board = await asyncio.gather(
            _get("/api/telemetry"), _get("/api/processes/dashboard")
        )
        system = telemetry["system_metrics"]
        return {
            "online": True,
            "url": HEXSTRIKE_URL,
            "uptime": telemetry["uptime_seconds"],
            "cpu": system["cpu_percent"],
            "memory": system["memory_percent"],
            "disk": system["disk_usage"],
            "processes": [_process(p) for p in board["processes"]],
        }
    except (httpx.HTTPError, ValueError, KeyError) as error:
        return {"online": False, "url": HEXSTRIKE_URL, "error": _explain(error), "processes": []}


def _process(raw: dict) -> dict:
    command = raw["command"].removeprefix("exec ")
    # HexStrike shortens commands to 60 characters; restore the ones we started.
    if command.endswith("..."):
        ours = (r["command"] for s in store.scopes.values() for r in s["runs"] if r["status"] == "running")
        command = next((c for c in ours if c.startswith(command[:-3])), command)
    return {
        "pid": raw["pid"],
        "command": command,
        "status": raw["status"],
        "runtime": raw["runtime"],
    }


async def tools(refresh: bool = False) -> dict:
    """Installed tools. Cached: each /health call makes HexStrike probe ~130 tools."""
    global _tools
    async with _tools_lock:
        if _tools is None or refresh:
            health = await _get("/health", timeout=60)
            found = health["tools_status"]
            _tools = {
                "installed": sorted(name for name, ok in found.items() if ok),
                "missing": sorted(name for name, ok in found.items() if not ok),
                "categories": health["category_stats"],
                "checked_at": time.time(),
            }
        return _tools


_WORDLISTS = """dirb/common.txt dirb/big.txt dirbuster/directory-list-2.3-small.txt
    dirbuster/directory-list-2.3-medium.txt wfuzz/general/common.txt rockyou.txt fasttrack.txt
    seclists/Discovery/Web-Content/common.txt seclists/Discovery/Web-Content/raft-small-words.txt
    seclists/Discovery/DNS/subdomains-top1million-5000.txt
    SecLists/Discovery/Web-Content/common.txt SecLists/Discovery/Web-Content/raft-small-words.txt
    SecLists/Discovery/DNS/subdomains-top1million-5000.txt""".split()


def wordlists() -> str:
    """One prompt line with the common wordlists that exist, so Claude does not guess paths."""
    if urlsplit(HEXSTRIKE_URL).hostname not in ("127.0.0.1", "localhost", "::1"):
        return "Wordlist paths on this server are unknown; ask the operator for one."
    root = Path("/usr/share/wordlists")
    found = [name for name in _WORDLISTS if (root / name).is_file()]
    if not found:
        return "No common wordlists were found on this server; ask the operator for a path."
    return f"Wordlists that exist, in {root}/: {', '.join(found)}. Do not guess other paths."


async def terminate(pid: int) -> None:
    response = await _client.post(f"/api/processes/terminate/{pid}")
    response.raise_for_status()


async def stop_run(run: dict) -> None:
    """Stop a command AutoPen started. HexStrike may need a moment to list a new one."""
    for _ in range(6):
        if run["status"] != "running":
            return
        for process in (await status())["processes"]:
            if process["command"] == run["command"]:
                try:
                    await terminate(process["pid"])
                except httpx.HTTPError:
                    pass  # it just finished
                return
        await asyncio.sleep(0.5)


def start(command: str, source: str, scope: dict) -> tuple[dict, asyncio.Task]:
    """Check the command and start it. Raises PermissionError when refused.

    This is the only place that sends commands to HexStrike. The task is
    independent of the HTTP request, so closing the browser does not lose output.
    """
    verdict = check_command(command, scope["rules"])
    if not verdict.ok:
        raise PermissionError(verdict.reason)
    run = {
        "id": uuid.uuid4().hex[:12],
        "command": verdict.command,
        "source": source,
        "status": "running",
        "started_at": time.time(),
        "duration": None,
        "return_code": None,
        "output": "",
    }
    scope["runs"].insert(0, run)
    store.save_run(scope, run)
    task = asyncio.create_task(_execute(run, scope))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return run, task


async def _execute(run: dict, scope: dict) -> None:
    began = time.monotonic()
    try:
        response = await _client.post(
            "/api/command",
            # "exec" replaces HexStrike's wrapper shell with the tool. Without it,
            # terminate only kills the shell and the scan keeps running.
            json={"command": f"exec {run['command']}", "use_cache": False},
            timeout=HEXSTRIKE_TIMEOUT,
        )
        response.raise_for_status()
        data = response.json()
        streams = [data.get("stdout") or data.get("output") or "", data.get("stderr") or ""]
        output = "\n".join(s.strip("\n") for s in streams if s.strip())
        run["output"] = _ANSI.sub("", output or data.get("error") or "")
        code = run["return_code"] = data.get("return_code")
        # HexStrike reports success for anything that printed output, so go by exit code.
        if data.get("timed_out"):
            run["status"] = "timed out"
        elif code in (-15, -9, 143, 137):
            run["status"] = "stopped"
        else:
            run["status"] = "done" if code == 0 else "failed"
    except Exception as error:  # the run must never stay "running" forever
        run["status"] = "failed"
        run["output"] = _explain(error)
    finally:
        run["duration"] = round(time.monotonic() - began, 1)
        store.save_run(scope, run)
