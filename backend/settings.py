"""Runtime AI settings: which model and reasoning effort AutoPen uses.

These override the .env defaults and are saved in history/settings.json, so a choice made in
the UI survives a restart without editing .env. No secrets live here; API keys stay in
.secret_key.md (see keys.py). The chosen model is recorded on each chat when it is created, so
changing it here only affects new chats, scans and web tests — never one already under way.
"""
import json
import logging

from .config import CLAUDE_EFFORT, CLAUDE_MODEL, HISTORY_DIR

log = logging.getLogger("uvicorn.error")
_FILE = HISTORY_DIR / "settings.json"

# The models offered in Settings. The model from .env is always allowed too (added in public()).
KNOWN_MODELS = [
    ("claude-opus-5-5", "Claude Opus 5.5", "Most capable. Best for hard targets; highest cost."),
    ("claude-sonnet-5-5", "Claude Sonnet 5.5", "Strong and balanced — a good default for most work."),
    ("claude-haiku-5-5", "Claude Haiku 5.5", "Fastest and cheapest. Good for simple, repetitive steps."),
    ("claude-fable-5-2", "Fable 5.2", "Lightweight model."),
]
EFFORTS = ["low", "medium", "high"]

_state = {"model": None, "effort": None}  # None means "use the .env default".


def load() -> None:
    _state["model"], _state["effort"] = None, None
    try:
        data = json.loads(_FILE.read_text())
        _state["model"] = (data.get("model") or "").strip() or None
        _state["effort"] = (data.get("effort") or "").strip() or None
    except FileNotFoundError:
        pass
    except (OSError, ValueError, AttributeError) as error:
        log.warning("Ignoring unreadable settings.json: %s", error)


def model() -> str:
    return _state["model"] or CLAUDE_MODEL


def effort() -> str:
    return _state["effort"] if _state["effort"] is not None else CLAUDE_EFFORT


def model_ids() -> set[str]:
    return {m for m, _, _ in KNOWN_MODELS} | {CLAUDE_MODEL}


def update(new_model: str | None = None, new_effort: str | None = None) -> None:
    if new_model is not None:
        _state["model"] = new_model.strip() or None
    if new_effort is not None:
        _state["effort"] = new_effort.strip() or None
    try:
        HISTORY_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        _FILE.write_text(json.dumps({"model": _state["model"], "effort": _state["effort"]}, indent=2))
    except OSError as error:
        log.error("Could not save settings.json: %s", error)


def public() -> dict:
    chosen = model()
    options = [{"id": m, "name": n, "about": a} for m, n, a in KNOWN_MODELS]
    if chosen not in {m["id"] for m in options}:
        options.insert(0, {"id": chosen, "name": chosen, "about": "The model from your .env file."})
    return {
        "model": chosen,
        "effort": effort(),
        "default_model": CLAUDE_MODEL,
        "models": options,
        "efforts": EFFORTS,
    }
