"""Reads API keys from .secret_key.md. Full keys never leave the backend.

Accepted line formats (one key per line, markdown bullets are fine):
    sk-ant-...
    My work key: sk-ant-...
    OPENAI_API_KEY=sk-...
"""
import hashlib
import re
from dataclasses import dataclass

from .config import KEY_FILE

_LINE = re.compile(
    r"""^[\s\-*>`]*(?:(?P<name>[\w .\-]+?)\s*[:=]\s*)?[`"']?(?P<key>[A-Za-z0-9_\-.]{20,})[`"']?\s*$"""
)
# Order matters: the generic "sk-" prefix must come last.
_PROVIDERS = [
    ("sk-ant-", "Anthropic"),
    ("sk-or-", "OpenRouter"),
    ("AIza", "Google"),
    ("gsk_", "Groq"),
    ("hf_", "Hugging Face"),
    ("sk-", "OpenAI"),
]

_active_id: str | None = None


@dataclass(frozen=True)
class ApiKey:
    id: str
    name: str
    provider: str
    secret: str

    def public(self, active: bool) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "provider": self.provider,
            "masked": f"{self.secret[:7]}…{self.secret[-4:]}",
            "usable": self.provider == "Anthropic",
            "active": active,
        }


def load_keys() -> list[ApiKey]:
    """Re-read the file every time, so edits apply without a restart."""
    try:
        lines = KEY_FILE.read_text().splitlines()
    except OSError:
        return []
    keys: dict[str, ApiKey] = {}
    for line in lines:
        match = _LINE.match(line)
        if not match:
            continue
        secret = match["key"]
        provider = next((p for prefix, p in _PROVIDERS if secret.startswith(prefix)), "Unknown")
        key_id = hashlib.sha256(secret.encode()).hexdigest()[:12]
        keys[key_id] = ApiKey(key_id, (match["name"] or f"{provider} key").strip(), provider, secret)
    return list(keys.values())


def add_key(name: str, secret: str) -> ApiKey:
    """Append a key to .secret_key.md and return it. Raises ValueError if it is not key-shaped."""
    secret = secret.strip()
    if not re.fullmatch(r"[A-Za-z0-9_\-.]{20,}", secret):
        raise ValueError("That does not look like an API key.")
    existing = {k.secret: k for k in load_keys()}
    if secret in existing:
        return existing[secret]  # already present; nothing to write
    name = re.sub(r"[\r\n:=]", " ", name).strip()[:40]
    line = f"{name}: {secret}" if name else secret
    try:
        KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
        prefix = ""
        if KEY_FILE.exists():
            text = KEY_FILE.read_text()
            prefix = "\n" if text and not text.endswith("\n") else ""
        with KEY_FILE.open("a") as handle:
            handle.write(prefix + line + "\n")
        KEY_FILE.chmod(0o600)
    except OSError as error:
        raise ValueError(f"Could not write to the key file: {error.strerror}.") from None
    added = next((k for k in load_keys() if k.secret == secret), None)
    if added is None:
        raise ValueError("The key was written but could not be read back.")
    return added


def get_key(key_id: str) -> ApiKey | None:
    return next((k for k in load_keys() if k.id == key_id), None)


def active_key() -> ApiKey | None:
    """The Anthropic key used for chat: the selected one, else the first."""
    usable = [k for k in load_keys() if k.provider == "Anthropic"]
    return next((k for k in usable if k.id == _active_id), usable[0] if usable else None)


def set_active(key_id: str) -> None:
    global _active_id
    _active_id = key_id


def public_keys() -> list[dict]:
    active = active_key()
    return [k.public(active is not None and k.id == active.id) for k in load_keys()]
