"""Settings, loaded once from the project's .env file."""
import os
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

KEY_FILE = ROOT / ".secret_key.md"
HISTORY_DIR = Path(os.getenv("HISTORY_DIR", ROOT / "history"))
DIST_DIR = ROOT / "frontend" / "dist"

CLAUDE_MODEL = os.getenv("CLAUDE_MODEL", "claude-opus-5-5")
CLAUDE_EFFORT = os.getenv("CLAUDE_EFFORT", "medium").strip()

HEXSTRIKE_URL = os.getenv("HEXSTRIKE_URL", "http://127.0.0.1:8888").rstrip("/")
HEXSTRIKE_TIMEOUT = float(os.getenv("HEXSTRIKE_TIMEOUT", "320"))

# Seeds the first scope folder. Later changes are made in the app (see store.py).
ALLOWED_SCOPE = [
    rule.strip().lower()
    for rule in os.getenv("ALLOWED_SCOPE", "127.0.0.1,localhost").split(",")
    if rule.strip()
]
MAX_TOOL_OUTPUT_CHARS = int(os.getenv("MAX_TOOL_OUTPUT_CHARS", "4000"))

PORT = int(os.getenv("PORT", "8100"))
DEV_PORT = 3100  # Vite dev server, see frontend/vite.config.js

# Ports that can run commands or change the scope. Tools may not talk to them.
CONTROL_PORTS = {PORT, DEV_PORT, urlsplit(HEXSTRIKE_URL).port or 80}
