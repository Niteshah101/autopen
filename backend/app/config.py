"""Central configuration — loads the single root .env file."""
import os
from pathlib import Path
from dotenv import load_dotenv

# .env lives at the project root (one level above /backend)
ROOT = Path(__file__).resolve().parents[2]
load_dotenv(ROOT / ".env")

ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "").strip()
CLAUDE_MODEL = os.getenv("CLAUDE_MODEL", "claude-sonnet-5-5").strip()

HEXSTRIKE_URL = os.getenv("HEXSTRIKE_URL", "http://127.0.0.1:8888").rstrip("/")
HEXSTRIKE_TIMEOUT = float(os.getenv("HEXSTRIKE_TIMEOUT", "320"))

ALLOWED_SCOPE = [s.strip() for s in os.getenv("ALLOWED_SCOPE", "").split(",") if s.strip()]

SIMULATE = os.getenv("SIMULATE", "true").strip().lower() in ("1", "true", "yes", "on")

BACKEND_HOST = os.getenv("BACKEND_HOST", "0.0.0.0")
BACKEND_PORT = int(os.getenv("BACKEND_PORT", "8000"))

# Truncate tool output before sending to the model (controls latency + cost).
MAX_TOOL_OUTPUT_CHARS = int(os.getenv("MAX_TOOL_OUTPUT_CHARS", "6000"))

# ---- Engagement modes ------------------------------------------------------
MODE_LABEL = {
    "web": "web application",
    "network": "network level",
    "full": "full boot-to-root",
}

PHASES = {
    "web": ["Recon", "Crawl & map", "OWASP tests", "Exploit finding", "Report"],
    "network": ["Host discovery", "Port scan", "Service enum", "Exploit", "Report"],
    "full": ["Recon", "Enumeration", "Exploitation", "Privilege esc.", "Root"],
}

OWASP_2021 = [
    ("A01", "Broken access control"),
    ("A02", "Cryptographic failures"),
    ("A03", "Injection"),
    ("A04", "Insecure design"),
    ("A05", "Security misconfiguration"),
    ("A06", "Vulnerable components"),
    ("A07", "Auth failures"),
    ("A08", "Integrity failures"),
    ("A09", "Logging failures"),
    ("A10", "SSRF"),
]
