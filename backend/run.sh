#!/usr/bin/env bash
# Start the AutoPen backend (FastAPI).
set -e
cd "$(dirname "$0")"

if [ ! -d ".venv" ]; then
  echo "[AutoPen] creating virtualenv..."
  python3 -m venv .venv
fi
source .venv/bin/activate
pip install -q -r requirements.txt

# Read host/port from the root .env if present
HOST="${BACKEND_HOST:-0.0.0.0}"
PORT="${BACKEND_PORT:-8000}"

echo "[AutoPen] backend on http://$HOST:$PORT  (docs at /docs)"
exec uvicorn app.main:app --host "$HOST" --port "$PORT" --reload
