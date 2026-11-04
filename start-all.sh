#!/usr/bin/env bash
# Convenience launcher: starts the FastAPI backend and the Node frontend together.
# (For development. Ctrl-C stops both.)
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"

if [ ! -f "$HERE/.env" ]; then
  echo "No .env found — copying .env.example to .env (edit it to add your API key)."
  cp "$HERE/.env.example" "$HERE/.env"
fi

# --- backend ---
cd "$HERE/backend"
[ -d .venv ] || python3 -m venv .venv
source .venv/bin/activate
pip install -q -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port "${BACKEND_PORT:-8000}" &
BACK=$!

# --- frontend ---
cd "$HERE/frontend"
[ -d node_modules ] || npm install
npm start &
FRONT=$!

echo "AutoPen running — UI: http://localhost:${FRONTEND_PORT:-3000}"
trap "kill $BACK $FRONT 2>/dev/null" EXIT
wait
