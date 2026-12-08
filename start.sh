#!/usr/bin/env bash
# Installs what is missing, builds the web app and starts AutoPen.
set -euo pipefail
cd "$(dirname "$0")"

[ -f .env ] || cp .env.example .env
[ -d .venv ] || python3 -m venv .venv
.venv/bin/pip install -q -r backend/requirements.txt
(cd frontend && npm install --silent --no-audit --no-fund && npm run build --silent)

port=$(.venv/bin/python -c "from backend.config import PORT; print(PORT)")
echo
echo "AutoPen: http://localhost:$port"
echo
exec .venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port "$port"
