#!/usr/bin/env bash
set -e
python - <<'PY'
from app.app import init_db
init_db()
PY
exec gunicorn -w 2 -b 0.0.0.0:${PORT:-8000} run:app
