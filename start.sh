#!/usr/bin/env bash
set -euo pipefail

mkdir -p /app/app/private /app/app/data

if [ "${GENERATE_FLAGS_IF_MISSING:-1}" = "1" ] && [ ! -f "${CTF_FLAGS_FILE:-/app/app/private/flags.json}" ]; then
  python /app/scripts/generate_flags.py
fi

python - <<'PY'
from app.app import init_db
init_db()
PY

exec gunicorn -w ${GUNICORN_WORKERS:-2} -b 0.0.0.0:${PORT:-8000} run:app
