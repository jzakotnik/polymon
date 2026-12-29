#!/usr/bin/env bash
# Startet den Sammler aus dem geklonten Ordner: pm2 start deploy/start.sh --name polymon
set -eu
cd "$(dirname "$(readlink -f "$0")")/.."
set -a; . ./polymon.env; set +a
mkdir -p data && chmod 700 data
export POLYMON_DB="${POLYMON_DB:-$PWD/data/polymon.db}"
py=python3
[ -x venv/bin/python ] && py=venv/bin/python
exec "$py" -m polymon serve
