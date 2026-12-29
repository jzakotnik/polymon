#!/usr/bin/env bash
# Inventur erstellen und an den Sammler schicken, mit den Werten aus netinventory.env.
cd "$(dirname "$(readlink -f "$0")")/.." || exit 1
export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"   # fehlt unter cron und pm2 teilweise
set -a; . ./netinventory.env || exit 1; set +a
exec bash netinventory.sh >/dev/null
