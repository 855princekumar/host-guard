#!/usr/bin/env bash
# A disposable host-guard panel for edge-redteam's web pack and the shared ZAP baseline
# (.github/workflows/redteam.yml). The panel is plain Python (standard library), so it runs
# straight from panel/hgpanel.py with throwaway state in a temporary directory, bound to
# 127.0.0.1 exactly as on a server (BIND=127.0.0.1, the default). Nothing else is installed.
#
#   bash ci/redteam/edge_panel.sh [port]     start it in the background (default port 8650)
#
# Sign-in codes land in the throwaway outbox and are never mailed (there is no mailer here).
set -euo pipefail
PORT="${1:-${PANEL_PORT:-8650}}"
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
PY="${PYTHON:-python3}"
STATE="$(mktemp -d)"
printf '{}' > "$STATE/status.json"
: > "$STATE/panel.conf"
export HGP_CONF="$STATE/panel.conf" HGP_PORT="$PORT" HGP_BIND=127.0.0.1 HGP_DB="$STATE/panel.db" \
  HGP_OUTBOX="$STATE/outbox" HGP_STATUS_FILE="$STATE/status.json"
nohup "$PY" -I "$REPO/panel/hgpanel.py" serve > "$STATE/panel.log" 2>&1 &
echo "$!" > "$STATE/panel.pid"
for _ in $(seq 40); do
  if curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$PORT/login"; then
    echo "panel up on http://127.0.0.1:$PORT (state in $STATE, pid $(cat "$STATE/panel.pid"))"
    exit 0
  fi
  sleep 0.5
done
cat "$STATE/panel.log"
echo "the panel did not answer on 127.0.0.1:$PORT"
exit 1
