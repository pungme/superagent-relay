#!/usr/bin/env bash
# One command from a laptop: copies the repo to the Hetzner box and starts the verifier behind HTTPS.
#   ./deploy.sh <ssh-host> <plus-hostname>      e.g. ./deploy.sh root@1.2.3.4 plus.superagent.computer
# Needs before running: DNS A record <plus-hostname> -> the box, Docker on the box, and a filled-in plus.env
# next to this script (copy ../../../plus.env.example). The relay admin token in plus.env must equal the one
# set on the relay (`wrangler secret put RELAY_ADMIN_TOKEN`).
set -euo pipefail
HOST=${1:?ssh host}; PLUS_HOST=${2:?hostname}
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../../.." && pwd)
[ -f "$HERE/plus.env" ] || { echo "missing $HERE/plus.env (copy plus.env.example and fill it in)"; exit 1; }
grep -q '^RELAY_ADMIN_TOKEN=.\+' "$HERE/plus.env" || { echo "RELAY_ADMIN_TOKEN is empty in plus.env"; exit 1; }
rsync -az --delete --exclude node_modules --exclude dist --exclude .git "$ROOT/" "$HOST:/opt/superagent-plus/"
scp -q "$HERE/plus.env" "$HOST:/opt/superagent-plus/deploy/plus/hetzner/plus.env"
ssh "$HOST" "chmod 600 /opt/superagent-plus/deploy/plus/hetzner/plus.env && cd /opt/superagent-plus/deploy/plus/hetzner && PLUS_HOST=$PLUS_HOST docker compose up -d --build"
sleep 8
curl -fsS "https://$PLUS_HOST/healthz" && echo " <- verifier is up at https://$PLUS_HOST"
