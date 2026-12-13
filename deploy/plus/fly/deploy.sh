#!/usr/bin/env bash
# One command: creates the Fly app + volume, sets the admin token as a Fly secret, deploys.
#   RELAY_ADMIN_TOKEN=<same value as on the relay> ./deploy.sh
# Needs `flyctl` signed in (fly auth login). Optional Stripe secrets: STRIPE_WEBHOOK_SECRET STRIPE_SECRET_KEY STRIPE_PRICE_ID.
set -euo pipefail
: "${RELAY_ADMIN_TOKEN:?set RELAY_ADMIN_TOKEN}"
cd "$(dirname "$0")"
fly apps create superagent-plus 2>/dev/null || true
fly volumes create plus_data --region fra --size 1 -a superagent-plus -y 2>/dev/null || true
secrets=("RELAY_ADMIN_TOKEN=$RELAY_ADMIN_TOKEN")
for k in STRIPE_WEBHOOK_SECRET STRIPE_SECRET_KEY STRIPE_PRICE_ID STRIPE_SUCCESS_URL STRIPE_CANCEL_URL; do
  [ -n "${!k:-}" ] && secrets+=("$k=${!k}")
done
fly secrets set "${secrets[@]}" -a superagent-plus --stage
fly deploy -a superagent-plus
curl -fsS https://superagent-plus.fly.dev/healthz && echo " <- verifier is up at https://superagent-plus.fly.dev"
