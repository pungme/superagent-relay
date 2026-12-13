# Superagent Plus — deploy plan (ready, not deployed)

**Primary path: no new host, no new account, no cost.** The purchase checker runs inside the existing relay
Cloudflare Worker, under `/plus/*` (Apple checks use WebCrypto only, so they run on Workers). A purchase goes
app → `https://superagent-relay.superagent-relay.workers.dev/plus/apple/transaction` → the Worker verifies Apple's
signed transaction and tells the machine's own Durable Object directly (no admin token, no HTTP hop). A small
`PlusIndex` Durable Object remembers which machine each Apple subscription belongs to. Free-plan Workers are enough:
a purchase is a few requests.

To ship it: run the existing GitHub workflow **Deploy relay** (Actions → Deploy relay → Run workflow). It type-checks,
tests, `wrangler deploy`s (which applies the v3 migration for `PlusIndex`) and live-checks `/plus/healthz`.
It needs the repo secret `CLOUDFLARE_API_TOKEN`, already used for relay deploys. **No Plus secret is needed for iPhone.**

Then, in the iOS app: `PlusVerifierURL` in project.yml = `https://superagent-relay.superagent-relay.workers.dev/plus`
(the app appends `/apple/transaction`), and App Store Connect → Server Notifications URL (V2, production and sandbox) =
`https://superagent-relay.superagent-relay.workers.dev/plus/apple/notifications`.
Mac/Stripe later: `wrangler secret put STRIPE_WEBHOOK_SECRET|STRIPE_SECRET_KEY|STRIPE_PRICE_ID|STRIPE_SUCCESS_URL|STRIPE_CANCEL_URL`.

Fallback hosts (Hetzner/Fly.io scripts below) are kept only in case the Worker route ever needs to move.

---

State: verifier code, tests and a Dockerfile are ready. Nothing is deployed, no secret is set.
Apple side is done: subscription `dev.pungme.superagent.plus.monthly` ($2.99/month, group "Superagent Plus",
app 6806598776) exists and is `READY_TO_SUBMIT`.

## Host: one small Docker container (recommended: the existing Hetzner box)

The verifier needs Node's X.509 support (Apple's certificate chain), so it runs as Node, not as a Worker.
It is tiny (a JSON file store, three routes) and needs HTTPS in front of it (Caddy/nginx, or Fly.io/Render).

```sh
docker build -f Dockerfile.plus -t superagent-plus .
docker run -d --name superagent-plus --restart unless-stopped -p 8788:8788 \
  --env-file plus.env -v superagent-plus-data:/data superagent-plus
```
`plus.env` comes from `plus.env.example`. `/data/plus-store.json` maps Apple subscriptions to machines: back it up.

## Order of steps (each marked who)

1. **You** pick the host and a hostname, e.g. `plus.superagent.computer`, and point DNS at it. HTTPS required.
2. **You** generate `RELAY_ADMIN_TOKEN` (any long random string). Same value in two places:
   - relay: `npx wrangler secret put RELAY_ADMIN_TOKEN` (deploys nothing by itself), then `npm run worker:deploy`
     to ship the entitlement endpoint (already on main, never deployed). **Needs your go.**
   - verifier: `plus.env`.
3. **Me** (after your go): deploy the relay, start the verifier, then check `/healthz` and a sandbox purchase.
4. **You** App Store Connect → the app → App Information → App Store Server Notifications → Production and
   Sandbox URL = `https://<hostname>/apple/notifications`, Version 2.
5. **Me** put `https://<hostname>` into the iOS app (`PlusVerifierURL` in project.yml) → buying turns on.
6. **You** submit the next app version with the subscription attached (Apple reviews the first subscription
   with a build). Until Apple approves it, only TestFlight/sandbox testers can buy it.
7. Mac only: **you** create a Stripe test-mode product + recurring price, a webhook endpoint
   `https://<hostname>/stripe/webhook` (events customer.subscription.created/updated/deleted), and give me the price id,
   secret key and signing secret. Then I flip the Mac Upgrade button on.

## Test plan once deployed (sandbox, no real money)
- TestFlight build, Sandbox Apple ID: buy → `/apple/transaction` → relay `usage` frame shows `tier:"plus", limit:5000000000`.
- Cancel/expire in sandbox → notification → relay back to 500 MB.
- A transaction tagged for another machine id is refused (covered by unit tests).

## Known gaps
- No rate limit on the verifier's public routes (they only do work for Apple-signed or Stripe-signed input, except
  `/stripe/checkout`, which creates an unpaid Checkout session). Put Caddy/Cloudflare in front for basic limits.
- Verified only against a test certificate chain, never a real Apple-signed transaction: the first sandbox
  purchase is the real test.

## One-command deploys (ready, not run)
- Hetzner (recommended): `deploy/plus/hetzner/deploy.sh <ssh-host> <plus-hostname>` (Caddy gives HTTPS, only the 5 routes are exposed).
- Fly.io: `RELAY_ADMIN_TOKEN=… deploy/plus/fly/deploy.sh` → `https://superagent-plus.fly.dev`.

## After the verifier is live (app side)
1. `PlusVerifierURL` in superagent-ios/project.yml = the https base URL (e.g. `https://plus.superagent.computer`).
2. Relay deployed with `RELAY_ADMIN_TOKEN` (`wrangler secret put` then `npm run worker:deploy`).
3. App Store Connect → Server Notifications URL = `<base>/apple/notifications` (V2).
4. New iOS TestFlight build; sandbox-buy to prove it; then submit the version with the subscription for review.
