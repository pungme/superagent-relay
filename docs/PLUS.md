# Superagent Plus — relay entitlement and quota

Status: relay side built; payments NOT wired (no App Store Connect / Stripe products exist yet).

## What exists

- One budget per machine per UTC day (`LIMITS.bytesPerDay` = 500 MB free, `LIMITS.bytesPerDayPlus` = 5 GB paid).
  The relay has no accounts: the identity is the machine id (the Mac's Ed25519 public key), so the entitlement
  belongs to a machine, and every phone paired to it benefits.
- `Room.setEntitlement({tier:'plus', until, source})` / `null`. An expired `until` is free again by itself.
- Every `usage` frame now carries `limit`, `tier` and (when paid) `until`; the `offline`/quota frame carries `tier` and `limit`.
- A machine locked out for the day by the free budget is let back in the moment it is granted Plus.
- `POST /admin/entitlement/<machineId>` (header `x-admin-token` = `RELAY_ADMIN_TOKEN`), body
  `{"tier":"plus","until":<ms>,"source":"apple"|"stripe"|"manual"}` or `{"tier":"free"}`. Persisted in the Durable Object.

## What the payment side must do (not built)

- iOS: StoreKit 2 auto-renewable subscription. After purchase the app sends the signed transaction (JWS) plus the
  machine id to a small verifier service (not the relay: the relay stays blind), which checks it with the App Store
  Server API, then calls `/admin/entitlement` with `until = expiresDate`. App Store Server Notifications V2
  (renew, expire, refund) call the same endpoint.
- Mac (Electron, direct download): Stripe Checkout for the same product, webhook (`invoice.paid`,
  `customer.subscription.deleted`) calls the same endpoint.
- One entitlement per machine id regardless of where it was bought.

## Verifier (built, not deployed)

`src/plus/*` + `src/plus-node.ts`: a separate small Node service (the relay stays blind and holds no receipts).
Run: `npm run build && node dist/plus-node.js`. Env: see the header of `src/plus-node.ts`. Test mode =
`APPLE_ALLOW_SANDBOX=1` and Stripe test keys.

- `POST /apple/transaction {machineId, signedTransaction}` — verifies the JWS chain to the pinned Apple Root CA - G3
  (`certs/AppleRootCA-G3.cer`, SHA-256 pinned in code), bundle id, product id, environment, and that the purchase's
  `appAccountToken` equals the UUID derived from that machine id; remembers originalTransactionId → machine; grants.
- `POST /apple/notifications` — App Store Server Notifications V2 (renew, expire, refund) → same grant/revoke.
- `POST /stripe/webhook` — verifies `Stripe-Signature`; subscription created/updated/deleted → grant/revoke.
- `POST /stripe/checkout {machineId}` — creates a Checkout Session with the machine id on the subscription.
- Every grant is one call to the relay's `/admin/entitlement`. Only this service holds the admin token.

Still needed from you: App Store Connect subscription + product id, App Store Server Notifications URL, Stripe
product/price, webhook endpoint, hosting for this service, and the relay's `RELAY_ADMIN_TOKEN`.
