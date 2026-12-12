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
