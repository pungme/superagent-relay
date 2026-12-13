import { createServer } from 'node:http'
import { readFileSync } from 'node:fs'
import { createPlusHandler, httpGrant, type PlusConfig } from './plus/server.js'
import { FileStore } from './plus/store-file.js'

/**
 * Entry point for the Plus verifier (runs next to, not inside, the blind relay).
 * Env: RELAY_URL, RELAY_ADMIN_TOKEN, APPLE_BUNDLE_ID, PLUS_PRODUCT_IDS (comma list),
 * APPLE_ROOT_CA (path to AppleRootCA-G3.cer), APPLE_ALLOW_SANDBOX=1 (test mode),
 * PLUS_STORE (json file), and for Stripe: STRIPE_WEBHOOK_SECRET, STRIPE_SECRET_KEY,
 * STRIPE_PRICE_ID, STRIPE_SUCCESS_URL, STRIPE_CANCEL_URL.
 */
const e = process.env
const need = (k: string): string => {
  const v = e[k]
  if (!v) throw new Error(`${k} is required`)
  return v
}
const cfg: PlusConfig = {
  apple: {
    bundleId: need('APPLE_BUNDLE_ID'),
    productIds: need('PLUS_PRODUCT_IDS').split(','),
    allowSandbox: e.APPLE_ALLOW_SANDBOX === '1',
    rootDer: new Uint8Array(readFileSync(e.APPLE_ROOT_CA ?? 'certs/AppleRootCA-G3.cer'))
  },
  stripe: e.STRIPE_WEBHOOK_SECRET
    ? { webhookSecret: e.STRIPE_WEBHOOK_SECRET, secretKey: need('STRIPE_SECRET_KEY'), priceId: need('STRIPE_PRICE_ID'), successUrl: need('STRIPE_SUCCESS_URL'), cancelUrl: need('STRIPE_CANCEL_URL') }
    : undefined
}
const handler = createPlusHandler(cfg, { store: new FileStore(e.PLUS_STORE ?? 'plus-store.json'), now: Date.now, fetch, grant: httpGrant(need('RELAY_URL'), need('RELAY_ADMIN_TOKEN'), fetch) })
createServer(async (req, res) => {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const r = await handler(new Request(`http://x${req.url}`, { method: req.method, headers: req.headers as Record<string, string>, body: req.method === 'GET' ? undefined : Buffer.concat(chunks) }))
  res.writeHead(r.status, { 'content-type': 'application/json' })
  res.end(await r.text())
}).listen(Number(e.PORT ?? 8788), () => console.log(`[plus] listening on :${e.PORT ?? 8788}`))
