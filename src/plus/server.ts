import { appAccountTokenFor, grantFromTransaction, verifyAppleJws, type AppleNotification, type AppleRules, type AppleTransaction, type Grant } from './apple.js'
import { createCheckout, grantFromStripeEvent, verifyStripeSignature } from './stripe.js'
import type { Store } from './store.js'

export interface PlusConfig {
  apple: AppleRules & { rootDer: Uint8Array; rootSha256?: string; requireAppleOids?: boolean }
  stripe?: { webhookSecret: string; secretKey: string; priceId: string; successUrl: string; cancelUrl: string }
}

export interface PlusDeps {
  store: Store
  now: () => number
  fetch: typeof fetch
  /** Tells the relay what a machine has paid for: over HTTP from the Node host, straight to the room in the Worker. */
  grant: (machineId: string, grant: Grant) => Promise<void>
}

const MACHINE = /^[0-9a-f]{64}$/
const json = (o: unknown, status = 200) => Response.json(o, { status })

/** Node host: the relay is a separate service, reached with its admin token (the only place that holds it). */
export function httpGrant(relayUrl: string, adminToken: string, fetchFn: typeof fetch): PlusDeps['grant'] {
  return async (machineId, grant) => {
    const r = await fetchFn(`${relayUrl.replace(/\/$/, '')}/admin/entitlement/${machineId}`, {
      method: 'POST',
      headers: { 'x-admin-token': adminToken, 'content-type': 'application/json' },
      body: JSON.stringify(grant)
    })
    if (!r.ok) throw new Error(`relay refused the entitlement (${r.status})`)
  }
}

/**
 * The whole service as a Fetch handler, so it runs under Node, Cloudflare or a test
 * with no socket. Routes: GET /healthz, POST /apple/transaction, /apple/notifications,
 * /stripe/webhook, /stripe/checkout.
 */
export function createPlusHandler(cfg: PlusConfig, deps: PlusDeps): (req: Request) => Promise<Response> {
  const appleVerify = <T>(jws: string): Promise<T> => verifyAppleJws<T>(jws, { rootDer: cfg.apple.rootDer, rootSha256: cfg.apple.rootSha256, requireAppleOids: cfg.apple.requireAppleOids, now: deps.now() })

  return async (req) => {
    const url = new URL(req.url)
    try {
      if (url.pathname === '/healthz') return json({ ok: true })
      if (req.method !== 'POST') return json({ error: 'POST only' }, 405)
      const raw = await req.text()

      if (url.pathname === '/apple/transaction') {
        const { machineId, signedTransaction } = JSON.parse(raw) as { machineId?: string; signedTransaction?: string }
        if (!machineId || !MACHINE.test(machineId) || !signedTransaction) return json({ error: 'machineId and signedTransaction required' }, 400)
        let tx: AppleTransaction
        let grant: Grant
        try {
          tx = await appleVerify<AppleTransaction>(signedTransaction)
          if ((tx.appAccountToken ?? '').toLowerCase() !== (await appAccountTokenFor(machineId))) throw new Error('purchase belongs to another machine')
          grant = grantFromTransaction(tx, cfg.apple, deps.now())
        } catch (e) {
          return json({ error: (e as Error).message }, 400)
        }
        if (tx.originalTransactionId) await deps.store.set(`apple:${tx.originalTransactionId}`, machineId)
        await deps.grant(machineId, grant)
        return json({ ok: true, ...grant })
      }

      if (url.pathname === '/apple/notifications') {
        const { signedPayload } = JSON.parse(raw) as { signedPayload?: string }
        if (!signedPayload) return json({ error: 'signedPayload required' }, 400)
        let tx: AppleTransaction
        try {
          const n = await appleVerify<AppleNotification>(signedPayload)
          if (!n.data?.signedTransactionInfo) return json({ ok: true, ignored: n.notificationType ?? 'no transaction' })
          tx = await appleVerify<AppleTransaction>(n.data.signedTransactionInfo)
        } catch (e) {
          return json({ error: (e as Error).message }, 400)
        }
        const machineId = tx.originalTransactionId ? await deps.store.get(`apple:${tx.originalTransactionId}`) : undefined
        // A subscription we never saw a purchase for: acknowledge (Apple would retry forever otherwise).
        if (!machineId) return json({ ok: true, ignored: 'unknown subscription' })
        let grant: Grant
        try {
          grant = grantFromTransaction(tx, cfg.apple, deps.now())
        } catch (e) {
          return json({ error: (e as Error).message }, 400)
        }
        await deps.grant(machineId, grant)
        return json({ ok: true, ...grant })
      }

      if (url.pathname === '/stripe/webhook' && cfg.stripe) {
        if (!(await verifyStripeSignature(raw, req.headers.get('stripe-signature'), cfg.stripe.webhookSecret, deps.now()))) return json({ error: 'bad signature' }, 400)
        const r = grantFromStripeEvent(JSON.parse(raw), [cfg.stripe.priceId])
        if (!r) return json({ ok: true, ignored: true })
        await deps.grant(r.machineId, r.grant)
        return json({ ok: true, ...r.grant })
      }

      if (url.pathname === '/stripe/checkout' && cfg.stripe) {
        const { machineId } = JSON.parse(raw) as { machineId?: string }
        if (!machineId || !MACHINE.test(machineId)) return json({ error: 'machineId required' }, 400)
        const s = cfg.stripe
        return json({ url: await createCheckout({ secretKey: s.secretKey, priceId: s.priceId, machineId, successUrl: s.successUrl, cancelUrl: s.cancelUrl }, deps.fetch) })
      }
      return json({ error: 'not found' }, 404)
    } catch (e) {
      return json({ error: (e as Error).message }, 500)
    }
  }
}
