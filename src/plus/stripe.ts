import type { Grant } from './apple.js'

/** Verifies `Stripe-Signature: t=…,v1=…` over the RAW body (HMAC-SHA256, checked in constant time by WebCrypto). */
export async function verifyStripeSignature(raw: string, header: string | null, secret: string, nowMs: number, toleranceSec = 300): Promise<boolean> {
  if (!header || !secret) return false
  let t = ''
  const v1: string[] = []
  for (const part of header.split(',')) {
    const [k, v] = part.split('=')
    if (k === 't') t = v
    else if (k === 'v1' && v) v1.push(v)
  }
  const ts = Number(t)
  if (!Number.isFinite(ts) || Math.abs(nowMs / 1000 - ts) > toleranceSec) return false
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify'])
  for (const sig of v1) {
    if (!/^[0-9a-f]{64}$/.test(sig)) continue
    const bytes = new Uint8Array(sig.match(/../g)!.map((h) => parseInt(h, 16)))
    if (await crypto.subtle.verify('HMAC', key, bytes, new TextEncoder().encode(`${t}.${raw}`))) return true
  }
  return false
}

interface StripeSub {
  status?: string
  metadata?: { machineId?: string }
  current_period_end?: number
  items?: { data?: { current_period_end?: number; price?: { id?: string } }[] }
}

export interface StripeResult {
  machineId: string
  grant: Grant
}

const LIVE = new Set(['active', 'trialing', 'past_due'])

/**
 * Subscription events carry everything: the machine id (set as subscription metadata
 * at Checkout) and the end of the paid period. `past_due` keeps Plus until the period
 * ends, which is what Stripe's retry window means. Returns null for events we ignore.
 */
export function grantFromStripeEvent(event: { type?: string; data?: { object?: unknown } }, priceIds: string[]): StripeResult | null {
  if (event.type !== 'customer.subscription.created' && event.type !== 'customer.subscription.updated' && event.type !== 'customer.subscription.deleted') return null
  const sub = (event.data?.object ?? {}) as StripeSub
  const machineId = sub.metadata?.machineId
  if (!machineId || !/^[0-9a-f]{64}$/.test(machineId)) return null
  const item = sub.items?.data?.[0]
  if (priceIds.length && (!item?.price?.id || !priceIds.includes(item.price.id))) return null
  if (event.type === 'customer.subscription.deleted' || !LIVE.has(sub.status ?? '')) return { machineId, grant: { tier: 'free' } }
  const end = item?.current_period_end ?? sub.current_period_end
  if (typeof end !== 'number') return null
  return { machineId, grant: { tier: 'plus', until: end * 1000, source: 'stripe' } }
}

/** Starts a Stripe Checkout for one machine; the machine id rides on the subscription. */
export async function createCheckout(
  o: { secretKey: string; priceId: string; machineId: string; successUrl: string; cancelUrl: string },
  fetchFn: typeof fetch
): Promise<string> {
  const body = new URLSearchParams({
    mode: 'subscription',
    'line_items[0][price]': o.priceId,
    'line_items[0][quantity]': '1',
    client_reference_id: o.machineId,
    'subscription_data[metadata][machineId]': o.machineId,
    success_url: o.successUrl,
    cancel_url: o.cancelUrl
  })
  const r = await fetchFn('https://api.stripe.com/v1/checkout/sessions', {
    method: 'POST',
    headers: { authorization: `Bearer ${o.secretKey}`, 'content-type': 'application/x-www-form-urlencoded' },
    body
  })
  const j = (await r.json()) as { url?: string }
  if (!r.ok || !j.url) throw new Error(`stripe checkout failed (${r.status})`)
  return j.url
}
