import { describe, it, expect, beforeAll } from 'vitest'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createHash, createHmac, createPrivateKey, sign as cSign, X509Certificate } from 'node:crypto'
import { appAccountTokenFor, grantFromTransaction, verifyAppleJws } from '../src/plus/apple.js'
import { createCheckout, grantFromStripeEvent, verifyStripeSignature } from '../src/plus/stripe.js'
import { createPlusHandler, type PlusConfig } from '../src/plus/server.js'
import { MemoryStore } from '../src/plus/store.js'

// A throwaway Apple-shaped chain (root → intermediate → leaf, with Apple's marker
// extensions), so the real verification code runs without Apple's keys.
const dir = mkdtempSync(join(tmpdir(), 'plus-test-'))
const sh = (...a: string[]) => execFileSync('openssl', a, { cwd: dir, stdio: 'pipe' })
let rootDer: Buffer
let leafKey: ReturnType<typeof createPrivateKey>
let x5c: string[]
let otherX5c: string[] // a chain from a DIFFERENT root
let otherKey: ReturnType<typeof createPrivateKey>

function makeChain(prefix: string, marks: boolean) {
  const f = (n: string) => `${prefix}-${n}`
  sh('ecparam', '-genkey', '-name', 'prime256v1', '-noout', '-out', f('root.key'))
  sh('req', '-new', '-x509', '-key', f('root.key'), '-subj', `/CN=${prefix} root`, '-days', '3650', '-out', f('root.pem'))
  for (const [name, oid] of [['int', '1.2.840.113635.100.6.2.1'], ['leaf', '1.2.840.113635.100.6.11.1']] as const) {
    sh('ecparam', '-genkey', '-name', 'prime256v1', '-noout', '-out', f(`${name}.key`))
    sh('req', '-new', '-key', f(`${name}.key`), '-subj', `/CN=${prefix} ${name}`, '-out', f(`${name}.csr`))
    writeFileSync(join(dir, f(`${name}.ext`)), `basicConstraints=${name === 'int' ? 'CA:TRUE' : 'CA:FALSE'}\n${marks ? `${oid}=ASN1:NULL\n` : ''}`)
    const issuer = name === 'int' ? 'root' : 'int'
    sh('x509', '-req', '-in', f(`${name}.csr`), '-CA', f(`${issuer}.pem`), '-CAkey', f(`${issuer}.key`), '-CAcreateserial', '-days', '3000', '-extfile', f(`${name}.ext`), '-out', f(`${name}.pem`))
  }
  const der = (n: string) => new X509Certificate(readFileSync(join(dir, f(`${n}.pem`)))).raw
  return {
    rootDer: der('root'),
    x5c: [der('leaf').toString('base64'), der('int').toString('base64')],
    key: createPrivateKey(readFileSync(join(dir, f('leaf.key'))))
  }
}

const b64u = (b: Buffer | string) => Buffer.from(b).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
function jws(payload: object, chain = x5c, key = leafKey, alg = 'ES256') {
  const h = b64u(JSON.stringify({ alg, x5c: chain }))
  const p = b64u(JSON.stringify(payload))
  const sig = cSign('sha256', Buffer.from(`${h}.${p}`), { key, dsaEncoding: 'ieee-p1363' })
  return `${h}.${p}.${b64u(sig)}`
}

beforeAll(() => {
  const a = makeChain('apple', true)
  rootDer = a.rootDer
  x5c = a.x5c
  leafKey = a.key
  const o = makeChain('evil', true)
  otherX5c = o.x5c
  otherKey = o.key
})

// Ahead of the openssl-made certs' validFrom (whole seconds, created after module load).
const NOW = Date.now() + 10_000
const rootSha = () => createHash('sha256').update(rootDer).digest('hex')
const opts = () => ({ rootDer, rootSha256: rootSha(), now: NOW })
const MACHINE = 'ab'.repeat(32)
const RULES = { bundleId: 'com.superagent.app', productIds: ['plus.monthly'], allowSandbox: false }
const tx = (o: object = {}) => ({
  bundleId: RULES.bundleId, productId: 'plus.monthly', environment: 'Production', originalTransactionId: '1000',
  expiresDate: NOW + 30 * 86_400_000, appAccountToken: appAccountTokenFor(MACHINE), signedDate: NOW, ...o
})

describe('Apple JWS', () => {
  it('accepts a chain that ends in the pinned root', () => {
    expect(verifyAppleJws(jws(tx()), opts())).toMatchObject({ productId: 'plus.monthly' })
  })
  it('rejects a chain from another root, a tampered payload, a wrong alg and a missing marker', () => {
    expect(() => verifyAppleJws(jws(tx(), otherX5c, otherKey), opts())).toThrow()
    const good = jws(tx()).split('.')
    const forged = `${good[0]}.${b64u(JSON.stringify(tx({ expiresDate: NOW * 2 })))}.${good[2]}`
    expect(() => verifyAppleJws(forged, opts())).toThrow('bad signature')
    expect(() => verifyAppleJws(jws(tx(), x5c, leafKey, 'RS256'), opts())).toThrow('alg')
    const noMarks = makeChain('plain', false)
    const j = jws(tx(), noMarks.x5c, noMarks.key)
    expect(() => verifyAppleJws(j, { rootDer: noMarks.rootDer, rootSha256: createHash('sha256').update(noMarks.rootDer).digest('hex'), now: NOW })).toThrow('marker')
  })
  it('refuses a root that is not the pinned one', () => {
    expect(() => verifyAppleJws(jws(tx()), { rootDer, now: NOW })).toThrow('pinned')
  })
  it('the bundled Apple root is the real Apple Root CA - G3', () => {
    const der = readFileSync(join(__dirname, '../certs/AppleRootCA-G3.cer'))
    expect(createHash('sha256').update(der).digest('hex')).toBe('63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179')
  })
})

describe('Apple grants', () => {
  it('grants until the subscription expires', () => {
    expect(grantFromTransaction(tx(), RULES, NOW)).toEqual({ tier: 'plus', until: NOW + 30 * 86_400_000, source: 'apple' })
  })
  it('expired and refunded are free; wrong app, product or sandbox are errors', () => {
    expect(grantFromTransaction(tx({ expiresDate: NOW - 1 }), RULES, NOW)).toEqual({ tier: 'free' })
    expect(grantFromTransaction(tx({ revocationDate: NOW - 5 }), RULES, NOW)).toEqual({ tier: 'free' })
    expect(() => grantFromTransaction(tx({ bundleId: 'x' }), RULES, NOW)).toThrow('another app')
    expect(() => grantFromTransaction(tx({ productId: 'gold' }), RULES, NOW)).toThrow('Plus product')
    expect(() => grantFromTransaction(tx({ environment: 'Sandbox' }), RULES, NOW)).toThrow('not accepted')
    expect(grantFromTransaction(tx({ environment: 'Sandbox' }), { ...RULES, allowSandbox: true }, NOW).tier).toBe('plus')
  })
  it('derives a stable UUID per machine', () => {
    expect(appAccountTokenFor(MACHINE)).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
    expect(appAccountTokenFor(MACHINE)).toBe(appAccountTokenFor(MACHINE))
    expect(appAccountTokenFor('cd'.repeat(32))).not.toBe(appAccountTokenFor(MACHINE))
  })
})

const SECRET = 'whsec_test'
const stripeSub = (type: string, o: object = {}) => ({
  type, data: { object: { status: 'active', metadata: { machineId: MACHINE }, items: { data: [{ current_period_end: 2_000_000_000, price: { id: 'price_1' } }] }, ...o } }
})
const sign = (raw: string, t = Math.floor(NOW / 1000)) => `t=${t},v1=${createHmac('sha256', SECRET).update(`${t}.${raw}`).digest('hex')}`

describe('Stripe', () => {
  it('verifies the signature, the tolerance and the raw body', () => {
    const raw = '{"a":1}'
    expect(verifyStripeSignature(raw, sign(raw), SECRET, NOW)).toBe(true)
    expect(verifyStripeSignature(raw + ' ', sign(raw), SECRET, NOW)).toBe(false)
    expect(verifyStripeSignature(raw, sign(raw, Math.floor(NOW / 1000) - 3600), SECRET, NOW)).toBe(false)
    expect(verifyStripeSignature(raw, null, SECRET, NOW)).toBe(false)
    expect(verifyStripeSignature(raw, sign(raw), '', NOW)).toBe(false)
  })
  it('maps subscription events to grants', () => {
    expect(grantFromStripeEvent(stripeSub('customer.subscription.updated'), ['price_1'])).toEqual({ machineId: MACHINE, grant: { tier: 'plus', until: 2_000_000_000_000, source: 'stripe' } })
    expect(grantFromStripeEvent(stripeSub('customer.subscription.deleted'), ['price_1'])?.grant).toEqual({ tier: 'free' })
    expect(grantFromStripeEvent(stripeSub('customer.subscription.updated', { status: 'canceled' }), ['price_1'])?.grant).toEqual({ tier: 'free' })
    expect(grantFromStripeEvent(stripeSub('customer.subscription.updated', { status: 'past_due' }), ['price_1'])?.grant.tier).toBe('plus')
  })
  it('ignores other prices, other events and bad machine ids', () => {
    expect(grantFromStripeEvent(stripeSub('customer.subscription.updated'), ['price_other'])).toBeNull()
    expect(grantFromStripeEvent({ type: 'invoice.paid', data: { object: {} } }, [])).toBeNull()
    expect(grantFromStripeEvent(stripeSub('customer.subscription.created', { metadata: { machineId: 'nope' } }), [])).toBeNull()
  })
  it('builds a Checkout with the machine id on the subscription', async () => {
    let sent: URLSearchParams | undefined
    const url = await createCheckout(
      { secretKey: 'sk_test', priceId: 'price_1', machineId: MACHINE, successUrl: 'https://s', cancelUrl: 'https://c' },
      (async (_u: unknown, init: RequestInit) => { sent = init.body as URLSearchParams; return Response.json({ url: 'https://checkout.stripe.com/x' }) }) as unknown as typeof fetch
    )
    expect(url).toBe('https://checkout.stripe.com/x')
    expect(sent?.get('subscription_data[metadata][machineId]')).toBe(MACHINE)
    expect(sent?.get('mode')).toBe('subscription')
  })
})

describe('service', () => {
  const calls: { url: string; token: string; body: unknown }[] = []
  const mk = () => {
    calls.length = 0
    const store = new MemoryStore()
    const cfg: PlusConfig = {
      relayUrl: 'https://relay.test/', relayAdminToken: 'adm',
      apple: { ...RULES, rootDer, rootSha256: rootSha() },
      stripe: { webhookSecret: SECRET, secretKey: 'sk', priceId: 'price_1', successUrl: 'https://s', cancelUrl: 'https://c' }
    }
    const fetchFn = (async (u: string, init: RequestInit) => {
      calls.push({ url: u, token: (init.headers as Record<string, string>)['x-admin-token'], body: JSON.parse(init.body as string) })
      return Response.json({ ok: true })
    }) as unknown as typeof fetch
    return { store, h: createPlusHandler(cfg, { store, now: () => NOW, fetch: fetchFn }) }
  }
  const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
    new Request(`https://v.test${path}`, { method: 'POST', body: typeof body === 'string' ? body : JSON.stringify(body), headers })

  it('turns a verified purchase into a relay entitlement, once, for the right machine', async () => {
    const { h, store } = mk()
    const r = await h(post('/apple/transaction', { machineId: MACHINE, signedTransaction: jws(tx()) }))
    expect(r.status).toBe(200)
    expect(calls).toEqual([{ url: `https://relay.test/admin/entitlement/${MACHINE}`, token: 'adm', body: { tier: 'plus', until: NOW + 30 * 86_400_000, source: 'apple' } }])
    expect(store.get('apple:1000')).toBe(MACHINE)
  })
  it('refuses a purchase replayed onto another machine, or forged', async () => {
    const { h } = mk()
    const other = 'cd'.repeat(32)
    expect((await h(post('/apple/transaction', { machineId: other, signedTransaction: jws(tx()) }))).status).toBe(400)
    expect((await h(post('/apple/transaction', { machineId: MACHINE, signedTransaction: jws(tx(), otherX5c, otherKey) }))).status).toBe(400)
    expect((await h(post('/apple/transaction', { machineId: 'short', signedTransaction: 'x' }))).status).toBe(400)
    expect(calls).toEqual([])
  })
  it('renews and revokes from notifications, found through the stored purchase', async () => {
    const { h } = mk()
    await h(post('/apple/transaction', { machineId: MACHINE, signedTransaction: jws(tx()) }))
    calls.length = 0
    const note = (t: object) => jws({ notificationType: 'X', data: { bundleId: RULES.bundleId, environment: 'Production', signedTransactionInfo: jws(t) }, signedDate: NOW })
    await h(post('/apple/notifications', { signedPayload: note(tx({ expiresDate: NOW + 60 * 86_400_000 })) }))
    expect(calls[0].body).toMatchObject({ tier: 'plus', until: NOW + 60 * 86_400_000 })
    await h(post('/apple/notifications', { signedPayload: note(tx({ revocationDate: NOW })) }))
    expect(calls[1].body).toEqual({ tier: 'free' })
    const unknown = await h(post('/apple/notifications', { signedPayload: note(tx({ originalTransactionId: '9' })) }))
    expect(unknown.status).toBe(200)
    expect(calls).toHaveLength(2)
  })
  it('stripe webhook: signed events grant, unsigned are refused', async () => {
    const { h } = mk()
    const raw = JSON.stringify(stripeSub('customer.subscription.created'))
    expect((await h(post('/stripe/webhook', raw, { 'stripe-signature': sign(raw) }))).status).toBe(200)
    expect(calls[0]).toMatchObject({ body: { tier: 'plus', until: 2_000_000_000_000, source: 'stripe' } })
    expect((await h(post('/stripe/webhook', raw, { 'stripe-signature': 't=1,v1=00' }))).status).toBe(400)
    expect(calls).toHaveLength(1)
  })
  it('does not call the relay when Apple data is rejected, and surfaces a relay failure', async () => {
    const { h } = mk()
    const bad = await h(post('/apple/transaction', { machineId: MACHINE, signedTransaction: jws(tx({ environment: 'Sandbox' })) }))
    expect(bad.status).toBe(400)
    expect(calls).toEqual([])
    const failing = createPlusHandler({ relayUrl: 'https://r', relayAdminToken: 'a', apple: { ...RULES, rootDer, rootSha256: rootSha() } },
      { store: new MemoryStore(), now: () => NOW, fetch: (async () => new Response('no', { status: 401 })) as unknown as typeof fetch })
    expect((await failing(post('/apple/transaction', { machineId: MACHINE, signedTransaction: jws(tx()) }))).status).toBe(500)
  })
})
