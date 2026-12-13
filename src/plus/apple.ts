import { b64, containsBytes, importCertKey, parseCert, sha256Hex, signedBy, type Bytes } from './x509.js'

/**
 * Apple's signed data (StoreKit 2 transactions, App Store Server Notifications V2)
 * arrives as a JWS: ES256 over `header.payload`, with the signing certificate
 * chain in the header's `x5c`. Trust comes from the chain ending in Apple Root CA - G3,
 * not from anything the client says. WebCrypto only, so it runs in Node and in a Worker.
 */

/** SHA-256 of Apple Root CA - G3 (https://www.apple.com/certificateauthority/). */
export const APPLE_ROOT_G3_SHA256 = '63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179'

export interface JwsOptions {
  /** DER of the root every chain must end in. */
  rootDer: Bytes
  /** Hex SHA-256 the root must have. Defaults to Apple Root CA - G3; tests pass their own root's. */
  rootSha256?: string
  now: number
  /** Apple's leaf/intermediate marker extensions (OIDs under 1.2.840.113635.100.6). On in production. */
  requireAppleOids?: boolean
}

const text = (b: Bytes): string => new TextDecoder().decode(b)

// DER of OID 1.2.840.113635.100.6.11.1 (leaf) and 1.2.840.113635.100.6.2.1 (intermediate).
const OID_LEAF = Uint8Array.from([0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x0b, 0x01])
const OID_INTERMEDIATE = Uint8Array.from([0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x02, 0x01])

/** Throws unless `jws` was signed by a chain rooted in Apple's CA; returns the payload. */
export async function verifyAppleJws<T = Record<string, unknown>>(jws: string, opts: JwsOptions): Promise<T> {
  const parts = jws.split('.')
  if (parts.length !== 3) throw new Error('not a JWS')
  const header = JSON.parse(text(b64.decode(parts[0]))) as { alg?: string; x5c?: string[] }
  if (header.alg !== 'ES256') throw new Error('unexpected alg')
  if (!Array.isArray(header.x5c) || header.x5c.length < 2 || header.x5c.length > 4) throw new Error('bad x5c')
  const payload = JSON.parse(text(b64.decode(parts[1]))) as T & { signedDate?: number }
  const wantRoot = opts.rootSha256 ?? APPLE_ROOT_G3_SHA256
  if ((await sha256Hex(opts.rootDer)) !== wantRoot) throw new Error('root is not the pinned Apple root')
  const chain = header.x5c.map((c) => parseCert(b64.decode(c)))
  const root = parseCert(opts.rootDer)
  // Each certificate must be issued and signed by the next; the last by the pinned root.
  const full = [...chain, root]
  const at = typeof payload.signedDate === 'number' ? payload.signedDate : opts.now
  for (let i = 0; i < chain.length; i++) {
    if (!(await signedBy(chain[i], full[i + 1]))) throw new Error('certificate chain does not verify')
    if (chain[i].notBefore > at || chain[i].notAfter < at) throw new Error('certificate not valid at signing time')
  }
  if (opts.requireAppleOids !== false) {
    if (!containsBytes(chain[0].raw, OID_LEAF)) throw new Error('leaf lacks the Apple marker')
    if (!containsBytes(chain[1].raw, OID_INTERMEDIATE)) throw new Error('intermediate lacks the Apple marker')
  }
  if (chain[0].curve.name !== 'P-256') throw new Error('leaf key is not P-256')
  const key = await importCertKey(chain[0])
  const data = new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
  const sig = b64.decode(parts[2])
  const ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, new Uint8Array(sig).buffer as ArrayBuffer, data)
  if (!ok) throw new Error('bad signature')
  return payload
}

/**
 * The UUID a purchase is tagged with (StoreKit `appAccountToken`), derived from the
 * machine id. It binds a transaction to ONE machine without the relay or Apple
 * knowing anything about accounts, so a stolen transaction JWS can't be replayed
 * onto another machine.
 */
export async function appAccountTokenFor(machineId: string): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`superagent-plus:${machineId}`)))
  h[6] = (h[6] & 0x0f) | 0x40
  h[8] = (h[8] & 0x3f) | 0x80
  const x = [...h.subarray(0, 16)].map((v) => v.toString(16).padStart(2, '0')).join('')
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20, 32)}`
}

export interface AppleTransaction {
  bundleId?: string
  productId?: string
  environment?: string
  originalTransactionId?: string
  expiresDate?: number
  revocationDate?: number
  appAccountToken?: string
}

export type Grant = { tier: 'plus'; until: number; source: 'apple' | 'stripe' } | { tier: 'free' }

export interface AppleRules {
  bundleId: string
  productIds: string[]
  allowSandbox: boolean
}

/**
 * What a verified transaction is worth right now. Wrong app, wrong product or the
 * wrong environment is an error (never a silent free); an expired or refunded
 * subscription is simply `free`.
 */
export function grantFromTransaction(tx: AppleTransaction, rules: AppleRules, now: number): Grant {
  if (tx.bundleId !== rules.bundleId) throw new Error('transaction is for another app')
  if (!tx.productId || !rules.productIds.includes(tx.productId)) throw new Error('not a Plus product')
  const env = tx.environment
  if (env !== 'Production' && !(env === 'Sandbox' && rules.allowSandbox)) throw new Error(`environment ${env} not accepted`)
  if (tx.revocationDate) return { tier: 'free' }
  if (typeof tx.expiresDate !== 'number' || tx.expiresDate <= now) return { tier: 'free' }
  return { tier: 'plus', until: tx.expiresDate, source: 'apple' }
}

export interface AppleNotification {
  notificationType?: string
  subtype?: string
  data?: { bundleId?: string; environment?: string; signedTransactionInfo?: string }
}
