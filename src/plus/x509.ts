/**
 * Just enough X.509 for Apple's StoreKit certificate chains, on WebCrypto alone, so the same
 * code runs in Node and in a Cloudflare Worker (no node:crypto). ECDSA P-256/P-384 only: that is
 * what Apple's Root CA - G3 chain uses.
 */

export type Bytes = Uint8Array

interface TLV {
  tag: number
  start: number // start of the value
  end: number // end of the value
  hdr: number // start of the whole element
}

function readTLV(b: Bytes, off: number): TLV {
  const tag = b[off]
  let len = b[off + 1]
  let p = off + 2
  if (len & 0x80) {
    const n = len & 0x7f
    if (n < 1 || n > 4) throw new Error('bad DER length')
    len = 0
    for (let i = 0; i < n; i++) len = len * 256 + b[p++]
  }
  if (p + len > b.length) throw new Error('DER overruns')
  return { tag, start: p, end: p + len, hdr: off }
}

function children(b: Bytes, t: TLV): TLV[] {
  const out: TLV[] = []
  let p = t.start
  while (p < t.end) {
    const c = readTLV(b, p)
    out.push(c)
    p = c.end
  }
  return out
}

const slice = (b: Bytes, t: TLV, whole = false): Bytes => b.subarray(whole ? t.hdr : t.start, t.end)

function oid(b: Bytes, t: TLV): string {
  const v = b.subarray(t.start, t.end)
  const parts: number[] = [Math.floor(v[0] / 40), v[0] % 40]
  let n = 0
  for (let i = 1; i < v.length; i++) {
    n = n * 128 + (v[i] & 0x7f)
    if (!(v[i] & 0x80)) {
      parts.push(n)
      n = 0
    }
  }
  return parts.join('.')
}

function time(b: Bytes, t: TLV): number {
  const s = new TextDecoder().decode(b.subarray(t.start, t.end))
  const m = t.tag === 0x17 ? /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(s) : /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(s)
  if (!m) throw new Error('bad certificate time')
  let y = Number(m[1])
  if (t.tag === 0x17) y += y >= 50 ? 1900 : 2000
  return Date.UTC(y, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]))
}

const CURVES: Record<string, { name: 'P-256' | 'P-384'; size: number }> = {
  '1.2.840.10045.3.1.7': { name: 'P-256', size: 32 },
  '1.3.132.0.34': { name: 'P-384', size: 48 }
}
const HASHES: Record<string, 'SHA-256' | 'SHA-384' | 'SHA-512'> = {
  '1.2.840.10045.4.3.2': 'SHA-256',
  '1.2.840.10045.4.3.3': 'SHA-384',
  '1.2.840.10045.4.3.4': 'SHA-512'
}

export interface Cert {
  raw: Bytes
  tbs: Bytes
  issuer: Bytes
  subject: Bytes
  spki: Bytes
  notBefore: number
  notAfter: number
  sigHash: 'SHA-256' | 'SHA-384' | 'SHA-512'
  /** ECDSA signature as DER (SEQUENCE of r, s). */
  sigDer: Bytes
  curve: { name: 'P-256' | 'P-384'; size: number }
}

export function parseCert(der: Bytes): Cert {
  const top = readTLV(der, 0)
  const [tbsT, algT, sigT] = children(der, top)
  if (!tbsT || !algT || !sigT || sigT.tag !== 0x03) throw new Error('not a certificate')
  const sigAlg = oid(der, children(der, algT)[0])
  const sigHash = HASHES[sigAlg]
  if (!sigHash) throw new Error(`unsupported signature algorithm ${sigAlg}`)
  const f = children(der, tbsT)
  let i = 0
  if (f[0].tag === 0xa0) i++ // version
  const [, , issuerT, validityT, subjectT, spkiT] = [f[i], f[i + 1], f[i + 2], f[i + 3], f[i + 4], f[i + 5]]
  const [nb, na] = children(der, validityT)
  const spkiAlg = children(der, children(der, spkiT)[0])
  const curve = CURVES[oid(der, spkiAlg[1])]
  if (!curve) throw new Error('unsupported key curve')
  return {
    raw: der,
    tbs: slice(der, tbsT, true),
    issuer: slice(der, issuerT, true),
    subject: slice(der, subjectT, true),
    spki: slice(der, spkiT, true),
    notBefore: time(der, nb),
    notAfter: time(der, na),
    sigHash,
    sigDer: der.subarray(sigT.start + 1, sigT.end), // skip the unused-bits byte
    curve
  }
}

/** DER ECDSA-Sig-Value → fixed-width r||s, which is what WebCrypto wants. */
export function ecdsaDerToRaw(sig: Bytes, size: number): Bytes {
  const seq = readTLV(sig, 0)
  const [r, s] = children(sig, seq)
  const out = new Uint8Array(size * 2)
  for (const [t, off] of [[r, 0], [s, size]] as const) {
    let v = sig.subarray(t.start, t.end)
    while (v.length > size && v[0] === 0) v = v.subarray(1)
    if (v.length > size) throw new Error('bad ECDSA integer')
    out.set(v, off + size - v.length)
  }
  return out
}

const buf = (b: Bytes): ArrayBuffer => new Uint8Array(b).buffer as ArrayBuffer

export async function importCertKey(c: Cert): Promise<CryptoKey> {
  return crypto.subtle.importKey('spki', buf(c.spki), { name: 'ECDSA', namedCurve: c.curve.name }, false, ['verify'])
}

const same = (a: Bytes, b: Bytes): boolean => a.length === b.length && a.every((x, i) => x === b[i])

/** True when `child` names `parent` as its issuer and carries a valid signature by it. */
export async function signedBy(child: Cert, parent: Cert): Promise<boolean> {
  if (!same(child.issuer, parent.subject)) return false
  const key = await importCertKey(parent)
  return crypto.subtle.verify(
    { name: 'ECDSA', hash: child.sigHash },
    key,
    buf(ecdsaDerToRaw(child.sigDer, parent.curve.size)),
    buf(child.tbs)
  )
}

export function containsBytes(hay: Bytes, needle: Bytes): boolean {
  outer: for (let i = 0; i + needle.length <= hay.length; i++) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer
    return true
  }
  return false
}

export const b64 = {
  decode(s: string): Bytes {
    const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'))
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
    return out
  }
}

export async function sha256Hex(b: Bytes): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', buf(b)))
  return [...d].map((x) => x.toString(16).padStart(2, '0')).join('')
}
