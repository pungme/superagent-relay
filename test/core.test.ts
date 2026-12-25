import { describe, it, expect, beforeEach } from 'vitest'
import { generateKeyPairSync, sign, createPublicKey, verify as edVerify, randomBytes } from 'node:crypto'
import { budgetState, nextUtcMidnight, FREE_CUTOFF, parseEntitlement, byteLength, safeEqual, addressKey, gateAdmit, Room, b64, unb64, route, machineIdToKey, isAllowed, utcDay, CLOSE, LIMITS, type Quota, type Entitlement, type Socket } from '../src/core.js'

class FakeSocket implements Socket {
  sent: string[] = []
  closed: { code: number; reason: string } | null = null
  send(text: string): void {
    this.sent.push(text)
  }
  close(code: number, reason: string): void {
    this.closed = { code, reason }
  }
  /** Everything but the room's own usage bookkeeping, which can arrive at any time. */
  get traffic(): string[] {
    return this.sent.filter((t) => !t.includes('"t":"usage"'))
  }
  last(): Record<string, unknown> {
    const t = this.traffic
    return JSON.parse(t[t.length - 1])
  }
}

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex')
const { publicKey, privateKey } = generateKeyPairSync('ed25519')
const rawPub = (publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(-32)
const machineId = rawPub.toString('hex')

let now = 1_000_000
const hooks = {
  verify: async (pk: Uint8Array, msg: Uint8Array, sig: Uint8Array) =>
    edVerify(
      null,
      Buffer.from(msg),
      createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pk)]),
        format: 'der',
        type: 'spki'
      }),
      Buffer.from(sig)
    ),
  randomNonce: () => {
    const out = new Uint8Array(new ArrayBuffer(32))
    out.set(randomBytes(32))
    return out
  },
  now: () => now
}

async function authedRoom(): Promise<{ room: Room; mac: FakeSocket }> {
  const room = new Room(machineId, machineIdToKey(machineId)!, hooks)
  const mac = new FakeSocket()
  room.machineConnected(mac)
  const nonce = unb64(mac.last().nonce as string)
  const sig = sign(null, Buffer.from(nonce), privateKey)
  await room.machineFrame(mac, JSON.stringify({ t: 'auth', sig: b64(new Uint8Array(sig)) }))
  return { room, mac }
}

describe('Room', () => {
  beforeEach(() => {
    now = 1_000_000
  })

  it('authenticates the machine with a signed nonce', async () => {
    const { room, mac } = await authedRoom()
    expect(mac.last()).toEqual({ t: 'ok' })
    expect(room.hasMachine).toBe(true)
  })

  it('rejects a bad signature and a stale auth', async () => {
    const room = new Room(machineId, machineIdToKey(machineId)!, hooks)
    const mac = new FakeSocket()
    room.machineConnected(mac)
    await room.machineFrame(mac, JSON.stringify({ t: 'auth', sig: b64(new Uint8Array(64)) }))
    expect(mac.closed?.code).toBe(CLOSE.unauthorized)

    const late = new FakeSocket()
    room.machineConnected(late)
    now += LIMITS.authTimeoutMs + 1
    room.expirePendingAuth()
    expect(late.closed?.code).toBe(CLOSE.unauthorized)
  })

  it('tells a quota-locked machine\'s phone WHY, not a bare offline', async () => {
    const { room, mac } = await authedRoom()
    room.restoreQuota({ day: utcDay(now), bytes: LIMITS.bytesPerDay - 1 })
    await room.machineFrame(mac, 'x'.repeat(10)) // trips the budget, machine kicked
    expect(room.hasMachine).toBe(false)
    const phone = new FakeSocket()
    expect(room.clientConnected(phone)).toBeNull()
    expect(JSON.parse(phone.sent[0])).toMatchObject({ t: 'offline', reason: 'quota', tier: 'free', limit: LIMITS.bytesPerDay })
    expect(phone.closed?.code).toBe(CLOSE.quota)
  })

  it('splits the day\'s bytes by direction', async () => {
    const { room, mac } = await authedRoom()
    const phone = new FakeSocket()
    const id = room.clientConnected(phone, '203.0.113.9')!
    await room.machineFrame(mac, JSON.stringify({ t: 'msg', c: id, d: 'to the phone' }))
    room.clientFrame(id, 'to the mac')
    expect(room.usage.m2p).toBeGreaterThan(0)
    expect(room.usage.p2m).toBe('to the mac'.length)
    expect(room.usage.bytes).toBe((room.usage.m2p ?? 0) + (room.usage.p2m ?? 0))
  })

  it('refuses phones while the machine is offline', () => {
    const room = new Room(machineId, machineIdToKey(machineId)!, hooks)
    const phone = new FakeSocket()
    expect(room.clientConnected(phone)).toBeNull()
    expect(phone.sent).toEqual(['{"t":"offline"}'])
    expect(phone.closed?.code).toBe(CLOSE.offline)
  })

  it('pipes frames both ways without touching them', async () => {
    const { room, mac } = await authedRoom()
    const phone = new FakeSocket()
    const id = room.clientConnected(phone)!
    expect(mac.last()).toEqual({ t: 'open', c: id })

    room.clientFrame(id, 'CIPHERTEXT-1')
    expect(mac.last()).toEqual({ t: 'msg', c: id, d: 'CIPHERTEXT-1' })

    await room.machineFrame(mac, JSON.stringify({ t: 'msg', c: id, d: 'CIPHERTEXT-2' }))
    expect(phone.traffic).toEqual(['CIPHERTEXT-2'])

    room.clientClosed(id)
    expect(mac.last()).toEqual({ t: 'close', c: id })
  })

  it('drops every phone when the machine goes away', async () => {
    const { room, mac } = await authedRoom()
    const a = new FakeSocket()
    const b = new FakeSocket()
    room.clientConnected(a)
    room.clientConnected(b)
    room.machineClosed(mac)
    expect(a.closed?.code).toBe(CLOSE.machineGone)
    expect(b.closed?.code).toBe(CLOSE.machineGone)
    expect(room.clientCount).toBe(0)
  })

  it('lets a newer machine connection replace the old one', async () => {
    const { room, mac } = await authedRoom()
    const phone = new FakeSocket()
    const id = room.clientConnected(phone)!
    const mac2 = new FakeSocket()
    room.machineConnected(mac2)
    const nonce = unb64(mac2.last().nonce as string)
    const sig = sign(null, Buffer.from(nonce), privateKey)
    await room.machineFrame(mac2, JSON.stringify({ t: 'auth', sig: b64(new Uint8Array(sig)) }))
    expect(mac.closed?.code).toBe(CLOSE.replaced)
    // The surviving phone is re-announced to the new machine socket.
    expect(mac2.sent).toContain(JSON.stringify({ t: 'open', c: id }))
  })

  it('caps clients and frame size', async () => {
    const { room, mac } = await authedRoom()
    for (let i = 0; i < LIMITS.maxClients; i++) room.clientConnected(new FakeSocket())
    const extra = new FakeSocket()
    expect(room.clientConnected(extra)).toBeNull()
    expect(extra.closed?.code).toBe(CLOSE.tooMany)

    const big = new FakeSocket()
    room.machineClosed(mac)
    const { room: r2, mac: m2 } = await authedRoom()
    const id = r2.clientConnected(big)!
    r2.clientFrame(id, 'x'.repeat(LIMITS.maxFrameBytes + 1))
    expect(big.closed?.code).toBe(CLOSE.protocol)
    expect(m2.last()).toEqual({ t: 'close', c: id })
  })

  it('adopts surviving sockets after a host rebuild without a new challenge', async () => {
    const room = new Room(machineId, machineIdToKey(machineId)!, hooks)
    const mac = new FakeSocket()
    const phone = new FakeSocket()
    room.adoptMachine(mac)
    room.adoptClient('c7', phone)
    expect(room.hasMachine).toBe(true)
    expect(room.isMachine(mac)).toBe(true)
    room.clientFrame('c7', 'X')
    expect(mac.last()).toEqual({ t: 'msg', c: 'c7', d: 'X' })
    // Fresh client ids continue past the adopted ones.
    const next = new FakeSocket()
    expect(room.clientConnected(next)).toBe('c8')
  })

  it('ignores a machine that talks before authenticating', async () => {
    const room = new Room(machineId, machineIdToKey(machineId)!, hooks)
    const stranger = new FakeSocket()
    await room.machineFrame(stranger, JSON.stringify({ t: 'msg', c: 'c1', d: 'x' }))
    expect(stranger.closed?.code).toBe(CLOSE.unauthorized)
  })
})

describe('helpers', () => {
  it('routes machine and client paths', () => {
    expect(route(`/m/${machineId}`)).toEqual({ role: 'machine', machineId })
    expect(route(`/c/${machineId}/`)).toEqual({ role: 'client', machineId })
    expect(route('/c/nope')).toBeNull()
    expect(route('/healthz')).toBeNull()
  })
  it('round-trips base64', () => {
    const bytes = new Uint8Array(randomBytes(40))
    expect(unb64(b64(bytes))).toEqual(bytes)
  })

  it('caps phones per address inside a room', async () => {
    const { room } = await authedRoom()
    const ok = Array.from({ length: LIMITS.clientsPerAddress }, () => new FakeSocket())
    for (const s of ok) expect(room.clientConnected(s, '203.0.113.9')).not.toBeNull()
    const extra = new FakeSocket()
    expect(room.clientConnected(extra, '203.0.113.9')).toBeNull()
    expect(extra.closed?.code).toBe(CLOSE.tooMany)
    // A different address still gets in.
    expect(room.clientConnected(new FakeSocket(), '198.51.100.4')).not.toBeNull()
  })

  /**
   * The lockout this was reported as: "my phone cannot reach the Mac", from a
   * Mac that was awake the whole time and had never slept.
   *
   * A phone that vanishes without a close frame — lost signal, changed network,
   * went in a pocket — left an entry nothing removed. Three of those from one
   * address filled clientsPerAddress, and the real phone was refused. The only
   * thing that had ever cleared them was the Mac's own socket dropping, which is
   * why waking the Mac "fixed" it and why the cause looked like sleep.
   */
  it('does not let phones that went quiet lock out the one that is really there', async () => {
    const { room } = await authedRoom()
    const ghosts = Array.from({ length: LIMITS.clientsPerAddress }, () => new FakeSocket())
    for (const s of ghosts) expect(room.clientConnected(s, '203.0.113.9')).not.toBeNull()

    // Before: full, and a fourth is refused.
    expect(room.clientConnected(new FakeSocket(), '203.0.113.9')).toBeNull()

    // They stop pinging. Four missed keepalives later they are not there.
    now += LIMITS.clientStaleMs + 1
    const real = new FakeSocket()
    expect(room.clientConnected(real, '203.0.113.9')).not.toBeNull()
    expect(real.closed).toBeNull()
    for (const g of ghosts) expect(g.closed?.code).toBe(CLOSE.machineGone)
  })

  it('keeps a phone that is still pinging, however long it has been connected', async () => {
    const { room } = await authedRoom()
    const phone = new FakeSocket()
    const id = room.clientConnected(phone, '203.0.113.9')!
    // Well past the staleness window, but it keeps saying hello.
    for (let i = 0; i < 10; i++) {
      now += LIMITS.clientStaleMs / 2
      room.clientFrame(id, '{"t":"ping"}')
    }
    now += LIMITS.clientStaleMs / 2
    room.clientConnected(new FakeSocket(), '198.51.100.4')
    expect(phone.closed).toBeNull()
  })

  /** The Mac has to learn the phone is gone, or it keeps a session open for it. */
  it('tells the Mac about each client it reaps', async () => {
    const { room, mac } = await authedRoom()
    const ghost = new FakeSocket()
    const id = room.clientConnected(ghost, '203.0.113.9')!
    now += LIMITS.clientStaleMs + 1
    room.clientConnected(new FakeSocket(), '198.51.100.4')
    expect(mac.traffic).toContain(JSON.stringify({ t: 'close', c: id }))
  })

  it('closes everyone when the day\'s byte budget is used up, and resets at midnight UTC', async () => {
    const { room, mac } = await authedRoom()
    const phone = new FakeSocket()
    const id = room.clientConnected(phone, '203.0.113.9')!
    // Pretend most of the day's budget is already spent (as a host would restore it).
    room.restoreQuota({ day: utcDay(now), bytes: LIMITS.bytesPerDay - 10 })
    room.clientFrame(id, 'x'.repeat(5))
    expect(mac.last()).toMatchObject({ t: 'msg', c: id })
    room.clientFrame(id, 'x'.repeat(20))
    expect(phone.closed?.code).toBe(CLOSE.quota)
    expect(mac.closed?.code).toBe(CLOSE.quota)
    expect(room.hasMachine).toBe(false)
    // Next day: the count starts over.
    now += 24 * 3600 * 1000
    const { room: fresh, mac: mac2 } = await authedRoom()
    fresh.restoreQuota({ day: utcDay(now - 24 * 3600 * 1000), bytes: LIMITS.bytesPerDay })
    const p2 = new FakeSocket()
    const id2 = fresh.clientConnected(p2)!
    fresh.clientFrame(id2, 'hello')
    expect(mac2.last()).toMatchObject({ t: 'msg', c: id2, d: 'hello' })
  })

  it('persists the day\'s count once per MB', async () => {
    const saved: unknown[] = []
    const room = new Room(machineId, machineIdToKey(machineId)!, { ...hooks, saveQuota: (q) => saved.push(q) })
    const mac = new FakeSocket()
    room.machineConnected(mac)
    const nonce = unb64(mac.last().nonce as string)
    const sig = sign(null, Buffer.from(nonce), privateKey)
    await room.machineFrame(mac, JSON.stringify({ t: 'auth', sig: b64(new Uint8Array(sig)) }))
    const phone = new FakeSocket()
    const id = room.clientConnected(phone)!
    for (let i = 0; i < 3; i++) {
      now += 1000
      room.clientFrame(id, 'x'.repeat(700_000))
    }
    expect(saved.length).toBe(2) // crossed 1 MB and 2 MB
    expect(room.usage.bytes).toBeGreaterThan(2_000_000)
  })

  it('reads an allowlist as open when empty, by prefix otherwise', () => {
    expect(isAllowed(machineId, undefined)).toBe(true)
    expect(isAllowed(machineId, '  ')).toBe(true)
    expect(isAllowed(machineId, machineId.slice(0, 12))).toBe(true)
    expect(isAllowed(machineId, `deadbeef00, ${machineId}`)).toBe(true)
    expect(isAllowed(machineId, 'deadbeef00')).toBe(false)
    expect(isAllowed(machineId, 'abc')).toBe(true) // too short to name anyone: ignored
  })
})

describe('Plus entitlement', () => {
  const plus = (until: number) => ({ tier: 'plus' as const, until, source: 'apple' as const })
  const lastUsage = (s: FakeSocket) =>
    JSON.parse([...s.sent].reverse().find((t) => t.includes('"t":"usage"'))!)

  it('is free by default, with the 500 MB budget in every usage frame', async () => {
    const { room, mac } = await authedRoom()
    expect(room.tier).toBe('free')
    expect(room.dailyLimit).toBe(500_000_000)
    room.clientConnected(new FakeSocket())
    expect(lastUsage(mac)).toMatchObject({ tier: 'free', limit: 500_000_000 })
  })

  it('raises the budget to 5 GB while paid and tells everyone at once', async () => {
    const { room, mac } = await authedRoom()
    const phone = new FakeSocket()
    room.clientConnected(phone)
    room.setEntitlement(plus(now + 86_400_000))
    expect(room.dailyLimit).toBe(5_000_000_000)
    expect(lastUsage(phone)).toMatchObject({ tier: 'plus', limit: 5_000_000_000 })
    expect(lastUsage(mac).until).toBe(now + 86_400_000)
  })

  it('lets a machine that just paid back in, same day', async () => {
    const { room, mac } = await authedRoom()
    room.restoreQuota({ day: utcDay(now), bytes: LIMITS.bytesPerDay - 1 })
    await room.machineFrame(mac, 'x'.repeat(10))
    expect(room.hasMachine).toBe(false)
    room.setEntitlement(plus(now + 86_400_000))
    // The Mac reconnects and is not turned away for the free budget.
    const mac2 = new FakeSocket()
    room.machineConnected(mac2)
    const sig = sign(null, Buffer.from(unb64(mac2.last().nonce as string)), privateKey)
    await room.machineFrame(mac2, JSON.stringify({ t: 'auth', sig: b64(new Uint8Array(sig)) }))
    expect(room.hasMachine).toBe(true)
    expect(mac2.closed).toBeNull()
    const phone = new FakeSocket()
    expect(room.clientConnected(phone)).not.toBeNull()
    expect(phone.closed).toBeNull()
  })

  it('goes back to free when the paid period ends, without anyone cancelling', async () => {
    const { room } = await authedRoom()
    room.setEntitlement(plus(now + 1000))
    expect(room.tier).toBe('plus')
    now += 2000
    expect(room.tier).toBe('free')
    expect(room.dailyLimit).toBe(LIMITS.bytesPerDay)
  })

  it('revokes, and persists both ways', async () => {
    const saved: unknown[] = []
    const room = new Room(machineId, machineIdToKey(machineId)!, { ...hooks, saveEntitlement: (e) => saved.push(e) })
    room.setEntitlement(plus(now + 5000))
    room.setEntitlement(null)
    expect(saved).toEqual([plus(now + 5000), null])
    expect(room.tier).toBe('free')
    room.restoreEntitlement(plus(now + 5000))
    expect(room.tier).toBe('plus')
  })

  it('parses only well-formed grants', () => {
    expect(parseEntitlement('{"tier":"free"}')).toBeNull()
    expect(parseEntitlement('{"tier":"plus","until":123,"source":"stripe"}')).toEqual({ tier: 'plus', until: 123, source: 'stripe' })
    for (const bad of ['', 'nope', '{}', '{"tier":"plus"}', '{"tier":"plus","until":"1","source":"apple"}',
      '{"tier":"plus","until":1,"source":"me"}', '{"tier":"gold","until":1,"source":"apple"}', '{"tier":"plus","until":-1,"source":"apple"}'])
      expect(parseEntitlement(bad)).toBe('bad')
  })
})

describe('abuse limits', () => {
  it('counts real UTF-8 bytes, not UTF-16 units, so a patched client cannot under-report', async () => {
    expect(byteLength('日本語')).toBe(9)
    expect(byteLength('😀')).toBe(4)
    const { room, mac } = await authedRoom()
    const phone = new FakeSocket()
    const id = room.clientConnected(phone)!
    const before = room.usage.bytes
    room.clientFrame(id, '日'.repeat(1000))
    expect(room.usage.bytes - before).toBe(3000)
    await room.machineFrame(mac, JSON.stringify({ t: 'ping' }), 5000) // a binary frame's own size wins
    expect(room.usage.bytes - before).toBe(8000)
  })

  it('enforces the frame cap on bytes, not characters', async () => {
    const { room, mac } = await authedRoom()
    const phone = new FakeSocket()
    const id = room.clientConnected(phone)!
    room.clientFrame(id, '日'.repeat(Math.floor(LIMITS.maxFrameBytes / 3) + 1))
    expect(phone.closed?.code).toBe(CLOSE.protocol)
    expect(mac.last()).toEqual({ t: 'close', c: id })
  })

  it('a stranger holding only the public machine id cannot spend the Mac\'s budget or evict its challenge', async () => {
    const room = new Room(machineId, machineIdToKey(machineId)!, hooks)
    const mac = new FakeSocket()
    room.machineConnected(mac)
    const stranger = new FakeSocket()
    room.machineConnected(stranger) // used to overwrite the Mac's pending challenge
    await room.machineFrame(stranger, 'x'.repeat(5000)) // oversize pre-auth frame
    expect(stranger.closed?.code).toBe(CLOSE.protocol)
    const junk = new FakeSocket()
    room.machineConnected(junk)
    await room.machineFrame(junk, 'junk')
    expect(junk.closed?.code).toBe(CLOSE.unauthorized)
    expect(room.usage.bytes).toBe(0) // nothing charged to the machine
    const nonce = unb64((JSON.parse(mac.sent[0]) as { nonce: string }).nonce)
    const sig = sign(null, Buffer.from(nonce), privateKey)
    await room.machineFrame(mac, JSON.stringify({ t: 'auth', sig: b64(new Uint8Array(sig)) }))
    expect(room.hasMachine).toBe(true)
  })

  it('caps sockets waiting for a challenge', () => {
    const room = new Room(machineId, machineIdToKey(machineId)!, hooks)
    const socks = Array.from({ length: LIMITS.maxPendingAuth + 1 }, () => new FakeSocket())
    for (const s of socks) room.machineConnected(s)
    expect(socks[0].closed?.code).toBe(CLOSE.tooMany)
    expect(socks[1].closed).toBeNull()
  })

  it('limits frames per second and per day (each is a billed request)', async () => {
    const { room } = await authedRoom()
    const phone = new FakeSocket()
    const id = room.clientConnected(phone)!
    for (let i = 0; i < LIMITS.messageBurst + 50; i++) room.clientFrame(id, 'a')
    expect(room.usage.p2mMsgs).toBe(LIMITS.messageBurst)
    now += 1000
    room.clientFrame(id, 'a')
    expect(room.usage.p2mMsgs).toBe(LIMITS.messageBurst + 1)
    // Daily: a free machine is cut off at the request budget even with few bytes.
    const r = new Room(machineId, machineIdToKey(machineId)!, hooks)
    const m = new FakeSocket()
    r.restoreQuota({ day: utcDay(now), bytes: 10, m2pMsgs: 0, p2mMsgs: LIMITS.requestsPerDay * LIMITS.messagesPerRequest })
    r.adoptMachine(m)
    r.adoptClient('c1', new FakeSocket())
    r.clientFrame('c1', 'a')
    expect(m.closed?.code).toBe(CLOSE.quota)
  })

  it('Plus raises the message budget too, and only via the server-side entitlement', () => {
    const r = new Room(machineId, machineIdToKey(machineId)!, hooks)
    expect(r.tier).toBe('free')
    r.setEntitlement({ tier: 'plus', until: now + 1e9, source: 'manual' })
    expect(r.dailyLimit).toBe(LIMITS.bytesPerDayPlus)
    // No client frame can set a tier: hello/usage/tier fields from a phone are just payload.
    const m = new FakeSocket()
    const r2 = new Room(machineId, machineIdToKey(machineId)!, hooks)
    r2.adoptMachine(m)
    r2.adoptClient('c1', new FakeSocket())
    r2.clientFrame('c1', JSON.stringify({ t: 'hello', tier: 'plus', limit: 1e12 }))
    expect(r2.tier).toBe('free')
    expect(r2.dailyLimit).toBe(LIMITS.bytesPerDay)
  })
})

describe('address gate', () => {
  const ids = (n: number) => Array.from({ length: n }, (_, i) => i.toString(16).padStart(64, '0'))
  it('lets one address run a few machines a day, not unlimited', () => {
    let st = null as ReturnType<typeof gateAdmit>['state'] | null
    const verdicts: string[] = []
    for (const id of ids(LIMITS.machinesPerAddressPerDay + 2)) {
      const r = gateAdmit(st, 'machine', id, now)
      st = r.state
      verdicts.push(r.verdict)
    }
    expect(verdicts.filter((v) => v === 'ok')).toHaveLength(LIMITS.machinesPerAddressPerDay)
    expect(verdicts.at(-1)).toBe('too-many-machines')
    // A machine already seen today always gets back in (reconnects, a second phone).
    expect(gateAdmit(st, 'machine', ids(1)[0], now).verdict).toBe('ok')
    // Tomorrow the count starts over; the override raises it for an office.
    expect(gateAdmit(st, 'machine', ids(9)[8], now + 86_400_000).verdict).toBe('ok')
    expect(gateAdmit(null, 'machine', ids(9)[8], now, 50).verdict).toBe('ok')
  })
  it('bounds phones touching many rooms, and connection floods', () => {
    let st = null as ReturnType<typeof gateAdmit>['state'] | null
    let last = ''
    for (const id of ids(LIMITS.clientRoomsPerAddressPerDay + 1)) {
      const r = gateAdmit(st, 'client', id, now)
      st = r.state
      last = r.verdict
    }
    expect(last).toBe('too-many-rooms')
    let flood = null as ReturnType<typeof gateAdmit>['state'] | null
    let v = ''
    for (let i = 0; i <= LIMITS.connectsPerAddressPerMinute; i++) {
      const r = gateAdmit(flood, 'machine', ids(1)[0], now)
      flood = r.state
      v = r.verdict
    }
    expect(v).toBe('too-fast')
  })
  it('buckets IPv6 by /64 and compares secrets in constant time', () => {
    expect(addressKey('203.0.113.7')).toBe('203.0.113.7')
    expect(addressKey('2001:db8:1:2:aaaa:bbbb:cccc:dddd')).toBe(addressKey('2001:db8:1:2::1'))
    expect(addressKey('2001:db8:1:3::1')).not.toBe(addressKey('2001:db8:1:2::1'))
    expect(addressKey('::ffff:203.0.113.7')).toBe('203.0.113.7')
    expect(addressKey(null)).toBe('unknown')
    expect(safeEqual('abc', 'abc')).toBe(true)
    expect(safeEqual('abc', 'abd')).toBe(false)
    expect(safeEqual('abc', 'abcd')).toBe(false)
  })
})

describe('request caps (what Cloudflare actually bills)', () => {
  it('counts billed requests: incoming messages / 20 plus each admitted connection', async () => {
    const { room } = await authedRoom() // the Mac's auth = 1 connection
    expect(room.requests).toBe(LIMITS.requestsPerConnect)
    const phone = new FakeSocket()
    const id = room.clientConnected(phone)! // + 1 connection
    for (let i = 0; i < 40; i++) {
      room.clientFrame(id, 'x')
      now += 20 // stay under the per-second rate
    }
    expect(room.requests).toBe(2 * LIMITS.requestsPerConnect + Math.ceil(40 / LIMITS.messagesPerRequest))
    room.messagesPerRequest = 1 // the careful setting
    expect(room.requests).toBe(2 * LIMITS.requestsPerConnect + 40)
  })

  it('a stranger failing the challenge costs the machine nothing', async () => {
    const room = new Room(machineId, machineIdToKey(machineId)!, hooks)
    for (let i = 0; i < 5; i++) {
      const s = new FakeSocket()
      room.machineConnected(s)
      await room.machineFrame(s, JSON.stringify({ t: 'auth', sig: b64(new Uint8Array(64)) }))
    }
    expect(room.requests).toBe(0)
  })

  it('stops a machine at its request budget, and refuses its Mac and phones until tomorrow', async () => {
    const { room, mac } = await authedRoom()
    room.restoreQuota({ ...room.usage, p2mMsgs: LIMITS.requestsPerDay * LIMITS.messagesPerRequest })
    const phone = new FakeSocket()
    expect(room.clientConnected(phone)).toBeNull()
    expect(phone.closed?.code).toBe(CLOSE.quota)
    expect(mac.closed?.code).toBe(CLOSE.quota)
    now += 86_400_000
    const { room: r2 } = await authedRoom()
    expect(r2.hasMachine).toBe(true)
  })

  it('Plus gets ten times the requests', () => {
    const r = new Room(machineId, machineIdToKey(machineId)!, hooks)
    expect(r.requestLimit).toBe(LIMITS.requestsPerDay)
    r.setEntitlement({ tier: 'plus', until: now + 1e9, source: 'manual' })
    expect(r.requestLimit).toBe(LIMITS.requestsPerDayPlus)
  })

  it('shows ONE number in MB: whichever budget is further along, on the MB scale', async () => {
    const { room, mac } = await authedRoom()
    // Half the requests, almost no data → the bar is half full: 250 of 500 MB.
    room.restoreQuota({ ...room.usage, bytes: 1_000, m2pMsgs: (LIMITS.requestsPerDay / 2 - LIMITS.requestsPerConnect) * LIMITS.messagesPerRequest })
    expect(room.shownBytes).toBe(LIMITS.bytesPerDay / 2)
    // Lots of data, few requests → the real bytes show.
    room.restoreQuota({ ...room.usage, bytes: 400_000_000, m2pMsgs: 0 })
    expect(room.shownBytes).toBe(400_000_000)
    // The usage frame carries it as bytes/limit (what both apps already draw), plus the raw numbers.
    room.clientConnected(new FakeSocket())
    const u = mac.sent.map((t) => JSON.parse(t)).filter((f) => f.t === 'usage').at(-1)
    expect(u).toMatchObject({ bytes: 400_000_000, limit: LIMITS.bytesPerDay, dataBytes: 400_000_000, requestLimit: LIMITS.requestsPerDay })
    expect(typeof u.requests).toBe('number')
  })

  it('announces and saves at each 1% of the request budget, not per message', async () => {
    const saved: unknown[] = []
    const room = new Room(machineId, machineIdToKey(machineId)!, { ...hooks, saveQuota: (q) => saved.push(q) })
    const mac = new FakeSocket()
    room.adoptMachine(mac)
    room.adoptClient('c1', new FakeSocket())
    const perPct = (LIMITS.requestsPerDay / 100) * LIMITS.messagesPerRequest
    for (let i = 0; i < perPct * 3; i++) {
      room.clientFrame('c1', 'x')
      now += 20
    }
    expect(saved.length).toBeGreaterThanOrEqual(3)
    expect(saved.length).toBeLessThanOrEqual(4)
  })
})

describe('relay-wide daily safety', () => {
  it('hands requests to the relay-wide counter in batches, never twice', async () => {
    const { room } = await authedRoom()
    expect(room.takeUnreported(100)).toBe(0) // too few yet
    room.restoreQuota({ ...room.usage, p2mMsgs: 150 * LIMITS.messagesPerRequest })
    const first = room.takeUnreported(100)
    expect(first).toBe(0) // restored counts were already reported by the instance that saved them
    room.adoptClient('c9', new FakeSocket())
    for (let i = 0; i < 100 * LIMITS.messagesPerRequest; i++) {
      room.clientFrame('c9', 'x')
      now += 20
    }
    expect(room.takeUnreported(100)).toBe(100)
    expect(room.takeUnreported(1)).toBe(0)
  })

  it('stops FREE machines at 80% of the account allowance; paid ones keep going', async () => {
    expect(budgetState({ day: 'd', requests: 79_999 }, 100_000).busy).toBe(false)
    expect(budgetState({ day: 'd', requests: 100_000 * FREE_CUTOFF }, 100_000).busy).toBe(true)

    const { room: free, mac } = await authedRoom()
    free.setRelayBusy(utcDay(now))
    expect(mac.closed?.code).toBe(CLOSE.quota)
    const phone = new FakeSocket()
    expect(free.clientConnected(phone)).toBeNull()
    expect(phone.closed?.code).toBe(CLOSE.quota)

    const { room: paid, mac: paidMac } = await authedRoom()
    paid.setEntitlement({ tier: 'plus', until: now + 1e9, source: 'manual' })
    paid.setRelayBusy(utcDay(now))
    expect(paidMac.closed).toBeNull()
    expect(paid.clientConnected(new FakeSocket())).not.toBeNull()

    // A new day is a new allowance.
    now = nextUtcMidnight(now) + 1000
    const { room: tomorrow } = await authedRoom()
    tomorrow.setRelayBusy(utcDay(now - 86_400_000))
    expect(tomorrow.hasMachine).toBe(true)
  })
})

describe('a phone hears the true reason (B7, 2026-12-25)', () => {
  beforeEach(() => {
    now = 1_000_000
  })

  /** The host's storage, as the worker keeps it, and rooms that come and go around it. */
  function host() {
    const disk: { quota?: string; entitlement?: Entitlement | null } = {}
    const count = { writes: 0 }
    const start = (): Room => {
      const room = new Room(machineId, machineIdToKey(machineId)!, {
        ...hooks,
        saveQuota: (q) => {
          count.writes++
          disk.quota = JSON.stringify(q)
        },
        saveEntitlement: (e) => (disk.entitlement = e)
      })
      room.restoreEntitlement(disk.entitlement)
      room.restoreQuota(disk.quota ? (JSON.parse(disk.quota) as Quota) : null)
      return room
    }
    return { disk, count, start }
  }
  async function signIn(room: Room): Promise<FakeSocket> {
    const mac = new FakeSocket()
    room.machineConnected(mac)
    const sig = sign(null, Buffer.from(unb64(mac.last().nonce as string)), privateKey)
    await room.machineFrame(mac, JSON.stringify({ t: 'auth', sig: b64(new Uint8Array(sig)) }))
    return mac
  }
  function ring(room: Room): { code?: number; frame: Record<string, unknown> } {
    const phone = new FakeSocket()
    room.clientConnected(phone)
    return { code: phone.closed?.code, frame: phone.traffic.length ? phone.last() : {} }
  }
  /** The Mac sends the frame that would go over the day's data. */
  async function spendTheDay(room: Room): Promise<void> {
    room.restoreQuota({ day: utcDay(now), bytes: LIMITS.bytesPerDay - 5 })
    const mac = await signIn(room)
    await room.machineFrame(mac, 'x'.repeat(10))
    expect(mac.closed?.code).toBe(CLOSE.quota)
  }
  const LIMIT_REACHED = { code: CLOSE.quota, frame: { t: 'offline', reason: 'quota', tier: 'free', limit: LIMITS.bytesPerDay } }
  const ASLEEP = { code: CLOSE.offline, frame: { t: 'offline' } }

  it('data limit: still "limit reached" after the relay restarts, until midnight UTC', async () => {
    const { disk, start } = host()
    const room = start()
    await spendTheDay(room)
    expect(ring(room)).toMatchObject(LIMIT_REACHED)
    expect(ring(start())).toMatchObject(LIMIT_REACHED)
    // The kept count alone cannot tell: the frame that went over the limit was never counted.
    expect((JSON.parse(disk.quota!) as Quota).bytes).toBeLessThan(LIMITS.bytesPerDay)
    expect(ring(start())).toMatchObject(LIMIT_REACHED)
    now += 86_400_000
    expect(ring(start())).toEqual(ASLEEP)
  })

  it('request limit: also when what was saved comes from a relay that kept no mark', () => {
    const { disk, start } = host()
    disk.quota = JSON.stringify({ day: utcDay(now), bytes: 10, p2mMsgs: LIMITS.requestsPerDay * LIMITS.messagesPerRequest })
    expect(ring(start())).toMatchObject(LIMIT_REACHED)
  })

  it('the relay itself full: says so, before and after a restart', async () => {
    const { start } = host()
    const room = start()
    await signIn(room)
    room.setRelayBusy(utcDay(now))
    const full = { code: CLOSE.quota, frame: { t: 'offline', reason: 'quota', cause: 'relay-full', tier: 'free' } }
    expect(ring(room)).toEqual(full)
    expect(ring(start())).toEqual(full)
  })

  it('a Mac let back in and then asleep is offline, not at its limit', async () => {
    const { start } = host()
    const room = start()
    await spendTheDay(room)
    // Under the limit by a hair, so its next sign-in is accepted.
    const back = await signIn(room)
    expect(back.last()).toEqual({ t: 'ok' })
    room.machineClosed(back)
    expect(ring(room)).toEqual(ASLEEP)
    expect(ring(start())).toEqual(ASLEEP)
  })

  it.each([
    ['a plan bought', (r: Room) => r.setEntitlement({ tier: 'plus', until: now + 86_400_000, source: 'apple' })],
    // The worker deletes what it stored, then this.
    ['the count cleared', (r: Room, disk: { quota?: string }) => (delete disk.quota, r.clearQuota())]
  ])('%s opens it, across a restart too', async (_n, open) => {
    const { disk, start } = host()
    const room = start()
    await spendTheDay(room)
    const again = start()
    open(again, disk)
    expect(ring(again)).toEqual(ASLEEP)
    expect(ring(start())).toEqual(ASLEEP)
  })

  it('a Mac that is only asleep stays "offline" after a restart', async () => {
    const { start } = host()
    const room = start()
    room.machineClosed(await signIn(room))
    expect(ring(start())).toEqual(ASLEEP)
  })

  it('writes the mark once, not for every phone that asks', async () => {
    const { count, start } = host()
    const room = start()
    for (let i = 0; i < 20; i++) {
      room.setRelayBusy(utcDay(now))
      ring(room)
    }
    expect(count.writes).toBe(1)
  })
})
