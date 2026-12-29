import { DurableObject } from 'cloudflare:workers'
import { Room, route, machineIdToKey, isAllowed, CLOSE, type Socket, type RoomHooks, type Quota, type Entitlement } from './core'
import { parseEntitlement, byteLength, safeEqual, addressKey, gateAdmit, budgetState, nextUtcMidnight, LIMITS, type GateState } from './core'
import { makePusherWith, readPushConfig } from './push'
import { createPlusHandler, type PlusConfig } from './plus/server'
import type { Store } from './plus/store'
import { APPLE_ROOT_G3_B64 } from './plus/apple-root'
import { b64 } from './plus/x509'

/**
 * The relay as a Cloudflare Worker: one Durable Object per machine id, using
 * the WebSocket Hibernation API so an idle room costs nothing.
 */

export interface Env {
  ROOMS: DurableObjectNamespace<MachineRoom>
  /** Superagent Plus: which machine each Apple subscription belongs to. */
  PLUS_INDEX: DurableObjectNamespace<PlusIndex>
  /** Plus (public config, wrangler.toml [vars]). */
  APPLE_BUNDLE_ID?: string
  PLUS_PRODUCT_IDS?: string
  APPLE_ALLOW_SANDBOX?: string
  /** Plus for the Mac (optional secrets; without them /plus/stripe/* answers 404). */
  STRIPE_WEBHOOK_SECRET?: string
  STRIPE_SECRET_KEY?: string
  STRIPE_PRICE_ID?: string
  STRIPE_SUCCESS_URL?: string
  STRIPE_CANCEL_URL?: string
  /** Per-address admission (see AddressGate). Optional so an older deployment keeps working. */
  GATES?: DurableObjectNamespace<AddressGate>
  /** Different machine ids one address may connect as a machine per UTC day (default LIMITS.machinesPerAddressPerDay). */
  RELAY_MACHINES_PER_ADDRESS?: string
  APNS_KEY?: string
  APNS_KEY_ID?: string
  APNS_TEAM_ID?: string
  APNS_BUNDLE_ID?: string
  /** Relay-wide daily counter of billed requests (see RelayBudget). Optional so an older deployment keeps working. */
  BUDGET?: DurableObjectNamespace<RelayBudget>
  /** The account's daily Durable Object request allowance (Cloudflare free plan: 100000). */
  RELAY_DAILY_REQUEST_BUDGET?: string
  /** Incoming WebSocket messages per billed request (Cloudflare documents 20; set 1 to be maximally careful). */
  RELAY_MESSAGES_PER_REQUEST?: string
  /** Optional: only these machine ids (or ≥8-char prefixes) may use this relay. */
  RELAY_ALLOWED_MACHINES?: string
  /**
   * Lets `POST /admin/quota/<machineId>` clear today's byte count, and
   * `POST /admin/entitlement/<machineId>` grant or revoke the paid tier (the
   * payment webhooks call it; see docs/PLUS.md).
   */
  RELAY_ADMIN_TOKEN?: string
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url)
    if (url.pathname === '/healthz') {
      return Response.json({ ok: true, push: !!readPushConfig(env as unknown as Record<string, string | undefined>) })
    }
    // Clear a machine's daily byte count. Guarded by a secret, because anyone
    // who could call it freely could also erase the guardrail. Exists so a
    // budget spent by a bug is recoverable before midnight UTC.
    if (url.pathname.startsWith('/admin/quota/')) {
      const token = request.headers.get('x-admin-token') ?? ''
      const want = env.RELAY_ADMIN_TOKEN ?? ''
      if (!want || !safeEqual(token, want)) return new Response('unauthorized', { status: 401 })
      if (request.method !== 'POST') return new Response('POST only', { status: 405 })
      const machineId = url.pathname.slice('/admin/quota/'.length)
      if (!/^[0-9a-f]{64}$/.test(machineId)) return new Response('bad machine id', { status: 400 })
      const room = env.ROOMS.get(env.ROOMS.idFromName(machineId))
      return room.fetch(new Request('https://relay.internal/reset-quota', { method: 'POST' }))
    }
    if (url.pathname.startsWith('/admin/entitlement/')) {
      const token = request.headers.get('x-admin-token') ?? ''
      const want = env.RELAY_ADMIN_TOKEN ?? ''
      if (!want || !safeEqual(token, want)) return new Response('unauthorized', { status: 401 })
      if (request.method !== 'POST') return new Response('POST only', { status: 405 })
      const machineId = url.pathname.slice('/admin/entitlement/'.length)
      if (!/^[0-9a-f]{64}$/.test(machineId)) return new Response('bad machine id', { status: 400 })
      const body = await request.text()
      const room = env.ROOMS.get(env.ROOMS.idFromName(machineId))
      return room.fetch(new Request('https://relay.internal/set-entitlement', { method: 'POST', body }))
    }
    // Superagent Plus: the purchase checker lives in this same Worker, no separate host.
    if (url.pathname.startsWith('/plus/')) return plusHandler(env)(new Request(new URL(url.pathname.slice('/plus'.length) + url.search, url.origin), request))
    const target = route(url.pathname)
    if (!target) return new Response('not found', { status: 404 })
    if (!isAllowed(target.machineId, env.RELAY_ALLOWED_MACHINES)) {
      return new Response('this relay only serves machines on its allowlist', { status: 403 })
    }
    if (request.headers.get('Upgrade') !== 'websocket') {
      return new Response('expected websocket', { status: 426 })
    }
    // Admission by address BEFORE a room exists: minting machine ids must not mint budgets.
    if (env.GATES) {
      const ip = addressKey(request.headers.get('CF-Connecting-IP'))
      const q = new URLSearchParams({ role: target.role, m: target.machineId, max: env.RELAY_MACHINES_PER_ADDRESS ?? '' })
      const gate = env.GATES.get(env.GATES.idFromName(ip))
      const verdict = (await (await gate.fetch(`https://gate.internal/admit?${q}`)).text()) as string
      if (verdict !== 'ok') {
        return new Response(`refused: ${verdict}`, { status: 429, headers: { 'retry-after': '3600' } })
      }
    }
    // The whole relay's day: when the shared allowance is nearly gone the room
    // turns FREE machines away (paid ones keep working until Cloudflare's own limit).
    const busy = await relayBusyDay(env)
    const forward = busy ? new Request(request, { headers: withHeader(request.headers, 'x-relay-busy', busy) }) : request
    const id = env.ROOMS.idFromName(target.machineId)
    return env.ROOMS.get(id).fetch(forward)
  }
}

function withHeader(h: Headers, k: string, v: string): Headers {
  const out = new Headers(h)
  out.set(k, v)
  return out
}

function dailyRequestBudget(env: Env): number {
  const n = Number(env.RELAY_DAILY_REQUEST_BUDGET)
  return Number.isFinite(n) && n > 0 ? n : 100_000
}

/**
 * The UTC day the relay is "full for free machines", or ''. Read through the
 * Cache API for a minute at a time, so checking it costs no Durable Object
 * request on almost every connection.
 */
async function relayBusyDay(env: Env): Promise<string> {
  if (!env.BUDGET) return ''
  const key = new Request('https://relay.internal/budget-state')
  const cache = (globalThis as unknown as { caches?: { default: Cache } }).caches?.default
  const hit = await cache?.match(key)
  let state: { day: string; busy: boolean }
  if (hit) state = await hit.json()
  else {
    const stub = env.BUDGET.get(env.BUDGET.idFromName('global'))
    state = await (await stub.fetch(`https://budget.internal/state?budget=${dailyRequestBudget(env)}`)).json()
    await cache?.put(key, new Response(JSON.stringify(state), { headers: { 'cache-control': 'max-age=60' } }))
  }
  return state.busy ? state.day : ''
}

/** The Plus checker for one request: Apple/Stripe checks here, the grant goes straight to the machine's room. */
function plusHandler(env: Env): (req: Request) => Promise<Response> {
  const index = env.PLUS_INDEX.get(env.PLUS_INDEX.idFromName('index'))
  const store: Store = {
    get: async (k) => {
      const r = await index.fetch(`https://plus.internal/?k=${encodeURIComponent(k)}`)
      return r.status === 200 ? await r.text() : undefined
    },
    set: async (k, v) => {
      await index.fetch(`https://plus.internal/?k=${encodeURIComponent(k)}`, { method: 'PUT', body: v })
    }
  }
  const st = env.STRIPE_WEBHOOK_SECRET && env.STRIPE_SECRET_KEY && env.STRIPE_PRICE_ID && env.STRIPE_SUCCESS_URL && env.STRIPE_CANCEL_URL
  const cfg: PlusConfig = {
    apple: {
      bundleId: env.APPLE_BUNDLE_ID ?? '',
      productIds: (env.PLUS_PRODUCT_IDS ?? '').split(',').filter(Boolean),
      allowSandbox: env.APPLE_ALLOW_SANDBOX === '1',
      rootDer: b64.decode(APPLE_ROOT_G3_B64)
    },
    stripe: st
      ? { webhookSecret: env.STRIPE_WEBHOOK_SECRET!, secretKey: env.STRIPE_SECRET_KEY!, priceId: env.STRIPE_PRICE_ID!, successUrl: env.STRIPE_SUCCESS_URL!, cancelUrl: env.STRIPE_CANCEL_URL! }
      : undefined
  }
  return createPlusHandler(cfg, {
    store,
    now: () => Date.now(),
    fetch: (u, i) => fetch(u, i),
    grant: async (machineId, grant) => {
      const room = env.ROOMS.get(env.ROOMS.idFromName(machineId))
      const r = await room.fetch(new Request('https://relay.internal/set-entitlement', { method: 'POST', body: JSON.stringify(grant) }))
      if (!r.ok) throw new Error(`relay refused the entitlement (${r.status})`)
    }
  })
}

/** One small Durable Object that remembers which machine an Apple subscription belongs to. */
export class PlusIndex extends DurableObject<Env> {
  async fetch(request: Request): Promise<Response> {
    const k = new URL(request.url).searchParams.get('k') ?? ''
    if (!k) return new Response('bad key', { status: 400 })
    if (request.method === 'PUT') {
      await this.ctx.storage.put(k, await request.text())
      return new Response('ok')
    }
    const v = await this.ctx.storage.get<string>(k)
    return v === undefined ? new Response('', { status: 404 }) : new Response(v)
  }
}

interface Attachment {
  role: 'machine' | 'client'
  clientId?: string
  /** Set once the machine's signature checked out; survives hibernation. */
  authed?: boolean
  /** Monotonic authentication time, so socket enumeration order never picks the winner. */
  authenticatedAt?: number
  /** A close handshake may never finish; this socket must never be adopted again. */
  replaced?: boolean
  /** The phone's address, for the per-address cap after a rebuild. */
  address?: string
}

export class MachineRoom extends DurableObject<Env> {
  private room: Room | null = null
  private machineId = ''
  private quotaLoaded = false
  private lastAuthenticatedAt = 0

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env)
    // The Mac's keepalive is answered by Cloudflare without waking this object:
    // an idle Mac then costs no requests at all (it used to be ~3,500 a day).
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('{"t":"ping"}', '{"t":"pong"}'))
  }

  /** Adds this room's new requests to the relay-wide counter, in batches; obeys "full". */
  private report(room: Room, min = 100): void {
    const n = room.takeUnreported(min)
    if (!n || !this.env.BUDGET) return
    const stub = this.env.BUDGET.get(this.env.BUDGET.idFromName('global'))
    const budget = dailyRequestBudget(this.env)
    this.ctx.waitUntil(
      stub
        .fetch(`https://budget.internal/add?n=${n}&budget=${budget}`, { method: 'POST' })
        .then((r) => r.json() as Promise<{ day: string; busy: boolean }>)
        .then((s) => {
          if (s.busy) room.setRelayBusy(s.day)
        })
        .catch(() => {})
    )
  }

  /**
   * The machine this object serves. The object is created by
   * idFromName(machineId), so the name survives every eviction — a fresh
   * instance must not depend on having seen the original request.
   */
  private machineIdFor(hint?: string): string {
    return this.machineId || hint || this.ctx.id.name || ''
  }

  private ensureRoom(hint?: string): Room | null {
    if (this.room) return this.room
    const machineId = this.machineIdFor(hint)
    const key = machineIdToKey(machineId)
    if (!key) return null
    this.machineId = machineId
    const env = this.env
    const cfg = readPushConfig(env as unknown as Record<string, string | undefined>)
    const hooks: RoomHooks = {
      verify: async (publicKey, message, signature) => {
        const k = await crypto.subtle.importKey('raw', publicKey, { name: 'Ed25519' }, false, ['verify'])
        return crypto.subtle.verify('Ed25519', k, signature, message)
      },
      randomNonce: () => crypto.getRandomValues(new Uint8Array(new ArrayBuffer(32))),
      now: () => Date.now(),
      push: cfg ? makePusherWith(cfg, crypto.subtle, (u, i) => fetch(u, i)) : undefined,
      // Once per MB, so a day's count survives eviction without a write per frame.
      saveQuota: (q) => void this.ctx.storage.put('quota', q),
      saveEntitlement: (e) => void (e ? this.ctx.storage.put('entitlement', e) : this.ctx.storage.delete('entitlement'))
    }
    this.room = new Room(machineId, key, hooks)
    const ratio = Number(env.RELAY_MESSAGES_PER_REQUEST)
    if (Number.isFinite(ratio) && ratio >= 1) this.room.messagesPerRequest = ratio
    // Sockets that outlived the object (hibernation) re-attach to the fresh
    // Room from their attachments — the machine without a new challenge, since
    // it was recorded as authenticated when it passed the first one.
    const sockets = this.ctx.getWebSockets().map((ws) => ({
      ws, att: ws.deserializeAttachment() as Attachment | null
    }))
    const candidates = sockets.filter(({ att }) => att?.role === 'machine' && att.authed && !att.replaced)
    const authTime = (att: Attachment | null): number =>
      Number.isFinite(att?.authenticatedAt) ? att!.authenticatedAt! : 0
    this.lastAuthenticatedAt = Math.max(0, ...candidates.map(({ att }) => authTime(att)))
    const newest = candidates.filter(({ att }) => authTime(att) === this.lastAuthenticatedAt)
    // Old attachments have no ordering information. Keep a sole legacy machine,
    // but require reconnect if several tie rather than randomly reviving a dead one.
    const winner = newest.length === 1 ? newest[0].ws : null
    for (const { ws, att } of sockets) {
      if (!att) continue
      if (att.role === 'machine') {
        if (ws === winner) this.room.adoptMachine(wrap(ws))
        else if (att.authed || att.replaced) wrap(ws).close(CLOSE.replaced, 'replaced; reconnect')
        else wrap(ws).close(CLOSE.unauthorized, 'auth interrupted, reconnect')
      } else if (att.clientId) {
        this.room.adoptClient(att.clientId, wrap(ws), att.address)
      }
    }
    // Clients that were attached while no machine survived get the honest answer.
    if (!this.room.hasMachine) {
      for (const ws of this.ctx.getWebSockets()) {
        const att = ws.deserializeAttachment() as Attachment | null
        if (att?.role === 'client') ws.close(CLOSE.machineGone, 'machine disconnected')
      }
    }
    return this.room
  }

  /** Today's byte count, read once per object lifetime before any frame is charged. */
  private async hydrate(room: Room): Promise<void> {
    if (this.quotaLoaded) return
    this.quotaLoaded = true
    // The plan first: how much of the day is used is measured against it.
    room.restoreEntitlement((await this.ctx.storage.get<Entitlement>('entitlement')) ?? null)
    room.restoreQuota((await this.ctx.storage.get<Quota>('quota')) ?? null)
  }

  async fetch(request: Request): Promise<Response> {
    if (new URL(request.url).pathname === '/reset-quota') {
      await this.ctx.storage.delete('quota')
      this.quotaLoaded = true
      this.room?.clearQuota()
      return Response.json({ ok: true, cleared: true })
    }
    if (new URL(request.url).pathname === '/set-entitlement') {
      const room = this.ensureRoom()
      if (!room) return new Response('bad machine id', { status: 400 })
      await this.hydrate(room)
      const parsed = parseEntitlement(await request.text())
      if (parsed === 'bad') return new Response('bad entitlement', { status: 400 })
      room.setEntitlement(parsed)
      return Response.json({ ok: true, tier: room.tier, limit: room.dailyLimit })
    }
    const target = route(new URL(request.url).pathname)
    if (!target) return new Response('not found', { status: 404 })
    const room = this.ensureRoom(target.machineId)
    if (!room) return new Response('bad machine id', { status: 400 })
    await this.hydrate(room)
    const busy = request.headers.get('x-relay-busy')
    if (busy) room.setRelayBusy(busy)
    const address = request.headers.get('CF-Connecting-IP') ?? undefined

    const pair = new WebSocketPair()
    const [client, server] = [pair[0], pair[1]]
    this.ctx.acceptWebSocket(server, [target.role])
    const sock = wrap(server)
    if (target.role === 'machine') {
      server.serializeAttachment({ role: 'machine' } satisfies Attachment)
      room.machineConnected(sock)
      // Auth deadline: alarms are the hibernation-safe timer.
      await this.ctx.storage.setAlarm(Date.now() + 11_000)
    } else {
      const id = room.clientConnected(sock, address)
      if (id) server.serializeAttachment({ role: 'client', clientId: id, address } satisfies Attachment)
    }
    this.report(room)
    return new Response(null, { status: 101, webSocket: client })
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const room = this.ensureRoom()
    const att = ws.deserializeAttachment() as Attachment | null
    if (!room) return
    await this.hydrate(room)
    const text = typeof message === 'string' ? message : new TextDecoder().decode(message)
    // What was really sent, not what the decoded string happens to measure.
    const wireBytes = typeof message === 'string' ? byteLength(message) : message.byteLength
    if (!att) return
    if (att.role === 'machine') {
      const sock = wrap(ws)
      // Only ensureRoom selects a surviving machine. A late frame from a
      // retired socket must not promote it over the authenticated replacement.
      if (att.replaced || (att.authed && !room.isMachine(sock))) {
        sock.close(CLOSE.replaced, 'replaced; reconnect')
        return
      }
      await room.machineFrame(sock, text, wireBytes)
      // Remember a successful auth on the socket itself, for the next wake.
      if (!att.authed && room.isMachine(sock)) {
        this.lastAuthenticatedAt = Math.max(Date.now(), this.lastAuthenticatedAt + 1)
        ws.serializeAttachment({ role: 'machine', authed: true, authenticatedAt: this.lastAuthenticatedAt } satisfies Attachment)
      }
    } else if (att.clientId) room.clientFrame(att.clientId, text, wireBytes)
    this.report(room)
  }

  async webSocketClose(ws: WebSocket): Promise<void> {
    // Even on a cold instance: the Mac must hear that its phone left.
    const room = this.ensureRoom()
    if (!room) return
    const att = ws.deserializeAttachment() as Attachment | null
    if (!att) return
    if (att.role === 'machine') room.machineClosed(wrap(ws))
    else if (att.clientId) room.clientClosed(att.clientId)
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    await this.webSocketClose(ws)
  }

  async alarm(): Promise<void> {
    this.ensureRoom()?.expirePendingAuth()
  }
}

/**
 * One object per address (IPv6 by /64). Remembers which machine ids connected from
 * it today and how fast it connects; the worker asks before it wakes any room.
 */
export class AddressGate extends DurableObject<Env> {
  async fetch(request: Request): Promise<Response> {
    const q = new URL(request.url).searchParams
    const role = q.get('role') === 'machine' ? 'machine' : 'client'
    const max = Number(q.get('max'))
    const prev = (await this.ctx.storage.get<GateState>('gate')) ?? null
    const { state, verdict } = gateAdmit(prev, role, q.get('m') ?? '', Date.now(), Number.isFinite(max) && max > 0 ? max : LIMITS.machinesPerAddressPerDay)
    await this.ctx.storage.put('gate', state)
    // Forget an address a full day after it was last seen: storage stays bounded
    // by the addresses active today, not every address that ever connected.
    if (prev?.day !== state.day) await this.ctx.storage.setAlarm(nextUtcMidnight(Date.now()) + 86_400_000)
    return new Response(verdict)
  }

  async alarm(): Promise<void> {
    await this.ctx.storage.deleteAll()
  }
}

/**
 * The relay-wide count of billed requests today. Rooms add to it in batches of
 * ~100 (1% overhead); the worker reads it through a one-minute cache.
 */
export class RelayBudget extends DurableObject<Env> {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url)
    const budget = Number(url.searchParams.get('budget')) || 100_000
    const day = new Date().toISOString().slice(0, 10)
    let st = (await this.ctx.storage.get<{ day: string; requests: number }>('day')) ?? { day, requests: 0 }
    if (st.day !== day) st = { day, requests: 0 }
    if (url.pathname === '/add') {
      const n = Number(url.searchParams.get('n'))
      if (Number.isFinite(n) && n > 0) st.requests += n
      await this.ctx.storage.put('day', st)
    }
    return Response.json(budgetState(st, budget))
  }
}

// The Room compares Socket identity, so each WebSocket must map to one wrapper.
const wrappers = new WeakMap<WebSocket, Socket>()
function wrap(ws: WebSocket): Socket {
  let w = wrappers.get(ws)
  if (!w) {
    w = {
      send: (text) => {
        try {
          ws.send(text)
        } catch (e) {
          console.log(`[room] send failed readyState=${ws.readyState}: ${(e as Error).message}`)
        }
      },
      close: (code, reason) => {
        // Persist revocation BEFORE asking the runtime to close: a dead peer can
        // remain in getWebSockets() across many hibernations without replying.
        const att = ws.deserializeAttachment() as Attachment | null
        if (att?.role === 'machine') {
          ws.serializeAttachment({ ...att, authed: false, replaced: att.replaced || code === CLOSE.replaced } satisfies Attachment)
        }
        try {
          ws.close(code, reason)
        } catch {
          /* already closed */
        }
      }
    }
    wrappers.set(ws, w)
  }
  return w
}
