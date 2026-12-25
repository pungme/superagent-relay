/**
 * The relay, independent of where it runs.
 *
 * One Room per machine id. The Mac holds a single authenticated socket; any
 * number of phones (up to a cap) attach as clients. The room forwards frames
 * between them verbatim — it never parses, stores or logs a payload. All it
 * knows is who is connected and how many bytes they push.
 *
 * Machine side wire format (JSON text frames):
 *   relay → mac   {t:"challenge", nonce}      first frame; answer within 10 s
 *   mac → relay   {t:"auth", sig}             base64 Ed25519 signature of nonce bytes
 *   relay → mac   {t:"ok"} | {t:"bye", reason}
 *   relay → mac   {t:"open", c}               a phone attached
 *   relay → mac   {t:"msg", c, d}             frame from phone c (d = opaque string)
 *   relay → mac   {t:"close", c}              phone c left
 *   mac → relay   {t:"msg", c, d}             frame to phone c
 *   mac → relay   {t:"close", c}              drop phone c
 *   mac → relay   {t:"push", ...}             ask the relay to send an APNs push (see push.ts)
 *   either        {t:"ping"} / {t:"pong"}
 *
 * Client side: raw text frames only. Whatever a phone sends is delivered to
 * the Mac as `d`; whatever the Mac sends for that client arrives as the raw
 * string. If no Mac is connected the phone gets {t:"offline"} and is closed.
 */

/** Bytes WebCrypto accepts on every host (never a SharedArrayBuffer view). */
export type Bytes = Uint8Array<ArrayBuffer>

export interface Socket {
  send(text: string): void
  close(code: number, reason: string): void
}

export interface RoomHooks {
  /** Ed25519 verification: raw 32-byte public key, message, signature. */
  verify(publicKey: Bytes, message: Bytes, signature: Bytes): Promise<boolean>
  randomNonce(): Bytes
  /** Handle a push request from the machine. Optional — relays without a key skip it. */
  push?(req: Record<string, unknown>): Promise<void>
  now(): number
  log?(line: string): void
  /** Persist the day's byte count (called at most once per MB relayed). */
  saveQuota?(q: Quota): void
  /** Persist the machine's paid entitlement (null = back to free). */
  saveEntitlement?(e: Entitlement | null): void
}

export const LIMITS = {
  maxFrameBytes: 1_048_576, // 1 MB — a screenshot fits, nothing bigger is expected
  maxClients: 8,
  /** Phones from one address in one room; keeps a stranger from filling the slots. */
  clientsPerAddress: 3,
  /**
   * A client is dead if it has not been heard from in this long.
   *
   * Phones ping every 25s, so a live one is never quiet for more than that. A
   * socket that dies without a close frame — the phone loses signal, changes
   * network, is put in a pocket — leaves an entry nothing ever removes, and
   * three of those from one address silently locked the real phone out with
   * "too many connections from this address". Four missed pings is dead.
   */
  clientStaleMs: 100_000,
  bytesPerSecond: 2_000_000, // per machine, both directions
  /**
   * Per machine per UTC day: a SECONDARY guard. Cloudflare does not bill relayed
   * bytes; what runs out is Durable Object requests (see requestsPerDay). This
   * only stops a genuinely huge data runaway. Normal use is tens of MB.
   */
  bytesPerDay: 500_000_000,
  /** The same guardrail for a machine with a paid entitlement ("Plus"). */
  bytesPerDayPlus: 5_000_000_000,
  authTimeoutMs: 10_000,
  /** The only thing a not-yet-authenticated socket may send is the signature: ~100 bytes. */
  maxPreAuthBytes: 2048,
  /** Sockets that may be waiting on their challenge at once (a stranger must not be able to evict the real Mac). */
  maxPendingAuth: 8,
  /** Frames per second per machine, both directions. Every frame is a billed Durable Object request. */
  messagesPerSecond: 100,
  messageBurst: 200,
  /**
   * How Cloudflare turns incoming WebSocket messages into billed Durable Object
   * requests: 20 messages = 1 request (documented for paid plans; the worker can
   * override it with RELAY_MESSAGES_PER_REQUEST). Outgoing messages are free.
   */
  messagesPerRequest: 20,
  /** Billed requests one admitted connection costs: the room's Durable Object plus the address gate's. */
  requestsPerConnect: 2,
  /**
   * THE main cap, per machine per UTC day, in billed Durable Object requests
   * (incoming messages / messagesPerRequest + connections × requestsPerConnect).
   * Free 2,000 ≈ 40,000 incoming messages: a phone open all day pinging every
   * 25 s is ~3,500 messages, a busy day of chatting and mirrors ~20,000.
   */
  requestsPerDay: 2_000,
  requestsPerDayPlus: 20_000,
  /**
   * Per address (IPv6 as its /64) and UTC day: how many DIFFERENT machine ids may
   * connect as a machine. A machine id is a free Ed25519 key, so without this one
   * script mints unlimited fresh 500 MB budgets. Enforced by the worker's
   * AddressGate (env RELAY_MACHINES_PER_ADDRESS overrides).
   */
  machinesPerAddressPerDay: 5,
  /** Different machine ids one address may attach to as a phone per day (stops room-creation spam). */
  clientRoomsPerAddressPerDay: 20,
  /** Connection attempts per address per minute. */
  connectsPerAddressPerMinute: 60
}

export type Tier = 'free' | 'plus'

/**
 * What a machine has paid for. Set by the relay's admin endpoint, which only the
 * payment webhooks (App Store Server Notifications, Stripe) call, never by a
 * client. `until` is the end of the paid period (ms since epoch); past it the
 * machine is free again without anyone having to cancel anything.
 */
export interface Entitlement {
  tier: 'plus'
  until: number
  source: 'apple' | 'stripe' | 'manual'
}

/** Bytes a machine has relayed today, as the host persists it across restarts. */
export interface Quota {
  /** UTC day as YYYY-MM-DD. */
  day: string
  bytes: number
  /** Machine → phones bytes (mirrors, transcripts, files). Optional: old saves lack it. */
  m2p?: number
  /** Phones → machine bytes (messages, taps, uploads). */
  p2m?: number
  /** Machine → relay messages today = Durable Object requests the Mac caused. */
  m2pMsgs?: number
  /** Phone → relay messages today = Durable Object requests the phones caused. */
  p2mMsgs?: number
  /** Admitted connections today (Mac and phones); each is a billed request of its own. */
  connects?: number
  /**
   * Set while the machine is shut out for the rest of the day, and why: its own budget, or the whole
   * relay's. Kept with the count, so a restarted relay still tells a phone the true reason: the count
   * alone cannot, as the frame that would have gone over the data limit is never counted.
   */
  locked?: 'budget' | 'relay-full'
}

const RELAY_FULL = 'the relay is full for today; back tomorrow (UTC)'

export const CLOSE = {
  offline: 4404,
  machineGone: 4410,
  unauthorized: 4401,
  tooMany: 4429,
  replaced: 4409,
  protocol: 4400,
  /** The machine used its day's byte budget; back tomorrow (UTC). */
  quota: 4413,
  /** Reused for "the relay's whole free allowance for today is nearly gone" (free machines only). */
  /** This relay only serves machines on its allowlist. */
  forbidden: 4403
} as const

interface Client {
  id: string
  socket: Socket
  address?: string
  /** When a frame last arrived from this client. See LIMITS.clientStaleMs. */
  lastSeen: number
}

export class Room {
  private mac: Socket | null = null
  private pending = new Map<Socket, { nonce: Bytes; deadline: number }>()
  private clients = new Map<string, Client>()
  private nextClient = 1
  // Token bucket for byte rate, per machine.
  private tokens = LIMITS.bytesPerSecond
  private msgTokens = LIMITS.messageBurst
  private lastRefill: number
  private quota: Quota = { day: '', bytes: 0 }
  private savedMb = 0
  /** Last whole percent of the request budget that was saved and announced. */
  private savedPct = 0
  /** Billed requests already handed to the host's relay-wide counter (see takeUnreported). */
  private reportedRequests = 0
  /** The UTC day the whole relay told free machines to stop (its daily allowance is nearly gone). */
  private busyDay = ''
  /** Messages per billed request; the host may override (LIMITS.messagesPerRequest). */
  messagesPerRequest = LIMITS.messagesPerRequest
  private entitlement: Entitlement | null = null

  constructor(
    readonly machineId: string,
    private publicKey: Bytes,
    private hooks: RoomHooks
  ) {
    this.lastRefill = hooks.now()
  }

  get hasMachine(): boolean {
    return this.mac !== null
  }
  get clientCount(): number {
    return this.clients.size
  }
  /** Today's relayed bytes for this machine (for the host to persist or show). */
  get usage(): Quota {
    return { ...this.quota }
  }
  /** The tier in force right now: an expired entitlement is free. */
  get tier(): Tier {
    return this.entitlement && this.entitlement.until > this.hooks.now() ? this.entitlement.tier : 'free'
  }
  /** Today's byte budget for this machine's tier. */
  get dailyLimit(): number {
    return this.tier === 'plus' ? LIMITS.bytesPerDayPlus : LIMITS.bytesPerDay
  }
  /** Billed Durable Object requests this machine caused today. */
  get requests(): number {
    const q = this.quota
    const msgs = (q.m2pMsgs ?? 0) + (q.p2mMsgs ?? 0)
    return Math.ceil(msgs / Math.max(1, this.messagesPerRequest)) + (q.connects ?? 0) * LIMITS.requestsPerConnect
  }
  /** Today's request budget for this machine's tier. */
  get requestLimit(): number {
    return this.tier === 'plus' ? LIMITS.requestsPerDayPlus : LIMITS.requestsPerDay
  }
  /**
   * The one number people see, in MB: "X MB of Y MB today". Enforcement is by
   * requests and bytes; this shows whichever is further along, on the MB scale,
   * so the bar fills up at the same moment the relay would stop.
   */
  get shownBytes(): number {
    const byRequests = Math.floor((this.requests / this.requestLimit) * this.dailyLimit)
    return Math.min(this.dailyLimit, Math.max(this.quota.bytes, byRequests))
  }
  get currentEntitlement(): Entitlement | null {
    return this.entitlement ? { ...this.entitlement } : null
  }

  /**
   * Grant, extend or revoke (null) the paid tier. A machine locked out today for
   * spending the free budget is let back in at once when the new budget has
   * room: someone who just paid must not wait for midnight.
   */
  setEntitlement(e: Entitlement | null): void {
    this.entitlement = e ? { ...e } : null
    this.hooks.saveEntitlement?.(this.entitlement)
    if (this.quota.bytes < this.dailyLimit && this.requests < this.requestLimit) this.setLocked(undefined)
    this.announceUsage()
  }

  /** Restore a persisted entitlement (host start-up). */
  restoreEntitlement(e: Entitlement | null | undefined): void {
    this.entitlement = e ? { ...e } : null
  }

  /** Restore a persisted count; anything from another day is ignored. */
  /**
   * Forget today's byte count. The budget is a guardrail against a runaway
   * client, not a bill — when the runaway has been fixed there has to be a way
   * back in before midnight UTC.
   */
  clearQuota(): void {
    this.quota = { day: utcDay(this.hooks.now()), bytes: 0, m2p: 0, p2m: 0, m2pMsgs: 0, p2mMsgs: 0, connects: 0 }
    this.savedMb = 0
    this.savedPct = 0
    this.reportedRequests = 0
  }

  /**
   * Requests not yet added to the relay-wide daily counter, once there are at
   * least `min` of them (batched so reporting costs ~1% extra). The host adds
   * the returned number to its counter.
   */
  takeUnreported(min: number): number {
    const n = this.requests - this.reportedRequests
    if (n < min) return 0
    this.reportedRequests += n
    return n
  }

  /**
   * The relay's own daily allowance (Cloudflare's, shared by everyone) is nearly
   * spent: free machines stop until 00:00 UTC so paid ones keep working.
   */
  setRelayBusy(day: string): void {
    this.busyDay = day
    if (this.isBusyForMe()) this.closeForQuota(RELAY_FULL, 'relay-full')
  }

  private isBusyForMe(): boolean {
    return this.tier === 'free' && this.busyDay === utcDay(this.hooks.now())
  }

  restoreQuota(q: Quota | null | undefined): void {
    if (q && q.day === utcDay(this.hooks.now())) {
      this.quota = { ...q }
      this.savedMb = Math.floor(q.bytes / 1_000_000)
      this.savedPct = Math.floor((this.requests * 100) / this.requestLimit)
      // What was saved was already counted relay-wide (or lost with the instance; never twice).
      this.reportedRequests = this.requests
    }
  }

  // --- machine ---------------------------------------------------------------

  /** A socket claiming to be the machine. Starts the challenge; nothing else yet. */
  machineConnected(socket: Socket): void {
    const nonce = this.hooks.randomNonce()
    // Anyone who knows a machine id (it is public) can open this socket. Each gets its
    // own challenge, so a stranger cannot overwrite the real Mac's, and the oldest
    // waiting socket is the one that goes when the table is full.
    while (this.pending.size >= LIMITS.maxPendingAuth) {
      const [oldest] = this.pending.keys()
      this.pending.delete(oldest)
      oldest.close(CLOSE.tooMany, 'too many unauthenticated sockets')
    }
    this.pending.set(socket, { nonce, deadline: this.hooks.now() + LIMITS.authTimeoutMs })
    socket.send(JSON.stringify({ t: 'challenge', nonce: b64(nonce) }))
  }

  /** Called by the host on a timer or before handling frames. */
  expirePendingAuth(): void {
    for (const [socket, p] of [...this.pending]) {
      if (this.hooks.now() <= p.deadline) continue
      this.pending.delete(socket)
      socket.close(CLOSE.unauthorized, 'auth timeout')
    }
  }

  /** `wireBytes`: the frame's real size when the host knows it (a binary frame); else UTF-8 length of the text. */
  async machineFrame(socket: Socket, text: string, wireBytes: number = byteLength(text)): Promise<void> {
    // Before authentication a socket is nobody: its one frame (the signature) is not
    // charged to the machine's budget, or a stranger who knows the public machine id
    // could spend the real Mac's day and lock it out.
    if (this.pending.has(socket)) {
      if (wireBytes > LIMITS.maxPreAuthBytes) {
        this.pending.delete(socket)
        socket.close(CLOSE.protocol, 'frame too large before authentication')
        return
      }
      await this.finishAuth(socket, text)
      return
    }
    if (socket !== this.mac) {
      socket.close(CLOSE.unauthorized, 'not authenticated')
      return
    }
    if (this.overDailyBudget(wireBytes)) {
      this.closeForQuota()
      return
    }
    if (!this.charge(wireBytes, 'm2p')) return // over budget or too fast: drop silently
    let frame: { t?: string; c?: string; d?: unknown }
    try {
      frame = JSON.parse(text)
    } catch {
      return
    }
    switch (frame.t) {
      case 'msg': {
        const client = frame.c ? this.clients.get(frame.c) : undefined
        if (client && typeof frame.d === 'string') client.socket.send(frame.d)
        return
      }
      case 'close': {
        const client = frame.c ? this.clients.get(frame.c) : undefined
        if (client) {
          this.clients.delete(client.id)
          client.socket.close(1000, 'closed by machine')
        }
        return
      }
      case 'ping':
        socket.send('{"t":"pong"}')
        return
      case 'push':
        if (this.hooks.push) {
          this.hooks.push(frame as Record<string, unknown>).catch((e) =>
            this.hooks.log?.(`push failed: ${(e as Error).message}`)
          )
        }
        return
      default:
        return
    }
  }

  private async finishAuth(socket: Socket, text: string): Promise<void> {
    const pending = { socket, nonce: this.pending.get(socket)!.nonce }
    let frame: { t?: string; sig?: string }
    try {
      frame = JSON.parse(text)
    } catch {
      frame = {}
    }
    let ok = false
    if (frame.t === 'auth' && typeof frame.sig === 'string') {
      try {
        ok = await this.hooks.verify(this.publicKey, pending.nonce, unb64(frame.sig))
      } catch {
        ok = false
      }
    }
    this.pending.delete(socket)
    if (!ok) {
      pending.socket.close(CLOSE.unauthorized, 'bad signature')
      return
    }
    if (this.isBusyForMe()) {
      pending.socket.close(CLOSE.quota, RELAY_FULL)
      return
    }
    // Counted only once the signature checks out: a stranger's attempts must not spend this machine's day.
    this.noteConnect()
    if (this.overDailyBudget(0)) {
      pending.socket.close(CLOSE.quota, 'daily budget used up; back tomorrow (UTC)')
      this.setLocked('budget')
      return
    }
    this.setLocked(undefined) // back in: from here on, a Mac that is gone is just gone
    // A second Mac process (crashed one still lingering, or a restart) wins
    // over the old socket; the old one is told why.
    if (this.mac) this.mac.close(CLOSE.replaced, 'replaced by a newer connection')
    this.mac = pending.socket
    this.mac.send('{"t":"ok"}')
    // Phones that arrived before the Mac re-authenticated are announced now.
    for (const c of this.clients.values()) this.mac.send(JSON.stringify({ t: 'open', c: c.id }))
  }

  /** True if this socket is the authenticated machine. */
  isMachine(socket: Socket): boolean {
    return this.mac === socket
  }

  /**
   * Re-attach sockets that outlived the Room (a hibernating host rebuilt it).
   * No challenge: the host only adopts a machine it recorded as authenticated.
   */
  adoptMachine(socket: Socket): void {
    if (this.mac && this.mac !== socket) this.mac.close(CLOSE.replaced, 'replaced by a newer connection')
    this.mac = socket
  }

  adoptClient(id: string, socket: Socket, address?: string): void {
    // Fresh, not stale: waking from hibernation says nothing about whether this
    // phone is still there, and reaping the whole room on wake would be worse
    // than the leak. Its next ping — 25s at most — settles it either way.
    this.clients.set(id, { id, socket, address, lastSeen: this.hooks.now() })
    const n = Number(id.slice(1))
    if (Number.isFinite(n) && n >= this.nextClient) this.nextClient = n + 1
  }

  machineClosed(socket: Socket): void {
    this.pending.delete(socket)
    if (this.mac !== socket) return
    this.mac = null
    for (const c of this.clients.values()) c.socket.close(CLOSE.machineGone, 'machine disconnected')
    this.clients.clear()
  }

  // --- clients ---------------------------------------------------------------

  /** Returns the client id, or null if refused (socket already closed). */
  clientConnected(socket: Socket, address?: string): string | null {
    if (!this.mac) {
      // If the machine is absent because it used today's budget, say so — a
      // phone shown a generic "offline" reads it as "Mac asleep" and the
      // person walks over to wake a Mac that is wide awake and locked out.
      const over = this.overDailyBudget(0) // rolls the day over: yesterday's lock is gone
      if (this.quota.locked === 'relay-full') return this.refuseRelayFull(socket)
      if (this.quota.locked || over) {
        socket.send(JSON.stringify({ t: 'offline', reason: 'quota', tier: this.tier, bytes: this.dailyLimit, limit: this.dailyLimit }))
        socket.close(CLOSE.quota, 'daily byte budget used up; back tomorrow (UTC)')
        return null
      }
      socket.send('{"t":"offline"}')
      socket.close(CLOSE.offline, 'machine offline')
      return null
    }
    if (this.isBusyForMe()) return this.refuseRelayFull(socket)
    // Before any cap is enforced: a cap that counts dead entries is a lockout.
    this.sweepStaleClients()
    if (this.clients.size >= LIMITS.maxClients) {
      socket.close(CLOSE.tooMany, 'too many clients')
      return null
    }
    if (address) {
      let same = 0
      for (const c of this.clients.values()) if (c.address === address) same++
      if (same >= LIMITS.clientsPerAddress) {
        socket.close(CLOSE.tooMany, 'too many connections from this address')
        return null
      }
    }
    this.noteConnect()
    if (this.overDailyBudget(0)) {
      this.closeForQuota()
      socket.close(CLOSE.quota, 'daily budget used up; back tomorrow (UTC)')
      return null
    }
    const id = `c${this.nextClient++}`
    this.clients.set(id, { id, socket, address, lastSeen: this.hooks.now() })
    this.mac.send(JSON.stringify({ t: 'open', c: id }))
    this.announceUsage()
    return id
  }

  private refuseRelayFull(socket: Socket): null {
    socket.send(JSON.stringify({ t: 'offline', reason: 'quota', cause: 'relay-full', tier: this.tier }))
    socket.close(CLOSE.quota, RELAY_FULL)
    return null
  }

  clientFrame(id: string, text: string, wireBytes: number = byteLength(text)): void {
    if (!this.mac || !this.clients.has(id)) return
    this.clients.get(id)!.lastSeen = this.hooks.now()
    if (wireBytes > LIMITS.maxFrameBytes) {
      this.clients.get(id)!.socket.close(CLOSE.protocol, 'frame too large')
      this.clients.delete(id)
      this.mac.send(JSON.stringify({ t: 'close', c: id }))
      return
    }
    if (this.overDailyBudget(wireBytes)) {
      this.closeForQuota()
      return
    }
    if (!this.charge(wireBytes, 'p2m')) return
    this.mac.send(JSON.stringify({ t: 'msg', c: id, d: text }))
  }

  /**
   * Drop clients that have gone quiet.
   *
   * Nothing else ever removed them. A phone that vanishes without a close frame
   * left an entry in this map for the lifetime of the room, and the only thing
   * that cleared them was the Mac's own socket dropping — which is why "wake the
   * Mac up and it works again" was the reliable cure for a Mac that had never
   * been asleep.
   */
  private sweepStaleClients(): void {
    const cutoff = this.hooks.now() - LIMITS.clientStaleMs
    for (const c of [...this.clients.values()]) {
      if (c.lastSeen > cutoff) continue
      this.clients.delete(c.id)
      this.hooks.log?.(`${this.machineId.slice(0, 8)} dropped silent client ${c.id}`)
      try {
        c.socket.close(CLOSE.machineGone, 'no keepalive')
      } catch {
        // Already gone: the entry was the only thing left of it.
      }
      this.mac?.send(JSON.stringify({ t: 'close', c: c.id }))
    }
  }

  clientClosed(id: string): void {
    if (!this.clients.delete(id)) return
    this.mac?.send(JSON.stringify({ t: 'close', c: id }))
  }

  // --- limits ----------------------------------------------------------------

  /**
   * What today has cost, to whoever is connected. Sent once per megabyte and
   * when someone joins, so a phone and a Mac can both show it before the
   * budget runs out rather than discovering it as an outage.
   */
  private announceUsage(): void {
    const frame = JSON.stringify({
      t: 'usage',
      day: this.quota.day,
      // What the apps show ("X MB of Y MB"): the further-along of the two real budgets, in MB.
      bytes: this.shownBytes,
      limit: this.dailyLimit,
      dataBytes: this.quota.bytes,
      requests: this.requests,
      requestLimit: this.requestLimit,
      tier: this.tier,
      ...(this.entitlement && this.tier === 'plus' ? { until: this.entitlement.until } : {})
    })
    this.mac?.send(frame)
    for (const c of this.clients.values()) c.socket.send(frame)
  }

  private charge(bytes: number, dir: 'm2p' | 'p2m'): boolean {
    const now = this.hooks.now()
    const elapsed = Math.max(0, now - this.lastRefill) / 1000
    this.tokens = Math.min(LIMITS.bytesPerSecond, this.tokens + elapsed * LIMITS.bytesPerSecond)
    this.lastRefill = now
    this.msgTokens = Math.min(LIMITS.messageBurst, this.msgTokens + elapsed * LIMITS.messagesPerSecond)
    if (this.tokens < bytes || this.msgTokens < 1) return false
    this.tokens -= bytes
    this.msgTokens -= 1
    this.quota.bytes += bytes
    // Split by direction, so "how did we burn 50MB overnight?" has an answer:
    // a fat m2p day is mirrors/transcripts going OUT, a fat p2m day is coming IN.
    this.quota[dir] = (this.quota[dir] ?? 0) + bytes
    // Count MESSAGES too, not just bytes: every incoming WebSocket message is a
    // Durable Object request, and that free-tier ceiling (100k/day) is what
    // actually bites first. m2pMsgs = frames the Mac sent (replies, mirror
    // frames); p2mMsgs = what phones sent (polls, taps, messages). This is the
    // number to watch for "how much DO are we using", split by side.
    const mk = dir === 'm2p' ? 'm2pMsgs' : 'p2mMsgs'
    this.quota[mk] = (this.quota[mk] ?? 0) + 1
    this.checkpoint()
    return true
  }

  /** Save and announce once per MB of data and once per 1% of the request budget. */
  private checkpoint(): void {
    const mb = Math.floor(this.quota.bytes / 1_000_000)
    const pct = Math.floor((this.requests * 100) / this.requestLimit)
    if (mb > this.savedMb || pct > this.savedPct) {
      this.savedMb = Math.max(this.savedMb, mb)
      this.savedPct = Math.max(this.savedPct, pct)
      this.hooks.saveQuota?.(this.usage)
      this.announceUsage()
    }
  }

  private noteConnect(): void {
    this.overDailyBudget(0) // rolls the day over
    this.quota.connects = (this.quota.connects ?? 0) + 1
    this.checkpoint()
  }

  /** Rolls the day over first; true if this frame would exceed today's budget. */
  private overDailyBudget(bytes: number): boolean {
    const day = utcDay(this.hooks.now())
    if (this.quota.day !== day) {
      this.quota = { day, bytes: 0, m2p: 0, p2m: 0, m2pMsgs: 0, p2mMsgs: 0, connects: 0 }
      this.savedMb = 0
      this.savedPct = 0
      this.reportedRequests = 0
    }
    return this.quota.bytes + bytes > this.dailyLimit || this.requests >= this.requestLimit
  }

  /** Mark (or unmark) today as closed for this machine. Written only when it changes. */
  private setLocked(why: Quota['locked']): void {
    this.overDailyBudget(0) // the mark belongs to today
    if (this.quota.locked === why) return
    this.quota.locked = why
    this.hooks.saveQuota?.(this.usage)
  }

  /** Everyone is told the same thing; the Mac's reconnects fail the same way until tomorrow. */
  private closeForQuota(reason = 'daily budget used up; back tomorrow (UTC)', why: Quota['locked'] = 'budget'): void {
    this.setLocked(why)
    this.hooks.log?.(`${this.machineId.slice(0, 8)} ${reason}`)
    for (const c of this.clients.values()) c.socket.close(CLOSE.quota, reason)
    this.clients.clear()
    this.mac?.close(CLOSE.quota, reason)
    this.mac = null
    for (const socket of this.pending.keys()) socket.close(CLOSE.quota, reason)
    this.pending.clear()
  }
}

/** Real size on the wire. `string.length` counts UTF-16 units: CJK is 3 bytes each, emoji 4 bytes for 2 units. */
export function byteLength(text: string): number {
  return new TextEncoder().encode(text).length
}

/** Constant-time string comparison for secrets. */
export function safeEqual(a: string, b: string): boolean {
  const x = new TextEncoder().encode(a)
  const y = new TextEncoder().encode(b)
  let d = x.length ^ y.length
  for (let i = 0; i < Math.max(x.length, y.length); i++) d |= (x[i] ?? 0) ^ (y[i] ?? 0)
  return d === 0
}

/** The bucket an address counts in: IPv4 as is, IPv6 by its /64 (one household, not one temporary address). */
export function addressKey(ip: string | null | undefined): string {
  const a = (ip ?? '').trim().toLowerCase()
  if (!a) return 'unknown'
  if (!a.includes(':')) return a
  const v4 = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(a)
  if (v4) return v4[1]
  const [head, tail = ''] = a.split('::')
  const h = head ? head.split(':') : []
  const t = tail ? tail.split(':') : []
  const groups = a.includes('::') ? [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t] : h
  return groups.slice(0, 4).map((g) => g.padStart(4, '0')).join(':') + '::/64'
}

/** What an AddressGate remembers about one address. */
export interface GateState {
  day: string
  machines: string[]
  clientRooms: string[]
  minute: number
  hits: number
}
export type GateVerdict = 'ok' | 'too-many-machines' | 'too-many-rooms' | 'too-fast'

/**
 * Per-address admission, so budgets cannot be multiplied by minting machine ids.
 * Pure: the host loads the state, calls this, stores the returned state.
 */
export function gateAdmit(
  prev: GateState | null | undefined,
  role: 'machine' | 'client',
  machineId: string,
  now: number,
  machinesPerDay: number = LIMITS.machinesPerAddressPerDay
): { state: GateState; verdict: GateVerdict } {
  const day = utcDay(now)
  const minute = Math.floor(now / 60_000)
  const st: GateState =
    prev && prev.day === day
      ? { ...prev, machines: [...prev.machines], clientRooms: [...prev.clientRooms] }
      : { day, machines: [], clientRooms: [], minute, hits: 0 }
  if (st.minute !== minute) {
    st.minute = minute
    st.hits = 0
  }
  st.hits++
  if (st.hits > LIMITS.connectsPerAddressPerMinute) return { state: st, verdict: 'too-fast' }
  const list = role === 'machine' ? st.machines : st.clientRooms
  if (!list.includes(machineId)) {
    if (role === 'machine' && list.length >= machinesPerDay) return { state: st, verdict: 'too-many-machines' }
    if (role === 'client' && list.length >= LIMITS.clientRoomsPerAddressPerDay) return { state: st, verdict: 'too-many-rooms' }
    list.push(machineId)
  }
  return { state: st, verdict: 'ok' }
}

/** Free machines are stopped at this share of the account's daily request allowance; paid ones use the rest. */
export const FREE_CUTOFF = 0.8

/** Is the relay full for free machines today? */
export function budgetState(st: { day: string; requests: number }, budget: number): { day: string; requests: number; budget: number; busy: boolean } {
  return { ...st, budget, busy: st.requests >= budget * FREE_CUTOFF }
}

export function nextUtcMidnight(ms: number): number {
  const d = new Date(ms)
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1)
}

/** YYYY-MM-DD in UTC. */
export function utcDay(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10)
}

/**
 * Whether a machine may use this relay. `list` is the RELAY_ALLOWED_MACHINES
 * setting: empty means open to all, otherwise comma/space-separated machine
 * ids (a prefix of at least 8 hex characters is enough to name one).
 */
export function isAllowed(machineId: string, list: string | undefined | null): boolean {
  const entries = (list ?? '')
    .split(/[\s,]+/)
    .map((e) => e.trim().toLowerCase())
    .filter((e) => e.length >= 8)
  if (!entries.length) return true
  return entries.some((e) => machineId.startsWith(e))
}

// --- helpers ---------------------------------------------------------------

export function b64(bytes: Uint8Array): string {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s)
}

export function unb64(s: string): Bytes {
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'))
  const out = new Uint8Array(new ArrayBuffer(bin.length))
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

/** A machine id is the hex of a raw 32-byte Ed25519 public key. */
export function machineIdToKey(id: string): Bytes | null {
  if (!/^[0-9a-f]{64}$/.test(id)) return null
  const out = new Uint8Array(new ArrayBuffer(32))
  for (let i = 0; i < 32; i++) out[i] = parseInt(id.slice(i * 2, i * 2 + 2), 16)
  return out
}

/** Route a request path: /m/<id> for machines, /c/<id> for clients. */
export function route(path: string): { role: 'machine' | 'client'; machineId: string } | null {
  const m = /^\/(m|c)\/([0-9a-f]{64})\/?$/.exec(path)
  if (!m) return null
  return { role: m[1] === 'm' ? 'machine' : 'client', machineId: m[2] }
}

/**
 * Reads the admin endpoint's JSON body: `{"tier":"free"}` revokes,
 * `{"tier":"plus","until":<ms>,"source":"apple"|"stripe"|"manual"}` grants.
 * Anything else is 'bad' — a typo must never silently grant or revoke.
 */
export function parseEntitlement(body: string): Entitlement | null | 'bad' {
  let j: { tier?: unknown; until?: unknown; source?: unknown }
  try {
    j = JSON.parse(body)
  } catch {
    return 'bad'
  }
  if (!j || typeof j !== 'object') return 'bad'
  if (j.tier === 'free') return null
  if (j.tier !== 'plus') return 'bad'
  if (typeof j.until !== 'number' || !Number.isFinite(j.until) || j.until <= 0) return 'bad'
  if (j.source !== 'apple' && j.source !== 'stripe' && j.source !== 'manual') return 'bad'
  return { tier: 'plus', until: j.until, source: j.source }
}
