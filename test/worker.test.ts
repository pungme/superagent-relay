import { describe, it, expect, vi } from 'vitest'
import { generateKeyPairSync, sign } from 'node:crypto'

vi.mock('cloudflare:workers', () => ({
  DurableObject: class {
    constructor(protected ctx: unknown, protected env: unknown) {}
  }
}))
vi.stubGlobal('WebSocketRequestResponsePair', class {})
// Node Response rejects 101, unlike Cloudflare's upgrade response.
vi.stubGlobal('Response', class extends Response {
  constructor(body: BodyInit | null, init: ResponseInit) {
    super(body, { ...init, status: init.status === 101 ? 200 : init.status })
  }
})

import { MachineRoom } from '../src/worker'
import { CLOSE } from '../src/core'

const { publicKey, privateKey } = generateKeyPairSync('ed25519')
const machineId = (publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(-32).toString('hex')
class Socket {
  sent: string[] = []
  closes: number[] = []
  readyState = 1
  constructor(public attachment: Record<string, unknown>) {}
  deserializeAttachment() { return structuredClone(this.attachment) }
  serializeAttachment(att: Record<string, unknown>) { this.attachment = structuredClone(att) }
  send(text: string) { this.sent.push(text) }
  // Deliberately retain dead sockets, just as a close handshake can remain pending.
  close(code: number) { this.closes.push(code) }
}
function rebuild(sockets: Socket[]) {
  const ctx = {
    id: { name: machineId }, getWebSockets: () => sockets,
    setWebSocketAutoResponse() {}, waitUntil() {},
    acceptWebSocket: (socket: Socket) => sockets.push(socket),
    storage: { get: async () => undefined, put: async () => {}, setAlarm: async () => {} }
  }
  return new MachineRoom(ctx as never, {} as never)
}
const ws = (s: Socket) => s as unknown as WebSocket

// Exercise the actual Worker host's reconstruction and event methods, with only
// Cloudflare's socket retention/storage API replaced by an in-memory local host.
describe('machine sockets surviving hibernation', () => {
  for (const reverse of [false, true]) {
    it(`keeps the newest authenticated machine, order reversed=${reverse}`, async () => {
      const old = new Socket({ role: 'machine', authed: true, authenticatedAt: 100 })
      const live = new Socket({ role: 'machine', authed: true, authenticatedAt: 200 })
      const phone = new Socket({ role: 'client', clientId: 'c1' })
      const sockets = reverse ? [live, phone, old] : [old, phone, live]
      for (let wake = 0; wake < 3; wake++) {
        const room = rebuild(sockets)
        await room.alarm()
        await room.webSocketClose(ws(old))
        await room.webSocketError(ws(old))
        await room.webSocketMessage(ws(old), '{"t":"ping"}')
        await room.webSocketMessage(ws(phone), `phone-${wake}`)
        await room.webSocketMessage(ws(live), JSON.stringify({ t: 'msg', c: 'c1', d: `mac-${wake}` }))
        expect(live.closes).toEqual([])
        expect(phone.closes).toEqual([])
        expect(live.sent).toContain(JSON.stringify({ t: 'msg', c: 'c1', d: `phone-${wake}` }))
        expect(phone.sent).toContain(`mac-${wake}`)
        expect(old.attachment).toMatchObject({ authed: false, replaced: true })
      }
    })
  }

  it('invalidates a replaced legacy socket before a delayed close handshake', async () => {
    const old = new Socket({ role: 'machine', authed: true })
    const phone = new Socket({ role: 'client', clientId: 'c1' })
    const live = new Socket({ role: 'machine' })
    const sockets = [old, phone]
    const host = rebuild(sockets)
    await host.alarm()
    vi.stubGlobal('WebSocketPair', class { 0 = new Socket({}); 1 = live })
    await host.fetch(new Request(`https://local/m/${machineId}`))
    const challenge = JSON.parse(live.sent[0])
    const sig = sign(null, Buffer.from(challenge.nonce, 'base64'), privateKey).toString('base64')
    await host.webSocketMessage(ws(live), JSON.stringify({ t: 'auth', sig }))
    expect(live.sent).toContain('{"t":"ok"}')
    expect(old.attachment).toMatchObject({ authed: false, replaced: true })
    expect(live.attachment.authenticatedAt).toEqual(expect.any(Number))
    const woke = rebuild([live, phone, old])
    await woke.alarm()
    await woke.webSocketError(ws(old))
    await woke.webSocketMessage(ws(phone), 'still attached')
    expect(live.sent).toContain(JSON.stringify({ t: 'msg', c: 'c1', d: 'still attached' }))
    expect(live.closes).toEqual([])
    expect(phone.closes).toEqual([])
  })

  it('adopts a single legacy authenticated socket', async () => {
    const legacy = new Socket({ role: 'machine', authed: true })
    const host = rebuild([legacy])
    await host.webSocketMessage(ws(legacy), '{"t":"ping"}')
    expect(legacy.sent).toContain('{"t":"pong"}')
    expect(legacy.closes).toEqual([])
  })

  it('prefers a dated connection over a legacy attachment in either order', async () => {
    for (const reverse of [false, true]) {
      const old = new Socket({ role: 'machine', authed: true })
      const live = new Socket({ role: 'machine', authed: true, authenticatedAt: 200 })
      const host = rebuild(reverse ? [live, old] : [old, live])
      await host.alarm()
      expect(live.closes).toEqual([])
      expect(old.attachment).toMatchObject({ authed: false, replaced: true })
    }
  })

  it('requires reconnect for ambiguous legacy machines instead of guessing', async () => {
    const machines = [new Socket({ role: 'machine', authed: true }), new Socket({ role: 'machine', authed: true })]
    await rebuild(machines).alarm()
    for (const machine of machines) {
      expect(machine.closes).toContain(CLOSE.replaced)
      expect(machine.attachment).toMatchObject({ authed: false, replaced: true })
    }
  })
  it('does not replace the live machine for an invalid authentication', async () => {
    const live = new Socket({ role: 'machine', authed: true, authenticatedAt: 200 })
    const bad = new Socket({ role: 'machine' })
    const host = rebuild([live])
    vi.stubGlobal('WebSocketPair', class { 0 = new Socket({}); 1 = bad })
    await host.fetch(new Request(`https://local/m/${machineId}`))
    await host.webSocketMessage(ws(bad), '{"t":"auth","sig":"invalid"}')
    expect(bad.closes).toContain(CLOSE.unauthorized)
    expect(bad.attachment.authed).not.toBe(true)
    expect(live.closes).toEqual([])
    await host.webSocketMessage(ws(live), '{"t":"ping"}')
    expect(live.sent).toContain('{"t":"pong"}')
  })

  it('revokes a dead socket even if its close call throws', async () => {
    const old = new Socket({ role: 'machine', authed: true, authenticatedAt: 100 })
    old.close = () => { throw new Error('transport gone') }
    const live = new Socket({ role: 'machine', authed: true, authenticatedAt: 200 })
    const host = rebuild([live, old])
    await host.alarm()
    expect(old.attachment).toMatchObject({ authed: false, replaced: true })
    expect(live.closes).toEqual([])
  })

})
