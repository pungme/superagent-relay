import { it, expect } from 'vitest'
import { generateKeyPairSync, sign } from 'node:crypto'
import { once } from 'node:events'
import { WebSocket } from 'ws'
import { startRelay } from '../src/node.js'
import { CLOSE } from '../src/core.js'

it('keeps the existing phone attached when a replacement Mac closes the old Node socket', async () => {
  const server = startRelay(0)
  await once(server, 'listening')
  const port = (server.address() as { port: number }).port
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const id = (publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(-32).toString('hex')
  const sockets: WebSocket[] = []
  function connect(role: 'm' | 'c') {
    const socket = new WebSocket(`ws://127.0.0.1:${port}/${role}/${id}`)
    sockets.push(socket)
    const queue: string[] = []
    let waiting: ((text: string) => void) | undefined
    socket.on('message', (data) => {
      const text = data.toString()
      if (text.startsWith('{"t":"usage"')) return
      if (waiting) { const resolve = waiting; waiting = undefined; resolve(text) }
      else queue.push(text)
    })
    return {
      socket,
      next: () => queue.length ? Promise.resolve(queue.shift()!) : new Promise<string>((resolve) => { waiting = resolve })
    }
  }
  async function machine() {
    const conn = connect('m')
    const challenge = JSON.parse(await conn.next())
    const sig = sign(null, Buffer.from(challenge.nonce, 'base64'), privateKey).toString('base64')
    conn.socket.send(JSON.stringify({ t: 'auth', sig }))
    expect(JSON.parse(await conn.next())).toEqual({ t: 'ok' })
    return conn
  }
  try {
    const old = await machine()
    const phone = connect('c')
    const opened = JSON.parse(await old.next())
    expect(opened.t).toBe('open')
    const oldClosed = once(old.socket, 'close')
    const live = await machine()
    expect(JSON.parse(await live.next())).toEqual(opened)
    expect((await oldClosed)[0]).toBe(CLOSE.replaced)
    expect(phone.socket.readyState).toBe(WebSocket.OPEN)
    phone.socket.send('phone after old close')
    expect(JSON.parse(await live.next())).toEqual({ t: 'msg', c: opened.c, d: 'phone after old close' })
    const payload = 'opaque-long-frame:'.repeat(10_000)
    live.socket.send(JSON.stringify({ t: 'msg', c: opened.c, d: payload }))
    expect(await phone.next()).toBe(payload)
    expect(live.socket.readyState).toBe(WebSocket.OPEN)
  } finally {
    await Promise.all(sockets.map(async (socket) => {
      if (socket.readyState === WebSocket.CLOSED) return
      const ended = once(socket, 'close')
      socket.terminate()
      await ended
    }))
    await new Promise<void>((resolve) => server.close(() => resolve()))
  }
})
