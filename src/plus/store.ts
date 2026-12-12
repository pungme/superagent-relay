import { existsSync, readFileSync, writeFileSync } from 'node:fs'

/** Tiny key/value store: which machine an Apple subscription (originalTransactionId) belongs to. */
export interface Store {
  get(key: string): string | undefined
  set(key: string, value: string): void
}

export class MemoryStore implements Store {
  private m = new Map<string, string>()
  get(k: string) { return this.m.get(k) }
  set(k: string, v: string) { this.m.set(k, v) }
}

export class FileStore implements Store {
  private m: Record<string, string>
  constructor(private path: string) {
    this.m = existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : {}
  }
  get(k: string) { return this.m[k] }
  set(k: string, v: string) {
    this.m[k] = v
    writeFileSync(this.path, JSON.stringify(this.m))
  }
}
