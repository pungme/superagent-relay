import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import type { Store } from './store.js'

/** Node host only: a JSON file on a volume. The Worker host uses a Durable Object instead. */
export class FileStore implements Store {
  private m: Record<string, string>
  constructor(private path: string) {
    this.m = existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : {}
  }
  async get(k: string): Promise<string | undefined> {
    return this.m[k]
  }
  async set(k: string, v: string): Promise<void> {
    this.m[k] = v
    writeFileSync(this.path, JSON.stringify(this.m))
  }
}
