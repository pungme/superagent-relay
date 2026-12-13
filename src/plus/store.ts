/** Tiny key/value store: which machine an Apple subscription (originalTransactionId) belongs to. */
export interface Store {
  get(key: string): Promise<string | undefined>
  set(key: string, value: string): Promise<void>
}

export class MemoryStore implements Store {
  private m = new Map<string, string>()
  async get(k: string): Promise<string | undefined> {
    return this.m.get(k)
  }
  async set(k: string, v: string): Promise<void> {
    this.m.set(k, v)
  }
}
