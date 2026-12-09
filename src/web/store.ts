// SPDX-License-Identifier: AGPL-3.0-only
// IndexedDB: the inbox (full requests), decision drafts, the outbox (signed batches not yet
// sent) and key-value (device token, cursor, config). All of it works offline.
import type { DecisionView, Draft, Granted } from "../core/types"
import { scoped } from "./base"

export interface OutboxBatch {
  id: string // local
  created_at: string
  items: { id: string; granted: Granted }[]
  webauthn: unknown
  status: "queued" | "sending" | "error"
  error?: string
  tries: number
}

const DB_NAME = scoped("aval")
const STORES = ["kv", "inbox", "drafts", "outbox"] as const
type StoreName = (typeof STORES)[number]

let dbp: Promise<IDBDatabase> | null = null
function db(): Promise<IDBDatabase> {
  dbp ??= new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1)
    req.onupgradeneeded = () => {
      for (const s of STORES) if (!req.result.objectStoreNames.contains(s)) req.result.createObjectStore(s)
    }
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
  })
  return dbp
}

async function run<T>(store: StoreName, mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const d = await db()
  return new Promise((resolve, reject) => {
    const tx = d.transaction(store, mode)
    const req = fn(tx.objectStore(store))
    tx.oncomplete = () => resolve(req.result)
    tx.onerror = () => reject(tx.error)
  })
}

export const idb = {
  get: <T>(store: StoreName, key: string) => run<T | undefined>(store, "readonly", (s) => s.get(key) as IDBRequest<T | undefined>),
  put: (store: StoreName, key: string, value: unknown) => run(store, "readwrite", (s) => s.put(value, key)),
  del: (store: StoreName, key: string) => run(store, "readwrite", (s) => s.delete(key)),
  all: <T>(store: StoreName) => run<T[]>(store, "readonly", (s) => s.getAll() as IDBRequest<T[]>),
  clear: (store: StoreName) => run(store, "readwrite", (s) => s.clear()),
}

export const kv = {
  get: <T>(k: string) => idb.get<T>("kv", k),
  set: (k: string, v: unknown) => idb.put("kv", k, v),
  del: (k: string) => idb.del("kv", k),
}

export async function saveDecisions(list: DecisionView[]) {
  for (const d of list) await idb.put("inbox", d.id, d)
}
export const allDecisions = () => idb.all<DecisionView>("inbox")
export const getDraft = (id: string) => idb.get<Draft>("drafts", id)
export const putDraft = (id: string, d: Draft) => idb.put("drafts", id, d)
export const delDraft = (id: string) => idb.del("drafts", id)
export const outbox = () => idb.all<OutboxBatch>("outbox")
export const putOutbox = (b: OutboxBatch) => idb.put("outbox", b.id, b)
export const delOutbox = (id: string) => idb.del("outbox", id)
