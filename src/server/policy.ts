// SPDX-License-Identifier: AGPL-3.0-only
// Instance policy (`AVAL_POLICY`, JSON; see docs/config.md): which credentials may open requests and
// how many, and which credentials are resource servers (they only consume receipts, at /rs/*).
//
// Keys from the v1 API that no longer have an effect (`risk_patterns`, `alt_decision`, `executors`,
// `action_handlers`, `can_read_all`, `can_decide_alt`, `resource_servers.*.channels`) are accepted
// and ignored, so an existing policy keeps loading.

export interface ClientPolicy {
  canOpen: boolean
  perHour: number
  maxPending: number
}

export interface ResourceServerPolicy {
  /** Detail types it may execute (in practice `["aval_action"]`). */
  types: string[]
  /** Only receipts of requests opened by these credentials. Absent = any. */
  origins?: string[]
}

/** `AVAL_POLICY` shape (snake_case, as stored in the vault). */
export interface PolicyConfig {
  default_client?: Partial<ClientConfig>
  clients?: Record<string, Partial<ClientConfig>>
  resource_servers?: Record<string, ResourceServerPolicy & { channels?: unknown }>
  /** Ignored (v1 only). */
  risk_patterns?: unknown
  /** Ignored (v1 only). */
  alt_decision?: unknown
  /** Ignored (v1 only). */
  executors?: unknown
  /** Ignored (v1 only). */
  action_handlers?: unknown
}

interface ClientConfig {
  can_open: boolean
  per_hour: number
  max_pending: number
  /** Ignored (v1 inbox of every origin; v2 requesters only see their own requests). */
  can_read_all: boolean
  /** Ignored (v1 decision by voice). */
  can_decide_alt: boolean
}

/** Keys that had an effect only in the v1 API: accepted, ignored, reported once at startup. */
export const IGNORED_KEYS = ["risk_patterns", "alt_decision", "executors", "action_handlers"] as const

export class PolicyError extends Error {}

export class Policy {
  private defaults: ClientPolicy
  private clients: Map<string, ClientPolicy>
  readonly resourceServers: Record<string, ResourceServerPolicy>
  /** v1-only keys found in the config (ignored). */
  readonly ignored: string[]

  constructor(cfg: PolicyConfig = {}) {
    const toClient = (base: ClientPolicy, c: PolicyConfig["default_client"] = {}): ClientPolicy => ({
      canOpen: c.can_open ?? base.canOpen,
      perHour: c.per_hour ?? base.perHour,
      maxPending: c.max_pending ?? base.maxPending,
    })
    // Product default: whoever holds a credential may open requests.
    this.defaults = toClient({ canOpen: true, perHour: 30, maxPending: 50 }, cfg.default_client)
    this.clients = new Map(Object.entries(cfg.clients ?? {}).map(([name, c]) => [name, toClient(this.defaults, c)]))
    this.resourceServers = {}
    for (const [k, v] of Object.entries(cfg.resource_servers ?? {})) {
      if (!Array.isArray(v?.types) || !v.types.length) throw new PolicyError(`resource_servers.${k}.types is required`)
      this.resourceServers[k] = { types: v.types.map(String), ...(Array.isArray(v.origins) ? { origins: v.origins.map(String) } : {}) }
    }
    this.ignored = IGNORED_KEYS.filter((k) => cfg[k] !== undefined)
  }

  static fromEnv(raw: string | undefined): Policy {
    if (!raw) return new Policy()
    let cfg: PolicyConfig
    try {
      cfg = JSON.parse(raw)
    } catch {
      throw new PolicyError("AVAL_POLICY is not JSON")
    }
    return new Policy(cfg)
  }

  client(name: string): ClientPolicy {
    return this.clients.get(name) ?? this.defaults
  }

  /** Credential names with their own entry under `clients`. */
  get clientNames(): string[] {
    return [...this.clients.keys()]
  }

  /** Limits of the credentials people create in the PWA (`default_client`; `clients.*` names env credentials). */
  get defaultClient(): ClientPolicy {
    return this.defaults
  }
}
