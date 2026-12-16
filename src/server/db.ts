// SPDX-License-Identifier: AGPL-3.0-only
import pg from "pg"

export interface Db {
  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<{ rows: T[]; rowCount: number }>
  /** Runs `fn` in a transaction (same connection). */
  tx<T>(fn: (q: Db["query"]) => Promise<T>): Promise<T>
  close(): Promise<void>
}

export function pgDb(url: string): Db {
  const pool = new pg.Pool({ connectionString: url, max: 8, idleTimeoutMillis: 30_000 })
  pool.on("error", (err) => console.error("pg pool:", err.message))
  return {
    async query(sql, params) {
      const r = await pool.query(sql, params as unknown[])
      return { rows: r.rows, rowCount: r.rowCount ?? 0 }
    },
    async tx(fn) {
      const client = await pool.connect()
      try {
        await client.query("BEGIN")
        const out = await fn(async (sql, params) => {
          const r = await client.query(sql, params as unknown[])
          return { rows: r.rows, rowCount: r.rowCount ?? 0 }
        })
        await client.query("COMMIT")
        return out
      } catch (err) {
        await client.query("ROLLBACK").catch(() => {})
        throw err
      } finally {
        client.release()
      }
    },
    close: () => pool.end(),
  }
}

// Idempotent: runs on every boot (2 replicas may run together; the advisory lock serializes them).
export const SCHEMA = `
CREATE SEQUENCE IF NOT EXISTS decision_seq;
CREATE SEQUENCE IF NOT EXISTS rev_seq;
CREATE TABLE IF NOT EXISTS decisions (
  id text PRIMARY KEY,
  auth_req_id text UNIQUE NOT NULL,
  client text NOT NULL,
  origin jsonb NOT NULL,
  binding_message text NOT NULL,
  context_md text NOT NULL DEFAULT '',
  authorization_details jsonb NOT NULL,
  urgency text NOT NULL,
  group_id text,
  group_title text,
  risk jsonb NOT NULL,
  nonce text NOT NULL,
  request_hash text NOT NULL,
  state text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  delivered_at timestamptz,
  notified_at timestamptz,
  decided_at timestamptz,
  decision text,
  granted jsonb,
  batch_id text,
  last_poll_at timestamptz,
  rev bigint NOT NULL DEFAULT nextval('rev_seq')
);
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS refs jsonb;
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS decided_via text;
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS result jsonb;
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS executed_at timestamptz;
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS escalated_at timestamptz;
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS decided_by jsonb;
-- After a failed execution: the owner dismissed it from the inbox, or asked the agent to retry. Each
-- applies to the result it was taken on: a later result (executed_at) supersedes it.
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS failure_dismissed_at timestamptz;
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS retry_requested_at timestamptz;
ALTER TABLE decisions DROP COLUMN IF EXISTS whats_at;
-- API v2 (docs/api-v2.md): kind, notify hint and optional per-request callback (url + signing secret).
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS api_version int NOT NULL DEFAULT 1;
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS kind text;
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS notify text;
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS callback_url text;
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS callback_secret text;
CREATE INDEX IF NOT EXISTS decisions_rev ON decisions (rev);
CREATE INDEX IF NOT EXISTS decisions_state ON decisions (state);
CREATE INDEX IF NOT EXISTS decisions_client_state ON decisions (client, state);
CREATE TABLE IF NOT EXISTS credentials (
  id text PRIMARY KEY,
  subject text NOT NULL,
  public_key bytea NOT NULL,
  counter bigint NOT NULL DEFAULT 0,
  transports jsonb,
  device_name text,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz
);
ALTER TABLE credentials ADD COLUMN IF NOT EXISTS aaguid text;
CREATE TABLE IF NOT EXISTS devices (
  id text PRIMARY KEY,
  token_hash text UNIQUE NOT NULL,
  subject text NOT NULL,
  credential_id text NOT NULL,
  name text,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz,
  revoked_at timestamptz
);
-- Watches: kind 'watch', own P-256 key (raw X9.63, in the Secure Enclave), enrolled by a web device
-- with the passkey (credential_id = the passkey that vouched for it).
ALTER TABLE devices ADD COLUMN IF NOT EXISTS kind text NOT NULL DEFAULT 'web';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS public_key bytea;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS enrolled_by text;
-- The passkey assertion that approved the watch key (lets a receipt chain passkey, watch key, batch).
ALTER TABLE devices ADD COLUMN IF NOT EXISTS enrollment_proof jsonb;
-- Pending watch enrollments (pairing code). device_id is set once the owner approves, the token goes
-- to the watch on its next signed poll and the row is deleted. No semicolons in these comments.
CREATE TABLE IF NOT EXISTS watch_enrollments (
  ticket text PRIMARY KEY,
  code text NOT NULL,
  public_key bytea NOT NULL,
  name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  device_id text
);
CREATE INDEX IF NOT EXISTS watch_enrollments_code ON watch_enrollments (code);
-- client address that started the enrollment (live enrollments are capped per address)
ALTER TABLE watch_enrollments ADD COLUMN IF NOT EXISTS source text;
CREATE TABLE IF NOT EXISTS enroll_tickets (
  id text PRIMARY KEY,
  subject text NOT NULL,
  challenge text NOT NULL,
  expires_at timestamptz NOT NULL
);
-- Each ticket serves one flow only: oidc (the sign-in nonce), setup (a signed-in device may create a
-- passkey while it lives), register (one passkey creation) or stepup:<purpose> (a passkey check for
-- one sensitive action). A route consumes only tickets of its own kind.
ALTER TABLE enroll_tickets ADD COLUMN IF NOT EXISTS kind text NOT NULL DEFAULT 'enroll';
-- the device a setup or register ticket belongs to, and the account name for the passkey
ALTER TABLE enroll_tickets ADD COLUMN IF NOT EXISTS device_id text;
ALTER TABLE enroll_tickets ADD COLUMN IF NOT EXISTS label text;
-- Signing in is the identity provider alone: a device starts without a passkey (credential_id NULL)
-- and gets the passkey it signs with on its first approval.
ALTER TABLE devices ALTER COLUMN credential_id DROP NOT NULL;
CREATE TABLE IF NOT EXISTS batches (
  id text PRIMARY KEY,
  device_id text NOT NULL,
  credential_id text NOT NULL,
  sig_hash text UNIQUE NOT NULL,
  items jsonb NOT NULL,
  assertion jsonb NOT NULL,
  result jsonb NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS grants (
  jti text PRIMARY KEY,
  decision_id text UNIQUE NOT NULL,
  kind text NOT NULL,
  receipt text NOT NULL,
  exp timestamptz NOT NULL,
  uses int NOT NULL DEFAULT 0,
  max_uses int NOT NULL DEFAULT 1,
  issued_at timestamptz NOT NULL DEFAULT now(),
  consumed_at timestamptz
);
-- Each approved action of a receipt is single use: one row per consumed action (index of the
-- detail in the granted authorization_details). grants.uses stays as the aggregate count.
CREATE TABLE IF NOT EXISTS grant_uses (
  jti text NOT NULL,
  idx int NOT NULL,
  action_hash text NOT NULL,
  consumed_by text,
  consumed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (jti, idx)
);
CREATE TABLE IF NOT EXISTS push_subscriptions (
  endpoint text PRIMARY KEY,
  device_id text NOT NULL,
  keys jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_ok_at timestamptz
);
CREATE TABLE IF NOT EXISTS apns_tokens (
  token text PRIMARY KEY,
  device_id text NOT NULL,
  env text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_ok_at timestamptz
);
-- Consecutive failed sends of a push registration (reset on success): removed after a few.
ALTER TABLE push_subscriptions ADD COLUMN IF NOT EXISTS failures int NOT NULL DEFAULT 0;
ALTER TABLE apns_tokens ADD COLUMN IF NOT EXISTS failures int NOT NULL DEFAULT 0;
-- Registration order (newest wins when a device or person is over the cap).
CREATE SEQUENCE IF NOT EXISTS push_seq;
ALTER TABLE push_subscriptions ADD COLUMN IF NOT EXISTS seq bigint NOT NULL DEFAULT nextval('push_seq');
ALTER TABLE apns_tokens ADD COLUMN IF NOT EXISTS seq bigint NOT NULL DEFAULT nextval('push_seq');
CREATE INDEX IF NOT EXISTS push_subscriptions_device ON push_subscriptions (device_id);
CREATE INDEX IF NOT EXISTS apns_tokens_device ON apns_tokens (device_id);
CREATE TABLE IF NOT EXISTS events (
  id bigserial PRIMARY KEY,
  at timestamptz NOT NULL DEFAULT now(),
  decision_id text,
  kind text NOT NULL,
  data jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS events_decision ON events (decision_id);
CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id text PRIMARY KEY,
  hook_id text NOT NULL,
  event_type text NOT NULL,
  decision_id text,
  body text NOT NULL,
  status text NOT NULL DEFAULT 'pending',
  attempts int NOT NULL DEFAULT 0,
  next_at timestamptz NOT NULL DEFAULT now(),
  last_error text,
  created_at timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz
);
CREATE INDEX IF NOT EXISTS webhook_due ON webhook_deliveries (status, next_at);
-- The person a delivery is about (request owner, or the subject of a person event): account
-- deletion removes their deliveries whatever the status.
ALTER TABLE webhook_deliveries ADD COLUMN IF NOT EXISTS owner_subject text;
CREATE INDEX IF NOT EXISTS webhook_owner ON webhook_deliveries (owner_subject);
-- API v2 callbacks: one delivery per request reaching a final state. The body is built on the
-- first attempt (it carries the receipt) and kept, so retries send the same bytes.
CREATE TABLE IF NOT EXISTS callback_deliveries (
  id text PRIMARY KEY,
  decision_id text UNIQUE NOT NULL,
  url text NOT NULL,
  body text,
  status text NOT NULL DEFAULT 'pending',
  attempts int NOT NULL DEFAULT 0,
  next_at timestamptz NOT NULL DEFAULT now(),
  last_error text,
  created_at timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz
);
CREATE INDEX IF NOT EXISTS callback_due ON callback_deliveries (status, next_at);
-- Signals to the requester after the final state (today only retry_requested: the owner asked the
-- agent to try a failed execution again). Same delivery as callback_deliveries (signed with the
-- request's secret, same retries and SSRF guard), but a request may have several over time, so they
-- live apart from the one-per-request final callback.
CREATE TABLE IF NOT EXISTS callback_signals (
  id text PRIMARY KEY,
  decision_id text NOT NULL,
  event text NOT NULL,
  url text NOT NULL,
  body text,
  status text NOT NULL DEFAULT 'pending',
  attempts int NOT NULL DEFAULT 0,
  next_at timestamptz NOT NULL DEFAULT now(),
  last_error text,
  created_at timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz
);
CREATE INDEX IF NOT EXISTS callback_signals_due ON callback_signals (status, next_at);
CREATE INDEX IF NOT EXISTS callback_signals_decision ON callback_signals (decision_id);
-- API v2 standing approvals: created when the approver signs a request that asked for one. hash =
-- digest of kind + tool + input as approved (after edits). uses_left NULL = no use limit,
-- expires_at NULL = no time limit (at least one of the two is set).
CREATE TABLE IF NOT EXISTS standing_approvals (
  id text PRIMARY KEY,
  client text NOT NULL,
  hash text NOT NULL,
  kind text NOT NULL,
  tool text NOT NULL,
  input jsonb NOT NULL,
  title text NOT NULL,
  decision_id text NOT NULL,
  uses_total int,
  uses_left int,
  uses_count int NOT NULL DEFAULT 0,
  expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  revoked_at timestamptz
);
CREATE INDEX IF NOT EXISTS standing_lookup ON standing_approvals (client, hash);
-- Ownership: every request belongs to one person (an OIDC subject of the issuer). Devices and passkeys
-- already carry their subject. Standing approvals follow the decision that created them. Rows from
-- before ownership get the default owner in migrate() below.
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS owner_subject text;
CREATE INDEX IF NOT EXISTS decisions_owner_rev ON decisions (owner_subject, rev);
ALTER TABLE standing_approvals ADD COLUMN IF NOT EXISTS owner_subject text;
CREATE INDEX IF NOT EXISTS standing_owner ON standing_approvals (owner_subject, client, hash);
-- Agent credentials a person creates in the PWA (Bearer on /v2 and /mcp). Only the sha256 of the
-- secret is kept. A name is unique among the live credentials of its owner.
CREATE TABLE IF NOT EXISTS agent_credentials (
  id text PRIMARY KEY,
  owner_subject text NOT NULL,
  name text NOT NULL,
  secret_sha256 text UNIQUE NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  last_used_at timestamptz
);
CREATE INDEX IF NOT EXISTS agent_credentials_owner ON agent_credentials (owner_subject);
CREATE UNIQUE INDEX IF NOT EXISTS agent_credentials_live_name ON agent_credentials (owner_subject, name) WHERE revoked_at IS NULL;

-- Open sign-up limits (AVAL_NEW_PEOPLE_PER_DAY / _PER_IP_PER_DAY): one row per new person, with no
-- subject and only a hash of the client address. Rows older than 2 days are dropped.
CREATE TABLE IF NOT EXISTS signups (
  id bigserial PRIMARY KEY,
  at timestamptz NOT NULL DEFAULT now(),
  source_sha256 text NOT NULL
);
CREATE INDEX IF NOT EXISTS signups_at ON signups (at);
CREATE INDEX IF NOT EXISTS devices_subject ON devices (subject);
-- Per-person request limit (AVAL_PERSON_REQUESTS_PER_HOUR) and retention (AVAL_RETENTION_DAYS).
CREATE INDEX IF NOT EXISTS decisions_owner_created ON decisions (owner_subject, created_at);
CREATE INDEX IF NOT EXISTS decisions_batch ON decisions (batch_id);
-- The credential behind a request and a standing approval: an agent key id (ak_...) or env:<name>.
-- A standing approval matches only the credential it was granted to (a new key with the same name
-- starts fresh), and revoking a key ends its standing approvals.
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS credential_id text;
ALTER TABLE standing_approvals ADD COLUMN IF NOT EXISTS credential_id text;
CREATE INDEX IF NOT EXISTS decisions_credential ON decisions (credential_id);
-- A passkey revoked from Settings (lost or stolen device): it no longer signs in, approves, pairs a
-- watch or deletes the account. Enrolling again under the same id with a NEW key lifts it.
ALTER TABLE credentials ADD COLUMN IF NOT EXISTS revoked_at timestamptz;
-- The device that created an agent key (revoking that device as lost can revoke its keys too).
ALTER TABLE agent_credentials ADD COLUMN IF NOT EXISTS created_by_device text;
`

/**
 * `defaultOwner`: owner of the rows created before ownership existed (the owner of the env
 * credentials, AVAL_DEFAULT_OWNER or the only allowed subject). Without one they stay unowned (no
 * person sees them). Idempotent: only rows still without an owner are touched.
 */
export async function migrate(db: Db, opts: { defaultOwner?: string | null } = {}): Promise<void> {
  await db.tx(async (q) => {
    await q("SELECT pg_advisory_xact_lock(7413001)")
    for (const stmt of SCHEMA.split(";").map((s) => s.trim()).filter(Boolean)) await q(stmt)
    // Tickets from before ticket kinds (5-minute lifetime) carried their flow in the subject: dropped.
    await q("DELETE FROM enroll_tickets WHERE subject LIKE '*%'")
    // Subjects starting with '*' are never people: anything enrolled under one is retired.
    await q("UPDATE devices SET revoked_at = now() WHERE subject LIKE '*%' AND revoked_at IS NULL")
    await q("UPDATE agent_credentials SET revoked_at = now() WHERE owner_subject LIKE '*%' AND revoked_at IS NULL")
    // Standing approvals from before credential ids: the agent key live under that name when it was
    // granted, else the env credential of that name.
    await q(
      `UPDATE standing_approvals s SET credential_id = coalesce(
         (SELECT a.id FROM agent_credentials a
           WHERE a.owner_subject = s.owner_subject AND a.name = s.client AND a.created_at <= s.created_at AND (a.revoked_at IS NULL OR a.revoked_at > s.created_at)
           ORDER BY a.created_at DESC LIMIT 1),
         'env:' || s.client)
        WHERE s.credential_id IS NULL AND s.owner_subject IS NOT NULL`,
    )
    // Agent keys from before created_by_device: the device recorded in their creation event.
    await q(
      `UPDATE agent_credentials a SET created_by_device = e.data ->> 'device_id' FROM events e
        WHERE a.created_by_device IS NULL AND e.kind = 'agent_key_created' AND e.data ->> 'key_id' = a.id`,
    )
    if (opts.defaultOwner) await q("UPDATE decisions SET owner_subject = $1 WHERE owner_subject IS NULL", [opts.defaultOwner])
    // Requests from before credential ids, same rule as the standing approvals: the agent key live
    // under that name when the request was opened, else the env credential of that name. The agent
    // routes match a request on its credential, so a new key with an old name sees nothing of the old one.
    await q(
      `UPDATE decisions d SET credential_id = coalesce(
         (SELECT a.id FROM agent_credentials a
           WHERE a.owner_subject = d.owner_subject AND a.name = d.client AND a.created_at <= d.created_at AND (a.revoked_at IS NULL OR a.revoked_at > d.created_at)
           ORDER BY a.created_at DESC LIMIT 1),
         'env:' || d.client)
        WHERE d.credential_id IS NULL AND d.owner_subject IS NOT NULL`,
    )
    await q(
      `UPDATE standing_approvals s SET owner_subject = d.owner_subject FROM decisions d
        WHERE s.owner_subject IS NULL AND d.id = s.decision_id AND d.owner_subject IS NOT NULL`,
    )
  })
}
