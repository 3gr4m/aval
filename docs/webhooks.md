# Instance webhooks

Aval notifies external systems (e.g. a messaging bot) with signed webhooks in the
**[Standard Webhooks](https://www.standardwebhooks.com/)** format. Aval does not know what instant messaging,
e-mail or Slack are: the receiver turns the event into whatever channel it wants.

Instance webhooks are the secondary option, for listening to every request of the instance. For a
single request, API v2 has the per-request `callback` (same signature format, the body is the
request's result with its receipt): see [api-v2.md](api-v2.md#callbacks).

## Configuration (`AVAL_WEBHOOKS`)

```json
[
  {
    "id": "messaging-bot",
    "url": "http://bot:8080/aval",
    "secret_env": "AVAL_WEBHOOK_SECRET_BOT",
    "events": ["batch.decided", "decision.executed", "decision.failed"],
    "origins": ["coordinator"],
    "include_action": false
  }
]
```

| Field | What |
|---|---|
| `id` | Name of the destination (shows up in the logs). |
| `url` | Where the `POST` goes. Recommended: an address only reachable on the private network. |
| `secret` or `secret_env` | HMAC secret. Format `whsec_<base64>` (Standard Webhooks) or plain text. Prefer `secret_env` (the name of another env var), so the secret is not repeated inside the JSON. |
| `events` | Which events. Absent = every `decision.*` and `batch.decided` event; the [person events](#person-events) only go to destinations that list them. `decision.escalated` (removed with the v1 API) is accepted and ignored. |
| `origins` | Only requests from these clients (env credentials, `AVAL_CLIENT_SECRET_<NAME>`), and only those of `AVAL_DEFAULT_OWNER`. Absent = all requests of **every person** on the instance, except with open sign-up (see [Open sign-up](#open-sign-up)). Person events are not filtered by it. |
| `include_action` | Includes `authorization_details` (tool, input, content…) in the payload. Default `false`: the payload carries only the summary (`binding_message`). With open sign-up and no `origins`, that is other people's content. |

## Delivery

- `POST` with `content-type: application/json` and the headers:
  - `webhook-id`: unique id of the message (the same on retries). **Dedupe by it.**
  - `webhook-timestamp`: Unix seconds of the attempt.
  - `webhook-signature`: `v1,<base64(HMAC-SHA256(key, "<webhook-id>.<webhook-timestamp>.<body>"))>`.
    The key is the base64 after `whsec_` (or the bytes of the text, without the prefix).
- Any `2xx` = delivered. Another status or a network error = new attempt in 30 s, 2 min, 10 min,
  1 h, 3 h, 6 h and 12 h (~22 h in total); after that the message is dropped and recorded as
  `webhook_dead` in the request's events. 10 s timeout per attempt.
- At least once, no ordering between messages. The event is queued in the same transaction as the
  state change: no event without a change, no change without an event.
- Reject messages whose `webhook-timestamp` is more than 5 min away from your clock.

## Events

Body: `{"type": "<event>", "timestamp": "<ISO>", "data": {…}}`.

| Event | When | `data` |
|---|---|---|
| `decision.pending` | a request was opened | `{decision}` |
| `batch.decided` | a decision was applied: a signed batch, a denial or a standing approval | `{batch_id, decided_via, items: [decision…]}` (only the origins the destination listens to) |
| `decision.executed` | the requester (`POST /v2/requests/:id/result`, MCP `report_result`) or a resource server (`POST /rs/decisions/:id/result`) reported execution `ok` | `{decision}` with `result` |
| `decision.failed` | the same, with execution `failed` (the owner is also told by push, see below) | `{decision}` with `result` |
| `decision.retry_requested` | after a failed execution, the owner asked the requester to retry (Aval executes nothing: the requester decides; see [api-v2.md](api-v2.md#retry-after-a-failure)) | `{decision}` with `result` and `retry_requested_at` |
| `decision.expired` | the deadline passed without a decision | `{decision}` |
| `decision.cancelled` | the requester withdrew the request | `{decision}` |

`decision`:

```jsonc
{
  "id": "D-123", "state": "approved", "binding_message": "delete the test service",
  "origin": { "client": "coordinator", "daemon": "…", "agent_id": "…", "agent_title": "…", "session": "…", "channel": "…" },
  "refs": [{ "system": "tasks", "id": "T-9", "url": "https://…", "label": "…" }],
  "created_at": "…", "expires_at": "…", "decided_at": "…",
  "decision": "approved", "decided_via": "passkey", "comment": "…",
  "result": { "status": "ok", "exit_code": 0, "summary": "…", "at": "…" },
  "retry_requested_at": null, // set while a retry the owner asked for has no newer result
  "url": "https://aval.example.com/d/D-123"
  // "authorization_details": [...] only with include_action
}
```

`decided_via`: `passkey`, `watch`, `device` (denied without signing) or `standing`. Requests decided
through the removed v1 API may carry other values (e.g. `voice`). Removed with the v1 API: the
`decision.escalated` event and the `urgency` and `risk` fields of `decision`.

### Failures reach the owner without a webhook

When an approved request's execution is reported `failed`, Aval itself pushes a notification (Web
Push and APNs, not urgent) to the devices of the request's owner, and only theirs: title
`Failed: <request title>`, body the reported `summary` (or "<requester> reported that the approved
action failed."), opening the request in the PWA. With `AVAL_PUSH_SHOW_TITLE=0` it says only "An
approved request failed to run.". The PWA marks the request as failed in the detail, in History and
at the top of the inbox for a day. A `decision.failed` webhook is only needed for systems other
than the person's own devices.

From the inbox (or the request detail) the owner can dismiss the failure (it leaves the inbox; History
keeps it; no event is sent) or ask the agent to retry (`decision.retry_requested`, plus the request's
own callback if it has one). A retry re-executes under the original approval and receipt; the agent
decides whether that is acceptable or opens a new request.

### Open sign-up

With `AVAL_OPEN_SIGNUP=true`, anyone at the issuer can become a person on the instance, so a
destination **without `origins`** no longer receives every person's requests: it receives only
those of `AVAL_DEFAULT_OWNER` (and requests that belong to nobody, from before ownership). Without
a default owner it receives no request that belongs to a person. This applies to every
`decision.*` and `batch.decided` event. Person events (`person.created`, `person.deleted`) are not
affected: they carry only the subject and go only to destinations that list them. With sign-up
closed, a destination without `origins` keeps receiving every person's requests.

## Person events

For instances with open sign-up: they let the operator's identity provider follow Aval. They carry
the person's OIDC subject and a timestamp, nothing else. Only destinations that list them in
`events` receive them.

| Event | When | `data` |
|---|---|---|
| `person.created` | a subject enrolled their first device (sign-up) | `{subject, created_at}` |
| `person.deleted` | a person completed account deletion (`POST /api/me/delete`); everything of theirs on the instance is gone, including earlier webhook deliveries about them (this one stays until retention) | `{subject, deleted_at}` |

```json
{"type": "person.deleted", "timestamp": "2026-12-10T12:00:00.000Z", "data": {"subject": "248289761001", "deleted_at": "2026-12-10T12:00:00.000Z"}}
```

On `person.deleted`, delete (or flag) the identity at the provider if your terms say an Aval account
deletion closes the account. Signing in again later is a new sign-up (`person.created`). The event
is queued in the same transaction as the deletion.

```json
[{ "id": "idp-sync", "url": "http://idp-sync:8080/aval", "secret_env": "AVAL_WEBHOOK_SECRET_IDP", "events": ["person.created", "person.deleted"] }]
```

## Verification (Node)

```js
import { createHmac, timingSafeEqual } from "node:crypto"

function verify(secret, headers, body) {
  const id = headers["webhook-id"], ts = headers["webhook-timestamp"], sigs = headers["webhook-signature"]
  if (Math.abs(Date.now() / 1000 - Number(ts)) > 300) return false
  const key = secret.startsWith("whsec_") ? Buffer.from(secret.slice(6), "base64") : Buffer.from(secret)
  const expected = Buffer.from("v1," + createHmac("sha256", key).update(`${id}.${ts}.${body}`).digest("base64"))
  return sigs.split(" ").some((s) => { const b = Buffer.from(s); return b.length === expected.length && timingSafeEqual(b, expected) })
}
```

The official Standard Webhooks libraries (several languages) verify this format too.
