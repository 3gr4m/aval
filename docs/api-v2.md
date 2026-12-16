# API v2 (HTTP)

One API to ask a human for a decision. The requester describes what it wants to do; Aval shows it
on the approver's devices (PWA, iOS app, watch), collects the decision and proves it with a signed
receipt. Aval does not classify risk or judge what is asked.

The same API is available as MCP tools at `/mcp`: see [mcp.md](mcp.md).

Design and decisions: [proposals/api-v2.md](proposals/api-v2.md). The v1 API (`/agent/*`, CIBA) and
its CLI were removed: see [Removed in this version](#removed-in-this-version).

## Auth

`Authorization: Bearer <secret>`, one secret per requester: an `AVAL_CLIENT_SECRET_<NAME>` of the
instance, or an agent key (`avk_…`) a person created in the PWA (see [config.md](config.md)).
`/v2/*` answers on the hosts in `AVAL_INTERNAL_HOSTS` (404 elsewhere), like `/mcp` and `/rs/*`;
with `AVAL_AGENT_ROUTES=public` also on the public origin, rate limited per address and per
credential. The instance policy applies (`can_open`, `per_hour`, `max_pending`), and, when set,
`AVAL_PERSON_REQUESTS_PER_HOUR` (all of a person's credentials together; `429 slow_down` with
`retry_after`).

**Ownership.** Every request belongs to one person, the owner of the credential that opened it
(env credentials: `AVAL_DEFAULT_OWNER`; agent keys: whoever created them). Only that person's
devices see and decide it, and the credential only sees requests it opened for that person. The
receipt carries the owner in an `owner` claim (equal to `sub`, the approver who signed).

## Routes

| Route | What |
|---|---|
| `POST /v2/requests` | open a request; holds up to `wait` seconds for the decision (or returns at once with `callback`) |
| `GET /v2/requests?state=&session=&ref=&executed=&retry_requested=&limit=` | list your own requests, newest first. `state`: `open`, `final` or a state (comma-separated); `session` = `origin.session`; `ref` = `system:id`; `executed`: `true`/`false`; `retry_requested`: `true` (the approver asked you to retry a failed execution and you have not reported since) or `false`; `limit` ≤ 200 (default 50) |
| `GET /v2/requests/:id?wait=N` | read the request; with `wait` (0 to 55 s, default 0) holds until it is final |
| `POST /v2/requests/:id/cancel` | cancel an open request (final state `cancelled`) |
| `POST /v2/requests/:id/result` | report the execution: `{ "status": "ok" \| "failed", "exit_code"?, "summary"? }`; again after a retry (see [Retry after a failure](#retry-after-a-failure)) |
| `GET /.well-known/aval-jwks.json` | public key of the receipts |

A requester only sees its own v2 requests (404 otherwise).

## Kinds

| Kind | The approver sees and signs | Maps onto (core) |
|---|---|---|
| `action` | yes/no on an exact action: `tool` + `input` | one `aval_action` |
| `action_with_content` | yes/no on an action that carries a text (message, e-mail body, post), or several named texts (`content.fields`, e.g. an e-mail's subject and body); the approver may edit the editable ones first, and the edited text is what gets signed | one `aval_action`: a single text is `input.content` (`editable: ["content"]`); named fields are `input["content:<name>"]` each, plus `content_fields` (see [Content with several fields](#content-with-several-fields)) |
| `decision` | questions, single or multiple choice, optional free answer | one `aval_question` |
| `batch` | several actions in one request, each shown in full, approved together (approve all or deny; no editing) | several `aval_action` |

For `action_with_content`, the keys `content` and `content:*` of `action.input` are reserved (400 if
the requester sends them).

## Request

```json
POST /v2/requests
{
  "kind": "action_with_content",
  "title": "Send a chat message to Maria",
  "context": "Markdown shown under 'O agente diz'",
  "action": { "tool": "chat.send", "input": { "to": "+15550100" } },
  "content": { "text": "Hi Maria, confirming our meeting tomorrow at 10 am.", "editable": true },
  "standing": { "uses": 5, "duration_s": 86400 },
  "notify": "now",
  "expires_in": 86400,
  "group": { "id": "meeting-42", "title": "Meeting with Maria" },
  "refs": [{ "system": "notion", "id": "abc", "url": "https://…", "label": "Task" }],
  "origin": { "agent_id": "a1", "agent_title": "Assistant", "session": "s-9" },
  "callback": { "url": "https://example.com/aval-callback" },
  "wait": 50
}
```

| Field | Kinds | Rules |
|---|---|---|
| `kind` | all | `action` \| `action_with_content` \| `decision` \| `batch` |
| `title` | all | 3 to 200 characters; the line the approver reads first |
| `context` | all | optional markdown, up to 8000 |
| `action` | `action`, `action_with_content` | `{ tool (≤120), input (JSON object, ≤16000 chars of JSON) }` |
| `content` | `action_with_content` | either `{ text (1 to 100000), editable? (boolean, default false) }` or `{ fields }`: 1 to 10 `{ name, label?, text, editable?, multiline? }`, see below |
| `questions` | `decision` | 1 to 10 `{ question, header? (≤40), options (2 to 10: strings or { label, description? }), multi_select?, allow_other? }` (the camelCase `multiSelect` / `allowOther` of AskUserQuestion are accepted too) |
| `display` | `action`, `action_with_content` | optional presentation hint: `{ as: "chat", … }` or `{ as: "email", … }`, see [Display hints](#display-hints) |
| `actions` | `batch` | 1 to 20 `{ tool, input }` (no `content`, no editable fields) |
| `standing` | `action`, `action_with_content` | `{ uses? (1 to 1000), duration_s? (60 to 2592000) }`, at least one; see [Standing approval](#standing-approval) |
| `notify` | all | `now` (default: push at once) \| `later` (joins the batched/digest push) |
| `expires_in` | all | seconds, 60 to 604800 (default 86400) |
| `refs`, `origin` | all | correlation metadata, signed and shown to the approver (`origin` fields: `daemon`, `agent_id`, `agent_title`, `via`, `requested_by`, `session`, `channel`); the inbox groups requests by `origin` |
| `group` | all | `{ id?, title }` correlation metadata kept with the request; not part of the request hash, so the apps do not show it |
| `callback` | all | `{ url }`, see [Callbacks](#callbacks) |
| `wait` | all | seconds to hold the call, 0 to 55 (default 50); ignored with `callback` |

### Content with several fields

`content.fields` carries several named texts, in the order the approver reads them:

```json
"content": {
  "fields": [
    { "name": "subject", "label": "Subject", "text": "Meeting tomorrow", "editable": true, "multiline": false },
    { "name": "text", "label": "Message", "text": "Hi Maria,\nsee you at 10.", "editable": true },
    { "name": "signature", "text": "Alex" }
  ]
}
```

| Field | Rules |
|---|---|
| `name` | `^[a-z][a-z0-9_]{0,31}$`, unique in the request |
| `label` | optional, up to 80 characters (default: the name); what the approver reads above the text |
| `text` | up to 20000 characters (may be empty) |
| `editable` | optional boolean (default false): the approver may change this field before approving |
| `multiline` | optional display hint (default true): `false` shows a single-line input (a subject) |

Mapping (the signing stack is unchanged): field `name` becomes the top-level string key
`content:<name>` of the action's `input`, and the editable ones are listed in `editable`. The order,
labels and hints go in the action detail as `content_fields: [{ name, label, multiline }]`; the detail
is part of the request hash and of the granted hash, so the approver signs exactly the fields, labels
and order shown. The example above becomes:

```json
{
  "type": "aval_action", "tool": "mail.send",
  "input": { "to": "maria@example.com", "content:subject": "Meeting tomorrow", "content:text": "Hi Maria,\nsee you at 10.", "content:signature": "Alex" },
  "editable": ["content:subject", "content:text"],
  "content_fields": [{ "name": "subject", "label": "Subject", "multiline": false }, { "name": "text", "label": "Message", "multiline": true }, { "name": "signature", "label": "signature", "multiline": true }],
  "…": "…"
}
```

The watch shows the fields read-only (it never edits); the PWA edits the editable ones.

### Display hints

`display` tells the apps how to draw an `action` or `action_with_content`: as a chat conversation
(messages sent on the user's behalf: instant messaging, SMS…) or as an e-mail. Aval stays generic: it
does not know channels. Without `display` (or with a kind of hint an app does not know) the request is
drawn as a plain action.

**No free text.** A hint never carries the values it shows: header values are **keys of
`action.input`** (`*_field`), and the apps draw the values `input` holds. What the approver reads as the
recipient is what the action carries and what the receipt and the resource server act on. Every other
`input` key (not content, not drawn by the hint) is listed next to the hint as a plain row, so the
real destination is in view even when the header names other keys; the full tool and `input` stay
available, collapsed, under "detalhes técnicos".

| `as` | Fields | Rendering |
|---|---|---|
| `chat` | `title_field?`, `subtitle_field?` (keys of `action.input` holding non-empty strings), `split?` | contact header (name, second line); the content as outgoing bubbles: one per text, or for `content.fields` one per field in order; `split` cuts each text into several bubbles |
| `email` | `from_field?`, `to_field?`, `cc_field?`, `bcc_field?` (keys of `action.input` holding non-empty strings), `subject_field?`, `body_field?` (content field names), `attachments_field?` (key of `action.input` holding a list) | header rows De/Para/Cc/Cco (all of them, on the inbox card too), subject from the content field `subject_field` (default `subject`), body from `body_field` (default `text`), other fields below with their labels, attachments. With a single `content.text`, the text is the body and there is no subject |

Rules (each one a `400` when broken):

1. `*_field` must name a key the requester put in `action.input` (not `content`/`content:*`), and the
   value must be a non-empty string. Several addresses go in one string (`"a@x, b@y"`).
2. `attachments_field` must name a list of at most 20 items, each a name (≤200) or an object with
   `name` (≤200), optional `size` (bytes, integer ≥ 0) and `mime` (≤100); other keys of the object
   (ids, paths) are allowed and shown with the attachment.
3. The free-text keys of the first version (`title`, `subtitle`, `from`, `to`, `cc`, `bcc`,
   `attachments`) are refused, with a message naming the `*_field` that replaces each.
4. `split` is 1 to 20 characters of space, tab and line feed with at most one marker among `⸻`, `---`
   and `***` (e.g. `"\n⸻\n"`, `"\n\n"`), so it can never hide text. The bubbles are every piece between
   separators, empty ones included (drawn as "(vazio)"): joined with the separator they are exactly the
   signed text.
5. `as` must be `chat` or `email`; unknown keys are refused; `subject_field`/`body_field` need
   `content.fields` and must name one of them.

Editing works as without a hint, in place: an editable subject becomes an input, an editable body a
textarea, an editable chat text a bubble-shaped textarea (the whole text, separators included); the
edited text is drawn with the same bubble rule.

**Long texts.** The inbox card clamps long bodies and bubbles. When anything is clamped, the card
offers "Show all" instead of "Approve" (also in selection mode): the one-tap approval appears only
once the full text is on screen. The watch's confirmation screen shows every character, with the
press-and-hold control below the content; it activates only after the end of the content has been
scrolled into view.

**Signed, but not part of the action:** the hint is stored as is in the action detail (`display`), so
the request hash and the granted hash cover it (the approver signs what they saw, presentation
included) and the receipt's `authorization_details` carry it. It is **not** in `action_hash`
(`{tool, input, cwd, locations}`), same as `content_fields`, and not in the standing approval match
(`{kind, tool, input}`). The result object is unchanged. Whoever executes or verifies relies on the
receipt's `authorization_details` (tool + input), never on the hint.

Chat (instant-messaging style, three bubbles):

```json
POST /v2/requests
{
  "kind": "action_with_content",
  "title": "Chat message to Maria",
  "action": { "tool": "chat.send", "input": { "to": "+1 555 0100", "to_name": "Maria Souza" } },
  "content": { "text": "Hi Maria! 👋\n⸻\nConfirmed for tomorrow at 10 am.\n⸻\nCheers", "editable": true },
  "display": { "as": "chat", "title_field": "to_name", "subtitle_field": "to", "split": "\n⸻\n" }
}
```

The agent sends the three messages itself from the approved `input.content` (splitting it the same
way), to the approved `input.to`.

E-mail (subject and text editable, attachments):

```json
POST /v2/requests
{
  "kind": "action_with_content",
  "title": "E-mail to Ana",
  "action": { "tool": "mail.send", "input": {
    "from": "alex@example.com",
    "to": "Ana <ana@example.com>",
    "cc": "team@example.com",
    "attachments": [{ "id": "att-1", "name": "report.pdf", "size": 1234567, "mime": "application/pdf" }, { "id": "att-2", "name": "data.csv", "size": 2048 }]
  } },
  "content": { "fields": [
    { "name": "subject", "label": "Assunto", "text": "Report — December", "editable": true, "multiline": false },
    { "name": "text", "label": "Texto", "text": "Hi Ana,\nthe report is attached.", "editable": true }
  ] },
  "display": { "as": "email", "from_field": "from", "to_field": "to", "cc_field": "cc", "attachments_field": "attachments" }
}
```

The detail then carries `"display": { "as": "email", "from_field": "from", … }` next to
`content_fields`. The watch draws the same header rows, the bubbles or the subject and body (clamped
on the decision screen, in full on the confirmation screen), read-only.

### Text rules and limits

Every string of the body, object keys included (title, context, content, `input` values at any
depth, question and option labels, refs, origin, hint values), must be free of characters that make
text read differently from its bytes. Refused (`400`, naming the field and the code point):

1. C0 and C1 control characters except tab (U+0009) and line feed (U+000A), so also U+0000 and
   carriage return, and U+007F.
2. Unicode format characters (category Cf): bidi overrides and isolates (U+202A–U+202E,
   U+2066–U+2069, U+200E/U+200F, U+061C), zero-width characters (U+200B, U+200C, U+2060, U+FEFF), soft
   hyphen, interlinear annotations and the like. Allowed: ZWJ (U+200D, emoji sequences) and the tag
   characters of an emoji subdivision flag (🏴, then 2 to 6 tags among U+E0030–U+E0039 and
   U+E0061–U+E007A, then U+E007F). Any other tag character is refused.
3. Line and paragraph separators (U+2028, U+2029), lone surrogates and the blank Hangul fillers
   (U+115F, U+1160, U+3164, U+FFA0).
4. Variation selectors (U+FE00–U+FE0F, U+E0100–U+E01EF) one at a time: a selector at the start of a
   string or right after another selector is refused (a run of them carries bytes nobody sees). A
   single one after a character (❤ + U+FE0F, an ideographic variant) is fine.

The execution report (`POST /v2/requests/:id/result`) follows the same rule for `summary`.

Request bodies are limited to 256 KiB by default (`AVAL_MAX_BODY_BYTES`); a larger body is
`413 { "error": "payload_too_large" }` before it is read. The longest content (`content.text`, up to
100000 characters) fits in the default unless it is mostly multi-byte characters; raise the limit if
your requesters send that.

Validation is strict: an unknown field, a field that does not belong to the kind or a value out of
range is a `400 { "error": "invalid_request", "error_description": "…" }`. Other errors:
`401 invalid_client`, `403 unauthorized_client` (policy), `413 payload_too_large`,
`429 slow_down` (limits), `404 not_found`, `409 not_open` (cancel of a final request).

## Waiting: sync, hold and re-ask, or callback

Proxies and CDNs cut idle HTTP calls (often after about 100 s), so "wait for the decision" is a loop of short
holds:

1. `POST /v2/requests` (no `callback`) holds up to `wait` seconds. Decided in time: `200` with the
   result. Not yet: `202 { "id", "kind", "state": "pending", "retry_after" }`.
2. `GET /v2/requests/:id?wait=50` repeats the hold. Loop until `200`. `retry_after` (also the
   `Retry-After` header) is `0` after a hold and `5` after a plain read (`wait=0`).

With `callback`, the POST answers `202 { "id", "state", "callback_secret" }` at once and the result
is POSTed to the callback URL when the request is final.

```bash
AVAL=https://aval.internal.example   # an AVAL_INTERNAL_HOSTS host
curl -s -X POST "$AVAL/v2/requests" -H "authorization: Bearer $AVAL_TOKEN" -H 'content-type: application/json' \
  -d '{"kind":"action","title":"Restart the worker","action":{"tool":"service.restart","input":{"name":"worker"}}}'
# → 202 {"id":"D-12","kind":"action","state":"pending","retry_after":0}
curl -s "$AVAL/v2/requests/D-12?wait=50" -H "authorization: Bearer $AVAL_TOKEN"
# → 200 {"id":"D-12","state":"approved",…,"receipt":"eyJ…"} (or 202 again: ask again)
```

More examples:

```bash
# decision
curl -s -X POST "$AVAL/v2/requests" -H "authorization: Bearer $AVAL_TOKEN" -H 'content-type: application/json' -d '{
  "kind":"decision","title":"Which backup?","wait":0,
  "questions":[{"question":"Keep which backup?","options":["Daily","Weekly"]},
               {"question":"Notify whom?","options":["Ops","Dev"],"multi_select":true,"allow_other":true}]}'

# batch
curl -s -X POST "$AVAL/v2/requests" -H "authorization: Bearer $AVAL_TOKEN" -H 'content-type: application/json' -d '{
  "kind":"batch","title":"Clean up old DNS records","wait":0,
  "actions":[{"tool":"dns.delete","input":{"record":"a.example.com"}},{"tool":"dns.delete","input":{"record":"b.example.com"}}]}'

# with a callback
curl -s -X POST "$AVAL/v2/requests" -H "authorization: Bearer $AVAL_TOKEN" -H 'content-type: application/json' -d '{
  "kind":"action","title":"Delete the staging database","action":{"tool":"db.drop","input":{"name":"staging"}},
  "callback":{"url":"https://example.com/aval-callback"}}'
# → 202 {"id":"D-15","state":"pending","callback_secret":"whsec_…"}

curl -s -X POST "$AVAL/v2/requests/D-15/cancel" -H "authorization: Bearer $AVAL_TOKEN"
curl -s -X POST "$AVAL/v2/requests/D-12/result" -H "authorization: Bearer $AVAL_TOKEN" -H 'content-type: application/json' \
  -d '{"status":"ok","summary":"restarted"}'
```

## Result

Every response (pending or final) carries `url`: the decision page (`/d/<id>`) in the PWA/app.

The same object in the sync response, the poll response and the callback body:

```json
{
  "id": "D-12",
  "kind": "action_with_content",
  "state": "approved",
  "decided_via": "passkey",
  "title": "Send a chat message to Maria",
  "action": { "tool": "chat.send", "input": { "to": "+15550100" } },
  "content": { "text": "Hi Maria! Confirmed for tomorrow at 10 am.", "edited": true },
  "comment": "",
  "receipt": "<JWS>",
  "created_at": "…", "expires_at": "…", "decided_at": "…",
  "execution": null,
  "retry_requested_at": null
}
```

1. `state`: `pending` \| `approved` \| `answered` (kind `decision`) \| `denied` \| `expired` \| `cancelled`.
   Everything but `pending` is final.
2. `decided_via`: `passkey`, `watch` (enrolled watch key), `device` (a denial: denying is not
   signed), `standing` (see below); `null` while pending and for expired/cancelled.
3. Per kind: `action` (`action`), `action_with_content` (`action` without the content, plus
   `content { text, edited }`, or with fields `content { fields: [{ name, text, edited }], edited }`
   where the outer `edited` is true when any field changed; after approval the texts are the approved
   ones), `decision` (`questions`,
   `answers` aligned with them: a string, or a list for multiple choice), `batch` (`actions`).
4. `receipt` only when `approved`. Denied, answered, expired and cancelled have none.
5. `execution`: what `POST …/result` reported (the latest report).
6. `retry_requested_at`: when the approver asked you to retry a failed execution, while you have
   not reported a newer result; `null` otherwise. See [Retry after a failure](#retry-after-a-failure).
7. `standing` (only when `decided_via` is `standing`): `{ id, use, of, expires_at, decision_id }`.

## Retry after a failure

When you report `status: "failed"`, the approver is told (push, and the request stays at the top of
their inbox for a day). From there they can **dismiss** it (it leaves their inbox; nothing is sent to
you) or **ask you to retry**. Aval never executes anything: a retry request is only a signal to you.

1. **Signal.** `retry_requested_at` is set on the request (in `GET /v2/requests/:id`, in the list,
   and in the MCP tools), `GET /v2/requests?retry_requested=true` lists the requests waiting for
   you, a request with a `callback` gets a [`retry_requested` callback](#callbacks), and instance
   webhooks get [`decision.retry_requested`](webhooks.md#events).
2. **Only after a failure.** The approver can ask only on an approved request whose latest result is
   `failed`, and only once until you report again (one pending retry request at a time).
3. **Same approval.** A retry re-executes under the **original approval and receipt**: Aval does not
   ask the approver again or issue a new receipt. It is your responsibility to decide whether running
   the same approved action again is still right (side effects of the failed attempt, time passed,
   the receipt's own expiry, a resource server that already consumed it). If not, open a new request
   instead, and report the old one as failed with a summary saying so.
4. **New result.** Report the new outcome with `POST /v2/requests/:id/result` (or MCP
   `report_result`) as before: it replaces the previous result and clears `retry_requested_at`. A new
   `failed` pushes the approver again and the request is back at the top of their inbox (from where
   they may ask for another retry); `ok` takes it out.

Approver side (PWA, app; device token, owner only, no passkey signature since nothing new is
approved; a watch token cannot): `POST /api/decisions/:id/dismiss` and `POST /api/decisions/:id/retry`
answer `{ decision }` with `failure_dismissed_at` / `retry_requested_at`; `409 not_failed` when the
latest result is not a failure, `409 retry_pending` when a retry request is already waiting.

## Receipts

A receipt is a JWS (EdDSA, `typ: aval-receipt+jwt`, `iss` = the instance public origin) verifiable
with `GET /.well-known/aval-jwks.json`. It is valid until 24 h after the decision. Claims:

| Claim | What |
|---|---|
| `aud` | the requester: the credential name for `AVAL_CLIENT_SECRET_<NAME>` credentials, `<owner>/<name>` for agent keys created in the PWA (names are only unique per person). Read it together with `owner` |
| `sub` | the approver |
| `decision_id`, `kind` | the request |
| `decision` | `approved`, or `edited` when the approver changed the content |
| `authorization_details` | exactly what was approved (after edits): execute this, nothing else |
| `action_hashes` | `sha256:<b64url>` of JCS(`{tool, input, cwd, locations}`) of each approved action |
| `webauthn` | the approver's passkey assertion over the batch: `credential_id`, `authenticator_data`, `client_data_json`, `signature`, `batch_items` |
| `watch` | instead of `webauthn` when decided on the watch: the watch key, its signature over the batch and the passkey enrollment proof ([watch.md](watch.md)) |
| `standing` | only on standing approvals (below) |

**Batch:** one receipt covers all the actions of the request (one entry per action in
`authorization_details` and `action_hashes`), and each action is single use at
`/rs/grants/consume`: consuming one never blocks another, and the same action presented twice is
refused the second time (`409 used`). An action listed twice in the batch can be consumed twice. One
receipt per decision.

**Resource servers** (a service that executes on behalf of the requester and wants proof): it receives
the receipt, then calls `POST /rs/grants/consume { receipt, action: { type: "aval_action", tool, input } }`
with the exact tool and input to run (for `action_with_content`, `input.content` is the approved text,
after edits; with fields, `input` carries one `content:<name>` key per field with its approved text,
next to the requester's own keys). It matches the granted action exactly and spends that action's
use; the answer is `{ ok, decision_id, origin, decided_via, action_hash, uses, max_uses }` (`uses` is
the count over the whole receipt). The receipt is verified as an `EdDSA` JWS of type
`aval-receipt+jwt` only. For the e-mail above, after the approver changed the subject:

```json
POST /rs/grants/consume
{ "receipt": "<JWS>",
  "action": { "type": "aval_action", "tool": "mail.send",
              "input": { "to": "maria@example.com", "content:subject": "Meeting at 10", "content:text": "Hi Maria,\nsee you at 10.", "content:signature": "Alex" } } }
```

That `input` is exactly `authorization_details[0].input` of the receipt. The instance lists the resource
server in `AVAL_POLICY.resource_servers` with `types: ["aval_action"]`.

**Verifying without trusting the Aval server** (who knows the approver's passkey public key):

1. The JWS verifies with the instance key (optional if you only trust the passkey).
2. `webauthn` is a valid WebAuthn assertion of that passkey (RP ID and origin of the instance)
   whose `client_data_json.challenge` is `base64url(sha256("aval-v1\n" + JCS(batch_items sorted by id)))`.
3. The batch item with `id = decision_id` has `granted_hash` =
   `sha256:` + base64url(sha256(JCS(`{decision, authorization_details, comment}`))) of the receipt's
   `decision` and `authorization_details` and the result's `comment`.
4. Execute exactly `authorization_details` (for `action_with_content`, the text is
   `input.content`, or `input["content:<name>"]` for each of `content_fields`).

For a watch decision, check the chain passkey → watch key → batch as in [watch.md](watch.md).

## Callbacks

`callback: { "url" }` makes the call asynchronous. When the request reaches a final state
(approved, answered, denied, expired, cancelled) Aval POSTs the result object to the URL with
[Standard Webhooks](https://www.standardwebhooks.com/) headers:

```
webhook-id: msg_…            (dedupe by it: delivery is at least once)
webhook-timestamp: 1765000000
webhook-signature: v1,<base64(HMAC-SHA256(secret, "<id>.<timestamp>.<body>"))>
```

The secret is per request: `callback_secret` (`whsec_<base64>`, the key is the decoded bytes) in the
`202` of the POST. Keep it with the request id. Answer within 5 s (each attempt times out then).
Any 2xx is success; any other status (including a redirect, which is never followed) is retried
after 30 s, 2 min, 10 min, 1 h, 3 h, 6 h and 12 h, then given up. A destination that never answers
(timeout, connection refused, no DNS) is given up after 3 attempts. The body is fixed on the first
attempt, so retries send the same bytes (and the same receipt).

After the final state, the same URL may receive **signals**, signed the same way with the same
secret, with the same retries and SSRF guard. A signal body is the result object (as it is when the
signal is first sent) plus an `event` field; the final-state callback has no `event`. Each signal
has its own `webhook-id`.

| `event` | When |
|---|---|
| `retry_requested` | the approver asked you to retry a failed execution ([Retry after a failure](#retry-after-a-failure)); `retry_requested_at` is set and `execution` is the failed report |

```json
{ "event": "retry_requested", "id": "D-12", "state": "approved", "receipt": "<JWS>", "execution": { "status": "failed", "summary": "…", "at": "…" }, "retry_requested_at": "…", "…": "…" }
```

SSRF guard: by default only `https` URLs whose host resolves to public addresses (no loopback,
private, link-local, CGNAT, reserved or multicast ranges, no credentials in the URL), checked when
the request is created (400) and again before each attempt (a target that turned private is given up).
Self-hosted instances that call back into their own network set `AVAL_CALLBACK_ALLOW_PRIVATE=1`
(then `http` and private addresses are accepted).

## Standing approval

An `action` or `action_with_content` request may carry `standing: { uses?, duration_s? }`. The
approver sees the terms ("Standing approval: … up to N uses, for X") and signs them with the rest
of the request. Once approved, Aval keeps a standing record:

1. **Match:** a later v2 request from the **same requester credential** (the same agent key, not
   a new key with the same name; revoking a key ends its standing approvals) whose kind, `tool` and
   `input` (for `action_with_content`, the content as approved, after the approver's edits: every
   field, so one field different is a new request) are exactly equal: `sha256` of JCS(`{kind, tool, input}`). Title, context and metadata do not count.
   One byte different is a new request.
2. **While it lasts:** `uses` (each match takes one, atomically; concurrent requests never exceed
   it) and/or `duration_s` from the approval. Without `uses` there is no use limit; without
   `duration_s` no time limit.
3. **Effect:** the request is approved at once, without notifying (`200` with the result, or `202`
   plus the callback). It appears in the approver's history as "approved by standing approval",
   with `decided_via: "standing"`.
4. A request that itself carries `standing` is never matched: it asks for a new standing approval
   and goes to the approver.
5. **Receipt:** signed by the server, with the usual claims plus
   `standing: { id, use, of, expires_at, decision_id, receipt }`, where `receipt` is the approver's
   original receipt (passkey or watch). The scope is proven by the approver's signature in the
   embedded receipt (verify it as above, ignoring its `exp`); the count ("use k of N") is vouched by
   the server.
6. **Revoke:** the approver lists and revokes them in the PWA (Settings → Standing approvals),
   through `GET /api/standing` and `POST /api/standing/:id/revoke` (device token; a watch token
   cannot). Revoked, expired or used up: later requests go to the approver again.

## Notifications

`notify: "now"` pushes at once (no batching delay); `"later"` waits for the digest push
(`AVAL_DIGEST_HOURS`) or rides along with the next push that goes out. Aval has no urgency or risk
levels of its own: how to notify is the requester's call.

A result reported as `failed` (`POST /v2/requests/:id/result`, MCP `report_result` or a resource
server) pushes the request's owner (their devices only, not urgent) with the `summary`, and the PWA
marks the request as failed. A result `ok` pushes nothing.

## Removed in this version

API v1 was removed once every client had moved to v2 (HTTP `/v2/*` and MCP `/mcp`):

1. **Routes:** `/agent/bc-authorize`, `/agent/token` (the CIBA grant and `auth_req_id` polling),
   `/agent/decisions` (list, get, cancel, result, decide), `/agent/inbox`, `/agent/inbox/summary`,
   `/agent/policy`, `/agent/grants/consume` and `/agent/jwks`. Every `/agent/*` path answers 404. The
   receipt keys stay at `/.well-known/aval-jwks.json`.
2. **CLI and hook:** the `aval` CLI (`dist/aval.mjs`) and its Claude Code hook. A safety net over the
   public API is an open item (proposal, section 4).
3. **Typed kinds and envelope:** `aval_message`, `aval_delete`, `aval_payment` (now `action` or
   `action_with_content`) and `aval_envelope` (now a standing approval); instance command templates
   (`executors`, `action_handlers`).
4. **Classification:** risk patterns and levels, urgency, escalation (`decision.escalated`,
   `AVAL_ESCALATE_AFTER_S`).
5. **Decisions outside an enrolled device:** `alt_decision`, `can_decide_alt`, `decided_via: "voice"`.

Kept for compatibility: an existing `AVAL_POLICY` or `AVAL_WEBHOOKS` with v1 keys or events still
loads (they are ignored, see [config.md](config.md#aval_policy)). Requests opened through v1 stay in
the database: the apps show them in the history (other detail types are shown as raw data), they are
not listed by `GET /v2/requests`, and the device API still sends a neutral `risk` field (deprecated)
for app versions loaded before this release. v2 receipt claims are unchanged (they still carry an
`auth_req_id`, a random id with no other use).
