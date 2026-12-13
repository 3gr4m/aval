# MCP

The [API v2](api-v2.md) as [Model Context Protocol](https://modelcontextprotocol.io) tools, so any
AI harness that speaks MCP can ask a human for a decision without an SDK. The tools call
the same functions as the HTTP routes: same kinds, validation, standing approvals, callbacks,
receipts and result object.

## Endpoint and auth

| | |
|---|---|
| URL | `https://<an AVAL_INTERNAL_HOSTS host>/mcp` (or `<AVAL_PUBLIC_ORIGIN>/mcp` with `AVAL_AGENT_ROUTES=public`) |
| Transport | Streamable HTTP, **stateless** (no session id; `POST` only, `GET`/`DELETE` answer 405). One JSON-RPC message per request: batches (arrays) answer `400` (`-32600`) |
| Auth | `Authorization: Bearer <secret>`: the requester credential of the API v2 (`AVAL_CLIENT_SECRET_<NAME>`, or an agent key `avk_…` created in the PWA Settings; see [config.md](config.md)). Requests belong to the credential's owner |
| Host rule | like `/v2/*`: on the hosts in `AVAL_INTERNAL_HOSTS` (404 elsewhere), and on the public origin with `AVAL_AGENT_ROUTES=public` |

Missing or wrong secret: `401`. The instance policy applies (`can_open`, `per_hour`, `max_pending`),
and a requester only sees its own requests.

## Client setup

Claude Code:

```bash
claude mcp add --transport http aval https://aval.internal.example/mcp \
  --header "Authorization: Bearer $AVAL_TOKEN"
```

A generic `.mcp.json` (Claude Code expands `${VAR}` from the environment; other clients have an
equivalent "HTTP server with headers" setting):

```json
{
  "mcpServers": {
    "aval": {
      "type": "http",
      "url": "https://aval.internal.example/mcp",
      "headers": { "Authorization": "Bearer ${AVAL_TOKEN}" }
    }
  }
}
```

Use one credential per requester (agent, daemon or machine): standing approvals and visibility are
per credential.

## Tools

| Tool | What | API v2 equivalent |
|---|---|---|
| `request_approval` | approve an exact action before doing it: kinds `action`, `action_with_content`, `batch` | `POST /v2/requests` |
| `ask_question` | ask questions (kind `decision`): single or multiple choice, optional free answer | `POST /v2/requests` with `kind: "decision"` |
| `get_request` | read a request and wait for its decision (`id`, `wait`); shows `retry_requested_at` when the approver asked for a retry | `GET /v2/requests/:id?wait=N` |
| `list_requests` | list your own requests, newest first (`state`, `session`, `ref`, `executed`, `retry_requested`, `limit`): resume after a restart, find approved actions not yet reported and failed ones the approver asked you to retry | `GET /v2/requests?…` ([routes](api-v2.md#routes)) |
| `cancel_request` | cancel a pending request (`id`) | `POST /v2/requests/:id/cancel` |
| `report_result` | report the execution (`id`, `status: ok \| failed`, `exit_code?`, `summary?`), again after a retry | `POST /v2/requests/:id/result` |

The input of `request_approval` and `ask_question` is the body of `POST /v2/requests` for those
kinds ([fields](api-v2.md#request)): `title`, `context`, `action`, `content`, `display`, `actions`,
`questions`, `standing`, `notify`, `expires_in`, `group`, `refs`, `origin`, `callback`, plus
`wait`. Unknown fields are refused. `origin.via` defaults to `"mcp"`.

Every tool returns the [v2 result object](api-v2.md#result) as `structuredContent` (`list_requests`:
`{ "requests": [result, …] }`), and as text
blocks: a one-line summary for the model (`approved: …`, `denied: <comment>. Do not do it.`,
`pending: D-12 is waiting for the approver. Call get_request with id "D-12"…`, the answers of a
decision…) followed by the same JSON (for clients that only pass text to the model). Approved
results carry the `receipt`. Errors (`invalid_request`, `not_found`, `not_open`, `slow_down`,
`unauthorized_client`) are tool errors (`isError: true`) with the API v2 error and description.

The server `instructions` and the tool descriptions teach the agent how to use Aval:

1. Ask before sensitive or irreversible actions, or whenever it was told to confirm first.
2. Send the exact tool and payload that will run: what is shown is what is signed.
3. Use `action_with_content` (with `content.editable`) when the approver may want to edit a text,
   or `content.fields` for several named texts (an e-mail's subject and body), each editable or not.
4. Execute only what the result returns (tool, input and the possibly edited content), once.
5. Denied: do not do it, read the comment. Expired or cancelled: do not do it.
6. `display` ([display hints](api-v2.md#display-hints)), presentation only: `{ "as": "chat", title,
   subtitle, split? }` for messages sent on the user's behalf, `{ "as": "email", from, to, cc, bcc,
   attachments }` for e-mails (with `content.fields` subject and text). The approver still sees the
   exact tool and input under "detalhes técnicos".
7. `standing` for repeated identical actions, `batch` for several known actions, `notify: "later"`
   for anything not urgent.
8. Report the execution with `report_result`.
9. After a failure the approver may ask for a retry (`retry_requested_at`, summary `approved, RETRY
   REQUESTED: …`). A retry re-executes under the original approval and receipt: the agent runs the
   same action again only if that is still right, otherwise it opens a new request; either way it
   reports with `report_result` ([Retry after a failure](api-v2.md#retry-after-a-failure)).

## Waiting for the decision

MCP clients time out long tool calls (often at 60 s), and a human can take hours. So the tools use
the same hold and re-ask as HTTP:

1. `request_approval` / `ask_question` hold up to `wait` seconds (default and maximum **50**) for
   the decision. Decided in time: the final result.
2. Otherwise they return `state: "pending"` with the `id` and the instruction to call
   `get_request`. `get_request` holds again up to `wait` seconds (default 50 here, unlike the HTTP
   route; `wait: 0` just reads). The agent loops until the state is final.
3. With `callback`, the call returns at once (`pending` plus `callback_secret`) and the signed
   result is POSTed to the URL ([callbacks](api-v2.md#callbacks)).

A standing approval that matches answers at once, as over HTTP.

### MCP Tasks (future work)

The MCP **Tasks** extension (`io.modelcontextprotocol/tasks`, spec 2026-07-28, SEP-2663: a
task-augmented `tools/call` returns a task; `tasks/get`, `tasks/update`, `tasks/cancel`) would let
clients wait without the loop above. The pinned SDK (`@modelcontextprotocol/sdk` 1.32.2) does not
implement that extension server-side (it only has the older experimental tasks of protocol
2025-11-25, which the 2026-07-28 revision moved out of core), so Aval does not support it yet and
does not hand-roll it. When the SDK supports it, `request_approval` and `ask_question` will accept
task-augmented calls: the task maps to the Aval request, `tasks/get` returns its status and the final
result object, and `tasks/cancel` cancels the request. The tools and results stay the same, and
clients without Tasks keep the hold and re-ask.

## Checking it by hand

```bash
AVAL=https://aval.internal.example   # an AVAL_INTERNAL_HOSTS host
curl -s -X POST "$AVAL/mcp" -H "authorization: Bearer $AVAL_TOKEN" \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

The answer comes as a server-sent event (`event: message`, `data: {…}`).
