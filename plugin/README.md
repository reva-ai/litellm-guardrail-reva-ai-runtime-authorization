# Reva AI Runtime Authorization

LiteLLM guardrail: `reva_auth_hook.RevaAuthHook`

Authorizes agent, MCP, A2A and LLM traffic passing through the LiteLLM proxy by
evaluating every call against Reva Trust Guardian, Reva's policy decision point.
A call is sent upstream only when policy allows it.

`reva_auth_hook.py` is the whole guardrail. Verified on LiteLLM 1.88.0.

## What it does

Before a call is sent upstream:

1. **Classify the call.**

   | Call | LiteLLM route | Action | `resource.id` |
   |---|---|---|---|
   | Model | `/chat/completions`, `/completions`, anything with `messages` | `invokeModel` | the `model` the caller sent |
   | MCP tool | `/mcp` and `/mcp-rest/tools/call` | `invokeTool` | the tool name alone |
   | A2A agent | `/a2a/{agent}`, see [A2A requests](#a2a-requests) | `invokeAgent` | the agent's base URL |

   Tool and agent calls also send the upstream's base URL
   (`scheme://host[:port]`, never a path) as `resource.endpoint`. Reva resolves
   a tool's endpoint to the MCP server with that base URL, so a tool appears in
   policy and in the decision log as `<mcp server>/<tool>`, for example
   `Tool::"ticketing-mcp/open_ticket"`. Register the MCP server in Reva with the
   same base URL as in LiteLLM. LiteLLM's `<server>-` tool prefix is removed.
   Anything else (embeddings, `/v1/responses`, ...) is not evaluated.

2. **Resolve identity.** The user is the JWT claim named by `REVA_JWT_USER_CLAIM`
   (default `sub`), read from the header named by `REVA_USER_JWT_HEADER`
   (default `Authorization`). The signature is not verified here; whatever
   authenticates callers in front of the guardrail is assumed to have done that.
   On the first call of a turn that user is the caller, sent as `subject` and
   `principal`, and `transmission.role` is `user`. A later hop carries
   `X-Transaction-Token` (or `X-REVA-TOKEN`); it sends no subject or principal,
   because Reva takes the agent and the user from the token, and its role is
   `agent`. A call with no user JWT and no transaction token is refused with
   `401`.

3. **Correlate the turn.** The inbound `traceparent` is reused, or created when
   absent or malformed. Its trace id ties the hops of one turn together. The
   guardrail keeps no chat history; Reva does. The thread id is read from
   `REVA_SESSION_KEY` only, and sent on the first call of a turn only.

4. **Evaluate.** POST `/pdp/ai/access/ai/evaluation` on `REVA_HOST`, with the
   name/value pairs read from the request (see
   [Context variables](#context-variables)):

   ```
   X-API-Token: Bearer <REVA_AUTH_TOKEN>      the gateway credential
   Authorization: Bearer <user JWT>           first call of a turn
   X-Transaction-Token: <prior hop's token>   later hops
   X-Reva-Token-Request: transaction
   X-Reva-Thread-Id: <thread id>              first call of a turn
   traceparent, x-ms-correlation-id

   { "content": "<prompt>",
     "rtg/a2a": { "action": {"name": "invokeTool"},
                  "resource": {"type": "Tool", "id": "open_ticket", "endpoint": "https://mcp.example.com"},
                  "transmission": {"promptKey": "content", "role": "user", "content": "<prompt>"},
                  "subject": {"type": "User", "id": "<user>"}, "principal": {"type": "User", "id": "<user>"},
                  "threadId": "<thread id>", "session": {"id": "<thread id>"},
                  "context": {"priority": "high"} } }
   ```

   An allow returns a transaction token.

5. **Enforce.** An allow lets the call go upstream. A deny refuses it with
   `REVA_DENY_STATUS` (default `403`), `REVA_DENY_MESSAGE` and the policy's
   reason, unless `REVA_MONITOR_MODE` is on, in which case the would-be denial
   is logged and the call goes ahead. If Reva gives no decision the call is
   refused, unless `REVA_FAIL_OPEN` is on.

6. **Pass the token on.** An MCP server receives the returned token as
   `X-Transaction-Token` and `X-REVA-TOKEN`, with the `traceparent`, so it can
   present them on its own calls through the gateway.

7. **Report the turn.** The first request seen for a trace id is the first call
   of its turn. When that call completes, the guardrail POSTs
   `/pdp/ai/access/ai/trace/summarize` with `{ trace_id, thread_id?, output? }`
   (best-effort) so later turns can be evaluated against it, and releases the
   trace. Later hops do not report. A streamed A2A answer is not reported; see
   [A2A requests](#a2a-requests).

## What your application must forward

The guardrail joins the hops of one turn only if every service in the chain
passes on what it received. Each agent must send these headers, spelled as
shown, on every call it makes through the proxy: to a model, to an MCP server
and to another agent.

| Header | Send it | What it does |
|---|---|---|
| the user's JWT, in the header `REVA_USER_JWT_HEADER` names (default `Authorization: Bearer <JWT>`) | on the first call of a turn | Names the user, through `REVA_JWT_USER_CLAIM`. Forward the end user's token unchanged. A call with neither this nor a transaction token is refused with `401`. |
| `traceparent` | on every call | The W3C trace context. Its trace id makes separate calls one turn. The first service starts one per user message; every later call forwards it unchanged. If it is missing, the guardrail creates one and Reva cannot link the call to its turn. |
| `X-Transaction-Token` | on every call after the first | Issued by Reva on an allow and added by the guardrail to the request sent to an MCP server. Forward it exactly as received. Its presence marks a later hop. |
| the thread id, at the place `REVA_SESSION_KEY` names (default: header `X-Reva-Session-Id`) | on the first call of a turn only | Groups the turns of one chat. Later hops do not need it. |

A call with no `X-Transaction-Token` is the first call of a turn: the user comes
from the JWT, and the thread id is read. A call that carries one is a later hop:
Reva takes the agent and the user from the token, and no thread id is needed. An
agent that drops the token therefore makes its next call look like a new first
call by the user.

The transaction token is short-lived; Reva sets the lifetime for your
deployment. A service that waits too long between receiving a request and making
its next call finds it expired, and Reva refuses the call. The response carries
`authorization service unavailable` and the proxy log shows the reason.

## A2A requests

An agent call is an A2A request that sends a message to an agent through
LiteLLM's A2A gateway:

| Operation | JSON-RPC method, 0.3 | JSON-RPC method, 1.0 | Response |
|---|---|---|---|
| Send a message | `message/send` | `SendMessage` | one reply |
| Send a message, streamed | `message/stream` | `SendStreamingMessage` | server-sent events |

- **What is read.** The text of every text part, with or without a `kind` tag;
  and each data part as its JSON text, up to 8192 bytes. File parts carry no
  readable text and are skipped. A message with no readable content is still
  evaluated, with the prompt `invokeAgent <agent URL>`. The thread id is not
  taken from `contextId` automatically: set `REVA_SESSION_KEY` to where your
  callers put it, for example `params.message.contextId`.
- **Streamed responses** are passed through as they are produced, and the call
  is still evaluated before it is sent. The turn is not reported to Reva when
  the stream ends. LiteLLM does not tell a guardrail when a streamed A2A answer
  has finished, so the turn's reservation is held until `REVA_HOP_TTL` runs out.
- **Not evaluated:** requests that read or manage tasks (`tasks/*`, `GetTask`,
  `CancelTask`, `SubscribeToTask`, and the push-notification configuration
  methods) and agent-card requests.

## Context variables

Besides the prompt, the guardrail sends name/value pairs from the request to
Reva as *context*, so a Reva policy can match on them, for example *refuse this
tool when `priority` is `high`*. Which fields are read depends on the call:

| Call | Read from | Sent under |
|---|---|---|
| A2A | every `metadata` object: the request's, the message's and each message part's | the metadata's own names |
| MCP tool | everything in `params` except the tool name: `arguments`, `_meta`, and any other params fields | each field's own name (`_meta` is not prefixed) |
| Model | the settings at the top of the body, such as `max_tokens`, `stream` and `user`, and the `metadata` keys named in `REVA_LLM_METADATA_KEYS` | the field's own name |

`model`, `messages`, `prompt` and `tools` are not sent as context: the model is
the resource and the messages are the prompt. Everything in the fields above
goes to Reva, so keep out of them anything you do not want evaluated.

A model call's `metadata` is read only for the keys you name. LiteLLM merges its
own details into `metadata` before the guardrail sees it, among them the hash
and owner of the caller's key, the request headers and budget settings. They
cannot be told apart from the caller's own keys, and are not the caller's to
send. Name the keys your policies use, for example
`REVA_LLM_METADATA_KEYS=tier,team`.

- A nested object becomes dotted names: `{"customer": {"tier": "gold"}}` is sent
  as `customer.tier`.
- When a name appears more than once, the more specific one wins: a part's
  metadata over the message's over the request's; for a model call, a top-level
  setting over `metadata`.
- Only these values are sent: text, `true` or `false`, whole numbers, and lists
  of one of those. Null, decimals (so `temperature: 0.2`), objects inside lists,
  empty values and lists that mix types are left out.
- Names Reva uses itself (`action`, `subject`, `resource`, `history` and a few
  others), names that look like credentials (`password`, `apiKey`,
  `authorization`, `cookie`), and values that look like a bearer token or a JWT
  are left out.
- A call carries at most 64 pairs and 512 bytes of JSON in all. When there is
  more, the pairs that fit are sent, taken in alphabetical order of name, and
  the rest are left out.
- Context is sent on every call, first or later hop, and describes that call.
- If Reva refuses a request because of its context (HTTP 400), the call is
  evaluated again without it rather than losing the decision.
- With `REVA_DEBUG` on, the proxy log lists, by name, the pairs that were left
  out.

## Configuration

Environment variables. `REVA_AUTH_TOKEN` is the only required one.

**Connection**

| Variable | Default | Description |
|---|---|---|
| `REVA_HOST` | `api.reva.ai` | Host or base URL of your Reva tenant, for example `api.example.reva.ai` or `https://api.example.reva.ai`. Host-only values are called over HTTPS. |
| `REVA_AUTH_TOKEN` | **required** | Bearer token the gateway presents to Reva Trust Guardian. Find it in the Reva console under Settings. Keep it in your secret store, not in the config file. |
| `REVA_SSL_VERIFY` | `true` | Verify the TLS certificate presented by Reva Trust Guardian. Turn this off only against a test instance with a self-signed certificate. |

**Enforcement**

| Variable | Default | Description |
|---|---|---|
| `REVA_MONITOR_MODE` | `false` | Evaluate every call and log the verdict, but never block. Use it to see what policy would refuse before you enforce it. |
| `REVA_FAIL_OPEN` | `false` | Let the call through when Reva Trust Guardian cannot be reached or returns no decision. Off by default, so an outage refuses calls rather than passing them unevaluated. |
| `REVA_DENY_STATUS` | `403` | HTTP status returned when a call is refused, by policy or because no decision could be obtained. |
| `REVA_DENY_MESSAGE` | `Blocked by Reva` | Message returned to the caller when a call is refused. The specific reason is returned alongside it. |

**Identity**

| Variable | Default | Description |
|---|---|---|
| `REVA_USER_JWT_HEADER` | `Authorization` | Request header carrying the user's JWT, with or without `Bearer`. Change it when `Authorization` holds a LiteLLM key rather than a JWT. |
| `REVA_JWT_USER_CLAIM` | `sub` | JWT claim that identifies the user. Common values are `sub`, `preferred_username` and `cognito:username`. A dotted path is accepted. |

**Payload**

| Variable | Default | Description |
|---|---|---|
| `REVA_PROMPT_KEY` | `content` | Name of the field that carries the prompt text to Reva. Must match what your policy expects to read. |
| `REVA_SESSION_KEY` | `X-Reva-Session-Id` | Where the thread id is read: a request header of this name first, then the JSON body. Use dots for a nested body field, such as `params.message.contextId`. Nothing else is searched. Sent to Reva on a turn's first call only. |
| `REVA_LLM_METADATA_KEYS` | none | Comma-separated `metadata` keys of a model call to send as context. See [Context variables](#context-variables). |

**Turns and diagnostics**

| Variable | Default | Description |
|---|---|---|
| `REVA_HOP_TTL` | `3600` | How long, in seconds, the guardrail keeps a turn open when its first call never finishes or reports no completion (a denied call, a streamed A2A answer). Set it longer than your slowest agent turn. |
| `REVA_FORWARD_TRACEPARENT` | `true` | Send the `traceparent` used for the decision on to the MCP server. |
| `REVA_DEBUG` | `false` | Log the request sent to Reva Trust Guardian and the context pairs left out. It contains the prompt; leave it off in production. |

## What the caller gets back

| Outcome | Status | Body |
|---|---|---|
| allow | the upstream's | the upstream's |
| no user JWT and no transaction token | `401` | `REVA_DENY_MESSAGE` + the reason |
| policy deny | `REVA_DENY_STATUS` | `REVA_DENY_MESSAGE` + the policy's reason |
| no decision | `REVA_DENY_STATUS` | `REVA_DENY_MESSAGE` + `authorization service unavailable` |

A refused MCP tool call on the streamable `/mcp` route comes back as a tool
result with `isError: true`, as MCP requires.

## Passing headers on

What the service behind LiteLLM receives depends on the route. Tested on
LiteLLM 1.88.0.

| Call | What the downstream receives | Setting |
|---|---|---|
| MCP tool | the token Reva returned for this call, as `X-Transaction-Token` and `X-REVA-TOKEN`, and the `traceparent` | none: the guardrail adds them |
| Model call | the caller's own `x-*` headers, including an `X-Transaction-Token` the caller sent | LiteLLM's `forward_client_headers_to_llm_api` |
| A2A agent | the caller's headers that the agent's `extra_headers` names | `extra_headers` on the agent |

Nothing here is on by default for model calls and A2A agents: unless the
operator sets it, the downstream receives none of the caller's headers. The
setting belongs to the LiteLLM proxy's configuration, not to the guardrail, and
an A2A agent needs it on each agent entry.

For model calls, LiteLLM forwards no client headers by default. Turn on
[header forwarding](https://docs.litellm.ai/docs/proxy/forward_client_headers)
for every model:

```yaml
general_settings:
  forward_client_headers_to_llm_api: true
```

or only for the model groups that need it:

```yaml
litellm_settings:
  model_group_settings:
    forward_client_headers_to_llm_api:
      - my-agent-model
      - "agents/*"
```

LiteLLM forwards every header that starts with `x-` (except `x-stainless-*`) and
`anthropic-beta`. `traceparent` does not start with `x-`, so it is not
forwarded, and the flag forwards more than the token, so prefer the per-model
form. It has no effect on A2A.

For an A2A agent, name the headers to pass on in `extra_headers`; LiteLLM copies
them from the request it received:

```yaml
agent_list:
  - agent_name: ticketing-agent
    extra_headers: ["X-Transaction-Token", "traceparent"]
```

**What is forwarded is what the caller sent.** On the model and A2A routes the
header is the caller's own, so a prior hop's `X-Transaction-Token` reaches the
downstream unchanged. The token Reva returns for the call is not added to
either: LiteLLM gives a guardrail no way to add a header to an agent call, and
the guardrail does not add one to a model call. Only MCP servers receive the
returned token.

## Where LiteLLM differs from Kong

- **Only MCP servers receive the token Reva returns for the call.** Model and
  A2A downstreams receive what the caller sent, if the settings in
  [Passing headers on](#passing-headers-on) are on.
- **A model call's `metadata` is opt-in**, key by key, for the reason above.
- **MCP `_meta` and other params** are read from the inbound JSON-RPC body
  (streamable `/mcp`) or remembered from the first `/mcp-rest/tools/call`
  dispatch. The tool dispatch itself only carries `mcp_arguments`; without
  that inbound body or first dispatch, only `arguments` reach context.
- **A2A is JSON-RPC only.** LiteLLM's A2A gateway speaks JSON-RPC, so the HTTP+JSON
  binding (`/message:send`) and its `application/a2a+json` media type do not
  apply.
- **`/mcp-rest/tools/call` reports no completion.** When such a call is the
  first call of a turn, the turn is reported as soon as the call is allowed,
  without the tool's output. The streamable `/mcp` route reports on completion,
  with the output.
- **The reservation is local to one proxy worker.** Send the hops of a trace
  through the same worker, or run a single worker.
