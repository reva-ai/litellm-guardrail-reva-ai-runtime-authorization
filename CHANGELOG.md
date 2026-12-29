# Changelog

## 2.2.1

- Sends `X-Principal-Claim` to Reva with the user's JWT, naming the claim
  `REVA_JWT_USER_CLAIM` selects (`sub` by default, sent too). Reva reads the user
  from the JWT by that claim and stores that user in the transaction token that
  later hops carry, so with a claim such as `oid` the nested hops see the same
  user as the first call. Before, Reva read `sub` whatever the setting was,
  because the body's principal is not used. Reva is strict: a token that lacks
  the claim, or holds it as something other than a plain string, is refused as
  `principal_claim_missing`. A dotted path is not supported by Reva. A call with
  no user JWT sends no header.

## 2.2.0

- Names the agent acting for the user on the first call of a turn. When the
  user's JWT has a value at `REVA_ACTOR_CLAIM` (default `act.sub`, the current
  actor of an OAuth token exchange token; with nested `act` it is the
  outermost), the guardrail sends that agent as the subject (type `Agent`) and
  the user as the principal, and records the call as the agent's
  (`transmission.role` `agent`) rather than the user's, so a Reva policy can
  treat a user and the user's agent differently. A token that names no agent is
  evaluated as before: the user is both subject and principal. A later hop is
  unchanged.
- Adds `REVA_ACTOR_CLIENT_CLAIM` (unset by default). When set, for example to
  `azp` or `client_id`, its value names the agent when the token has no `act`,
  unless it equals the user. Set it only on a route whose callers are all
  agents.
- The agent is read from the user's JWT only, never from the request body.
- Applies to model calls, MCP tool calls and A2A agent calls. See
  [The agent acting for the user](plugin/README.md#the-agent-acting-for-the-user).

## 2.1.1

- Canonical transaction credential header is now `Txn-Token`. Inbound
  fallback order is `Txn-Token`, then `X-Transaction-Token`, then
  `X-Reva-Token`; outbound RTG and MCP hops emit `Txn-Token`.
- Wait-mode HITL approval tokens: when Reva returns `decision: false` with an
  `approvable` obligation that carries `hitl.approval_token`, the denial
  includes `approval_required`, `approval_token`, `token_id`, `expires_at`,
  `action`, `resource` and `ask_reason`, and sets `X-Reva-Approval-Token` /
  `X-Reva-Approval-Message`. Inbound `X-Reva-Approval-Token` is forwarded to
  Reva and not sent upstream. Tokens are reusable until they expire.
- Documents which token an agent sends: the one it received on the request it
  is handling, on every call it makes while handling it. Adds a "Which token to
  send" section and a fan-out example to the README, and says that an agent
  behind LiteLLM on the A2A route receives its caller's token, so Reva records
  its calls as the caller's. Adds `AGENTS.md`.
- Documents how to pass headers on from LiteLLM: the MCP route receives the
  returned token, model calls forward the caller's `x-*` headers with
  `forward_client_headers_to_llm_api`, and A2A agents forward the headers their
  `extra_headers` names. See [Passing headers on](plugin/README.md#passing-headers-on).
- MCP context from `params` rest, `_meta`, and `arguments` (arguments win a
  name clash), taken from the inbound JSON-RPC body or the first
  `/mcp-rest/tools/call` dispatch when LiteLLM's tool dispatch only carries
  `mcp_arguments`.

## 2.1.0

Brings the guardrail up to date with the Reva AI runtime-authorization
contract 2.1.0.

- Sends name/value pairs from the request to Reva as context: the `metadata` of
  an A2A request, message and message parts, the `arguments` of an MCP tool
  call, and the settings of a model call, plus the `metadata` keys named in
  `REVA_LLM_METADATA_KEYS`. Pairs Reva does not accept are left out rather than
  sent. See [Context variables](plugin/README.md#context-variables).
- Reads the chat's thread id from `REVA_SESSION_KEY` only, with dots for a
  nested body field such as `params.message.contextId`, and sends it on the
  first call of a turn only. The A2A `contextId` and the `mcp-session-id`
  header are no longer used on their own.
- Records the first call of a turn as spoken by the user
  (`transmission.role` is `user`); later hops stay `agent`.
- Evaluates A2A `SendMessage` and `SendStreamingMessage` (protocol 1.0 names)
  as well as `message/send` and `message/stream`, reads A2A data parts as
  their JSON text, and does not report a streamed A2A answer.
- Reports the answer of an A2A Task (status message, then artifacts) and of
  plain agent replies, not only chat completions and A2A messages.
- Evaluates a request again without its context when Reva refuses the request
  because of it.

## 2.0.0

Reva AI Runtime Authorization as a LiteLLM guardrail, on the Reva AI
runtime-authorization contract 2.0.0.

- Authorizes model calls, MCP tool calls and A2A agent calls against Reva
  before they are sent upstream, at `/pdp/ai/access/ai/evaluation`.
- Joins the hops of one agent turn on the `traceparent` trace id and the
  `Txn-Token` that Reva issues on an allow.
- Takes the user from the JWT named by `REVA_JWT_USER_CLAIM`.
- Enforces with `REVA_DENY_STATUS` and `REVA_DENY_MESSAGE`, or only logs with
  `REVA_MONITOR_MODE`. `REVA_FAIL_OPEN` decides what happens when no decision
  can be obtained.
- Reports each finished turn to `/pdp/ai/access/ai/trace/summarize`.
