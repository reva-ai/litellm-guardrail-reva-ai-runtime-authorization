# Changelog

## Unreleased

- Documents how to pass headers on from LiteLLM: the MCP route receives the
  returned token, model calls forward the caller's `x-*` headers with
  `forward_client_headers_to_llm_api`, and A2A agents forward the headers their
  `extra_headers` names. See [Passing headers on](plugin/README.md#passing-headers-on).
- MCP context matches Kong: `params` rest, `_meta`, and `arguments` (arguments
  win a name clash), taken from the inbound JSON-RPC body or the first
  `/mcp-rest/tools/call` dispatch when LiteLLM's tool dispatch only carries
  `mcp_arguments`.

## 2.1.0

Brings the guardrail up to date with the Kong AI Gateway policy 2.1.0.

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

Reva AI Runtime Authorization as a LiteLLM guardrail, on the contract of the
Kong AI Gateway policy 2.0.0.

- Authorizes model calls, MCP tool calls and A2A agent calls against Reva
  before they are sent upstream, at `/pdp/ai/access/ai/evaluation`.
- Joins the hops of one agent turn on the `traceparent` trace id and the
  `X-Transaction-Token` that Reva issues on an allow.
- Takes the user from the JWT named by `REVA_JWT_USER_CLAIM`.
- Enforces with `REVA_DENY_STATUS` and `REVA_DENY_MESSAGE`, or only logs with
  `REVA_MONITOR_MODE`. `REVA_FAIL_OPEN` decides what happens when no decision
  can be obtained.
- Reports each finished turn to `/pdp/ai/access/ai/trace/summarize`.
