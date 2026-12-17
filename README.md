# Reva AI Runtime Authorization — LiteLLM guardrail

Authorizes agent, MCP, A2A and LLM traffic passing through the LiteLLM proxy by
evaluating every call against [Reva Trust Guardian](https://reva.ai), Reva's
policy decision point. A call is sent upstream only when policy allows it.

It speaks the Reva AI runtime-authorization contract
(`reva-ai-runtime-authorization`), so one Reva tenant and one set of policies
serve this gateway.

Unlike request-level filtering, it evaluates the **delegation chain**: the hops
of one agent turn are correlated on a shared `traceparent` and the turns of one
chat on a session id, so a policy can be written against what an agent is doing
across a conversation rather than a single request in isolation.

Built and verified against LiteLLM 1.88.0.

## What's in this repository

| Path | Contents |
|---|---|
| `plugin/reva_auth_hook.py` | The guardrail. One file, no other modules. |
| `plugin/litellm_config.example.yaml` | Proxy config with the two `guardrails:` registrations |
| `plugin/.env.example` | The guardrail's environment |
| `plugin/requirements.txt` | The LiteLLM version it was verified on |
| `plugin/README.md` | Request flow and the full configuration reference |
| `CHANGELOG.md` | What changed in each version |
| `tests/test_reva_auth_hook.py` | Offline contract test: no network, no proxy |

## Installing

1. Put `reva_auth_hook.py` next to your LiteLLM config. LiteLLM imports a
   guardrail module from the config file's directory.
2. Add both registrations from `plugin/litellm_config.example.yaml` to your
   config's `guardrails:` list. `pre_call` covers model and A2A calls,
   `pre_mcp_call` covers MCP tool calls; neither covers the other.
3. Set `REVA_AUTH_TOKEN` (Reva console, under Settings) and, unless your tenant
   is `api.reva.ai`, `REVA_HOST`.
4. Restart the proxy.

`REVA_AUTH_TOKEN` is the only required setting. Without it every call is
refused.

The user comes from a JWT. By default it is read from `Authorization`, which
suits a proxy that authenticates callers with JWTs. If your callers present a
LiteLLM key there, send the user's JWT in another header and name it in
`REVA_USER_JWT_HEADER`. If the same JWT names an agent acting for the user, at
`act.sub` by default, the call is evaluated as that agent's, with the user as the
principal; see [The agent acting for the user](plugin/README.md#the-agent-acting-for-the-user).

## Verify

Send a call with no user JWT. The guardrail rejects it itself, which proves it
is loaded:

```sh
curl -i -X POST http://localhost:4000/v1/chat/completions \
  -H "Authorization: Bearer $LITELLM_MASTER_KEY" -H 'Content-Type: application/json' \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}'
```

```
HTTP/1.1 401
{"error":{"message":"Blocked by Reva", ... "reason":"Authorization bearer token is not a JWT"}}
```

Decisions are logged to stderr, one line per call:

```
[reva-ai-runtime-authorization INFO] invokeModel gpt-4o-mini allowed=True latency_ms=41.2 entry_hop=True trace_id=... session_id=...
[reva-ai-runtime-authorization INFO] summarize: ACCEPTED 202 trace_id=...
```

## Testing

```sh
python3.13 -m venv .venv && .venv/bin/pip install -r plugin/requirements.txt
.venv/bin/python tests/test_reva_auth_hook.py     # all checks pass, exit 0
```

## Support

Contact [info@reva.ai](mailto:info@reva.ai).
Documentation: [docs.reva.ai](https://docs.reva.ai/) (access code required).

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE).
