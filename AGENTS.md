# AGENTS.md

Guidance for AI coding agents. It covers two jobs: building an agent that calls
through the Reva guardrail in LiteLLM, and changing this repository.

## Building an agent that calls through the guardrail

The guardrail (`plugin/reva_auth_hook.py`) evaluates every model call, MCP tool
call and A2A agent call that passes through the LiteLLM proxy. An agent you write
has to send the right headers on each call. The reference is
[`plugin/README.md`](plugin/README.md#what-your-application-must-forward).

1. **First call of a turn.** Send the end user's JWT unchanged, in the header
   `REVA_USER_JWT_HEADER` names (default `Authorization: Bearer <JWT>`). Also send
   a `traceparent` and the thread id. If that token names the acting agent at
   `act.sub`, the guardrail evaluates the call as that agent's, with the user as
   the principal. The guardrail reads the agent from the token only, so nothing
   in a message body can name one.
2. **Every call after that.** Send the `Txn-Token` that arrived on the request you
   are handling. Send that same token on every call you make while handling the
   request: a model call, a tool call, a call to another agent, in any order and
   in any number. Those calls need no JWT.
3. **The guardrail returns no token on a response.** You have only the token you
   received. Don't look for a new one to send on the next call, and never replace
   your token with one you read from anywhere else.
4. **Never put a token in a message body or create one.**
5. **`traceparent`.** Keep the turn's trace id on every call and use a new span id
   for each call. LiteLLM does not forward `traceparent` to a model or an A2A
   agent by itself; see "Passing headers on" in the README.
6. **Keep it short.** The token is short-lived, and one token serves all your
   calls for a request, so the lifetime covers the whole time you spend on it.

An agent that LiteLLM calls on the A2A route receives the token of the agent that
called it, not one of its own, because LiteLLM gives a guardrail no way to add a
header to an agent call. Reva records the calls that agent makes with it as the
caller's. Don't work around this in the agent; it is a limit of the route.

In code, the token is read once, from the inbound request, and never reassigned:

```python
class Turn:
    def __init__(self, txn_token: str) -> None:
        self.txn_token = txn_token  # from the inbound request's Txn-Token header

    def post(self, url: str, **kwargs):
        headers = {"Txn-Token": self.txn_token, **kwargs.pop("headers", {})}
        return httpx.post(url, headers=headers, **kwargs)
        # Do not assign self.txn_token from the response.
```

## Changing this repository

- **Wording.** Say "guardrail" for the hook, as the README does. Use American
  English. Describe current behavior in the README; put history in
  `CHANGELOG.md`.
- **Tests.** `python3.13 -m venv .venv && .venv/bin/pip install -r plugin/requirements.txt`,
  then `.venv/bin/python tests/test_reva_auth_hook.py`. The tests run offline,
  with no proxy.
- **Version.** `VERSION` in `plugin/reva_auth_hook.py` and the top entry of
  `CHANGELOG.md` move together.
