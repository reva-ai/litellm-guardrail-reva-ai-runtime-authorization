#!/usr/bin/env python3
"""What the Reva LiteLLM guardrail sends Reva Trust Guardian, and what it
answers the caller, checked offline.

    .venv/bin/python tests/test_reva_auth_hook.py

No network and no proxy: the hook is built directly and its HTTP client is
swapped for an httpx.MockTransport that records every request and plays back
canned RTG answers. Needs only plugin/requirements.txt.
"""
import asyncio
import base64
import contextlib
import io
import json
import os
import sys

import httpx
from fastapi import HTTPException

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "plugin"))
import reva_auth_hook as R  # noqa: E402

EVAL = "/pdp/ai/access/ai/evaluation"
SUMMARIZE = "/pdp/ai/access/ai/trace/summarize"
ALLOW = (200, {"decision": True, "token": "txn-minted"})
DENY = (403, {"decision": False, "context": {"reason": "forbid-premium-for-free-tier"}})
TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
TP = f"00-{TRACE}-00f067aa0ba902b7-01"


def jwt(**claims):
    seg = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()  # noqa: E731
    return f"{seg({'alg': 'none'})}.{seg(claims)}.sig"


ALICE = jwt(sub="alice@example.com", realm_access={"user": "alice-kc"})


class FakeRTG:
    """Evaluation answers play back in order; the last one repeats. An
    exception is raised. Summarize always answers 202."""

    def __init__(self, *answers):
        self.answers = list(answers) or [ALLOW]
        self.evals, self.summaries = [], []

    def __call__(self, request):
        if request.url.path == SUMMARIZE:
            self.summaries.append(request)
            return httpx.Response(202, json={})
        self.evals.append(request)
        a = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(a, Exception):
            raise a
        status, body = a
        return httpx.Response(status, json=body) if isinstance(body, dict) else httpx.Response(status, text=body)

    def body(self, i=-1):
        return json.loads(self.evals[i].content)

    def a2a(self, i=-1):
        return self.body(i)["rtg/a2a"]


def hook(rtg, mode="pre_call", **env):
    """A hook built from the base environment + env. None unsets a key."""
    for k in [k for k in os.environ if k.startswith("REVA_")]:
        del os.environ[k]
    merged = {"REVA_HOST": "rtg.test", "REVA_AUTH_TOKEN": "tok-secret", **env}
    os.environ.update({k: v for k, v in merged.items() if v is not None})
    h = R.RevaAuthHook(guardrail_name="reva-ai-runtime-authorization", event_hook=mode, default_on=True)
    h._http = httpx.AsyncClient(transport=httpx.MockTransport(rtg))
    return h


def fresh():
    R._RESERVED.clear()
    R._ARMED.clear()


def request(body, headers=None, call_id="call-1", user=ALICE):
    """Request data as LiteLLM hands it to a pre-call hook."""
    raw = {"authorization": f"Bearer {user}"} if user else {}
    raw.update({k.lower(): v for k, v in (headers or {}).items()})
    cleaned = {k: v for k, v in raw.items() if k != "authorization"}
    return {**body, "litellm_call_id": call_id, "metadata": {},
            "proxy_server_request": {"headers": cleaned, "body": body}, "secret_fields": {"raw_headers": raw}}


def llm(headers=None, content="summarise Q3 billing", **kw):
    return request({"model": "gpt-4o", "messages": [{"role": "user", "content": content}]}, headers, **kw)


def a2a(headers=None, **kw):
    return request({"jsonrpc": "2.0", "id": "1", "method": "message/send", "model": "a2a_agent/ticketing-agent",
                    "agent_id": "hash-1",
                    "params": {"message": {"role": "user", "messageId": "m-1", "contextId": "ctx-42",
                                           "parts": [{"kind": "text", "text": "open a P2 ticket"}]}}},
                   headers, **kw)


def mcp_rest(headers=None, **kw):
    """/mcp-rest/tools/call: the request's own dispatch."""
    return request({"name": "open_ticket", "server_id": "srv-1", "arguments": {"title": "outage"}}, headers, **kw)


def mcp_tool(name="ticketing_mcp-open_ticket"):
    """The tool dispatch LiteLLM builds on both MCP routes: no headers, no ids."""
    return {"messages": [{"role": "user", "content": f"Tool: {name}"}], "model": "mcp-tool-call",
            "mcp_tool_name": name, "mcp_arguments": {"title": "outage"}}


class Server:
    server_id, alias, server_name, name = "srv-1", None, "ticketing_mcp", "ticketing_mcp"
    url = "https://mcp.example.com:8443/mcp"


async def _dispatch(h, data, call_type):
    try:
        out = await h.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data, call_type=call_type)
        return 200, out
    except HTTPException as e:
        return e.status_code, e.detail


async def call(h, data, call_type="acompletion"):
    """(status, data-or-detail). Each call runs in its own task, as a proxy
    request does, so one test's context never reaches the next."""
    return await asyncio.create_task(_dispatch(h, data, call_type))


async def mcp_call(h, rest=None, tool=None):
    """One MCP request: the /mcp-rest dispatch (if any), then the tool dispatch."""
    async def run():
        if rest is not None:
            await _dispatch(h, rest, "call_mcp_tool")
        return await _dispatch(h, tool or mcp_tool(), "call_mcp_tool")
    return await asyncio.create_task(run())


async def settle():
    """Wait for the summaries the hook sends in the background."""
    while R._BACKGROUND:
        await asyncio.sleep(0.01)


FAILED = 0


def check(label, cond, detail=None):
    global FAILED
    FAILED += not cond
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + ("" if cond or detail is None else f"   [{detail!r}]"))


async def evaluation_request():
    print("the evaluation request")
    fresh()
    rtg = FakeRTG()
    st, _ = await call(hook(rtg), llm({"traceparent": TP, "X-Reva-Session-Id": "chat-7", "x-request-id": "req-9"}))
    req, body, block = rtg.evals[-1], rtg.body(), rtg.a2a()
    check("an allow passes the call through", st == 200 and len(rtg.evals) == 1)
    check("host-only REVA_HOST is called over HTTPS at the evaluation path",
          str(req.url) == "https://rtg.test" + EVAL)
    check("a base URL is used as given",
          hook(FakeRTG(), REVA_HOST="http://rtg.local:8080/").base_url == "http://rtg.local:8080")
    check("REVA_HOST defaults to api.reva.ai", hook(FakeRTG(), REVA_HOST=None).base_url == "https://api.reva.ai")
    check("X-API-Token is the gateway credential", req.headers["x-api-token"] == "Bearer tok-secret")
    check("Authorization is the user's JWT", req.headers["authorization"] == f"Bearer {ALICE}")
    check("X-Principal-Claim names the claim that holds the user, `sub` by default",
          req.headers["x-principal-claim"] == "sub")
    check("a transaction token is requested", req.headers["x-reva-token-request"] == "transaction")
    check("the inbound traceparent and request id are passed on",
          req.headers["traceparent"] == TP and req.headers["x-ms-correlation-id"] == "req-9")
    check("the prompt is at the root under the prompt key", body["content"] == "summarise Q3 billing")
    check("action, resource and transmission are under rtg/a2a",
          block["action"] == {"name": "invokeModel"} and block["resource"] == {"type": "Model", "id": "gpt-4o"}
          and block["transmission"] == {"promptKey": "content", "role": "user", "content": "summarise Q3 billing"})
    check("an entry hop names the user as subject and principal",
          block["subject"] == block["principal"] == {"type": "User", "id": "alice@example.com"})
    check("the session is the thread, in the body and as a header",
          block["threadId"] == "chat-7" == block["session"]["id"] == req.headers["x-reva-thread-id"])
    check("no policy store id is sent", "policystoreid" not in req.headers)

    fresh()
    rtg = FakeRTG()
    await call(hook(rtg, REVA_PROMPT_KEY="prompt"), llm())
    check("REVA_PROMPT_KEY renames the prompt field",
          rtg.body()["prompt"] == "summarise Q3 billing" and rtg.a2a()["transmission"]["promptKey"] == "prompt")
    await call(hook(rtg), llm(content=[{"type": "image_url", "image_url": {}}, {"type": "text", "text": "what is this"}]))
    check("multimodal content is evaluated through its text parts", rtg.body()["content"] == "what is this")
    await call(hook(rtg), request({"model": "m", "messages": [{"role": "user", "content": "first"},
                                                                {"role": "assistant", "content": "ok"}]}))
    check("the newest user message is the prompt", rtg.body()["content"] == "first")
    await call(hook(rtg), request({"model": "", "messages": [{"role": "system", "content": "s"}]}))
    check("no prompt and no model still make a valid request",
          rtg.body()["content"] == "invokeModel unknown-model" and rtg.a2a()["resource"]["id"] == "unknown-model")
    await call(hook(rtg), request({"model": "m", "prompt": "complete me"}), "atext_completion")
    check("a text completion is a model call", rtg.body()["content"] == "complete me")
    n = len(rtg.evals)
    st, _ = await call(hook(rtg), request({"model": "m", "input": "embed me"}), "aembedding")
    check("anything that is not a model, tool or agent call is not evaluated", st == 200 and len(rtg.evals) == n)

    print("\nthe trace")
    fresh()
    rtg = FakeRTG()
    await call(hook(rtg), llm({"traceparent": "garbage"}))
    check("a malformed traceparent is replaced by a minted one",
          R._trace_id_of(rtg.evals[-1].headers["traceparent"]) is not None)
    await call(hook(rtg), llm())
    check("and one is minted when there is none", R._trace_id_of(rtg.evals[-1].headers["traceparent"]) is not None)

    print("\nthe session")
    fresh()

    async def session(data, call_type="acompletion"):
        r = FakeRTG()
        await call(hook(r), data, call_type)
        return r.a2a().get("threadId")

    body_id = llm()
    body_id["X-Reva-Session-Id"] = "from-body"
    check("the session key is read from the body", await session(body_id) == "from-body")
    hdr = llm({"X-Reva-Session-Id": "from-header"})
    hdr["X-Reva-Session-Id"] = "from-body"
    check("a header beats the body", await session(hdr) == "from-header")
    check("A2A contextId is NOT searched for", await session(a2a(), "asend_message") is None)
    r = FakeRTG()
    await call(hook(r, REVA_SESSION_KEY="params.message.contextId"), a2a(), "asend_message")
    check("unless the session key points at it", r.a2a()["threadId"] == "ctx-42")
    r = FakeRTG()
    await call(hook(r, REVA_SESSION_KEY="params.message.metadata.chat.id"),
               request({"jsonrpc": "2.0", "method": "message/send", "model": "a2a_agent/x",
                        "params": {"message": {"parts": [], "metadata": {"chat": {"id": "deep-1"}}}}}), "asend_message")
    check("a dotted key walks a nested body field", r.a2a()["threadId"] == "deep-1")
    check("a flat key is a top-level field only",
          await session(request({"model": "m", "messages": [{"role": "user", "content": "x"}],
                                 "params": {"X-Reva-Session-Id": "nested"}})) is None)
    check("a number is accepted", await session(request({"model": "m", "messages": [{"role": "user", "content": "x"}],
                                                          "X-Reva-Session-Id": 42})) == "42")
    check("an object at the path is ignored", await session(request({"model": "m", "messages": [{"role": "user", "content": "x"}],
                                                                      "X-Reva-Session-Id": {"a": 1}})) is None)
    check("and a header is read whatever the key points at",
          await session(a2a({"X-Reva-Session-Id": "from-header"}), "asend_message") == "from-header")
    check("the MCP session header is NOT searched for", await session(llm({"mcp-session-id": "mcp-1"})) is None)
    check("an id that cannot be a header is not sent", await session(llm({"X-Reva-Session-Id": "bad\r\nX-Evil: 1"})) is None)
    r = FakeRTG()
    await call(hook(r, REVA_SESSION_KEY="X-Chat-Id"), llm({"X-Chat-Id": "c-1", "X-Reva-Session-Id": "no"}))
    check("REVA_SESSION_KEY renames it", r.a2a()["threadId"] == "c-1")
    r = FakeRTG()
    await call(hook(r), llm())
    check("no session, no thread fields",
          "threadId" not in r.a2a() and "session" not in r.a2a() and "x-reva-thread-id" not in r.evals[-1].headers)


async def identity():
    print("\nidentity")
    fresh()
    rtg = FakeRTG()
    st, d = await call(hook(rtg), llm(user=None))
    check("no bearer token is a 401, and RTG is not asked",
          st == 401 and d["reason"] == "missing Authorization bearer token" and not rtg.evals)
    st, d = await call(hook(rtg), llm(user="sk-litellm-key"))
    check("a bearer that is not a JWT is a 401", st == 401 and d["reason"] == "Authorization bearer token is not a JWT")
    st, d = await call(hook(rtg), llm(user=jwt(email="a@b.c")))
    check("a JWT without the user claim is a 401", st == 401 and d["reason"] == "jwt claim 'sub' is empty")
    await call(hook(rtg, REVA_JWT_USER_CLAIM="realm_access.user"), llm())
    check("REVA_JWT_USER_CLAIM may be a dotted path", rtg.a2a()["subject"]["id"] == "alice-kc")
    check("  and X-Principal-Claim carries that name", rtg.evals[-1].headers["x-principal-claim"] == "realm_access.user")
    fresh()
    await call(hook(rtg, REVA_USER_JWT_HEADER="X-User-Token"), llm({"X-User-Token": ALICE}, user="sk-litellm-key"))
    check("REVA_USER_JWT_HEADER reads the JWT from another header",
          rtg.a2a()["subject"]["id"] == "alice@example.com"
          and rtg.evals[-1].headers["authorization"] == f"Bearer {ALICE}")

    print("\na nested hop")
    fresh()
    rtg = FakeRTG()
    st, _ = await call(hook(rtg), llm({"Txn-Token": "txn-prior", "traceparent": TP}))
    check("passes the prior transaction token to RTG", rtg.evals[-1].headers["txn-token"] == "txn-prior")
    check("and sends no subject or principal", "subject" not in rtg.a2a() and "principal" not in rtg.a2a())
    await call(hook(rtg), llm({"X-REVA-TOKEN": "Bearer txn-alias"}))
    check("X-REVA-TOKEN is accepted too", rtg.evals[-1].headers["txn-token"] == "txn-alias")
    st, _ = await call(hook(rtg), llm({"Txn-Token": "txn-prior"}, user="sk-litellm-key"))
    check("and needs no user JWT", st == 200 and "authorization" not in rtg.evals[-1].headers)
    check("  and sends no X-Principal-Claim", "x-principal-claim" not in rtg.evals[-1].headers)


async def acting_agent():
    """The agent acting for the user is named by the verified token only: the
    outermost act.sub (REVA_ACTOR_CLAIM), else the OAuth client where
    REVA_ACTOR_CLIENT_CLAIM is set. On a first call only. The user stays the
    principal either way."""
    print("\nthe agent acting for the user")
    R._a2a_agent = lambda data: ("ticketing-agent", "https://agents.example.com")
    R._mcp_server = lambda tool, server_id: Server()
    R._mcp_session_headers = lambda: {}

    def token(**extra):
        # The example token: customer cust-1001, calling through an agent.
        return jwt(**{"iss": "https://login.example.com", "sub": "cust-1001",
                      "aud": "https://agent-api.example.com", "scope": "billing.read", **extra})

    def who(a):
        if a is None:
            return ("no request", "no request")
        s, p = a.get("subject"), a.get("principal")
        return (f"{s['type']}:{s['id']}" if s else "none", f"{p['type']}:{p['id']}" if p else "none")

    def agent_for_user(a, agent):
        return who(a) == (f"Agent:{agent}", "User:cust-1001") and a["transmission"]["role"] == "agent"

    def users_own(a):
        return who(a) == ("User:cust-1001", "User:cust-1001") and a["transmission"]["role"] == "user"

    async def first(user, **env):
        """The block RTG received for a model call carrying this JWT."""
        fresh()
        rtg = FakeRTG()
        st, _ = await call(hook(rtg, **env), llm(user=user))
        return (rtg.a2a() if rtg.evals else None), st, rtg

    a, st, rtg = await first(token())
    check("a token without act: User subject, User principal, role user", a is not None and users_own(a), who(a))

    a, st, rtg = await first(token(act={"sub": "billing-agent"}))
    check("act.sub names the agent: subject Agent, principal User, role agent",
          a is not None and agent_for_user(a, "billing-agent"), who(a))
    check("  the user's JWT still goes to Reva as Authorization",
          rtg.evals[-1].headers["authorization"] == f"Bearer {token(act={'sub': 'billing-agent'})}")
    check("  the call is evaluated, not refused", st == 200 and len(rtg.evals) == 1)

    fresh()
    rtg = FakeRTG()
    await call(hook(rtg), llm({"X-Reva-Session-Id": "chat-7", "traceparent": TP},
                              user=token(act={"sub": "billing-agent"})))
    check("  the thread id and the trace are sent as for the user",
          rtg.a2a()["threadId"] == "chat-7" and rtg.evals[-1].headers["traceparent"] == TP)

    a, _, _ = await first(token(act={"sub": "agent-b", "act": {"sub": "agent-a"}}))
    check("nested act: the outermost act.sub is the subject", a is not None and agent_for_user(a, "agent-b"), who(a))

    a, st, _ = await first(token(act="billing-agent"))
    check("an act that is not an object names no agent, and the call is still evaluated",
          a is not None and st == 200 and users_own(a), who(a))
    a, _, _ = await first(token(act={"iss": "x"}))
    check("an act without sub names no agent", a is not None and users_own(a), who(a))
    a, _, _ = await first(token(act={"sub": ""}))
    check("an act with an empty sub names no agent", a is not None and users_own(a), who(a))

    # The OAuth client, only where configured.
    a, _, _ = await first(token(azp="billing-app"))
    check("azp is ignored while REVA_ACTOR_CLIENT_CLAIM is unset", a is not None and users_own(a), who(a))
    a, _, _ = await first(token(azp="billing-app"), REVA_ACTOR_CLIENT_CLAIM="azp")
    check("REVA_ACTOR_CLIENT_CLAIM=azp and no act: azp is the agent",
          a is not None and agent_for_user(a, "billing-app"), who(a))
    a, _, _ = await first(token(azp="cust-1001"), REVA_ACTOR_CLIENT_CLAIM="azp")
    check("  when azp equals the user, nothing changes", a is not None and users_own(a), who(a))
    a, _, _ = await first(token(azp="billing-app", act={"sub": "billing-agent"}), REVA_ACTOR_CLIENT_CLAIM="azp")
    check("  act wins over the client", a is not None and agent_for_user(a, "billing-agent"), who(a))
    a, _, _ = await first(token(), REVA_ACTOR_CLIENT_CLAIM="azp")
    check("  a token with neither act nor azp is the user's own", a is not None and users_own(a), who(a))
    a, _, _ = await first(token(client_id="billing-app"), REVA_ACTOR_CLIENT_CLAIM="client_id")
    check("  the client claim is configurable", a is not None and agent_for_user(a, "billing-app"), who(a))

    # REVA_ACTOR_CLAIM is configurable like REVA_JWT_USER_CLAIM.
    a, _, _ = await first(token(agent={"id": "custom-agent"}, act={"sub": "ignored"}), REVA_ACTOR_CLAIM="agent.id")
    check("REVA_ACTOR_CLAIM reads another claim, by dotted path",
          a is not None and agent_for_user(a, "custom-agent"), who(a))
    a, _, _ = await first(token(act={"sub": "billing-agent"}), REVA_ACTOR_CLAIM="agent.id")
    check("  and then act.sub is not read", a is not None and users_own(a), who(a))

    fresh()
    rtg = FakeRTG()
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        await call(hook(rtg), llm(user=token(act={"sub": "billing-agent"})))
    check("the first call by an agent is logged once, naming both",
          stderr.getvalue().count("first call by agent billing-agent acting for cust-1001") == 1, stderr.getvalue())

    # Every kind of call: a tool, a model and another agent.
    agent_token = token(act={"sub": "billing-agent"})
    fresh()
    rtg = FakeRTG()
    st, _ = await mcp_call(hook(rtg, "pre_mcp_call"), mcp_rest(user=agent_token))
    a = rtg.a2a()
    check("an agent's tool call: subject Agent, principal User, role agent",
          st == 200 and a["action"] == {"name": "invokeTool"} and agent_for_user(a, "billing-agent"), who(a))
    R._mcp_session_headers = lambda: {"authorization": f"Bearer {agent_token}"}
    fresh()
    rtg = FakeRTG()
    await mcp_call(hook(rtg, "pre_mcp_call"))
    R._mcp_session_headers = lambda: {}
    check("  also on the streamable /mcp route", agent_for_user(rtg.a2a(), "billing-agent"), who(rtg.a2a()))
    fresh()
    rtg = FakeRTG()
    await call(hook(rtg), llm(user=agent_token))
    a = rtg.a2a()
    check("an agent's model call: subject Agent, principal User, role agent",
          a["action"] == {"name": "invokeModel"} and agent_for_user(a, "billing-agent"), who(a))
    fresh()
    rtg = FakeRTG()
    await call(hook(rtg), a2a(user=agent_token), "asend_message")
    a = rtg.a2a()
    check("an agent's call to another agent: subject Agent, principal User, role agent",
          a["action"] == {"name": "invokeAgent"} and agent_for_user(a, "billing-agent"), who(a))

    # Only the token names the agent: nothing the caller writes in the request does.
    forged = {"act": {"sub": "forged"}, "act.sub": "forged", "azp": "forged", "agent": {"id": "forged"}}
    fresh()
    rtg = FakeRTG()
    await mcp_call(hook(rtg, "pre_mcp_call", REVA_ACTOR_CLIENT_CLAIM="azp", REVA_ACTOR_CLAIM="agent.id"),
                   rest=request({"name": "open_ticket", "server_id": "srv-1", "arguments": forged, "_meta": forged},
                                user=token()),
                   tool={**mcp_tool(), "mcp_arguments": forged})
    check("act in MCP arguments or _meta does not name an agent (/mcp-rest)",
          len(rtg.evals) == 1 and users_own(rtg.a2a()), who(rtg.a2a()))
    check("  the pairs are still sent as context, which is not the subject",
          rtg.a2a().get("context", {}).get("act.sub") == "forged")
    R._mcp_session_headers = lambda: {"authorization": f"Bearer {token()}"}
    fresh()
    rtg = FakeRTG()
    await mcp_call(hook(rtg, "pre_mcp_call", REVA_ACTOR_CLIENT_CLAIM="azp", REVA_ACTOR_CLAIM="agent.id"),
                   tool={**mcp_tool(), "mcp_arguments": forged, "_meta": forged,
                         "proxy_server_request": {"headers": {}, "body": {
                             "params": {"name": "t", "arguments": forged, "_meta": forged}}}})
    R._mcp_session_headers = lambda: {}
    check("act in MCP arguments or _meta does not name an agent (streamable /mcp)",
          len(rtg.evals) == 1 and users_own(rtg.a2a()), who(rtg.a2a()))
    fresh()
    rtg = FakeRTG()
    data = llm(user=token())
    data["metadata"] = dict(forged)
    data["proxy_server_request"]["body"].update({**forged, "metadata": dict(forged)})
    await call(hook(rtg, REVA_LLM_METADATA_KEYS="act,act.sub,azp,agent", REVA_ACTOR_CLIENT_CLAIM="azp"), data)
    check("act in a model call's metadata or body does not name an agent",
          len(rtg.evals) == 1 and users_own(rtg.a2a()), who(rtg.a2a()))
    fresh()
    rtg = FakeRTG()
    body = a2a_body([{"kind": "text", "text": "hi", "metadata": forged}], message={"metadata": forged},
                    params={"metadata": forged}, headers={"Authorization": f"Bearer {token()}"})
    body = {**body, **forged}
    await call(hook(rtg, REVA_ACTOR_CLIENT_CLAIM="azp"), body, "asend_message")
    check("act in A2A metadata or the message does not name an agent",
          len(rtg.evals) == 1 and users_own(rtg.a2a()), who(rtg.a2a()))
    fresh()
    rtg = FakeRTG()
    st, d = await call(hook(rtg), request({"model": "m", "messages": [{"role": "user", "content": "x"}], **forged},
                                          user=None))
    check("a request that carries act in its body but no JWT is still a 401, and RTG is not asked",
          st == 401 and not rtg.evals)

    # A later hop: Reva takes subject and principal from the transaction token.
    fresh()
    rtg = FakeRTG()
    await call(hook(rtg, REVA_ACTOR_CLIENT_CLAIM="azp"),
               llm({"Txn-Token": "txn-prior", "traceparent": TP}, user=token(act={"sub": "billing-agent"}, azp="billing-app")))
    a = rtg.a2a()
    check("a later hop sends no subject or principal, even when its JWT has act",
          "subject" not in a and "principal" not in a and a["transmission"]["role"] == "agent", who(a))
    check("  and passes the prior transaction token to RTG", rtg.evals[-1].headers["txn-token"] == "txn-prior")


async def decisions():
    print("\ndecisions")
    fresh()
    rtg = FakeRTG(DENY)
    st, d = await call(hook(rtg), llm())
    check("a 403 carrying a decision is a policy deny",
          st == 403 and d == {"message": "Blocked by Reva", "reason": "forbid-premium-for-free-tier"})
    check("asked once", len(rtg.evals) == 1)
    st, d = await call(hook(FakeRTG(DENY), REVA_DENY_STATUS="451", REVA_DENY_MESSAGE="No"), llm())
    check("REVA_DENY_STATUS and REVA_DENY_MESSAGE shape the refusal", st == 451 and d["message"] == "No")
    st, d = await call(hook(FakeRTG((200, {"decision": False, "reason": "top-level reason"}))), llm())
    check("a 200 with decision:false is a deny too", st == 403 and d["reason"] == "top-level reason")
    ask = {
        "decision": False,
        "context": {
            "obligations": [{
                "id": "urn:reva:obligation:approval",
                "approvable": True,
                "ask_details": "manager must approve",
                "hitl": {
                    "approval_token": "compact.approval.token",
                    "token_id": "jti-1",
                    "expires_at": "2026-12-07T00:00:00Z",
                },
            }]
        },
    }
    st, d = await call(hook(FakeRTG((200, ask))), llm())
    check("a wait-mode ask surfaces the approval token",
          st == 403 and d.get("approval_required") is True
          and d.get("approval_token") == "compact.approval.token"
          and d.get("token_id") == "jti-1"
          and d.get("ask_reason") == "manager must approve"
          and d.get("action") == "invokeModel")
    try:
        await hook(FakeRTG((200, ask))).async_pre_call_hook(
            user_api_key_dict=None, cache=None, data=llm(), call_type="acompletion")
        hdrs = None
    except HTTPException as e:
        hdrs = e.headers or {}
    check("a wait-mode ask sets X-Reva-Approval-Message",
          hdrs is not None
          and hdrs.get("X-Reva-Approval-Token") == "compact.approval.token"
          and hdrs.get("X-Reva-Approval-Message") == "manager must approve")
    rtg = FakeRTG()
    st, _ = await call(hook(rtg), llm({"X-Reva-Approval-Token": "compact.approval.token"}))
    check("an inbound approval token is forwarded to RTG",
          st == 200 and rtg.evals[-1].headers.get("x-reva-approval-token") == "compact.approval.token")
    st, _ = await call(hook(FakeRTG(DENY), REVA_MONITOR_MODE="true"), llm())
    check("monitor mode lets a deny through", st == 200)
    st, _ = await call(hook(FakeRTG(DENY), REVA_FAIL_OPEN="true"), llm())
    check("fail open does not", st == 403)

    print("\nno decision")
    for label, answer in (("a 401 without a decision", (401, {"error": "bad token"})),
                          ("a bare 403", (403, "")), ("a 500", (500, "boom")),
                          ("a 200 without a decision", (200, {"ok": True}))):
        rtg = FakeRTG(answer)
        st, d = await call(hook(rtg), llm())
        check(f"{label} refuses the call as unavailable, asked once",
              st == 403 and d["reason"] == "authorization service unavailable" and len(rtg.evals) == 1)
    st, _ = await call(hook(FakeRTG((500, "boom")), REVA_FAIL_OPEN="true"), llm())
    check("fail open lets it through", st == 200)
    rtg = FakeRTG(httpx.ConnectError("refused"), httpx.ConnectError("refused"), ALLOW)
    st, _ = await call(hook(rtg), llm())
    check("a transport failure is retried twice", st == 200 and len(rtg.evals) == 3)
    rtg = FakeRTG(httpx.ConnectError("refused"))
    st, d = await call(hook(rtg), llm())
    check("then refused", st == 403 and len(rtg.evals) == 3)
    rtg = FakeRTG()
    st, d = await call(hook(rtg, REVA_AUTH_TOKEN=None), llm())
    check("no REVA_AUTH_TOKEN refuses every call without asking", st == 403 and not rtg.evals)
    h = hook(FakeRTG())
    check("the token is in no public attribute",
          "tok-secret" not in repr({k: v for k, v in vars(h).items() if not k.startswith("_")}))


async def routes():
    print("\nA2A")
    fresh()
    R._a2a_agent = lambda data: ("ticketing-agent", "https://agents.example.com")
    rtg = FakeRTG()
    st, _ = await call(hook(rtg), a2a(), "asend_message")
    block = rtg.a2a()
    check("an agent call is invokeAgent on the agent's base URL",
          st == 200 and block["action"] == {"name": "invokeAgent"}
          and block["resource"] == {"type": "Agent", "id": "https://agents.example.com",
                                    "endpoint": "https://agents.example.com"})
    check("the message text is the prompt", rtg.body()["content"] == "open a P2 ticket")
    stream = a2a()
    stream["method"] = "message/stream"
    await call(hook(rtg), stream, "asend_message")
    check("message/stream is evaluated like message/send", len(rtg.evals) == 2)
    R._a2a_agent = lambda data: ("ticketing-agent", None)
    await call(hook(rtg), a2a(), "asend_message")
    check("without a registry URL the agent's name is the id, with no endpoint",
          rtg.a2a()["resource"] == {"type": "Agent", "id": "ticketing-agent"})
    st, d = await call(hook(FakeRTG(DENY)), a2a(), "asend_message")
    check("a denied agent call is refused", st == 403)

    print("\nMCP")
    fresh()
    R._mcp_server = lambda tool, server_id: Server()
    rtg = FakeRTG()
    h = hook(rtg, "pre_mcp_call")
    st, out = await mcp_call(h, mcp_rest({"traceparent": TP, "X-Reva-Session-Id": "chat-7"}))
    block = rtg.a2a()
    check("/mcp-rest is evaluated once, on the tool dispatch", st == 200 and len(rtg.evals) == 1)
    check("with the request's own headers",
          rtg.evals[-1].headers["traceparent"] == TP and block["threadId"] == "chat-7"
          and block["subject"]["id"] == "alice@example.com")
    check("the Tool id is the tool alone and the server is the endpoint",
          block["resource"] == {"type": "Tool", "id": "open_ticket", "endpoint": "https://mcp.example.com:8443"})
    check("the arguments are the prompt", rtg.body()["content"] == "title=outage")
    check("the MCP server receives the minted token and the traceparent",
          out["extra_headers"] == {"traceparent": TP, "Txn-Token": "txn-minted", "X-REVA-TOKEN": "txn-minted"})
    st, out = await mcp_call(hook(rtg, "pre_mcp_call", REVA_FORWARD_TRACEPARENT="false"), mcp_rest())
    check("REVA_FORWARD_TRACEPARENT=false keeps the traceparent back", "traceparent" not in out["extra_headers"])
    rtg = FakeRTG(DENY)
    st, d = await mcp_call(hook(rtg, "pre_mcp_call"), mcp_rest())
    check("a denied tool call is refused", st == 403 and d["reason"] == "forbid-premium-for-free-tier")
    R._mcp_session_headers = lambda: {"authorization": f"Bearer {ALICE}", "traceparent": TP}
    rtg = FakeRTG()
    st, _ = await mcp_call(hook(rtg, "pre_mcp_call"))
    check("the streamable /mcp route is evaluated from the MCP session's headers",
          st == 200 and rtg.evals[-1].headers["traceparent"] == TP and rtg.a2a()["subject"]["id"] == "alice@example.com")
    R._mcp_session_headers = lambda: {}
    rtg = FakeRTG()
    st, _ = await mcp_call(hook(rtg, "pre_mcp_call"))
    check("and refused when it carries no identity", st == 401 and not rtg.evals)
    R._mcp_server = lambda tool, server_id: None
    R._mcp_session_headers = lambda: {"authorization": f"Bearer {ALICE}"}
    rtg = FakeRTG()
    await mcp_call(hook(rtg, "pre_mcp_call"), tool=mcp_tool("lone_tool"))
    check("an unknown server sends the tool name as given, with no endpoint",
          rtg.a2a()["resource"] == {"type": "Tool", "id": "lone_tool"})


async def summarize():
    print("\nthe entry hop summarizes the trace")
    fresh()
    rtg = FakeRTG()
    h, h2 = hook(rtg), hook(rtg, "pre_mcp_call")
    await call(h, llm({"traceparent": TP, "X-Reva-Session-Id": "chat-7"}, call_id="entry"))
    await call(h, llm({"traceparent": TP}, call_id="nested"))
    done = {"choices": [{"message": {"role": "assistant", "content": "the answer"}}]}
    await h.async_log_success_event({"litellm_call_id": "nested"}, done, None, None)
    check("a nested hop of the same trace does not summarize", not rtg.summaries)
    await h.async_log_success_event({"litellm_call_id": "entry"}, done, None, None)
    await h2.async_log_success_event({"litellm_call_id": "entry"}, done, None, None)
    check("the entry hop does, once, though both registrations see it", len(rtg.summaries) == 1)
    req = rtg.summaries[-1]
    check("at the summarize path with the gateway token",
          str(req.url) == "https://rtg.test" + SUMMARIZE and req.headers["authorization"] == "Bearer tok-secret"
          and req.headers["x-api-origin-app"] == "LITELLM" and req.headers["x-reva-thread-id"] == "chat-7")
    check("with the trace, the thread and the answer",
          json.loads(req.content) == {"trace_id": TRACE, "thread_id": "chat-7", "output": "the answer"})
    await call(h, llm({"traceparent": TP}, call_id="next"))
    await h.async_log_success_event({"litellm_call_id": "next"}, done, None, None)
    check("the claim is dropped: the trace's next request is an entry hop again", len(rtg.summaries) == 2)

    fresh()
    rtg = FakeRTG()
    h = hook(rtg)
    await call(h, llm({"traceparent": TP}, call_id="big"))
    await h.async_log_success_event({"litellm_call_id": "big"},
                                    {"choices": [{"message": {"content": "é" * 20000}}]}, None, None)
    check("the output is cut to 16 KB", len(json.loads(rtg.summaries[-1].content)["output"].encode()) == 16 * 1024)
    await call(h, llm({"traceparent": TP}, call_id="failed"))
    await h.async_log_failure_event({"litellm_call_id": "failed"}, None, None, None)
    check("a failed entry call still closes the trace, without an output",
          json.loads(rtg.summaries[-1].content) == {"trace_id": TRACE})

    fresh()
    rtg = FakeRTG(DENY)
    h = hook(rtg)
    await call(h, llm({"traceparent": TP}, call_id="denied"))
    await h.async_log_failure_event({"litellm_call_id": "denied"}, None, None, None)
    check("a denied entry hop is not summarized", not rtg.summaries)

    print("\nMCP entry hops")
    fresh()
    R._mcp_server = lambda tool, server_id: Server()
    R._mcp_session_headers = lambda: {"authorization": f"Bearer {ALICE}", "traceparent": TP}
    rtg = FakeRTG()
    h = hook(rtg, "pre_mcp_call")

    async def streamable():
        await _dispatch(h, mcp_tool(), "call_mcp_tool")
        result = [("content", [{"type": "text", "text": "opened outage"}]), ("isError", False)]
        await h.async_post_mcp_tool_call_hook({}, {"mcp_tool_call_response": result}, None, None)
        await h.async_post_mcp_tool_call_hook({}, {"mcp_tool_call_response": result}, None, None)

    await asyncio.create_task(streamable())
    await settle()
    check("a streamable tool call summarizes once, with the tool's result",
          len(rtg.summaries) == 1
          and json.loads(rtg.summaries[-1].content) == {"trace_id": TRACE, "output": "opened outage"})
    fresh()
    rtg = FakeRTG()
    await mcp_call(hook(rtg, "pre_mcp_call"), mcp_rest({"traceparent": TP}))
    await settle()
    check("/mcp-rest reports no completion, so it summarizes on the allow, without an output",
          len(rtg.summaries) == 1 and json.loads(rtg.summaries[-1].content) == {"trace_id": TRACE})


def a2a_body(parts, method="message/send", headers=None, call_id="call-1", message=None, params=None):
    msg = {"role": "user", "messageId": "m-1", "parts": parts, **(message or {})}
    return request({"jsonrpc": "2.0", "id": "1", "method": method, "model": "a2a_agent/ticketing-agent",
                    "agent_id": "hash-1", "params": {"message": msg, **(params or {})}},
                   headers, call_id=call_id)


async def first_call_and_later_hops():
    print("\nfirst call versus later hop")
    fresh()
    rtg = FakeRTG()
    await call(hook(rtg), llm({"X-Reva-Session-Id": "A", "traceparent": TP}))
    block = rtg.a2a()
    check("the first call sends the thread id, as threadId, session.id and a header",
          block["threadId"] == "A" == block["session"]["id"] == rtg.evals[-1].headers["x-reva-thread-id"])
    check("and speaks as the user", block["transmission"]["role"] == "user")
    await call(hook(rtg), llm({"X-Reva-Session-Id": "B", "Txn-Token": "txn-prior", "traceparent": TP},
                              call_id="later"))
    block = rtg.a2a()
    check("a later hop sends no thread id, whatever it carries",
          "threadId" not in block and "session" not in block and "x-reva-thread-id" not in rtg.evals[-1].headers)
    check("and speaks as the agent", block["transmission"]["role"] == "agent")


async def context_variables():
    print("\ncontext variables")
    fresh()
    R._a2a_agent = lambda data: ("ticketing-agent", "https://agents.example.com")
    R._mcp_server = lambda tool, server_id: Server()
    R._mcp_session_headers = lambda: {"authorization": f"Bearer {ALICE}"}

    async def sent(data, call_type="acompletion", mode="pre_call", **env):
        fresh()
        rtg = FakeRTG()
        h = hook(rtg, mode, **env)
        if call_type == "call_mcp_tool":
            await mcp_call(h, tool=data)
        else:
            await call(h, data, call_type)
        return rtg.a2a().get("context")

    meta = a2a_body([{"kind": "text", "text": "hi", "metadata": {"p": 3, "shared": "part"}}],
                    message={"metadata": {"m": 2, "shared": "message"}, "contextId": "c-1", "taskId": "t-1"},
                    params={"metadata": {"r": 1, "shared": "request"}, "configuration": {"blocking": True}})
    check("A2A: request, message and part metadata become context; a part wins a clash",
          await sent(meta, "asend_message") == {"r": 1, "m": 2, "p": 3, "shared": "part"})
    check("  only metadata is read: contextId, taskId and configuration are not",
          not {"contextId", "taskId", "blocking", "configuration"} & set(await sent(meta, "asend_message")))
    check("no metadata, no context", await sent(a2a_body([{"kind": "text", "text": "hi"}]), "asend_message") is None)

    messy = {"customer": {"tier": "gold", "ids": [1, 2]}, "ok": True, "name": "n", "whole": 5.0,
             "ratio": 0.5, "nothing": None, "objs": [{"a": 1}], "mixed": [1, "a"], "empty": [], "emptyobj": {},
             "big": 123456789012345, "password": "x", "Api-Key": "k", "action": "a", "Thread_ID": "t",
             "bearer": "Bearer abc.def", "jwt": "aaa.bbb.ccc", "customer.apiKey": "nested-credential"}
    ctx = await sent(a2a_body([{"kind": "text", "text": "hi"}], params={"metadata": messy}), "asend_message")
    check("valid pairs are kept, nested objects flattened, a whole float kept as a whole number",
          ctx == {"customer.tier": "gold", "customer.ids": [1, 2], "ok": True, "name": "n", "whole": 5}, ctx)
    check("decimals, null, objects in lists, mixed and empty lists and 15-digit numbers are left out",
          not {"ratio", "nothing", "objs", "mixed", "empty", "emptyobj", "big"} & set(ctx))
    check("credential names, reserved names and credential-shaped values are left out",
          not {"password", "Api-Key", "action", "Thread_ID", "bearer", "jwt", "customer.apiKey"} & set(ctx))

    check("MCP: the tool's arguments are the context",
          await sent({**mcp_tool(), "mcp_arguments": {"priority": "high", "n": 3, "scale": 0.5}},
                     "call_mcp_tool", "pre_mcp_call") == {"priority": "high", "n": 3})
    check("A tool without arguments sends none",
          await sent({**mcp_tool(), "mcp_arguments": {}}, "call_mcp_tool", "pre_mcp_call") is None)

    # params rest + _meta + arguments; arguments win a name clash.
    mcp_jsonrpc = request({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {
            "name": "open_ticket",
            "arguments": {"title": "VPN down", "priority": "high", "assignee": "bob",
                          "estimate_hours": 4, "filter": {"status": "open"},
                          "progressToken": "from-arguments"},
            "_meta": {"progressToken": "p-1", "trace": "t-9"},
            "task": {"ttl": 60000},
        },
    }, headers={"authorization": f"Bearer {ALICE}"}, call_id="mcp-ctx")
    mcp_jsonrpc.update(mcp_tool())
    mcp_jsonrpc["mcp_arguments"] = mcp_jsonrpc["proxy_server_request"]["body"]["params"]["arguments"]
    ctx = await sent(mcp_jsonrpc, "call_mcp_tool", "pre_mcp_call")
    check("MCP: arguments and _meta are sent under their own names; arguments win a clash",
          ctx == {
              "title": "VPN down", "priority": "high", "assignee": "bob", "estimate_hours": 4,
              "filter.status": "open", "progressToken": "from-arguments", "trace": "t-9",
              "task.ttl": 60000}, ctx)
    check("  the tool name is not repeated and nothing is prefixed with _meta",
          ctx is not None and "name" not in ctx and "_meta.progressToken" not in ctx)

    mcp_meta_only = request({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": "t", "_meta": {"progressToken": "p-1"}},
    })
    mcp_meta_only.update({**mcp_tool(), "mcp_arguments": {}})
    check("MCP: _meta.progressToken is sent as progressToken",
          await sent(mcp_meta_only, "call_mcp_tool", "pre_mcp_call") == {"progressToken": "p-1"})

    # /mcp-rest first dispatch remembers params (including _meta) for the tool dispatch.
    rest_with_meta = request({
        "name": "open_ticket", "server_id": "srv-1",
        "arguments": {"title": "outage"}, "_meta": {"progressToken": "rest-p"},
        "task": {"ttl": 30},
    })
    async def mcp_rest_ctx():
        fresh()
        r = FakeRTG(ALLOW)
        h = hook(r, "pre_mcp_call")
        await mcp_call(h, rest=rest_with_meta,
                       tool={**mcp_tool(), "mcp_arguments": {"title": "outage", "priority": "low"}})
        return r.a2a().get("context")
    check("MCP /mcp-rest: first-dispatch _meta and other params reach context; arguments win",
          await mcp_rest_ctx() == {"title": "outage", "priority": "low",
                                   "progressToken": "rest-p", "task.ttl": 30})

    # LiteLLM merges its own fields into metadata before the guardrail sees it.
    litellm_added = {"user_api_key_hash": "88dc28d0f030c55ed4ab77ed8faf098196cb1c05df778539800c9f1243fe6b4b",
                     "user_api_key_user_email": "owner@example.com", "headers": {"accept": "*/*"},
                     "endpoint": "http://proxy/v1/chat/completions", "requester_ip_address": "10.0.0.7"}
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}],
            "metadata": {"tier": "gold", "team": {"name": "fin"}, "max_tokens": 1, **litellm_added},
            "max_tokens": 256, "temperature": 0.2, "stream": False, "user": "u1", "stream_options": {"include_usage": True},
            "tools": [{"type": "function", "function": {"name": "f"}}]}
    ctx = await sent(request(body))
    check("LLM: the settings at the top of the body are sent, and nothing from metadata by default",
          ctx == {"max_tokens": 256, "stream": False, "user": "u1", "stream_options.include_usage": True}, ctx)
    ctx = await sent(request(body), REVA_LLM_METADATA_KEYS="tier, team,max_tokens,missing")
    check("REVA_LLM_METADATA_KEYS names the metadata keys that are sent; a setting wins over metadata",
          ctx == {"tier": "gold", "team.name": "fin", "max_tokens": 256, "stream": False, "user": "u1",
                  "stream_options.include_usage": True}, ctx)
    check("  and what LiteLLM added to metadata is never sent",
          not {"user_api_key_hash", "user_api_key_user_email", "headers.accept", "endpoint", "requester_ip_address"} & set(ctx))
    check("  the model, messages, tools and decimals are not", not {"model", "messages", "tools", "temperature"} & set(ctx))
    check("  nor anything LiteLLM added to the request (its ids, keys and routing)",
          not {"litellm_call_id", "proxy_server_request", "secret_fields"} & set(ctx))
    check("LLM with nothing but a model and messages sends no context", await sent(llm()) is None)

    many = {f"a{i}": "x" * 100 for i in range(1, 7)}
    many["z"] = "y"
    ctx = await sent(a2a_body([{"kind": "text", "text": "hi"}], params={"metadata": many}), "asend_message")
    check("size: the pairs that fit 512 bytes are kept in name order, and a later smaller one still fits",
          sorted(ctx) == ["a1", "a2", "a3", "a4", "z"], sorted(ctx))
    quotes = lambda n: a2a_body([{"kind": "text", "text": "hi"}], params={"metadata": {"q": '"' * n}})  # noqa: E731
    check("size: escaped characters are counted as Reva counts them (252 fit, 253 do not)",
          await sent(quotes(252), "asend_message") is not None and await sent(quotes(253), "asend_message") is None)
    ctx = await sent(a2a_body([{"kind": "text", "text": "hi"}],
                              params={"metadata": {f"k{i:03d}": i for i in range(100)}}), "asend_message")
    check("at most 64 pairs", len(ctx) <= 64)

    print("\na request Reva refuses because of its context")
    fresh()
    rtg = FakeRTG((400, {"error": "invalid context"}), ALLOW)
    st, _ = await call(hook(rtg), request(body))
    check("is evaluated again without it", st == 200 and len(rtg.evals) == 2
          and "context" in rtg.a2a(0) and "context" not in rtg.a2a(1))
    fresh()
    rtg = FakeRTG((400, {"error": "bad request"}))
    st, d = await call(hook(rtg), llm())
    check("a 400 with no context is not retried", st == 403 and len(rtg.evals) == 1)


async def a2a_requests():
    print("\nA2A requests")
    fresh()
    R._a2a_agent = lambda data: ("ticketing-agent", "https://agents.example.com")
    rtg = FakeRTG()
    for method in ("message/send", "SendMessage", "message/stream", "SendStreamingMessage"):
        n = len(rtg.evals)
        fresh()
        await call(hook(rtg), a2a_body([{"kind": "text", "text": "hello"}], method), "asend_message")
        check(f"{method} is evaluated", len(rtg.evals) == n + 1 and rtg.a2a()["action"] == {"name": "invokeAgent"})
    n = len(rtg.evals)
    await call(hook(rtg), a2a_body([{"kind": "text", "text": "x"}], "tasks/get"), "asend_message")
    check("task reads are not", len(rtg.evals) == n)

    await call(hook(rtg), a2a_body([{"kind": "text", "text": "see data"}, {"kind": "data", "data": {"order": 7}}]), "asend_message")
    check("a data part is read as its JSON text", rtg.body()["content"] == 'see data\n{"order":7}', rtg.body()["content"])
    await call(hook(rtg), a2a_body([{"kind": "data", "data": {"x": "a" * 9000}}]), "asend_message")
    check("an oversized data part is capped at 8192 bytes", len(rtg.body()["content"].encode()) == 8192)
    await call(hook(rtg), a2a_body([{"kind": "file", "file": {"uri": "https://x/y"}}]), "asend_message")
    check("a file-only message is still evaluated, with the placeholder prompt",
          rtg.body()["content"] == "invokeAgent https://agents.example.com")
    await call(hook(rtg), a2a_body([{"type": "text", "text": "legacy tag"}]), "asend_message")
    check("a text part tagged 'type' is read", rtg.body()["content"] == "legacy tag")

    print("\na streamed answer is not summarized")
    fresh()
    rtg = FakeRTG()
    h = hook(rtg)
    st, _ = await call(h, a2a_body([{"kind": "text", "text": "stream me"}], "message/stream",
                                   headers={"traceparent": TP}, call_id="stream"), "asend_message")
    check("the call is evaluated and let through", st == 200 and len(rtg.evals) == 1)
    check("the reservation is held while it runs, so a nested hop stays nested", TRACE in R._RESERVED)
    await call(h, llm({"traceparent": TP}, call_id="nested"))
    check("  (the nested hop is not an entry hop)", "nested" not in R._ARMED)
    await h.async_log_success_event({"litellm_call_id": "stream"}, {"result": {"parts": [{"text": "done"}]}}, None, None)
    check("when it ends, nothing is reported and the reservation is released",
          not rtg.summaries and TRACE not in R._RESERVED)
    fresh()
    rtg = FakeRTG()
    h = hook(rtg)
    await call(h, a2a_body([{"kind": "text", "text": "one reply"}], headers={"traceparent": TP}, call_id="send"), "asend_message")
    await h.async_log_success_event({"litellm_call_id": "send"}, {"result": {"parts": [{"text": "done"}]}}, None, None)
    check("a single reply is reported, with its text",
          len(rtg.summaries) == 1 and json.loads(rtg.summaries[-1].content)["output"] == "done")


def answer_text():
    print("\nthe answer reported for a turn")
    out = R._output_text
    check("OpenAI chat completion", out({"choices": [{"message": {"content": "hello"}}]}) == "hello")
    check("  with content as parts", out({"choices": [{"message": {"content": [{"type": "text", "text": "a"}, {"type": "text", "text": "b"}]}}]}) == "a\nb")
    check("A2A JSON-RPC Message", out({"jsonrpc": "2.0", "result": {"kind": "message", "parts": [{"kind": "text", "text": "msg"}]}}) == "msg")
    check("A2A JSON-RPC Task: status.message first",
          out({"jsonrpc": "2.0", "result": {"kind": "task", "status": {"message": {"parts": [{"text": "from status"}]}},
                                            "artifacts": [{"parts": [{"text": "from artifact"}]}]}}) == "from status")
    check("A2A Task: the artifacts, in order, when there is no status message",
          out({"jsonrpc": "2.0", "result": {"kind": "task", "status": {"state": "completed"},
                                            "artifacts": [{"parts": [{"text": "one"}]}, {"parts": [{"text": "two"}]}]}}) == "one\ntwo")
    check("A2A Message with no envelope", out({"role": "agent", "parts": [{"text": "plain"}]}) == "plain")
    check("A2A Task with no envelope", out({"artifacts": [{"parts": [{"text": "art"}]}]}) == "art")
    check("a JSON-RPC error", out({"jsonrpc": "2.0", "error": {"message": "boom"}}) == "error: boom")
    check("a plain agent reply field", out({"reply": "hi there"}) == "hi there")
    check("a nested reply field", out({"output": {"text": "deep"}}) == "deep")
    check("a plain-text body", out("  just text  ") == "just text")
    check("MCP result content", out([("content", [{"type": "text", "text": "tool out"}]), ("isError", False)]) == "tool out")
    check("anything else is kept whole, so the summary still stores something", out({"foo": 1}) == '{"foo": 1}')
    check("nothing at all gives nothing", out(None) is None and out("") is None)



async def main():
    for section in (evaluation_request, identity, acting_agent, decisions, routes, summarize, first_call_and_later_hops,
                    context_variables, a2a_requests):
        await section()
    answer_text()
    print(f"\n{'all checks passed' if not FAILED else f'{FAILED} FAILED'}")
    return FAILED


if __name__ == "__main__":
    sys.exit(1 if asyncio.run(main()) else 0)
