"""Reva AI Runtime Authorization for the LiteLLM proxy.

A LiteLLM ``CustomGuardrail``. Before a model, MCP tool or A2A agent call is
sent upstream it is evaluated by Reva Trust Guardian (RTG), and it goes ahead
only when policy allows it. Speaks the Reva AI runtime-authorization contract:

pre-call
    Classify the call, then POST ``/pdp/ai/access/ai/evaluation`` on
    ``REVA_HOST`` with the token-evaluation body (prompt at the root, Reva
    fields under ``rtg/a2a``) and ``X-Reva-Token-Request: transaction``, so an
    allow mints a transaction token. ``X-API-Token`` is the gateway credential
    and ``Authorization`` the caller's user JWT. A prior hop's token arrives as
    ``Txn-Token`` (or ``X-REVA-TOKEN``) and is passed on to RTG; the
    body then carries no subject or principal, because RTG takes them from
    that token. A wait-mode approval token arrives as ``X-Reva-Approval-Token``
    and is forwarded to RTG only (never upstream). An entry hop sends the user
    from the JWT and speaks as the user (``transmission.role`` is ``user``).
    When that JWT also names an agent acting for the user (``REVA_ACTOR_CLAIM``,
    default ``act.sub``), the entry hop is the agent's: the agent is the subject,
    the user the principal, and the role is ``agent``. Later hops speak as the
    agent.

completion
    Only the entry hop of a trace (the first request seen with that W3C
    trace-id) POSTs ``/pdp/ai/access/ai/trace/summarize`` once its call
    completes, i.e. when the turn's answer goes back to the caller. Nested
    hops do not summarize. Hop history and earlier chat turns are not kept
    here: RTG records hops and injects prior turns itself. The thread id is
    sent on the first call of a turn only.

Name/value pairs from the request (A2A metadata, MCP arguments, the metadata
and settings of a model call) are sent as ``context`` so a policy can match on
them; see "Context variables" in plugin/README.md.

Configuration is environment variables; see README.md.
"""

from __future__ import annotations

import asyncio
import base64
import contextvars
import json
import os
import re
import sys
import time
import uuid
from typing import Any
from urllib.parse import urlsplit

import httpx
from fastapi import HTTPException
from litellm.integrations.custom_guardrail import CustomGuardrail

VERSION = "2.2.1"

RTG_EVAL_PATH = "/pdp/ai/access/ai/evaluation"
RTG_SUMMARIZE_PATH = "/pdp/ai/access/ai/trace/summarize"
RTG_TIMEOUT_S = 5.0
# Attempts after the first, on transport failures only. A response of any
# status is an answer and is never asked for again.
RTG_RETRIES = 2
# RTG rejects a summarize whose output is larger than this.
RTG_SUMMARIZE_OUTPUT_MAX = 16 * 1024
ORIGIN_APP = "LITELLM"

_A2A_CALL_TYPES = frozenset({"asend_message", "send_message"})
# The A2A requests that send a message to an agent, which is what invokes it.
# Value: True when the answer is streamed. Protocol 0.3 and 1.0 names. Task
# reads and management (tasks/*, push-notification configs) send no message and
# are not evaluated.
_A2A_SEND = {"message/send": False, "SendMessage": False,
             "message/stream": True, "SendStreamingMessage": True}
_TEXT_COMPLETION_CALL_TYPES = frozenset({"text_completion", "atext_completion"})

_TRACEPARENT_RE = re.compile(r"^[0-9a-f]{2}-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$", re.I)
_JWT_RE = re.compile(r"^[^.\s]+\.[^.\s]+\.[^.\s]+$")
# A session id is sent to RTG as a header. A control character there makes
# httpx refuse the request, which would fail every call of that chat.
_SESSION_RE = re.compile(r"^[\x21-\x7e]{1,256}$")
APPROVAL_TOKEN_HEADER = "X-Reva-Approval-Token"


def _approval_from_decision(decoded: Any) -> dict[str, Any] | None:
    """First wait-mode approval token on an obligation, if any."""
    if not isinstance(decoded, dict):
        return None
    context = decoded.get("context")
    obligations = context.get("obligations") if isinstance(context, dict) else None
    if not isinstance(obligations, list):
        return None
    for obligation in obligations:
        if not isinstance(obligation, dict) or obligation.get("approvable") is not True:
            continue
        hitl = obligation.get("hitl")
        if not isinstance(hitl, dict):
            continue
        token = hitl.get("approval_token")
        if not isinstance(token, str) or not token:
            continue
        ask = obligation.get("ask_details")
        if isinstance(ask, str) and ask.strip():
            reason = ask.strip()
        elif isinstance(ask, dict) and isinstance(ask.get("reason"), str) and ask["reason"].strip():
            reason = ask["reason"].strip()
        else:
            reason = obligation.get("id") if isinstance(obligation.get("id"), str) else None
        out: dict[str, Any] = {
            "approval_token": token,
            "token_id": hitl.get("token_id"),
            "expires_at": hitl.get("expires_at"),
        }
        if reason:
            out["reason"] = reason
        return out
    return None


class _Log:
    """Writes to stderr directly: LiteLLM reconfigures the logging module."""

    def _emit(self, level: str, fmt: str, args: tuple) -> None:
        print(f"[reva-ai-runtime-authorization {level}] {fmt % args if args else fmt}",
              file=sys.stderr, flush=True)

    def info(self, fmt: str, *args: Any) -> None:
        self._emit("INFO", fmt, args)

    def warning(self, fmt: str, *args: Any) -> None:
        self._emit("WARN", fmt, args)


log = _Log()


# ── small helpers ────────────────────────────────────────────────────────────

def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(os.getenv(name, "") or default)
    except ValueError:
        log.warning("%s is not a number; using %d", name, default)
        return default
    return min(max(value, low), high)


def _mint_traceparent() -> str:
    return f"00-{uuid.uuid4().hex}-{uuid.uuid4().hex[:16]}-01"


def _trace_id_of(traceparent: str) -> str | None:
    """The 32-hex trace-id of a W3C traceparent, or None when it is malformed.
    The span id may change per hop, so turn state is keyed on this alone."""
    m = _TRACEPARENT_RE.match(traceparent or "")
    return m.group(1).lower() if m else None


def _strip_bearer(value: Any) -> str:
    """A header value with an optional ``Bearer`` prefix removed."""
    if not isinstance(value, str):
        return ""
    value = value.strip()
    if value[:7].lower() == "bearer ":
        value = value[7:].strip()
    return value


def _jwt_payload(token: str) -> dict | None:
    """The payload of a JWT, WITHOUT verifying its signature. Whatever
    authenticates callers in front of this guardrail (LiteLLM's JWT auth, an
    ingress) is assumed to have verified the token already."""
    if not _JWT_RE.match(token or ""):
        return None
    segment = token.split(".")[1]
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        payload = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _claim(payload: dict, claim: str) -> str | None:
    """A string claim. The exact name wins (``cognito:username``); otherwise it
    is walked as a dotted path (``realm_access.user``)."""
    value: Any = payload.get(claim)
    if value is None:
        value = payload
        for segment in claim.split("."):
            value = value.get(segment) if isinstance(value, dict) else None
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    return str(value) or None


def _base_url(host: str) -> str:
    """``REVA_HOST`` as a base URL. Host-only values are called over HTTPS."""
    host = (host or "").strip().rstrip("/") or "api.reva.ai"
    return host if re.match(r"^https?://", host, re.I) else f"https://{host}"


def _origin(url: Any) -> str | None:
    """``scheme://host[:port]`` of a URL, never a path: the form RTG matches an
    Agent or an MCP server's base URL on. A default port is left out."""
    if not isinstance(url, str) or not url:
        return None
    parts = urlsplit(url)
    if not parts.scheme or not parts.hostname:
        return None
    default = 443 if parts.scheme == "https" else 80
    port = f":{parts.port}" if parts.port and parts.port != default else ""
    return f"{parts.scheme}://{parts.hostname}{port}"


def _lower_keys(headers: Any) -> dict[str, str]:
    if not isinstance(headers, dict):
        return {}
    return {k.lower(): v for k, v in headers.items()
            if isinstance(k, str) and isinstance(v, str) and v}


def _request_headers(data: dict) -> dict[str, str]:
    """The headers of the request LiteLLM received, lower-cased.

    A hook gets no Request object. LiteLLM copies the inbound headers into
    ``proxy_server_request.headers`` with the credential headers removed, and
    keeps the untouched set in ``secret_fields.raw_headers``. ``Authorization``
    is only in the second."""
    secret = data.get("secret_fields")
    raw = secret.get("raw_headers") if isinstance(secret, dict) else getattr(secret, "raw_headers", None)
    cleaned = (data.get("proxy_server_request") or {}).get("headers")
    return {**_lower_keys(cleaned), **_lower_keys(raw)}


# A data part ({"data": <any JSON>}) is read as its JSON text, capped so one
# part cannot swamp the evaluation request. File parts carry no text.
A2A_DATA_PART_MAX = 8192


def _text_of(content: Any) -> str:
    """Message content as text. OpenAI allows a string or an array of parts;
    A2A uses an array of parts. Both reduce to their text parts, and an A2A
    data part to its JSON."""
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""
    out: list[str] = []
    for p in content:
        text = p.get("text") if isinstance(p, dict) else getattr(p, "text", None)
        if isinstance(text, str):
            if text:
                out.append(text)
        elif isinstance(p, dict) and p.get("data") is not None:
            encoded = json.dumps(p["data"], separators=(",", ":"), ensure_ascii=False, default=str)
            out.append(encoded.encode()[:A2A_DATA_PART_MAX].decode(errors="ignore"))
    return "\n".join(out)


def _get_at_path(root: Any, path: str) -> Any:
    """Walk a dotted path through nested objects. Missing segments give None."""
    cur = root
    for segment in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(segment)
    return cur


def _scalar_string(value: Any) -> str | None:
    """A string or number as a non-empty string, otherwise None."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    return str(value) or None



# ── context variables ────────────────────────────────────────────────────────
#
# Name/value pairs lifted from the request and sent to Reva as `context`, so a
# policy can match on them:
#   A2A  every `metadata` object: the request's, the message's, each part's
#   MCP  everything in params except the tool name: `arguments` and `_meta`,
#        each under its own name
#   LLM  the call settings at the top of the body, and the `metadata` keys
#        named in REVA_LLM_METADATA_KEYS
# A nested object is flattened into dotted names (customer.tier). When two
# sources carry the same name the later, more specific one wins.
#
# Reva reads only a small, strict set of pairs and refuses the whole evaluation
# when one pair falls outside it, so the rules are applied here and anything
# outside them is left out rather than sent:
#   * a value is a string, true/false, a whole number, or a list of one of
#     those: no null, decimals, objects, empty or mixed lists, and no text that
#     looks like a credential
#   * a name is not one Reva keeps for itself and does not name a credential
#   * at most 64 pairs and 512 bytes of JSON in all; the pairs that fit, in name
#     order, are kept
CONTEXT_MAX_BYTES = 512
CONTEXT_MAX_PAIRS = 64
CONTEXT_MAX_KEY_CHARS = 128
CONTEXT_MAX_DEPTH = 8
# A whole number of 15 or more digits is written in exponent form by some JSON
# encoders, which Reva does not read, so a larger one is left out.
CONTEXT_MAX_INT = 99999999999999
CONTEXT_NOTES_MAX = 20

# Compared with the name lower-cased and reduced to its letters and digits, so
# "Api-Key", "api_key" and "apiKey" are the same name.
_CONTEXT_RESERVED = frozenset({
    "action", "authkey", "endpointtype", "endpointurl", "history", "issuer",
    "onbehalfof", "originurl", "origintype", "principal", "prompt",
    "promptintent", "promptkey", "resource", "rtga2a", "subject", "threadid",
})
_CONTEXT_CREDENTIAL = frozenset({
    "accesstoken", "apikey", "authorization", "auth", "bearertoken",
    "clientsecret", "cookie", "credential", "idtoken", "oauthtoken", "password",
    "passwd", "privatekey", "proxyauthorization", "refreshtoken", "secret",
    "secretkey", "sessiontoken", "setcookie", "transactiontoken", "xapikey",
    "xapitoken", "xtransactiontoken",
})
_NAME_NOISE_RE = re.compile("[^0-9A-Za-z\u0080-\U0010ffff]")
_BASE64URL_RE = re.compile(r"^([A-Za-z0-9_\-]*)(=*)$")


def _fingerprint(name: str) -> str:
    return _NAME_NOISE_RE.sub("", name).lower()


def _base64url_ok(part: str, allow_padding: bool) -> bool:
    m = _BASE64URL_RE.match(part)
    if not m:
        return False
    body, padding = m.groups()
    if padding == "":
        return len(body) % 4 != 1
    if not allow_padding:
        return False
    rest = len(body) % 4
    return (rest == 2 and len(padding) == 2) or (rest == 3 and len(padding) == 1)


def _looks_like_credential(text: str) -> bool:
    """Text Reva would take for a credential: a bearer value, or a signed
    (three parts) or encrypted (five parts) token."""
    raw = text.strip()
    if raw[:7].lower() == "bearer ":
        return True
    parts = raw.split(".")
    if len(parts) == 3 and parts[0] and parts[1] and all(
            not part or _base64url_ok(part, True) for part in parts):
        return True
    if len(parts) == 5 and all(
            (i == 1 and not part) or (part and _base64url_ok(part, False))
            for i, part in enumerate(parts)):
        return True
    return False


def _scalar_value(v: Any) -> tuple[Any, str | None]:
    """(value, None) for a scalar Reva accepts, or (None, why not)."""
    if isinstance(v, str):
        if len(v.encode()) > CONTEXT_MAX_BYTES - 2:
            return None, "too long"
        if _looks_like_credential(v):
            return None, "looks like a credential"
        return v, None
    if isinstance(v, bool):
        return v, None
    if isinstance(v, (int, float)):
        if isinstance(v, float) and (v != v or v in (float("inf"), float("-inf")) or not v.is_integer()):
            return None, "not a whole number"
        if abs(v) > CONTEXT_MAX_INT:
            return None, "number too large"
        return int(v), None
    if v is None:
        return None, "null"
    return None, "unsupported value"


def _context_value(v: Any) -> tuple[Any, str | None]:
    """v is a scalar or a non-empty list. (value to send, None) or (None, why)."""
    if not isinstance(v, list):
        return _scalar_value(v)
    if len(v) > CONTEXT_MAX_BYTES:
        return None, "list too long"
    out: list[Any] = []
    kind = None
    for item in v:
        if isinstance(item, (dict, list)):
            return None, "list of objects or lists"
        value, why = _scalar_value(item)
        if why:
            return None, why
        item_kind = "boolean" if isinstance(value, bool) else "integer" if isinstance(value, int) else "string"
        if kind and kind != item_kind:
            return None, "mixed list"
        kind = item_kind
        out.append(value)
    return out, None


def _context_name_problem(name: str) -> str | None:
    """None when the name can be sent, otherwise why not."""
    if len(name) > CONTEXT_MAX_KEY_CHARS:
        return "name too long"
    if name == "" or name[0].isspace() or name[-1].isspace():
        return "blank name"
    whole = _fingerprint(name)
    if whole in _CONTEXT_RESERVED:
        return "name reserved"
    if whole in _CONTEXT_CREDENTIAL:
        return "name looks like a credential"
    for segment in name.split("."):
        if segment and _fingerprint(segment) in _CONTEXT_CREDENTIAL:
            return "name looks like a credential"
    return None


def _note(dropped: list[str], text: str) -> None:
    if len(dropped) < CONTEXT_NOTES_MAX:
        dropped.append(text)
    else:
        dropped.append("")      # counted, not named


def _flatten_context(source: dict, prefix: str | None, out: dict, dropped: list[str], depth: int) -> None:
    for k, v in source.items():
        if not isinstance(k, str):
            continue
        name = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict) or (isinstance(v, list) and not v):
            if v and isinstance(v, dict):
                if depth >= CONTEXT_MAX_DEPTH:
                    _note(dropped, f"{name} (nested too deep)")
                else:
                    _flatten_context(v, name, out, dropped, depth + 1)
            continue
        value, why = _context_value(v)
        if why:
            _note(dropped, f"{name} ({why})")
            continue
        problem = _context_name_problem(name)
        if problem:
            _note(dropped, f"{name} ({problem})")
        else:
            out[name] = value


def _json_string_len(s: str) -> int:
    """Bytes of a JSON string, with the escapes Reva counts."""
    n = 2
    for b in s.encode():
        if b in (34, 92, 8, 9, 10, 12, 13):
            n += 2
        elif b < 32:
            n += 6
        else:
            n += 1
    return n


def _json_value_len(v: Any) -> int:
    if isinstance(v, str):
        return _json_string_len(v)
    if isinstance(v, bool):
        return 4 if v else 5
    if isinstance(v, int):
        return len(str(v))
    return 2 + (len(v) - 1 if len(v) > 1 else 0) + sum(_json_value_len(i) for i in v)


def _build_context(sources: list[Any]) -> tuple[dict | None, list[str]]:
    """sources: name/value pairs, least specific first. Returns the context
    (None when nothing qualifies) and a list of what was left out."""
    merged: dict[str, Any] = {}
    dropped: list[str] = []
    for source in sources:
        if isinstance(source, dict) and source:
            _flatten_context(source, None, merged, dropped, 1)
    context: dict[str, Any] = {}
    size = 2
    for name in sorted(merged):
        value = merged[name]
        added = _json_string_len(name) + 1 + _json_value_len(value) + (1 if context else 0)
        if len(context) < CONTEXT_MAX_PAIRS and size + added <= CONTEXT_MAX_BYTES:
            context[name] = value
            size += added
        else:
            _note(dropped, f"{name} (does not fit)")
    return (context or None), dropped


def _a2a_context(request_meta: Any, msg: dict) -> tuple[dict | None, list[str]]:
    sources = [request_meta, msg.get("metadata")]
    parts = msg.get("parts")
    if isinstance(parts, list):
        sources += [p.get("metadata") for p in parts if isinstance(p, dict)]
    return _build_context(sources)


def _mcp_context(params: Any) -> tuple[dict | None, list[str]]:
    """params: the tools/call params. The tool name is already the resource id.

    Sources: everything in params except ``name``, then ``_meta``, then
    ``arguments`` (later wins a name clash)."""
    if not isinstance(params, dict):
        return None, []
    rest = {k: v for k, v in params.items() if k not in ("name", "arguments", "_meta")}
    return _build_context([rest, params.get("_meta"), params.get("arguments")])


# Fields that are LiteLLM routing / hook plumbing, not MCP tools/call params.
_MCP_NOT_PARAMS = frozenset({
    "server_id", "litellm_call_id", "metadata", "proxy_server_request", "secret_fields",
    "messages", "model", "mcp_tool_name", "mcp_arguments", "extra_headers",
})


def _mcp_params_from(data: dict, remembered: dict | None = None) -> dict:
    """Assemble tools/call params from the inbound body, a remembered /mcp-rest
    first dispatch, and the tool dispatch's ``mcp_arguments``.

    LiteLLM's tool dispatch only carries ``mcp_tool_name`` / ``mcp_arguments``.
    ``_meta`` and other params fields come from the original JSON-RPC body
    (streamable ``/mcp``) or the first ``/mcp-rest/tools/call`` dispatch."""
    params: dict[str, Any] = {}
    body = (data.get("proxy_server_request") or {}).get("body")
    if isinstance(body, dict):
        if isinstance(body.get("params"), dict):
            params.update(body["params"])
        else:
            params.update({k: v for k, v in body.items() if k not in _MCP_NOT_PARAMS})
    if isinstance(remembered, dict):
        params.update(remembered)
    if "_meta" in data and isinstance(data["_meta"], dict):
        params["_meta"] = data["_meta"]
    args = data.get("mcp_arguments")
    if isinstance(args, dict) or "mcp_arguments" in data:
        params["arguments"] = args if isinstance(args, dict) else {}
    elif "arguments" in data and isinstance(data["arguments"], dict):
        params["arguments"] = data["arguments"]
    return params


# The model and the messages are already the resource and the prompt, and a
# list of tool definitions is not a name/value pair.
_LLM_NOT_CONTEXT = frozenset({"model", "messages", "prompt", "tools", "functions", "metadata"})


def _llm_context(body: Any, metadata_keys: frozenset) -> tuple[dict | None, list[str]]:
    """Context of a model call: the settings at the top of the body the client
    sent, and the ``metadata`` keys the operator named.

    LiteLLM merges its own fields into ``metadata`` before a guardrail sees it:
    the hash and owner of the caller's key, the request headers, routing and
    budget details. They cannot be told from the caller's own keys, and are not
    the caller's to send to Reva, so ``metadata`` is read only for the keys
    named in REVA_LLM_METADATA_KEYS. The top of the body is the client's own."""
    if not isinstance(body, dict):
        return None, []
    metadata = body.get("metadata")
    named = {k: metadata[k] for k in metadata_keys if isinstance(metadata, dict) and k in metadata}
    settings = {k: v for k, v in body.items() if k not in _LLM_NOT_CONTEXT}
    return _build_context([named, settings])


# ── what the caller is trying to do ──────────────────────────────────────────

class _Call:
    """One call to authorize. A plain class, not a dataclass: LiteLLM loads
    this module without registering it in sys.modules, which dataclasses need."""

    def __init__(self, action: str, res_type: str, res_id: str, prompt: str,
                 endpoint: str | None = None, context: tuple[dict | None, list[str]] = (None, []),
                 streaming: bool = False) -> None:
        self.action = action          # invokeModel | invokeTool | invokeAgent
        self.res_type = res_type      # Model | Tool | Agent
        self.res_id = res_id
        self.prompt = prompt
        self.endpoint = endpoint      # Tool and Agent calls: the upstream's base URL
        self.context, self.context_dropped = context   # pairs from the request, and what was left out
        self.streaming = streaming    # the answer is streamed to the caller


def _classify_llm(data: dict, call_type: str, metadata_keys: frozenset = frozenset()) -> _Call | None:
    """A model call. The prompt under evaluation is the newest user message
    that has text; a multimodal message counts through its text parts."""
    messages = data.get("messages")
    if isinstance(messages, list) and messages:
        prompt = ""
        for m in reversed(messages):
            if isinstance(m, dict) and m.get("role") == "user":
                prompt = _text_of(m.get("content"))
                if prompt:
                    break
    elif call_type in _TEXT_COMPLETION_CALL_TYPES:
        prompt = _text_of(data.get("prompt"))
    else:
        return None
    model = data.get("model")
    if not isinstance(model, str) or not model:
        model = "unknown-model"
    original = (data.get("proxy_server_request") or {}).get("body")
    return _Call("invokeModel", "Model", model, prompt, context=_llm_context(original, metadata_keys))


def _a2a_agent(data: dict) -> tuple[str, str | None]:
    """(name, base URL) of the agent an A2A call targets. LiteLLM puts the
    registry id in ``agent_id`` and ``a2a_agent/<name>`` in ``model``."""
    model = str(data.get("model") or "")
    name = model.split("/", 1)[1] if model.startswith("a2a_agent/") else str(data.get("agent_id") or "")
    url = None
    try:
        from litellm.proxy.agent_endpoints.agent_registry import global_agent_registry
        agent = (global_agent_registry.get_agent_by_id(str(data.get("agent_id") or ""))
                 or global_agent_registry.get_agent_by_name(name))
        url = _origin((getattr(agent, "agent_card_params", None) or {}).get("url"))
    except Exception as e:  # noqa: BLE001 - a registry change must not fail the call
        log.warning("could not look up A2A agent %r: %s", name, type(e).__name__)
    return name or "unknown-agent", url


def _classify_a2a(data: dict) -> _Call | None:
    streaming = _A2A_SEND.get(data.get("method") or "")
    if streaming is None:
        return None
    params = data.get("params") if isinstance(data.get("params"), dict) else {}
    message = params.get("message") if isinstance(params.get("message"), dict) else {}
    name, url = _a2a_agent(data)
    if not url:
        log.warning("A2A agent %r has no URL in the registry; its name is used as the Agent id", name)
    return _Call("invokeAgent", "Agent", url or name, _text_of(message.get("parts")), endpoint=url,
                 context=_a2a_context(params.get("metadata"), message), streaming=streaming)


def _mcp_server(tool_name: str, server_id: str | None) -> Any:
    try:
        from litellm.proxy._experimental.mcp_server.mcp_server_manager import (
            global_mcp_server_manager as manager,
        )
        return ((manager.get_mcp_server_by_id(server_id) if server_id else None)
                or manager._get_mcp_server_from_tool_name(tool_name))
    except Exception as e:  # noqa: BLE001
        log.warning("could not look up the MCP server of tool %r: %s", tool_name, type(e).__name__)
        return None


def _classify_mcp(data: dict, server_id: str | None, params: dict | None = None) -> _Call:
    """An MCP tool call. The Tool id is the tool's own name; the MCP server
    travels as ``resource.endpoint`` and RTG resolves it to the server with
    that base URL, so policy sees the tool as ``<mcp server>/<tool>``."""
    name = data.get("mcp_tool_name")
    if not isinstance(name, str) or not name:
        name = "unknown-tool"
    server = _mcp_server(name, server_id)
    tool = name
    if server is not None:
        # LiteLLM lists tools as "<server prefix>-<tool>"; policy names the tool alone.
        for prefix in (getattr(server, "alias", None), getattr(server, "server_name", None),
                       getattr(server, "name", None), getattr(server, "server_id", None)):
            if prefix and tool.startswith(f"{prefix}-") and len(tool) > len(prefix) + 1:
                tool = tool[len(prefix) + 1:]
                break
    endpoint = _origin(getattr(server, "url", None))
    if not endpoint:
        log.warning("no MCP server URL for tool %r; resource.endpoint is not sent", name)
    params = params if isinstance(params, dict) else _mcp_params_from(data)
    args = params.get("arguments")
    prompt = ", ".join(f"{k}={v}" for k, v in args.items()) if isinstance(args, dict) else ""
    return _Call("invokeTool", "Tool", tool, prompt, endpoint=endpoint, context=_mcp_context(params))


# ── per-trace entry reservation ──────────────────────────────────────────────
#
# The first hop of a trace-id is the entry hop: it summarizes the trace when
# its call completes. The claim is taken BEFORE the RTG call, so a nested hop
# cannot take it while the entry is still being evaluated. It is local to one
# proxy worker; send the hops of a trace through the same worker. Module-level
# because LiteLLM builds one guardrail instance per registration.

class _Entry:
    def __init__(self, trace_id: str, thread_id: str | None, expires: float, summarize: bool = True) -> None:
        self.trace_id = trace_id
        self.thread_id = thread_id
        self.expires = expires
        self.summarize = summarize  # False for a streamed answer, which is never reported
        self.done = False           # both registrations see the completion; one acts


_RESERVED: dict[str, float] = {}    # trace_id -> expiry of the claim
# Entry hops whose call is in flight. LiteLLM reports the end of a model or
# agent call to its logging callbacks, keyed by litellm_call_id, and the end of
# an MCP tool call to a hook that runs in the request's own task.
_ARMED: dict[str, _Entry] = {}
_MCP_ENTRY: contextvars.ContextVar[_Entry | None] = contextvars.ContextVar("reva_mcp_entry", default=None)
_BACKGROUND: set[asyncio.Task] = set()


def _reserve_entry(trace_id: str, ttl: int) -> bool:
    """True when this hop is the first seen for the trace-id."""
    now = time.monotonic()
    if len(_RESERVED) > 1024 or len(_ARMED) > 1024:
        for key in [k for k, exp in _RESERVED.items() if exp <= now]:
            del _RESERVED[key]
        for key in [k for k, e in _ARMED.items() if e.expires <= now]:
            del _ARMED[key]
    if _RESERVED.get(trace_id, 0) > now:
        return False
    _RESERVED[trace_id] = now + ttl
    return True


# What the /mcp-rest route's own dispatch knows and the tool dispatch that
# follows it in the same request does not: the inbound headers and the server.
_MCP_REST: contextvars.ContextVar[dict | None] = contextvars.ContextVar("reva_mcp_rest", default=None)


def _mcp_session_headers() -> dict[str, str]:
    """Inbound headers of a call on the streamable /mcp route, which reaches
    the hook with no request data at all. LiteLLM keeps them on the MCP auth
    context of the request."""
    try:
        from mcp.server.auth.middleware.auth_context import auth_context_var
        return _lower_keys(getattr(auth_context_var.get(), "raw_headers", None))
    except Exception:  # noqa: BLE001
        return {}


def _a2a_message_text(msg: Any) -> str:
    """Text of an A2A Message-shaped dict ({parts: [...]} or a nested message)."""
    if not isinstance(msg, dict):
        return ""
    parts = msg.get("parts")
    if not isinstance(parts, list) and isinstance(msg.get("message"), dict):
        parts = msg["message"].get("parts")
    return _text_of(parts)


def _a2a_task_text(task: Any) -> str:
    """The final answer of an A2A Task: status.message, then the artifacts'
    parts in order, then a message-shaped body."""
    if not isinstance(task, dict):
        return ""
    status = task.get("status")
    if isinstance(status, dict):
        text = _a2a_message_text(status.get("message"))
        if text:
            return text
    artifacts = task.get("artifacts")
    if isinstance(artifacts, list):
        texts = [_text_of(a.get("parts")) for a in artifacts if isinstance(a, dict)]
        texts = [t for t in texts if t]
        if texts:
            return "\n".join(texts)
    return _a2a_message_text(task)


def _output_text(response: Any) -> str | None:
    """The answer of a completed call, for the trace summary. Covers OpenAI
    chat completions, MCP tool results, A2A Message and Task (JSON-RPC and
    plain), and a few plain agent shapes. None only when there is nothing."""
    try:
        if hasattr(response, "model_dump"):
            response = response.model_dump()
        if isinstance(response, str):
            return response.strip() or None
        if isinstance(response, list):
            # An MCP result, as LiteLLM hands it to the post-call hook: its
            # content parts, or the result's (field, value) pairs.
            pairs = [p for p in response if isinstance(p, tuple) and len(p) == 2]
            response = dict(pairs) if pairs else {"content": response}
        if not isinstance(response, dict):
            return None

        text = ""
        choices = response.get("choices")                       # OpenAI chat / text completions
        if isinstance(choices, list) and choices and isinstance(choices[0], dict):
            first = choices[0]
            text = _text_of((first.get("message") or {}).get("content"))
            if not text and isinstance(first.get("text"), str):
                text = first["text"]

        if not text and isinstance(response.get("error"), dict) and "result" not in response:
            text = "error: " + str(response["error"].get("message") or "unknown")      # JSON-RPC error

        if not text:                                            # A2A Message / Task, MCP result
            result = response.get("result", response)
            if isinstance(result, str):
                text = result
            elif isinstance(result, dict):
                text = _a2a_task_text(result) or _text_of(result.get("content"))
                if not text and isinstance(result.get("content"), str):
                    text = result["content"]
                if not text and "result" in response:
                    text = json.dumps(result, default=str)

        if not text:                                            # common agent reply fields
            for key in ("message", "reply", "text", "content", "output"):
                v = response.get(key)
                text = v if isinstance(v, str) else _a2a_message_text(v)
                if not text and isinstance(v, dict):
                    text = next((v[k] for k in ("message", "reply", "text", "content")
                                 if isinstance(v.get(k), str) and v[k]), "")
                if text:
                    break

        text = text.strip()
        # Last resort: keep the whole answer so the summary still stores something.
        return text or json.dumps(response, default=str)
    except Exception:  # noqa: BLE001 - a summary is best-effort
        return None


class RevaAuthHook(CustomGuardrail):
    """Register it twice in ``guardrails:``, as ``pre_call`` (model and A2A
    calls) and as ``pre_mcp_call`` (MCP tool calls); see README.md."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.base_url = _base_url(os.getenv("REVA_HOST", ""))
        # Private on purpose: LiteLLM writes a callback's public attributes to
        # its debug log, which would put the token there.
        self._auth_token = _strip_bearer(os.getenv("REVA_AUTH_TOKEN", ""))
        self.ssl_verify = _env_bool("REVA_SSL_VERIFY", True)
        self.monitor_mode = _env_bool("REVA_MONITOR_MODE", False)
        self.fail_open = _env_bool("REVA_FAIL_OPEN", False)
        self.deny_status = _env_int("REVA_DENY_STATUS", 403, 100, 599)
        self.deny_message = os.getenv("REVA_DENY_MESSAGE") or "Blocked by Reva"
        self.user_jwt_header = os.getenv("REVA_USER_JWT_HEADER") or "Authorization"
        self.jwt_user_claim = os.getenv("REVA_JWT_USER_CLAIM") or "sub"
        self.actor_claim = os.getenv("REVA_ACTOR_CLAIM") or "act.sub"
        self.actor_client_claim = os.getenv("REVA_ACTOR_CLIENT_CLAIM") or None
        self.prompt_key = os.getenv("REVA_PROMPT_KEY") or "content"
        self.session_key = os.getenv("REVA_SESSION_KEY") or "X-Reva-Session-Id"
        self.llm_metadata_keys = frozenset(
            k.strip() for k in (os.getenv("REVA_LLM_METADATA_KEYS") or "").split(",") if k.strip())
        self.hop_ttl = _env_int("REVA_HOP_TTL", 3600, 60, 86400)
        self.forward_traceparent = _env_bool("REVA_FORWARD_TRACEPARENT", True)
        self.debug = _env_bool("REVA_DEBUG", False)
        self._http: httpx.AsyncClient | None = None
        log.info("%s ready: host=%s monitor_mode=%s fail_open=%s token=%s", VERSION, self.base_url,
                 self.monitor_mode, self.fail_open, "set" if self._auth_token else "MISSING")

    def _client(self) -> httpx.AsyncClient:
        if self._http is None or self._http.is_closed:
            self._http = httpx.AsyncClient(timeout=RTG_TIMEOUT_S, verify=self.ssl_verify)
        return self._http

    # ── identity and session ────────────────────────────────────────────────

    def _user(self, headers: dict[str, str]) -> tuple[str | None, str | None, str]:
        """(user id, the JWT it came from, why not). The user comes from the
        JWT only; there is no fallback identity."""
        name = self.user_jwt_header
        token = _strip_bearer(headers.get(name.lower()))
        if not token:
            return None, None, f"missing {name} bearer token"
        payload = _jwt_payload(token)
        if payload is None:
            return None, None, f"{name} bearer token is not a JWT"
        user = _claim(payload, self.jwt_user_claim)
        if not user:
            return None, None, f"jwt claim '{self.jwt_user_claim}' is empty"
        return user, token, ""

    def _agent(self, user_jwt: str | None, user: str | None) -> str | None:
        """The agent acting for the user on a first call, as the user's JWT
        names it, or None when it names none (the call is then the user's own).
        The agent is the value at ``REVA_ACTOR_CLAIM`` (default ``act.sub``).
        RFC 8693 puts the current actor outermost and prior actors nested inside
        it, so the dotted path reads the current one. With no ``act``,
        ``REVA_ACTOR_CLIENT_CLAIM`` (for example ``azp``), when set, names the
        agent, unless the client is the user. Set it only on routes whose
        callers are all agents: a person's own app has a client too. Only the
        token is read, so nothing the caller writes in the request body can
        name an agent."""
        payload = _jwt_payload(user_jwt or "")
        if payload is None:
            return None
        agent = _claim(payload, self.actor_claim)
        if agent:
            return agent
        if self.actor_client_claim:
            agent = _claim(payload, self.actor_client_claim)
            if agent and agent != user:
                return agent
        return None

    def _session_id(self, headers: dict[str, str], body: dict) -> str | None:
        """The chat this call belongs to: ``REVA_SESSION_KEY`` and nowhere else.
        First the request header of that name, then the body. A key with dots
        is a path from the root of the body (``params.message.contextId``); a
        key without is a top-level field. Not searched: the A2A contextId, the
        mcp-session-id header. Point the key at whatever the caller sends."""
        key = self.session_key
        candidates = [_scalar_string(headers.get(key.lower()))]
        if isinstance(body, dict):
            candidates += [_scalar_string(body.get(key)), _scalar_string(_get_at_path(body, key))]
        for value in candidates:
            if value:
                if _SESSION_RE.match(value):
                    return value
                log.warning("ignoring a session id that cannot be sent as a header")
        return None

    # ── RTG ─────────────────────────────────────────────────────────────────

    async def _evaluate(self, payload: dict, headers: dict[str, str]) -> tuple[bool | None, str, dict, int]:
        """(allowed, why, decoded body, HTTP status). ``allowed`` is None when
        no decision was obtained. RTG answers a denial with HTTP 403 and
        ``decision:false``, so 200 and 403 are both real decisions; anything
        else is not one."""
        if not self._auth_token:
            return None, "no credential configured: set REVA_AUTH_TOKEN", {}, 0
        url = self.base_url + RTG_EVAL_PATH
        resp = None
        error = "RTG unreachable"
        for attempt in range(RTG_RETRIES + 1):
            try:
                resp = await self._client().post(url, json=payload, headers=headers)
                break
            except httpx.HTTPError as e:
                error = f"RTG unreachable: {type(e).__name__}"
                log.warning("RTG call attempt %d failed: %s", attempt + 1, type(e).__name__)
        if resp is None:
            return None, error, {}, 0
        try:
            decoded = resp.json()
        except ValueError:
            decoded = None
        decoded = decoded if isinstance(decoded, dict) else {}
        status = resp.status_code
        if status == 403 and "decision" in decoded:
            return decoded["decision"] is True, "", decoded, status
        if 200 <= status < 300:
            if "decision" in decoded:
                return decoded["decision"] is True, "", decoded, status
            return None, "RTG answered without a decision", decoded, status
        context = decoded.get("context")
        reason = (context.get("reason") if isinstance(context, dict) else None) or decoded.get("error")
        return None, f"RTG returned HTTP {status}" + (f": {reason}" if reason else ""), decoded, status

    def _refuse(self, status: int, reason: str, *,
                approval: dict[str, Any] | None = None,
                action: str | None = None,
                resource: str | None = None) -> HTTPException:
        detail: dict[str, Any] = {"message": self.deny_message, "reason": reason}
        headers: dict[str, str] | None = None
        if approval:
            detail["approval_required"] = True
            detail["approval_token"] = approval["approval_token"]
            if approval.get("token_id") is not None:
                detail["token_id"] = approval["token_id"]
            if approval.get("expires_at") is not None:
                detail["expires_at"] = approval["expires_at"]
            if action:
                detail["action"] = action
            if resource:
                detail["resource"] = resource
            if approval.get("reason"):
                detail["ask_reason"] = approval["reason"]
            # Always set both approval headers on a wait-mode deny.
            headers = {
                APPROVAL_TOKEN_HEADER: approval["approval_token"],
                "X-Reva-Approval-Message": str(approval.get("reason") or ""),
            }
        return HTTPException(status_code=status, detail=detail, headers=headers)

    async def _authorize(self, call: _Call, headers: dict[str, str], body: dict,
                         request_id: str | None) -> tuple[dict[str, str], _Entry | None]:
        """Evaluate one call. Returns the headers the upstream should receive
        (transaction token, traceparent) and, for the entry hop of a trace, the
        entry to summarize once the call completes. Raises the refusal."""
        prior_txn = (_strip_bearer(headers.get("txn-token") or headers.get("x-transaction-token"))
                     or _strip_bearer(headers.get("x-reva-token")))
        user, user_jwt, user_err = self._user(headers)
        # A nested hop is identified by its transaction token: RTG takes the
        # subject and principal from it. Only an entry hop needs the user.
        if not user and not prior_txn:
            raise self._refuse(401, user_err or "missing user identity")
        # The first call of a turn is the user's own, unless the same JWT names
        # an agent acting for the user: then it is that agent's call.
        agent = None if prior_txn else self._agent(user_jwt, user)

        traceparent = headers.get("traceparent") or ""
        trace_id = _trace_id_of(traceparent)
        if not trace_id:
            traceparent = _mint_traceparent()
            trace_id = _trace_id_of(traceparent)
        assert trace_id
        request_id = headers.get("x-request-id") or request_id or uuid.uuid4().hex
        session_id = self._session_id(headers, body)
        is_entry = _reserve_entry(trace_id, self.hop_ttl)

        prompt = call.prompt or f"{call.action} {call.res_id}"
        resource = {"type": call.res_type, "id": call.res_id}
        if call.endpoint and call.action in ("invokeAgent", "invokeTool"):
            resource["endpoint"] = call.endpoint
        # transmission.role is the speaker Reva records for the turn. Earlier
        # user requests are recalled only from hops with role "user", so the
        # first call (the end user's utterance) is "user"; later hops, and a
        # first call made by an agent, are the agent speaking: its request is
        # not the user's utterance.
        a2a: dict[str, Any] = {
            "action": {"name": call.action},
            "resource": resource,
            "transmission": {"promptKey": self.prompt_key,
                             "role": "agent" if prior_txn or agent else "user", "content": prompt},
        }
        if not prior_txn:
            a2a["subject"] = {"type": "Agent", "id": agent} if agent else {"type": "User", "id": user}
            a2a["principal"] = {"type": "User", "id": user}
            if agent:
                log.info("first call by agent %s acting for %s", agent, user)
        # The thread is recorded on the first call of a turn only. A later hop
        # carries the prior transaction token and Reva joins it to the thread
        # through the trace id, so sending the id again could only split the
        # thread when a hop carries a different one.
        thread_id = None
        if session_id and not prior_txn:
            thread_id = session_id
            a2a["threadId"] = thread_id
            a2a["session"] = {"id": thread_id}
        elif session_id:
            log.info("nested hop: thread id %s not sent; Reva joins this hop to its thread through the trace",
                     session_id)
        # Name/value pairs from the request. They describe this call, so every
        # hop sends its own.
        if call.context:
            a2a["context"] = call.context
        if self.debug and call.context_dropped:
            named = [d for d in call.context_dropped if d]
            more = len(call.context_dropped) - len(named)
            log.info("context pairs not sent: %s%s", "; ".join(named), f" and {more} more" if more else "")
        payload = {self.prompt_key: prompt, "rtg/a2a": a2a}

        rtg_headers = {
            "Content-Type": "application/json",
            "X-API-Token": f"Bearer {self._auth_token}",
            "X-Reva-Token-Request": "transaction",
            "traceparent": traceparent,
            "x-ms-correlation-id": request_id,
        }
        if user_jwt:
            rtg_headers["Authorization"] = f"Bearer {user_jwt}"
            # Reva reads the user from this JWT itself, by the claim named here, and stores
            # that user in the transaction token the later hops carry. Without the header it
            # reads `sub`. Sent whatever the claim is, `sub` included.
            rtg_headers["X-Principal-Claim"] = self.jwt_user_claim
        if prior_txn:
            rtg_headers["Txn-Token"] = prior_txn
        if thread_id:
            rtg_headers["X-Reva-Thread-Id"] = thread_id
        # Wait-mode retry: forward the caller-held approval token to RTG only.
        approval_in = headers.get("x-reva-approval-token") or ""
        if isinstance(approval_in, str) and approval_in.strip():
            rtg_headers[APPROVAL_TOKEN_HEADER] = approval_in.strip()

        if self.debug:
            log.info("evaluating %s %s payload=%s", call.action, call.res_id, json.dumps(payload))
        started = time.monotonic()
        allowed, why, decoded, status = await self._evaluate(payload, rtg_headers)
        if status == 400 and a2a.get("context"):
            # Reva turns a whole request away when one context pair is outside
            # what it reads. The pairs are filtered above, but if Reva's rules
            # ever move ahead of that filter, evaluate the call without them
            # rather than lose the decision.
            log.warning("RTG refused the request with context; evaluating again without it")
            del a2a["context"]
            allowed, why, decoded, status = await self._evaluate(payload, rtg_headers)
        elapsed_ms = (time.monotonic() - started) * 1000

        upstream = {"traceparent": traceparent} if self.forward_traceparent else {}
        if allowed is None:
            log.warning("no decision (%s) after %.1fms; fail_open=%s", why, elapsed_ms, self.fail_open)
            if not self.fail_open:
                raise self._refuse(self.deny_status, "authorization service unavailable")
        else:
            log.info("%s %s allowed=%s latency_ms=%.1f entry_hop=%s trace_id=%s thread_id=%s",
                     call.action, call.res_id, allowed, elapsed_ms, is_entry, trace_id, thread_id or "-")
            if not allowed:
                context = decoded.get("context")
                reason = ((context.get("reason") if isinstance(context, dict) else None)
                          or decoded.get("reason") or "authorization denied by policy")
                if not self.monitor_mode:
                    # The claim is left to expire: a denied turn is not summarized.
                    # Wait-mode ask: surface the approval token so the caller can
                    # get a person's approval and retry with X-Reva-Approval-Token.
                    raise self._refuse(
                        self.deny_status, str(reason),
                        approval=_approval_from_decision(decoded),
                        action=call.action, resource=call.res_id)
                log.warning("MONITOR would deny %s %s for %s: %s (proxying anyway)",
                            call.action, call.res_id, user or "the token's subject", reason)
            token = decoded.get("token")
            if isinstance(token, str) and token:
                upstream["Txn-Token"] = token
                upstream["X-REVA-TOKEN"] = token
            elif allowed:
                log.warning("allow returned no transaction token for %s %s", call.action, call.res_id)

        entry = None
        if is_entry:
            entry = _Entry(trace_id, thread_id, time.monotonic() + self.hop_ttl, summarize=not call.streaming)
            if call.streaming:
                # A streamed answer is delivered as it is produced and LiteLLM
                # has no finished body to report, so the turn is not summarized.
                # The reservation is still held until the call ends, so nested
                # hops stay nested.
                log.info("streamed entry hop for %s: the turn will not be summarized", trace_id)
        return upstream, entry

    # ── LiteLLM hooks ───────────────────────────────────────────────────────

    async def async_pre_call_hook(self, user_api_key_dict: Any, cache: Any, data: dict,
                                  call_type: str) -> dict | None:
        if call_type == "call_mcp_tool":
            return await self._pre_mcp_call(data)
        call = _classify_a2a(data) if call_type in _A2A_CALL_TYPES else _classify_llm(data, call_type, self.llm_metadata_keys)
        if call is None:
            if self.debug:
                log.info("skipping %s: not a model, MCP tool or A2A agent call", call_type)
            return data
        # The headers are not passed on: a model provider has no use for a
        # transaction token, and LiteLLM builds an agent's outbound headers
        # from the inbound request alone.
        call_id = data.get("litellm_call_id")
        _, entry = await self._authorize(call, _request_headers(data), data, call_id)
        if entry and call_id:
            _ARMED[str(call_id)] = entry
        return data

    async def _pre_mcp_call(self, data: dict) -> dict:
        # LiteLLM dispatches an MCP call up to twice. /mcp-rest/tools/call first
        # dispatches the request itself (`name`, `server_id`, the headers, and
        # any params beyond arguments). Both routes then dispatch the tool call
        # (`mcp_tool_name`, `mcp_arguments`, nothing else), and only that one
        # can add headers to the request sent to the MCP server. So the first
        # is only remembered (including params for context) and the second is
        # the one evaluated.
        if "mcp_tool_name" not in data:
            _MCP_REST.set({"headers": _request_headers(data), "server_id": data.get("server_id"),
                           "call_id": data.get("litellm_call_id"),
                           "params": _mcp_params_from(data)})
            return data
        rest = _MCP_REST.get() or {}
        _MCP_REST.set(None)
        headers = rest.get("headers") or _mcp_session_headers()
        params = _mcp_params_from(data, rest.get("params"))
        call = _classify_mcp(data, rest.get("server_id"), params)
        body = {"params": {**params, "name": call.res_id}}
        upstream, entry = await self._authorize(call, headers, body, rest.get("call_id"))
        if entry and rest:
            # LiteLLM reports no completion on /mcp-rest, so the trace is
            # summarized now, without the tool's output.
            self._in_background(self._finish(entry, None))
        else:
            _MCP_ENTRY.set(entry)
        if upstream:
            data["extra_headers"] = {**(data.get("extra_headers") or {}), **upstream}
        return data

    async def async_log_success_event(self, kwargs: Any, response_obj: Any,
                                      start_time: Any, end_time: Any) -> None:
        await self._complete(kwargs, response_obj)

    async def async_log_failure_event(self, kwargs: Any, response_obj: Any,
                                      start_time: Any, end_time: Any) -> None:
        await self._complete(kwargs, None)

    async def async_post_mcp_tool_call_hook(self, kwargs: Any, response_obj: Any,
                                            start_time: Any, end_time: Any) -> None:
        """An MCP tool call has returned. Runs in the request's own task, so the
        entry left by the pre-call hook is still in context. The summary is sent
        in the background: the tool result does not wait for it."""
        entry = _MCP_ENTRY.get()
        _MCP_ENTRY.set(None)
        if entry is not None:
            result = (response_obj.get("mcp_tool_call_response") if isinstance(response_obj, dict)
                      else getattr(response_obj, "mcp_tool_call_response", response_obj))
            self._in_background(self._finish(entry, result))
        return None

    @staticmethod
    def _in_background(coro: Any) -> None:
        task = asyncio.ensure_future(coro)
        _BACKGROUND.add(task)
        task.add_done_callback(_BACKGROUND.discard)

    async def _complete(self, kwargs: Any, response: Any) -> None:
        call_id = kwargs.get("litellm_call_id") if isinstance(kwargs, dict) else None
        entry = _ARMED.pop(str(call_id), None) if call_id else None
        if entry is not None:
            await self._finish(entry, response)

    async def _finish(self, entry: _Entry, response: Any) -> None:
        """The entry hop's call is over: summarize its trace and drop the claim.
        Best-effort, and never raises into LiteLLM."""
        if entry.done:
            return
        entry.done = True
        try:
            if entry.summarize:
                await self._summarize(entry, _output_text(response))
        except Exception as e:  # noqa: BLE001
            log.warning("summarize: failed: %s", type(e).__name__)
        finally:
            _RESERVED.pop(entry.trace_id, None)

    async def _summarize(self, entry: _Entry, output: str | None) -> None:
        if not self._auth_token:
            log.warning("summarize: skipped, no credential configured")
            return
        body: dict[str, str] = {"trace_id": entry.trace_id}
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {self._auth_token}",
                   "X-API-Origin-App": ORIGIN_APP}
        if entry.thread_id:
            body["thread_id"] = entry.thread_id
            headers["X-Reva-Thread-Id"] = entry.thread_id
        if output:
            # Cut on bytes, which is what RTG measures.
            body["output"] = output.encode()[:RTG_SUMMARIZE_OUTPUT_MAX].decode(errors="ignore")
        try:
            resp = await self._client().post(self.base_url + RTG_SUMMARIZE_PATH, json=body, headers=headers)
        except httpx.HTTPError as e:
            log.warning("summarize: HTTP FAIL %s trace_id=%s", type(e).__name__, entry.trace_id)
            return
        if resp.status_code == 202:
            log.info("summarize: ACCEPTED 202 trace_id=%s", entry.trace_id)
        else:
            log.warning("summarize: HTTP %d for trace_id=%s body=%s",
                        resp.status_code, entry.trace_id, resp.text[:300])
