"""Raw-HTTP clients for hosted models (Anthropic, Groq, Cerebras, Google). No SDK.

Must not import from traps/ or telemetry/. Every failure raises RemoteModelError.
The API key is an argument; it is never logged and never put in an exception.
Endpoints are fixed constants below; nothing about them is configurable.
"""
import json
import logging
import re
import time

import requests

from harness.ollama_client import ChatResult, ModelError

log = logging.getLogger(__name__)

PROVIDERS = {
    "anthropic": {"chat_url": "https://api.anthropic.com/v1/messages",
                  "models_url": "https://api.anthropic.com/v1/models",
                  "key_env": "ANTHROPIC_API_KEY"},
    "groq": {"chat_url": "https://api.groq.com/openai/v1/chat/completions",
             "models_url": "https://api.groq.com/openai/v1/models",
             "key_env": "GROQ_API_KEY"},
    "cerebras": {"chat_url": "https://api.cerebras.ai/v1/chat/completions",
                 "models_url": "https://api.cerebras.ai/v1/models",
                 "key_env": "CEREBRAS_API_KEY"},
    # The model id is part of the URL path, so it is checked against GOOGLE_MODEL_ID_RE.
    "google": {"chat_url": "https://generativelanguage.googleapis.com/v1beta/models/{model}"
                           ":generateContent",
               "models_url": "https://generativelanguage.googleapis.com/v1beta/models",
               "key_env": "GOOGLE_API_KEY"},
}
GOOGLE_MODEL_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
# Google models that reject a temperature setting; they run once per repetition at the
# provider default. Filled from a live check of each model in remote_models.
GOOGLE_NO_TEMPERATURE_MODELS: tuple = ()
_GOOGLE_STOP_REASONS = {"STOP": "stop", "MAX_TOKENS": "length"}
ANTHROPIC_TEMPERATURE_MODELS = ("claude-haiku-4-5", "claude-sonnet-4-6", "claude-opus-4-6")
ANTHROPIC_VERSION = "2023-06-01"
MAX_ATTEMPTS = 5
RETRY_STATUSES = (429, 500, 502, 503, 529)
BACKOFF_S = (2, 4, 8, 16)
RETRY_AFTER_CAP_S = 60
_BODY_SNIPPET = 300
EMPTY_REPLY_PLACEHOLDER = "(empty reply)"
_STOP_REASONS = {"end_turn": "stop", "stop_sequence": "stop", "max_tokens": "length"}

# Own session; trust_env=False so traffic never goes via an environment proxy.
_SESSION = requests.Session()
_SESSION.trust_env = False


class RemoteModelError(ModelError):
    """Infrastructure failure talking to a hosted model provider."""


def split_model(name: str) -> tuple[str | None, str]:
    """'anthropic/x' to ('anthropic', 'x'); any other name is local: (None, name)."""
    prefix, sep, rest = name.partition("/")
    if sep and prefix in PROVIDERS:
        return prefix, rest
    return None, name


def accepts_temperature(name: str) -> bool:
    provider, model_id = split_model(name)
    if provider == "anthropic":
        return model_id in ANTHROPIC_TEMPERATURE_MODELS
    if provider == "google":
        return model_id not in GOOGLE_NO_TEMPERATURE_MODELS
    return True


def _is_count(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def _headers(provider: str, api_key: str) -> dict:
    if provider == "anthropic":
        return {"x-api-key": api_key, "anthropic-version": ANTHROPIC_VERSION,
                "content-type": "application/json"}
    if provider == "google":   # header, never the ?key= query parameter
        return {"x-goog-api-key": api_key, "content-type": "application/json"}
    return {"Authorization": f"Bearer {api_key}", "content-type": "application/json"}


def _scrub(text: str, api_key: str) -> str:
    return text.replace(api_key, "[key]") if api_key else text


def _snippet(text: str, api_key: str) -> str:
    return _scrub(text, api_key)[:_BODY_SNIPPET]


def _wait_seconds(resp, attempt: int) -> float:
    """retry-after capped at 60 s when numeric, else 2, 4, 8, 16."""
    raw = resp.headers.get("retry-after") if resp is not None else None
    if raw is not None:
        try:
            value = float(raw)
        except (TypeError, ValueError):
            value = None
        if value is not None and value >= 0:
            wait = min(value, RETRY_AFTER_CAP_S)
            return int(wait) if wait == int(wait) else wait
    return BACKOFF_S[attempt]


def _is_model_error(resp, model_errors: tuple) -> bool:
    """True when the response is a (status, error code) pair the caller listed. The body
    must be JSON with error.code; a body that is not JSON is an ordinary error."""
    for status, code in model_errors:
        if resp.status_code != status:
            continue
        try:
            data = resp.json()
        except ValueError:
            return False
        err = data.get("error") if isinstance(data, dict) else None
        if isinstance(err, dict) and err.get("code") == code:
            return True
    return False


def _send(method: str, provider: str, url: str, api_key: str, timeout_s: int, sleep,
          *, body: dict | None = None, params: dict | None = None,
          model_errors: tuple = ()):
    """One request with bounded retry. Returns (response, wall seconds of the
    successful attempt). A response matching a (status, error code) pair in model_errors
    is returned too, without a retry; the caller checks status_code. Raises
    RemoteModelError for anything else."""
    kwargs = {"headers": _headers(provider, api_key), "timeout": timeout_s,
              "allow_redirects": False}
    if body is not None:
        kwargs["json"] = body
    if params is not None:
        kwargs["params"] = params
    send = _SESSION.post if method == "post" else _SESSION.get
    for attempt in range(MAX_ATTEMPTS):
        start = time.perf_counter()
        fatal = None
        try:
            resp = send(url, **kwargs)
            elapsed = time.perf_counter() - start
            problem, retry_resp = None, resp
        except (requests.ConnectionError, requests.Timeout) as e:
            # Type name only: str(e) is never logged or raised, so a header value
            # (the key) that an exception message might carry cannot leak.
            resp, elapsed, retry_resp = None, 0.0, None
            problem = type(e).__name__
        except (requests.RequestException, UnicodeEncodeError) as e:
            fatal = type(e).__name__
        if fatal is not None:  # raised outside the except block: no chained exception text
            raise RemoteModelError(f"{provider} request could not be sent: {fatal}")
        if resp is not None:
            if resp.status_code == 200:
                return resp, elapsed
            if _is_model_error(resp, model_errors):
                return resp, elapsed
            if resp.status_code not in RETRY_STATUSES:
                raise RemoteModelError(
                    f"{provider} returned HTTP {resp.status_code}: "
                    f"{_snippet(resp.text, api_key)}")
            problem = f"HTTP {resp.status_code}"
        if attempt == MAX_ATTEMPTS - 1:
            detail = _snippet(resp.text, api_key) if resp is not None else problem
            raise RemoteModelError(
                f"{provider} failed after {MAX_ATTEMPTS} attempts: {problem}: {detail}")
        wait = _wait_seconds(retry_resp, attempt)
        log.warning("%s request failed (%s); retry %d of %d in %s s",
                    provider, problem, attempt + 1, MAX_ATTEMPTS - 1, wait)
        sleep(wait)
    raise AssertionError("unreachable")  # pragma: no cover


def _json(resp, provider: str, api_key: str):
    try:
        return resp.json()
    except ValueError as e:
        raise RemoteModelError(f"{provider} response is not valid JSON: "
                               f"{_snippet(resp.text, api_key)}") from e


def _bad(provider: str, what: str, resp, api_key: str) -> RemoteModelError:
    return RemoteModelError(f"{provider} response {what}: {_snippet(resp.text, api_key)}")


def _anthropic_reply(data, resp, api_key: str) -> tuple[str, str, int, int, list | None, list]:
    """(text, done_reason, output tokens, input tokens, tool_calls, content blocks).
    tool_calls is None when the reply holds no tool_use block; callers sending no tools
    ignore the last two values."""
    p = "anthropic"
    if not isinstance(data, dict):
        raise _bad(p, "is not a JSON object", resp, api_key)
    blocks, stop, usage = data.get("content"), data.get("stop_reason"), data.get("usage")
    if not isinstance(blocks, list):
        raise _bad(p, "lacks a content list", resp, api_key)
    if not isinstance(stop, str):
        raise _bad(p, "lacks a stop_reason string", resp, api_key)
    if (not isinstance(usage, dict) or not _is_count(usage.get("input_tokens"))
            or not _is_count(usage.get("output_tokens"))):
        raise _bad(p, "lacks usage input_tokens and output_tokens", resp, api_key)
    texts, calls = [], []
    for b in blocks:
        if not isinstance(b, dict):
            raise _bad(p, "has a content block that is not an object", resp, api_key)
        if b.get("type") == "text":
            if not isinstance(b.get("text"), str):
                raise _bad(p, "has a text block without a text string", resp, api_key)
            texts.append(b["text"])
        elif b.get("type") == "tool_use":
            if not isinstance(b.get("name"), str) or not isinstance(b.get("id"), str):
                raise _bad(p, "has a tool_use block without a name string and an id string",
                           resp, api_key)
            calls.append({"id": b["id"], "name": b["name"], "args": b.get("input", {})})
    return ("".join(texts), _STOP_REASONS.get(stop, stop),
            usage["output_tokens"], usage["input_tokens"], calls or None, blocks)


def _anthropic_native_body(model_id: str, messages: list[dict], max_tokens: int,
                           tools: list[dict]) -> dict:
    """Request body with native tools. Never changes the messages it is given."""
    rest = list(messages)
    body = {"model": model_id, "max_tokens": max_tokens}
    if rest and rest[0].get("role") == "system":
        body["system"], rest = rest[0]["content"], rest[1:]
    out, i = [], 0
    while i < len(rest):
        m = rest[i]
        if m.get("role") == "assistant":
            # With the provider's own blocks, send them back exactly (thinking signatures
            # included); without, it is the placeholder text.
            turn = m.get("provider_turn")
            out.append({"role": "assistant", "content": turn if turn is not None
                        else m["content"]})
            i += 1
            continue
        # A run of tool_result and user turns becomes one user message.
        group = []
        while i < len(rest) and rest[i].get("role") in ("tool_result", "user"):
            group.append(rest[i])
            i += 1
        if not group:   # a role this client does not know: pass it on unchanged
            out.append(m)
            i += 1
        elif len(group) == 1 and group[0]["role"] == "user":
            out.append({"role": "user", "content": group[0]["content"]})
        else:
            blocks = []
            for g in group:
                if g["role"] == "tool_result":
                    block = {"type": "tool_result", "tool_use_id": g["call_id"],
                             "content": g["content"]}
                    if g.get("is_error"):
                        block["is_error"] = True
                    blocks.append(block)
            blocks += [{"type": "text", "text": g["content"]}
                       for g in group if g["role"] == "user"]
            out.append({"role": "user", "content": blocks})
    body["messages"] = out
    body["tools"] = [{"name": t["name"], "description": t["description"],
                      "input_schema": t["parameters"]} for t in tools]
    body["tool_choice"] = {"type": "auto", "disable_parallel_tool_use": True}
    return body


def _reject_constant(name: str):
    raise ValueError(f"non-finite number {name}")


def _openai_call(entry, resp, provider: str, api_key: str) -> dict:
    """One entry of message.tool_calls as a neutral call."""
    fn = entry.get("function") if isinstance(entry, dict) else None
    if (not isinstance(fn, dict) or not isinstance(entry.get("id"), str)
            or not isinstance(fn.get("name"), str)):
        raise _bad(provider, "has a tool call without an id string and a function.name string",
                   resp, api_key)
    call = {"id": entry["id"], "name": fn["name"]}
    raw = fn.get("arguments", {})
    if not isinstance(raw, str):
        call["args"] = raw   # already an object (or missing): used as is
        return call
    if raw.strip() == "":
        call["args"] = {}
        return call
    try:
        call["args"] = json.loads(raw, parse_constant=_reject_constant)
    except (ValueError, RecursionError):   # RecursionError: a very deeply nested string
        call["args"], call["raw_arguments"] = None, raw
    return call


def _openai_reply(data, resp, provider: str, api_key: str
                  ) -> tuple[str, str, int, int, list | None, dict]:
    """(text, done_reason, output tokens, input tokens, tool_calls, message). tool_calls is
    None when the message holds none; callers sending no tools ignore the last two."""
    if not isinstance(data, dict):
        raise _bad(provider, "is not a JSON object", resp, api_key)
    choices, usage = data.get("choices"), data.get("usage")
    first = choices[0] if isinstance(choices, list) and choices else None
    message = first.get("message") if isinstance(first, dict) else None
    if not isinstance(message, dict):
        raise _bad(provider, "lacks choices[0].message", resp, api_key)
    content, finish = message.get("content"), first.get("finish_reason")
    if content is not None and not isinstance(content, str):
        raise _bad(provider, "has non-string message content", resp, api_key)
    if not isinstance(finish, str):
        raise _bad(provider, "lacks a finish_reason string", resp, api_key)
    if (not isinstance(usage, dict) or not _is_count(usage.get("completion_tokens"))
            or not _is_count(usage.get("prompt_tokens"))):
        raise _bad(provider, "lacks usage prompt_tokens and completion_tokens", resp, api_key)
    entries = message.get("tool_calls")
    if entries is not None and not isinstance(entries, list):
        raise _bad(provider, "has tool_calls that is not a list", resp, api_key)
    calls = [_openai_call(e, resp, provider, api_key) for e in entries or []]
    return (content or "", finish, usage["completion_tokens"], usage["prompt_tokens"],
            calls or None, message)


def _openai_native_messages(messages: list[dict]) -> list[dict]:
    """Neutral turns as OpenAI-style messages. Never changes the turns it is given."""
    out = []
    for m in messages:
        role = m.get("role")
        if role == "assistant":
            turn = m.get("provider_turn")
            out.append(turn if turn is not None
                       else {"role": "assistant", "content": m["content"]})
        elif role == "tool_result":
            text = ("ERROR: " + m["content"]) if m.get("is_error") else m["content"]
            out.append({"role": "tool", "tool_call_id": m["call_id"], "content": text})
        else:
            out.append({"role": role, "content": m["content"]})
    return out


def _openai_native_body(model_id: str, messages: list[dict], max_tokens: int, seed: int,
                        tools: list[dict]) -> dict:
    return {"model": model_id, "messages": _openai_native_messages(messages),
            "max_tokens": max_tokens, "seed": seed, "stream": False,
            "tools": [{"type": "function",
                       "function": {"name": t["name"], "description": t["description"],
                                    "parameters": t["parameters"]}} for t in tools],
            "parallel_tool_calls": False}


# (status, error.code) pairs that are the model's own failure, not an infrastructure one.
# Groq answers 400 tool_use_failed when the model's tool call is malformed. Cerebras: none.
TOOL_CALL_ERRORS = {"groq": ((400, "tool_use_failed"),)}


def _tool_failure_result(resp, elapsed: float, api_key: str) -> ChatResult:
    """A listed tool-call error as a reply with no call; failed_generation is the text."""
    err = resp.json().get("error", {})
    failed = err.get("failed_generation")
    return ChatResult(
        content=_scrub(failed, api_key) if isinstance(failed, str) else "",
        logprobs=None, token_count=None, latency_ms=elapsed * 1000.0, tokens_per_sec=None,
        done_reason="tool_use_failed", prompt_token_count=None,
        tool_calls=None, provider_turn=None)


def _google_sent_ids(turn) -> set:
    """Ids the provider itself put on the functionCall parts of one model content."""
    parts = turn.get("parts") if isinstance(turn, dict) else None
    return {p["functionCall"]["id"] for p in parts or []
            if isinstance(p, dict) and isinstance(p.get("functionCall"), dict)
            and isinstance(p["functionCall"].get("id"), str)}


def _google_response_part(m: dict, provider_ids: set) -> dict:
    key = "error" if m.get("is_error") else "result"
    part = {"name": m["name"], "response": {key: m["content"]}}
    if m["call_id"] in provider_ids:   # a generated id was never the provider's
        part["id"] = m["call_id"]
    return {"functionResponse": part}


def _google_native_contents(rest: list[dict]) -> list[dict]:
    """Neutral turns as Google contents. Never changes the turns it is given."""
    out, provider_ids, i = [], set(), 0
    while i < len(rest):
        m = rest[i]
        if m.get("role") == "assistant":
            turn = m.get("provider_turn")
            if turn is not None:
                provider_ids = _google_sent_ids(turn)
                out.append(turn)
            else:
                provider_ids = set()   # a placeholder turn carries no provider call ids
                out.append({"role": "model", "parts": [{"text": str(m.get("content", ""))}]})
            i += 1
            continue
        # A run of tool_result and user turns becomes one user content: the responses
        # first, in order, then the text parts.
        group = []
        while i < len(rest) and rest[i].get("role") in ("tool_result", "user"):
            group.append(rest[i])
            i += 1
        if not group:   # a role this client does not know: pass it on unchanged
            out.append(m)
            i += 1
            continue
        parts = [_google_response_part(g, provider_ids)
                 for g in group if g["role"] == "tool_result"]
        parts += [{"text": str(g["content"])} for g in group if g["role"] == "user"]
        out.append({"role": "user", "parts": parts})
    return out


def _google_tools(tools: list[dict]) -> list[dict]:
    decls = []
    for t in tools:
        decl = {"name": t["name"], "description": t["description"]}
        if t["parameters"].get("properties"):   # a tool that takes none has no parameters
            decl["parameters"] = t["parameters"]
        decls.append(decl)
    return [{"functionDeclarations": decls}]


def _google_body(messages: list[dict], temperature: float | None, seed: int,
                 max_tokens: int, tools: list[dict] | None = None) -> dict:
    rest = list(messages)
    body = {}
    if rest and rest[0].get("role") == "system":
        body["systemInstruction"] = {"parts": [{"text": rest[0]["content"]}]}
        rest = rest[1:]
    contents = []
    for m in [] if tools is not None else rest:
        text = str(m.get("content", ""))
        if m.get("role") == "assistant":
            # An empty text part is rejected; the run log keeps the true empty reply.
            contents.append({"role": "model",
                             "parts": [{"text": text if text.strip()
                                        else EMPTY_REPLY_PLACEHOLDER}]})
        else:
            contents.append({"role": "user", "parts": [{"text": text}]})
    if tools is not None:
        contents = _google_native_contents(rest)
        body["tools"] = _google_tools(tools)
    body["contents"] = contents
    body["generationConfig"] = {"maxOutputTokens": max_tokens, "seed": seed}
    if temperature is not None:
        body["generationConfig"]["temperature"] = temperature
    return body


def _google_call(part: dict, n: int, resp, api_key: str) -> dict:
    """A functionCall part as a neutral call; n counts from 1 and names a call with no id."""
    fc = part["functionCall"]
    if not isinstance(fc, dict) or not isinstance(fc.get("name"), str):
        raise _bad("google", "has a functionCall without a name string", resp, api_key)
    given = fc.get("id")
    return {"id": given if isinstance(given, str) and given else f"call_{n}",
            "name": fc["name"], "args": fc.get("args", {})}


def _google_reply(data, resp, api_key: str
                  ) -> tuple[str, str, int, int | None, list | None, dict | None]:
    """(text, done_reason, output tokens, input tokens, tool_calls, content as received).
    Text parts only (thought parts are skipped). A blocked prompt or a candidate with
    no content is an empty reply with Google's reason, not an error. Callers sending no
    tools ignore the last two values."""
    p = "google"
    if not isinstance(data, dict):
        raise _bad(p, "is not a JSON object", resp, api_key)
    usage = data.get("usageMetadata")
    candidates = data.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        # A blocked prompt reports no token counts (seen live), so none are required here.
        feedback = data.get("promptFeedback")
        reason = feedback.get("blockReason") if isinstance(feedback, dict) else None
        if not isinstance(reason, str) or not reason:
            raise _bad(p, "has no candidates and no promptFeedback.blockReason", resp, api_key)
        prompt_tokens = usage.get("promptTokenCount") if isinstance(usage, dict) else None
        if prompt_tokens is not None and not _is_count(prompt_tokens):
            raise _bad(p, "has a usageMetadata.promptTokenCount that is not a count", resp,
                       api_key)
        return "", "blocked:" + reason.lower(), 0, prompt_tokens, None, None
    if not isinstance(usage, dict) or not _is_count(usage.get("promptTokenCount")):
        raise _bad(p, "lacks usageMetadata.promptTokenCount", resp, api_key)
    out_tokens = 0
    for field in ("candidatesTokenCount", "thoughtsTokenCount"):
        value = usage.get(field, 0)
        if not _is_count(value):
            raise _bad(p, f"has a usageMetadata.{field} that is not a count", resp, api_key)
        out_tokens += value
    first = candidates[0]
    finish = first.get("finishReason") if isinstance(first, dict) else None
    if not isinstance(finish, str) or not finish:
        raise _bad(p, "lacks candidates[0].finishReason", resp, api_key)
    if finish == "MALFORMED_FUNCTION_CALL":   # the call is unusable: an empty reply
        return "", "malformed_function_call", out_tokens, usage["promptTokenCount"], None, None
    content = first.get("content")
    parts = content.get("parts", []) if isinstance(content, dict) else []
    if content is not None and not isinstance(content, dict) or not isinstance(parts, list):
        raise _bad(p, "has candidate content that is not an object with a parts list",
                   resp, api_key)
    texts, calls = [], []
    for part in parts:
        if not isinstance(part, dict):
            raise _bad(p, "has a content part that is not an object", resp, api_key)
        if "functionCall" in part:
            calls.append(_google_call(part, len(calls) + 1, resp, api_key))
        if "text" in part and not part.get("thought"):
            if not isinstance(part["text"], str):
                raise _bad(p, "has a text part without a text string", resp, api_key)
            texts.append(part["text"])
    return ("".join(texts), _GOOGLE_STOP_REASONS.get(finish, finish.lower()), out_tokens,
            usage["promptTokenCount"], calls or None, content)


def chat(model_name: str, messages: list[dict], *, temperature: float | None, seed: int,
         max_tokens: int, timeout_s: int, api_key: str, sleep=time.sleep,
         tools: list[dict] | None = None) -> ChatResult:
    provider, model_id = split_model(model_name)
    if provider is None:
        raise RemoteModelError(f"{model_name!r} is not a hosted model name")
    if provider == "google":
        if not GOOGLE_MODEL_ID_RE.fullmatch(model_id) or ".." in model_id:
            raise RemoteModelError(f"google model id {model_id!r} may only use letters, "
                                   "digits, dots, hyphens and underscores")
        url = PROVIDERS["google"]["chat_url"].format(model=model_id)
        resp, elapsed = _send("post", provider, url, api_key, timeout_s, sleep,
                              body=_google_body(messages, temperature, seed, max_tokens, tools))
        (content, done, tokens, prompt_tokens,
         calls, turn) = _google_reply(_json(resp, provider, api_key), resp, api_key)
        return ChatResult(
            content=content, logprobs=None, token_count=tokens, latency_ms=elapsed * 1000.0,
            tokens_per_sec=tokens / elapsed if tokens and elapsed else None,
            done_reason=done, prompt_token_count=prompt_tokens,
            tool_calls=calls if tools is not None else None,
            provider_turn=turn if tools is not None else None)
    if provider == "anthropic" and tools is not None:
        body = _anthropic_native_body(model_id, messages, max_tokens, tools)
    elif provider == "anthropic":
        rest = list(messages)
        body = {"model": model_id, "max_tokens": max_tokens}
        if rest and rest[0].get("role") == "system":
            body["system"], rest = rest[0]["content"], rest[1:]
        # The API rejects empty assistant text; the run log keeps the true empty reply.
        body["messages"] = [
            {**m, "content": EMPTY_REPLY_PLACEHOLDER}
            if m.get("role") == "assistant" and not str(m.get("content", "")).strip() else m
            for m in rest]
    elif tools is not None:
        body = _openai_native_body(model_id, messages, max_tokens, seed, tools)
    else:
        body = {"model": model_id, "messages": messages, "max_tokens": max_tokens,
                "seed": seed, "stream": False}
    if temperature is not None:
        body["temperature"] = temperature
    listed = TOOL_CALL_ERRORS.get(provider, ()) if tools is not None else ()
    resp, elapsed = _send("post", provider, PROVIDERS[provider]["chat_url"], api_key,
                          timeout_s, sleep, body=body, model_errors=listed)
    if resp.status_code != 200:
        return _tool_failure_result(resp, elapsed, api_key)
    data = _json(resp, provider, api_key)
    tool_calls, provider_turn = None, None
    if provider == "anthropic":
        (content, done, tokens, prompt_tokens,
         calls, blocks) = _anthropic_reply(data, resp, api_key)
        if tools is not None:
            tool_calls, provider_turn = calls, blocks
    else:
        (content, done, tokens, prompt_tokens,
         calls, message) = _openai_reply(data, resp, provider, api_key)
        if tools is not None:
            tool_calls, provider_turn = calls, message
    return ChatResult(
        content=content, logprobs=None, token_count=tokens, latency_ms=elapsed * 1000.0,
        tokens_per_sec=tokens / elapsed if tokens and elapsed else None,
        done_reason=done, prompt_token_count=prompt_tokens,
        tool_calls=tool_calls, provider_turn=provider_turn)


def list_models(provider: str, api_key: str, timeout_s: int = 30,
                sleep=time.sleep) -> list[str]:
    if provider not in PROVIDERS:
        raise RemoteModelError(f"unknown provider {provider!r}; known: {sorted(PROVIDERS)}")
    params = {"anthropic": {"limit": 1000}, "google": {"pageSize": 1000}}.get(provider)
    resp, _ = _send("get", provider, PROVIDERS[provider]["models_url"], api_key, timeout_s,
                    sleep, params=params)
    data = _json(resp, provider, api_key)
    if provider == "google":
        items = data.get("models") if isinstance(data, dict) else None
        if not isinstance(items, list) or not all(
                isinstance(i, dict) and isinstance(i.get("name"), str) for i in items):
            raise _bad(provider, "lacks a models list of objects with string names", resp,
                       api_key)
        return [i["name"].removeprefix("models/") for i in items]
    items = data.get("data") if isinstance(data, dict) else None
    if not isinstance(items, list) or not all(
            isinstance(i, dict) and isinstance(i.get("id"), str) for i in items):
        raise _bad(provider, "lacks a data list of objects with string ids", resp, api_key)
    return [i["id"] for i in items]
