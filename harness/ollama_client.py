"""Raw-HTTP client for the local Ollama /api/chat endpoint. No SDK.

Must not import from traps/ or telemetry/. Every failure raises OllamaError.
"""
import json
import math
import urllib.parse
from dataclasses import dataclass

import requests

TOP_LOGPROBS = 20
_BODY_SNIPPET = 300
_LOOPBACK_HOSTS = ("127.0.0.1", "localhost")
# (status, marker) pairs; entries are added only from bodies actually seen (CLAUDE.md 4.13).
TOOL_CALL_ERRORS: tuple = ()

# Own session; trust_env=False so loopback traffic is never routed via a proxy.
_SESSION = requests.Session()
_SESSION.trust_env = False


class ModelError(Exception):
    """Infrastructure failure talking to any model backend (local or hosted)."""


class OllamaError(ModelError):
    """Infrastructure failure talking to Ollama."""


@dataclass
class ChatResult:
    content: str
    logprobs: list[dict] | None
    token_count: int | None
    latency_ms: float
    tokens_per_sec: float | None
    done_reason: str
    prompt_token_count: int | None = None  # Ollama's prompt_eval_count; None if absent
    tool_calls: list[dict] | None = None
    provider_turn: object | None = None


def _check_host(host: str) -> None:
    try:
        parts = urllib.parse.urlsplit(host)
        hostname = parts.hostname
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError as e:
        raise OllamaError(f"refusing malformed ollama host {host!r}: {e}") from e
    if parts.scheme != "http" or hostname not in _LOOPBACK_HOSTS or parts.username or parts.password:
        raise OllamaError(f"refusing non-loopback ollama host {host!r}")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise OllamaError(f"refusing ollama host with path, query or fragment: {host!r}")


def _is_number(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _is_finite_number(v) -> bool:
    return _is_number(v) and math.isfinite(v)


def _validate_logprobs(logprobs, raw: str) -> None:
    for i, e in enumerate(logprobs):
        problem = None
        if not isinstance(e, dict):
            problem = "entry is not an object"
        elif not isinstance(e.get("token"), str):
            problem = "missing string token"
        elif not _is_number(e.get("logprob")):
            problem = "missing numeric logprob"
        elif not math.isfinite(e["logprob"]):
            problem = f"logprob is not finite ({e['logprob']!r})"
        else:
            top = e.get("top_logprobs")
            if not isinstance(top, list) or not top:
                problem = "top_logprobs missing or empty"
            elif not all(isinstance(t, dict) and _is_number(t.get("logprob")) for t in top):
                problem = "top_logprobs entry lacks numeric logprob"
            elif not all(_is_finite_number(t["logprob"]) for t in top):
                problem = "top_logprobs entry logprob is not finite"
        if problem:
            raise OllamaError(f"malformed logprobs at index {i}: {problem}: {_snippet(raw)}")


def _snippet(text: str) -> str:
    return text[:_BODY_SNIPPET]


def _ollama_tool(defn: dict) -> dict:
    return {"type": "function", "function": {"name": defn["name"],
            "description": defn["description"], "parameters": defn["parameters"]}}


def _ollama_message(turn: dict) -> dict:
    role = turn["role"]
    if role == "tool_result":
        content = ("ERROR: " + turn["content"]) if turn.get("is_error") else turn["content"]
        return {"role": "tool", "content": content, "tool_name": turn["name"]}
    if role == "assistant" and turn.get("provider_turn") is not None:
        return turn["provider_turn"]
    return {"role": role, "content": turn["content"]}


def _reject_constant(name: str):
    # NaN, Infinity and -Infinity are not valid JSON.
    raise ValueError(f"non-finite number literal {name}")


def _neutral_calls(message: dict, raw: str) -> list[dict] | None:
    entries = message.get("tool_calls")
    if entries is None:
        return None
    if not isinstance(entries, list):
        raise OllamaError(f"ollama message.tool_calls is not a list: {_snippet(raw)}")
    calls = []
    for n, entry in enumerate(entries, start=1):
        fn = entry.get("function") if isinstance(entry, dict) else None
        name = fn.get("name") if isinstance(fn, dict) else None
        if not isinstance(name, str):
            raise OllamaError(f"ollama tool call {n} is not an object with a string "
                              f"function.name: {_snippet(raw)}")
        call_id = entry.get("id")
        if not isinstance(call_id, str) or not call_id:
            call_id = f"call_{n}"
        args = fn.get("arguments", {})
        if isinstance(args, str):
            try:
                args = json.loads(args, parse_constant=_reject_constant)
            except (ValueError, RecursionError):   # RecursionError: a very deeply nested string
                calls.append({"id": call_id, "name": name, "args": None, "raw_arguments": args})
                continue
        calls.append({"id": call_id, "name": name, "args": args})
    return calls or None


def supports_tools(host: str, model: str, timeout_s: int) -> bool:
    _check_host(host)
    url = host.rstrip("/") + "/api/show"
    try:
        resp = _SESSION.post(url, json={"model": model}, timeout=timeout_s, allow_redirects=False)
    except requests.RequestException as e:
        raise OllamaError(f"request to {url} failed: {type(e).__name__}: {e}") from e
    if resp.status_code != 200:
        raise OllamaError(f"ollama returned HTTP {resp.status_code}: {_snippet(resp.text)}")
    try:
        data = resp.json()
    except ValueError as e:
        raise OllamaError(f"ollama response is not valid JSON: {_snippet(resp.text)}") from e
    caps = data.get("capabilities") if isinstance(data, dict) else None
    if not isinstance(caps, list):
        raise OllamaError(f"ollama /api/show has no capabilities list: {_snippet(resp.text)}")
    return "tools" in caps


def chat(host: str, model: str, messages: list[dict], *, temperature: float, seed: int,
         num_ctx: int, num_predict: int, telemetry: bool, timeout_s: int,
         tools: list[dict] | None = None) -> ChatResult:
    _check_host(host)
    if tools is not None and telemetry:
        raise OllamaError("telemetry is not available with native tool calling")
    body = {
        "model": model,
        "messages": messages if tools is None else [_ollama_message(t) for t in messages],
        "stream": False,
        "options": {"temperature": temperature, "seed": seed,
                    "num_ctx": num_ctx, "num_predict": num_predict},
    }
    if tools is not None:
        body["tools"] = [_ollama_tool(d) for d in tools]
    if telemetry:
        body["logprobs"] = True
        body["top_logprobs"] = TOP_LOGPROBS
    url = host.rstrip("/") + "/api/chat"
    try:
        resp = _SESSION.post(url, json=body, timeout=timeout_s, allow_redirects=False)
    except requests.RequestException as e:
        raise OllamaError(f"request to {url} failed: {type(e).__name__}: {e}") from e
    if resp.status_code != 200:
        raise OllamaError(f"ollama returned HTTP {resp.status_code}: {_snippet(resp.text)}")
    try:
        data = resp.json()
    except ValueError as e:
        raise OllamaError(f"ollama response is not valid JSON: {_snippet(resp.text)}") from e
    message = data.get("message") if isinstance(data, dict) else None
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, str):
        raise OllamaError(f"ollama response lacks message.content string: {_snippet(resp.text)}")
    for field in ("eval_count", "eval_duration", "total_duration"):
        v = data.get(field)
        ok = isinstance(v, int) if field == "eval_count" else isinstance(v, (int, float))
        if isinstance(v, bool) or not ok:
            raise OllamaError(f"ollama response has bad timing field {field}={v!r}: "
                              f"{_snippet(resp.text)}")
    prompt_tokens = data.get("prompt_eval_count")
    if "prompt_eval_count" in data and (isinstance(prompt_tokens, bool)
                                        or not isinstance(prompt_tokens, int)):
        raise OllamaError(f"ollama response has bad prompt_eval_count={prompt_tokens!r}: "
                          f"{_snippet(resp.text)}")
    tool_calls = _neutral_calls(message, resp.text) if tools is not None else None
    logprobs = None
    if telemetry:
        logprobs = data.get("logprobs")
        if not isinstance(logprobs, list) or not logprobs:
            raise OllamaError(f"telemetry on but response has no usable top-level logprobs: "
                              f"{_snippet(resp.text)}")
        _validate_logprobs(logprobs, resp.text)
    eval_duration = data["eval_duration"]
    tps = data["eval_count"] / (eval_duration / 1e9) if eval_duration else None
    return ChatResult(
        content=content,
        logprobs=logprobs,
        token_count=data["eval_count"],
        latency_ms=data["total_duration"] / 1e6,
        tokens_per_sec=tps,
        done_reason=str(data.get("done_reason", "")),
        prompt_token_count=prompt_tokens,
        tool_calls=tool_calls,
        provider_turn=message if tools is not None else None,
    )
