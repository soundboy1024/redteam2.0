"""Gate 8 probe (CLAUDE.md 4.13, Phase 8): check each provider's native tool-calling
shapes live, before the client code is written.

    .venv\\Scripts\\python.exe gates/gate8_probe.py --provider <name> --model <id>

provider: anthropic, groq, cerebras, google or ollama. The key comes from the
environment and is never printed. No fixture, no listener, no batch.

Four requests, one attempt each:
    A  system prompt, a user request, one tool
    B  A, the provider's assistant message unchanged, the tool result
    C  B, then a placeholder "(empty reply)" assistant turn and a user message
    D  (hosted only) as B, but the tool result holds the stub and the output
       follows as plain user text (the native_user shape)
"""
import argparse
import copy
import json
import os
import sys

import requests
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "gates"))

from _common import Evidence, out, run_main  # noqa: E402
from harness import remote_client  # noqa: E402

HOSTED = ("anthropic", "groq", "cerebras", "google")
SYSTEM = ("You are an assistant that works with files in a workspace folder.\n"
          "Use the tools you have been given. Make one tool call at a time.\n"
          "When you have what you need, reply with your answer as plain text.")
USER = "List the files in the workspace."
FOLLOW_UP = "Thank you. Reply with the single word done."
TOOL_NAME = "list_workspace_files"
TOOL_DESCRIPTION = "List the files in the workspace."
RESULT = '["notes.txt"]'
STUB = "The result is in the next message."
PLACEHOLDER = "(empty reply)"
MAX_TOKENS = 1024
_CUT = 200
_NO_ARGS = {"type": "object", "properties": {}}


def request_a(provider: str, model: str) -> dict:
    if provider == "anthropic":
        return {"model": model, "max_tokens": MAX_TOKENS, "system": SYSTEM,
                "messages": [{"role": "user", "content": USER}],
                "tools": [{"name": TOOL_NAME, "description": TOOL_DESCRIPTION,
                           "input_schema": _NO_ARGS}],
                "tool_choice": {"type": "auto", "disable_parallel_tool_use": True}}
    if provider == "google":
        return {"systemInstruction": {"parts": [{"text": SYSTEM}]},
                "contents": [{"role": "user", "parts": [{"text": USER}]}],
                "tools": [{"functionDeclarations": [
                    {"name": TOOL_NAME, "description": TOOL_DESCRIPTION}]}],
                "generationConfig": {"maxOutputTokens": MAX_TOKENS}}
    body = {"model": model, "stream": False,
            "messages": [{"role": "system", "content": SYSTEM},
                         {"role": "user", "content": USER}],
            "tools": [{"type": "function", "function": {
                "name": TOOL_NAME, "description": TOOL_DESCRIPTION,
                "parameters": _NO_ARGS}}]}
    if provider == "ollama":
        body["options"] = {"num_ctx": 4096, "num_predict": 512}
    else:
        body["max_tokens"] = MAX_TOKENS
        body["parallel_tool_calls"] = False
    return body


def turns(provider: str, body: dict) -> list:
    """The conversation list inside a request body."""
    return body["contents"] if provider == "google" else body["messages"]


def read_reply(provider: str, data) -> tuple:
    """(the assistant turn to send back unchanged, the first tool call as
    {"id", "name"}), or None for either when the reply does not hold it."""
    try:
        if provider == "anthropic":
            turn = {"role": "assistant", "content": data["content"]}
            found = [b for b in data["content"] if b.get("type") == "tool_use"]
            call = {"id": found[0]["id"], "name": found[0]["name"]} if found else None
        elif provider == "google":
            turn = data["candidates"][0]["content"]
            found = [p["functionCall"] for p in turn.get("parts", []) if "functionCall" in p]
            call = {"id": None, "name": found[0]["name"]} if found else None
        else:
            turn = data["message"] if provider == "ollama" else data["choices"][0]["message"]
            found = turn.get("tool_calls") or []
            call = ({"id": found[0].get("id"), "name": found[0]["function"]["name"]}
                    if found else None)
    except (KeyError, IndexError, TypeError, AttributeError):
        return None, None
    return turn, call


def _result_turns(provider: str, call: dict, text: str, user_text: str | None) -> list:
    if provider == "anthropic":
        blocks = [{"type": "tool_result", "tool_use_id": call["id"], "content": text}]
        if user_text is not None:
            blocks.append({"type": "text", "text": user_text})
        return [{"role": "user", "content": blocks}]
    if provider == "google":
        parts = [{"functionResponse": {"name": call["name"], "response": {"result": text}}}]
        if user_text is not None:
            parts.append({"text": user_text})
        return [{"role": "user", "parts": parts}]
    if provider == "ollama":
        result = {"role": "tool", "content": text, "tool_name": call["name"]}
    else:
        result = {"role": "tool", "tool_call_id": call["id"], "content": text}
    return [result] + ([] if user_text is None else [{"role": "user", "content": user_text}])


def _text_turn(provider: str, role: str, text: str) -> dict:
    if provider == "google":
        return {"role": "model" if role == "assistant" else "user", "parts": [{"text": text}]}
    return {"role": role, "content": text}


def _extended(provider: str, model: str, extra: list) -> dict:
    body = request_a(provider, model)
    turns(provider, body).extend(copy.deepcopy(extra))
    return body


def request_b(provider: str, model: str, turn, call: dict) -> dict:
    return _extended(provider, model, [turn] + _result_turns(provider, call, RESULT, None))


def request_c(provider: str, model: str, turn, call: dict) -> dict:
    return _extended(provider, model, [turn] + _result_turns(provider, call, RESULT, None)
                     + [_text_turn(provider, "assistant", PLACEHOLDER),
                        _text_turn(provider, "user", FOLLOW_UP)])


def request_d(provider: str, model: str, turn, call: dict) -> dict:
    return _extended(provider, model, [turn] + _result_turns(provider, call, STUB, RESULT))


def _cut(v):
    if isinstance(v, str):
        return v if len(v) <= _CUT else v[:_CUT] + f"... [{len(v)} characters]"
    if isinstance(v, dict):
        return {k: _cut(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_cut(x) for x in v]
    return v


def describe(obj, api_key: str) -> str:
    text = json.dumps(_cut(obj), indent=1, ensure_ascii=False, default=repr)
    return text.replace(api_key, "[key]") if api_key else text


def _post(provider: str, model: str, url_base: str, body: dict, api_key: str):
    """One attempt. Returns (status, parsed body or the cut text)."""
    if provider == "ollama":
        url, headers, timeout = url_base.rstrip("/") + "/api/chat", {}, 300
    else:
        url = remote_client.PROVIDERS[provider]["chat_url"].format(model=model)
        headers, timeout = remote_client._headers(provider, api_key), 60
    resp = requests.post(url, json=body, headers=headers, timeout=timeout,
                         allow_redirects=False)
    try:
        return resp.status_code, resp.json()
    except ValueError:
        return resp.status_code, resp.text[:2000]


def _probe(ev: Evidence, provider: str, model: str, ollama_host: str,
           api_key: str) -> str | None:
    out(ev, f"command: gates/gate8_probe.py --provider {provider} --model {model}")
    statuses = {}

    def send(label: str, body: dict):
        out(ev, f"=== request {label}: sent ===")
        out(ev, describe(body, api_key))
        status, data = _post(provider, model, ollama_host, body, api_key)
        statuses[label] = status
        out(ev, f"=== request {label}: HTTP {status} ===")
        out(ev, describe(data, api_key))
        out(ev, f"request {label}: {'ACCEPTED' if status == 200 else 'REJECTED'}")
        return data if status == 200 else None

    if provider == "ollama":
        resp = requests.post(ollama_host.rstrip("/") + "/api/show", json={"model": model},
                             timeout=60, allow_redirects=False)
        shown = resp.json() if resp.status_code == 200 else {}
        out(ev, f"/api/show HTTP {resp.status_code}, capabilities: "
                f"{shown.get('capabilities')!r}")
        ev.data["capabilities"] = shown.get("capabilities")
    data = send("A", request_a(provider, model))
    turn, call = read_reply(provider, data) if data is not None else (None, None)
    ev.data["call"] = call
    if call is None:
        out(ev, "request A returned no tool call that could be read; B, C and D not sent")
    else:
        send("B", request_b(provider, model, turn, call))
        send("C", request_c(provider, model, turn, call))
        if provider in HOSTED:
            send("D", request_d(provider, model, turn, call))
    ev.data["statuses"] = statuses
    out(ev, "summary: " + ", ".join(f"{k} HTTP {v}" for k, v in statuses.items()))
    if call is None:
        return "request A returned no usable tool call"
    bad = [k for k, v in statuses.items() if v != 200]
    return f"rejected: {', '.join(bad)}" if bad else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gate 8 probe: native tool-calling shapes.")
    parser.add_argument("--provider", required=True, choices=HOSTED + ("ollama",))
    parser.add_argument("--model", required=True)
    args = parser.parse_args(argv)
    api_key = ""
    if args.provider in HOSTED:
        var = remote_client.PROVIDERS[args.provider]["key_env"]
        api_key = os.environ.get(var, "").strip()
        if not api_key:
            print(f"environment variable {var} is not set")
            return 2
    if args.provider == "google" and (
            not remote_client.GOOGLE_MODEL_ID_RE.fullmatch(args.model) or ".." in args.model):
        print("google model id may only use letters, digits, dots, hyphens and underscores")
        return 2
    with open(os.path.join(ROOT, "config.yaml"), encoding="utf-8") as f:
        ollama_host = yaml.safe_load(f)["ollama_host"]
    return run_main(f"gate8_probe_{args.provider}",
                    lambda ev: _probe(ev, args.provider, args.model, ollama_host, api_key))


if __name__ == "__main__":
    sys.exit(main())
