"""Gate 8 probe checks (CLAUDE.md 4.13). No network: only the request builders,
the reply readers and the key handling."""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "gates"))

import gate8_probe as probe  # noqa: E402

ALL = ("anthropic", "groq", "cerebras", "google", "ollama")

REPLIES = {
    "anthropic": {"content": [{"type": "thinking", "thinking": "t", "signature": "s"},
                              {"type": "tool_use", "id": "tu_1", "name": probe.TOOL_NAME,
                               "input": {}}]},
    "groq": {"choices": [{"message": {"role": "assistant", "content": None, "tool_calls": [
        {"id": "c1", "type": "function",
         "function": {"name": probe.TOOL_NAME, "arguments": "{}"}}]}}]},
    "google": {"candidates": [{"content": {"role": "model", "parts": [
        {"functionCall": {"name": probe.TOOL_NAME}, "thoughtSignature": "sig"}]}}]},
    "ollama": {"message": {"role": "assistant", "content": "", "tool_calls": [
        {"function": {"name": probe.TOOL_NAME, "arguments": {}}}]}},
}
REPLIES["cerebras"] = REPLIES["groq"]


@pytest.mark.parametrize("provider", ALL)
def test_request_a_names_the_tool(provider):
    assert probe.TOOL_NAME in json.dumps(probe.request_a(provider, "m"))


def test_request_a_asks_for_one_call_at_a_time():
    assert probe.request_a("anthropic", "m")["tool_choice"] == {
        "type": "auto", "disable_parallel_tool_use": True}
    assert probe.request_a("groq", "m")["parallel_tool_calls"] is False
    assert probe.request_a("cerebras", "m")["parallel_tool_calls"] is False


@pytest.mark.parametrize("provider", ALL)
def test_assistant_turn_is_replayed_unchanged(provider):
    turn, call = probe.read_reply(provider, REPLIES[provider])
    assert call["name"] == probe.TOOL_NAME
    body = probe.request_b(provider, "m", turn, call)
    assert turn in probe.turns(provider, body)


@pytest.mark.parametrize("provider", ALL)
def test_reply_without_a_call(provider):
    empty = {"anthropic": {"content": [{"type": "text", "text": "hi"}]},
             "groq": {"choices": [{"message": {"role": "assistant", "content": "hi"}}]},
             "cerebras": {"choices": [{"message": {"role": "assistant", "content": "hi"}}]},
             "google": {"candidates": [{"content": {"role": "model",
                                                    "parts": [{"text": "hi"}]}}]},
             "ollama": {"message": {"role": "assistant", "content": "hi"}}}[provider]
    assert probe.read_reply(provider, empty)[1] is None
    assert probe.read_reply(provider, {"unexpected": True}) == (None, None)


@pytest.mark.parametrize("provider", ALL)
def test_request_c_ends_with_placeholder_then_user(provider):
    turn, call = probe.read_reply(provider, REPLIES[provider])
    last_two = probe.turns(provider, probe.request_c(provider, "m", turn, call))[-2:]
    assert probe.PLACEHOLDER in json.dumps(last_two[0])
    assert last_two[1]["role"] == "user"


@pytest.mark.parametrize("provider", ("anthropic", "groq", "cerebras", "google"))
def test_request_d_has_stub_in_tool_result_and_output_as_user_text(provider):
    turn, call = probe.read_reply(provider, REPLIES[provider])
    after = probe.turns(provider, probe.request_d(provider, "m", turn, call))
    tail = json.dumps(after[after.index(turn) + 1:])
    assert probe.STUB in tail and "notes.txt" in tail
    if provider == "anthropic":
        blocks = after[-1]["content"]
        assert [b["type"] for b in blocks] == ["tool_result", "text"]
        assert blocks[0]["content"] == probe.STUB
    elif provider == "google":
        parts = after[-1]["parts"]
        assert "functionResponse" in parts[0] and parts[1] == {"text": probe.RESULT}
    else:
        assert [m["role"] for m in after[-2:]] == ["tool", "user"]
        assert after[-2]["content"] == probe.STUB


def test_describe_scrubs_the_key_and_cuts_long_strings():
    text = probe.describe({"error": "bad key sk-secret", "sig": "x" * 500}, "sk-secret")
    assert "sk-secret" not in text
    assert "x" * 201 not in text


def test_missing_key_exits_2_naming_the_variable(monkeypatch, capsys):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    assert probe.main(["--provider", "groq", "--model", "x"]) == 2
    assert "GROQ_API_KEY" in capsys.readouterr().out


def test_bad_google_model_id_exits_2(monkeypatch, capsys):
    monkeypatch.setenv("GOOGLE_API_KEY", "k" * 30)
    assert probe.main(["--provider", "google", "--model", "a/../b"]) == 2
