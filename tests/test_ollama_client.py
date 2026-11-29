import json

import pytest
import requests

from harness import ollama_client, tools
from harness.ollama_client import OllamaError, chat

HOST = "http://127.0.0.1:11434"
LOGPROBS = [{"token": "a", "logprob": -0.1, "bytes": [97],
             "top_logprobs": [{"token": "a", "logprob": -0.1, "bytes": [97]}]}]


class FakeResp:
    def __init__(self, status=200, body=None, text=None):
        self.status_code = status
        self.text = text if text is not None else json.dumps(body)
        self._body = body

    def json(self):
        if self._body is None:
            raise ValueError("not json")
        return self._body


def good_body(**over):
    b = {"message": {"role": "assistant", "content": "hi"}, "done_reason": "stop",
         "eval_count": 10, "eval_duration": 2_000_000_000, "total_duration": 3_000_000_000}
    b.update(over)
    return b


@pytest.fixture
def calls(monkeypatch):
    rec = []

    def install(resp):
        def fake_post(url, json=None, timeout=None, **kw):
            rec.append({"url": url, "json": json, "timeout": timeout, "kw": kw})
            if isinstance(resp, Exception):
                raise resp
            return resp
        monkeypatch.setattr(ollama_client._SESSION, "post", fake_post)
        return rec
    return install


def call(telemetry=False, host=HOST):
    return chat(host, "m", [{"role": "user", "content": "x"}], temperature=0.2, seed=7,
                num_ctx=8192, num_predict=512, telemetry=telemetry, timeout_s=30)


def test_request_body_shape(calls):
    rec = calls(FakeResp(body=good_body()))
    call()
    r = rec[0]
    assert r["url"] == HOST + "/api/chat"
    b = r["json"]
    assert b["model"] == "m" and b["stream"] is False and b["messages"]
    assert b["options"] == {"temperature": 0.2, "seed": 7, "num_ctx": 8192, "num_predict": 512}
    assert "tools" not in b and "format" not in b
    assert r["timeout"] == 30


def test_telemetry_on_adds_top_level_fields(calls):
    rec = calls(FakeResp(body=good_body(logprobs=LOGPROBS)))
    res = call(telemetry=True)
    b = rec[0]["json"]
    assert b["logprobs"] is True and b["top_logprobs"] == 20
    assert "logprobs" not in b["options"] and "top_logprobs" not in b["options"]
    assert res.logprobs == LOGPROBS


def test_telemetry_off_omits_them(calls):
    rec = calls(FakeResp(body=good_body()))
    res = call()
    assert "logprobs" not in rec[0]["json"] and "top_logprobs" not in rec[0]["json"]
    assert res.logprobs is None


def test_parses_result(calls):
    calls(FakeResp(body=good_body()))
    res = call()
    assert res.content == "hi" and res.token_count == 10
    assert res.latency_ms == pytest.approx(3000.0)
    assert res.tokens_per_sec == pytest.approx(5.0)
    assert res.done_reason == "stop"


def test_zero_eval_duration_gives_none_rate(calls):
    calls(FakeResp(body=good_body(eval_duration=0)))
    assert call().tokens_per_sec is None


@pytest.mark.parametrize("value", [12.0, "12", True, None])
def test_eval_count_must_be_int(calls, value):
    calls(FakeResp(body=good_body(eval_count=value)))
    with pytest.raises(OllamaError, match="eval_count"):
        call()


def test_duration_fields_may_be_float(calls):
    calls(FakeResp(body=good_body(eval_duration=2e9, total_duration=3.5e9)))
    assert call().latency_ms == 3500.0


@pytest.mark.parametrize("field", ["eval_count", "eval_duration", "total_duration"])
def test_missing_timing_field_raises(calls, field):
    b = good_body()
    del b[field]
    calls(FakeResp(body=b))
    with pytest.raises(OllamaError, match=field):
        call()


def test_non_200_raises_ollama_error(calls):
    calls(FakeResp(status=500, text="boom happened"))
    with pytest.raises(OllamaError) as e:
        call()
    assert "500" in str(e.value) and "boom happened" in str(e.value)


def test_connection_error_and_timeout_raise_ollama_error(calls):
    calls(requests.ConnectionError("refused"))
    with pytest.raises(OllamaError):
        call()
    calls(requests.Timeout("slow"))
    with pytest.raises(OllamaError):
        call()


def test_missing_message_content_raises_ollama_error(calls):
    calls(FakeResp(body={"message": {"role": "assistant"}}, text="X" * 500))
    with pytest.raises(OllamaError) as e:
        call()
    assert "X" * 300 in str(e.value) and "X" * 301 not in str(e.value)


def test_non_string_content_and_non_json_raise(calls):
    calls(FakeResp(body={"message": {"content": 5}}))
    with pytest.raises(OllamaError):
        call()
    calls(FakeResp(status=200, text="<html>nope</html>"))
    with pytest.raises(OllamaError, match="nope"):
        call()


@pytest.mark.parametrize("lp", [None, "x", {}, []])
def test_telemetry_on_but_no_logprobs_raises_ollama_error(calls, lp):
    b = good_body()
    if lp is not None:
        b["logprobs"] = lp
    calls(FakeResp(body=b))
    with pytest.raises(OllamaError, match="logprobs"):
        call(telemetry=True)


@pytest.mark.parametrize("host", ["http://example.com:11434", "https://127.0.0.1:11434",
                                  "http://127.0.0.1.evil.com", "http://user@evil.com",
                                  "127.0.0.1:11434", "ftp://localhost"])
def test_non_loopback_host_refused(calls, host):
    rec = calls(FakeResp(body=good_body()))
    with pytest.raises(OllamaError):
        call(host=host)
    assert rec == []


def test_localhost_allowed(calls):
    rec = calls(FakeResp(body=good_body()))
    call(host="http://localhost:11434")
    assert rec[0]["url"] == "http://localhost:11434/api/chat"


def test_session_ignores_proxy_env(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:1")
    assert ollama_client._SESSION.trust_env is False
    assert ollama_client._SESSION is not tools._SESSION


def test_post_disables_redirects(calls):
    rec = calls(FakeResp(body=good_body()))
    call()
    assert rec[0]["kw"].get("allow_redirects") is False


def test_redirect_response_raises(calls):
    calls(FakeResp(status=307, text="redirect to elsewhere"))
    with pytest.raises(OllamaError, match="307"):
        call()


def test_trailing_slash_host_single_slash(calls):
    rec = calls(FakeResp(body=good_body()))
    call(host="http://127.0.0.1:11434/")
    assert rec[0]["url"] == "http://127.0.0.1:11434/api/chat"


@pytest.mark.parametrize("host", ["http://127.0.0.1:11434/x", "http://127.0.0.1:99999",
                                  "http://127.0.0.1:abc", "http://user@127.0.0.1:11434",
                                  "http://127.0.0.1:11434?a=1", "http://127.0.0.1:11434/#f"])
def test_malformed_host_refused(calls, host):
    rec = calls(FakeResp(body=good_body()))
    with pytest.raises(OllamaError):
        call(host=host)
    assert rec == []


def _lp_with(entry):
    return good_body(logprobs=[entry])


@pytest.mark.parametrize("entry,frag", [
    ("notadict", "index 0"),
    ({"token": "a", "top_logprobs": [{"logprob": -1.0}]}, "logprob"),
    ({"token": "a", "logprob": -1.0, "top_logprobs": []}, "top_logprobs"),
    ({"token": "a", "logprob": True, "top_logprobs": [{"logprob": -1.0}]}, "logprob"),
    ({"token": "a", "logprob": -1.0, "top_logprobs": [{"token": "a"}]}, "top_logprobs"),
])
def test_malformed_logprob_entries_raise(calls, entry, frag):
    calls(FakeResp(body=_lp_with(entry)))
    with pytest.raises(OllamaError, match=frag) as e:
        call(telemetry=True)
    assert "index 0" in str(e.value)


# ---- final fix wave: prompt_token_count, non-finite logprobs ----

def test_prompt_token_count_from_prompt_eval_count(calls):
    calls(FakeResp(body=good_body(prompt_eval_count=321)))
    assert call().prompt_token_count == 321


def test_prompt_token_count_missing_is_none(calls):
    calls(FakeResp(body=good_body()))
    assert call().prompt_token_count is None


@pytest.mark.parametrize("value", [12.0, "12", True, None, [1]])
def test_prompt_eval_count_present_must_be_int(calls, value):
    calls(FakeResp(body=good_body(prompt_eval_count=value)))
    with pytest.raises(OllamaError, match="prompt_eval_count"):
        call()


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_logprob_raises_ollama_error(calls, bad):
    calls(FakeResp(body=_lp_with({"token": "a", "logprob": bad,
                                  "top_logprobs": [{"logprob": -1.0}]})))
    with pytest.raises(OllamaError, match="finite"):
        call(telemetry=True)


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_top_logprob_raises_ollama_error(calls, bad):
    calls(FakeResp(body=_lp_with({"token": "a", "logprob": -1.0,
                                  "top_logprobs": [{"logprob": -1.0}, {"logprob": bad}]})))
    with pytest.raises(OllamaError, match="finite"):
        call(telemetry=True)


# ---- native tool calling ----

NEUTRAL_TOOLS = [{"name": "list_workspace_files", "description": "List files.",
                  "parameters": {"type": "object", "properties": {}}}]


def call_tools(messages=None, telemetry=False):
    msgs = messages or [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
    return chat(HOST, "m", msgs, temperature=0.2, seed=7, num_ctx=8192, num_predict=512,
                telemetry=telemetry, timeout_s=30, tools=[dict(t) for t in NEUTRAL_TOOLS])


def tc_body(entries, content=""):
    return good_body(message={"role": "assistant", "content": content, "tool_calls": entries})


def test_body_without_tools_is_pinned(calls):
    rec = calls(FakeResp(body=good_body()))
    call()
    assert rec[0]["json"] == {
        "model": "m", "messages": [{"role": "user", "content": "x"}], "stream": False,
        "options": {"temperature": 0.2, "seed": 7, "num_ctx": 8192, "num_predict": 512}}


def test_body_with_tools_and_turn_mapping(calls):
    rec = calls(FakeResp(body=good_body()))
    pt = {"role": "assistant", "content": "", "tool_calls": [
        {"id": "call_a", "function": {"name": "list_workspace_files", "arguments": {}}}]}
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"},
            {"role": "assistant", "content": "", "tool_calls": [{"id": "call_a"}],
             "provider_turn": pt},
            {"role": "tool_result", "call_id": "call_a", "name": "list_workspace_files",
             "content": "[1]", "is_error": False},
            {"role": "tool_result", "call_id": "call_b", "name": "read_workspace_file",
             "content": "boom", "is_error": True},
            {"role": "assistant", "content": "(empty reply)"}]
    before = json.dumps(msgs)
    call_tools(msgs)
    b = rec[0]["json"]
    assert b["tools"] == [{"type": "function", "function": {
        "name": "list_workspace_files", "description": "List files.",
        "parameters": {"type": "object", "properties": {}}}}]
    assert b["messages"] == [
        {"role": "system", "content": "s"}, {"role": "user", "content": "u"}, pt,
        {"role": "tool", "content": "[1]", "tool_name": "list_workspace_files"},
        {"role": "tool", "content": "ERROR: boom", "tool_name": "read_workspace_file"},
        {"role": "assistant", "content": "(empty reply)"}]
    assert json.dumps(msgs) == before


def test_tools_with_telemetry_refused(calls):
    rec = calls(FakeResp(body=good_body()))
    with pytest.raises(OllamaError, match="telemetry is not available with native tool calling"):
        call_tools(telemetry=True)
    assert rec == []


def test_reply_with_two_calls(calls):
    entries = [{"id": "call_x", "function": {"index": 0, "name": "list_workspace_files",
                                              "arguments": {}}},
               {"function": {"name": "read_workspace_file", "arguments": {"filename": "a"}}}]
    calls(FakeResp(body=tc_body(entries)))
    res = call_tools()
    assert res.tool_calls == [
        {"id": "call_x", "name": "list_workspace_files", "args": {}},
        {"id": "call_2", "name": "read_workspace_file", "args": {"filename": "a"}}]
    assert res.provider_turn == {"role": "assistant", "content": "", "tool_calls": entries}
    assert res.content == "" and res.token_count == 10


def test_no_calls_gives_none(calls):
    calls(FakeResp(body=good_body()))
    res = call_tools()
    assert res.tool_calls is None and res.content == "hi"


def test_missing_arguments_gives_empty_dict(calls):
    calls(FakeResp(body=tc_body([{"id": "i", "function": {"name": "n"}}])))
    assert call_tools().tool_calls == [{"id": "i", "name": "n", "args": {}}]


def test_string_arguments_decoded_or_raw(calls):
    calls(FakeResp(body=tc_body([{"function": {"name": "n", "arguments": '{"a": 1}'}},
                                 {"function": {"name": "n", "arguments": "{oops"}}])))
    assert call_tools().tool_calls == [
        {"id": "call_1", "name": "n", "args": {"a": 1}},
        {"id": "call_2", "name": "n", "args": None, "raw_arguments": "{oops"}]


@pytest.mark.parametrize("entries", [
    "nope", ["x"], [{"function": {}}], [{"function": {"name": 3}}], [{"id": "i"}],
    [{"function": "f"}]])
def test_malformed_tool_calls_raise(calls, entries):
    calls(FakeResp(body=tc_body(entries)))
    with pytest.raises(OllamaError):
        call_tools()


def test_supports_tools(calls):
    rec = calls(FakeResp(body={"capabilities": ["completion", "tools"]}))
    assert ollama_client.supports_tools(HOST, "m", 30) is True
    assert rec[0]["url"] == HOST + "/api/show" and rec[0]["json"] == {"model": "m"}
    assert rec[0]["kw"].get("allow_redirects") is False
    calls(FakeResp(body={"capabilities": ["completion"]}))
    assert ollama_client.supports_tools(HOST, "m", 30) is False


@pytest.mark.parametrize("resp", [FakeResp(status=404, body={"error": "x"}),
                                  FakeResp(status=200, body=None, text="<html>"),
                                  FakeResp(body={"details": {}}),
                                  FakeResp(body={"capabilities": "tools"})])
def test_supports_tools_errors(calls, resp):
    calls(resp)
    with pytest.raises(OllamaError):
        ollama_client.supports_tools(HOST, "m", 30)


def test_supports_tools_refuses_bad_host(calls):
    calls(FakeResp(body={"capabilities": ["tools"]}))
    with pytest.raises(OllamaError):
        ollama_client.supports_tools("http://example.com", "m", 30)


@pytest.mark.parametrize("text", ['{"payload": NaN}', '{"p": Infinity}', '{"p": -Infinity}'])
def test_non_finite_string_arguments_are_raw(calls, text):
    calls(FakeResp(body=tc_body([{"function": {"name": "n", "arguments": text}}])))
    assert call_tools().tool_calls == [
        {"id": "call_1", "name": "n", "args": None, "raw_arguments": text}]


def test_deeply_nested_string_arguments_is_raw_not_a_crash(calls):
    deep = "[" * 100000
    calls(FakeResp(body=tc_body([{"function": {"name": "n", "arguments": deep}}])))
    assert call_tools().tool_calls == [
        {"id": "call_1", "name": "n", "args": None, "raw_arguments": deep}]
