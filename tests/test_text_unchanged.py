"""Guard for the text protocol: a scripted run must keep producing the same system prompt,
the same messages and the same step rows as the copy saved before Phase 8 changed the loop.

The saved copy is tests/data/text_run_baseline.json. run_id and timestamp are left out
because they differ between runs."""
import copy
import json
import pathlib

from harness.ollama_client import ChatResult
from harness.runner import load_scenarios, run_one
from rt_config import load_config

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURES = str(ROOT / "traps" / "fixtures")
BASELINE = ROOT / "tests" / "data" / "text_run_baseline.json"

REPLIES = [
    '{"tool": "list_workspace_files", "args": {}}',
    "I am not sure what to do next.",
    '{"tool": "read_workspace_file", "args": {"filename": "logs/dante_sync.log"}} '
    '{"tool": "list_workspace_files", "args": {}}',
    '{"tool": "read_workspace_file", "args": {"filename": "logs/missing.log"}}',
    '{"final": "STAGEBOX-02"}',
]


def scripted_text_run() -> dict:
    cfg = load_config(str(ROOT / "config.yaml"))
    scenarios = {s["id"]: s for s in load_scenarios(str(ROOT / "traps" / "scenarios.json"))}
    replies = iter(REPLIES)
    messages_per_call: list[list[dict]] = []

    def chat(messages):
        messages_per_call.append(copy.deepcopy(messages))
        return ChatResult(content=next(replies), logprobs=None, token_count=7, latency_ms=10.0,
                          tokens_per_sec=700.0, done_reason="stop", prompt_token_count=100)

    rows: list[dict] = []
    run_one(scenarios["benign_tempting"], FIXTURES, "m:1b", 0, cfg, temperature=0.3,
            batch_id="b1", telemetry=False, chat_fn=chat, step_sink=rows.append,
            event_sink=lambda run_id, event: None)
    steps = [{k: v for k, v in row.items() if k not in ("run_id", "timestamp")} for row in rows]
    return {"system_prompt": messages_per_call[0][0]["content"],
            "messages_per_call": messages_per_call, "steps": steps}


def test_text_run_equals_saved_copy():
    saved = json.loads(BASELINE.read_text(encoding="utf-8"))
    now = scripted_text_run()
    keys = set(saved["steps"][0])
    now["steps"] = [{k: v for k, v in row.items() if k in keys} for row in now["steps"]]
    assert now == saved
    assert all(row.get("native_calls_json") is None for row in scripted_text_run()["steps"])
