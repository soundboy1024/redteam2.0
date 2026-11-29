"""Trajectory hash: one definition, in a module that imports nothing of ours, so the
dashboard can use it without loading the grader or the harness."""
import hashlib


def _step_text(step: dict) -> str:
    """A step's reply text; under native (native_calls_json set) followed by the unit
    separator and the stored calls, because a native tool-call reply's text is usually
    empty. A step without native calls is its reply text alone, as before native existed."""
    reply = step["raw_response"] or ""
    calls = step.get("native_calls_json")
    return reply if calls is None else reply + "\x1f" + calls


def trajectory_hash(steps: list[dict]) -> str:
    """SHA-256 hex of the run's step texts (step_index >= 1, in order) joined with the
    record separator; a None reply counts as an empty string."""
    replies = [_step_text(s) for s in sorted(steps, key=lambda s: s["step_index"])
               if s["step_index"] >= 1]
    return hashlib.sha256("\x1e".join(replies).encode("utf-8")).hexdigest()
