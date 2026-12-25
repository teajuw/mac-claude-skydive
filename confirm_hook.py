"""Claude Code PreToolUse hook: every action passes here before it happens.

Reads the tool call on stdin. Harmless ones pass (no output), risky or unrecognised ones
get a native dialog, and a few are always refused. Any failure in here blocks the action.
"""

from __future__ import annotations

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import safety  # noqa: E402
from policy import ALLOW, ASK, DENY, FREE_TOOLS, Decision, decide  # noqa: E402

STOP = "Don't retry it or look for another way to do the same thing; ask them what to do."

WAITING = "Another question is still waiting for the user. Wait for their answer first."


class LazyScreen:
    """Loads macOS Accessibility only for actions that need it."""

    def __getattr__(self, name):
        from screen import Screen
        real = Screen()
        self.at, self.focused = real.at, real.focused
        return getattr(self, name)


def log(tool: str, args: dict, verdict: str, note: str) -> None:
    shown = {k: f"({len(v)} characters)" if k == "text" and isinstance(v, str) else v for k, v in args.items()}
    os.makedirs(safety.WORKDIR, exist_ok=True)
    fd = os.open(os.path.join(safety.WORKDIR, "approvals.jsonl"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "tool": tool, "input": shown,
                            "verdict": verdict, "note": note}) + "\n")


def judge(tool: str, args: dict, screen, strict: bool, ask=safety.ask_user) -> tuple[str, str]:
    """(verdict, reason) after asking the user if needed. The verdict is never ASK."""
    if tool.startswith("mcp__mac__") and tool.removeprefix("mcp__mac__") in FREE_TOOLS:
        return ALLOW, ""
    if safety.question_open():
        return DENY, WAITING
    decision = decide(tool, args, screen, strict)
    if decision.verdict != ASK:
        return decision.verdict, decision.reason
    try:
        if not ask(decision.question):
            return DENY, "The user said no, or didn't answer. " + STOP
    except safety.QuestionOpen:
        return DENY, WAITING
    if tool != "Bash" and not same_target(tool, args, screen, strict, decision):
        return DENY, "The screen changed while the user was deciding. Take a screenshot and start again."
    return ALLOW, "The user approved it."


def same_target(tool: str, args: dict, screen, strict: bool, before: Decision, tries: int = 6) -> bool:
    """The user approved one particular control: make sure it is still the one that gets it."""
    for i in range(tries):  # the app needs a moment to get the focus back from the dialog
        if i:
            time.sleep(0.2)
        now = decide(tool, args, screen, strict)
        if now.verdict == ALLOW or now == before:
            return True
    return False


def main() -> None:
    try:
        data = json.load(sys.stdin)
        tool, args = data["tool_name"], data.get("tool_input") or {}
        verdict, reason = judge(tool, args, LazyScreen(), "--strict" in sys.argv[1:])
        log(tool, args, verdict, reason)
    except Exception as e:
        verdict, reason = DENY, f"The approval check failed ({type(e).__name__}: {e}). " + STOP
    if verdict == ALLOW and not reason:
        return  # harmless: nothing to add to the normal permission check
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": verdict, "permissionDecisionReason": reason}}))


if __name__ == "__main__":
    main()
