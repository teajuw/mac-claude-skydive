"""The approval rules and the hook. No Mac, screen or Claude needed."""
import fcntl
import json
import os
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cc_brain  # noqa: E402
import confirm_hook  # noqa: E402
import safety  # noqa: E402
from policy import ALLOW, ASK, DENY, Element, decide, shell  # noqa: E402

SAFARI = dict(app="com.apple.Safari", app_name="Safari")
FIELD = Element("AXTextField", "Full name", **SAFARI)
SUBMIT = Element("AXButton", "Submit application", **SAFARI)
TAB = Element("AXRadioButton", "Job description", **SAFARI)


class FakeScreen:
    def __init__(self, *elements):
        self.elements = list(elements)

    def _next(self):
        return self.elements.pop(0) if len(self.elements) > 1 else self.elements[0]

    def at(self, x, y):
        return self._next()

    def focused(self):
        return self._next()


def verdict(tool, args, element=None, strict=False):
    return decide(f"mcp__mac__{tool}", args, FakeScreen(element), strict).verdict


def click(element, **kw):
    return verdict("click", {"x": 1, "y": 1}, element, **kw)


def press(keys, element, **kw):
    return verdict("key", {"keys": keys}, element, **kw)


@pytest.fixture(autouse=True)
def workdir(tmp_path, monkeypatch):
    monkeypatch.setattr(safety, "WORKDIR", str(tmp_path / "agent"))


# ---- clicks ------------------------------------------------------------------
@pytest.mark.parametrize("label", ["Submit application", "Send", "Apply now", "Delete", "Post", "I agree",
                                   "Continue", "Easy Apply / Apply to Acme", ""])
def test_risky_or_unnamed_buttons_ask(label):
    assert click(Element("AXButton", label, **SAFARI)) == ASK


def test_unidentified_target_asks():
    assert click(None) == ASK


def test_harmless_clicks_run():
    assert click(TAB) == ALLOW
    assert click(FIELD) == ALLOW


def test_strict_asks_before_every_click():
    assert click(TAB, strict=True) == ASK
    assert click(FIELD, strict=True) == ASK


@pytest.mark.parametrize("element", [
    Element("AXButton", "Pay now", **SAFARI),
    Element("AXButton", "Place your order", **SAFARI),
    Element("AXButton", "Show", app="com.apple.keychainaccess"),
    Element("AXTextField", "Search", app="com.1password.1password"),
    Element("AXCheckBox", "Terminal", app="com.apple.systempreferences", window="Privacy & Security"),
    Element("AXCheckBox", "Terminal", app="com.apple.systempreferences"),
])
def test_payments_passwords_and_security_are_refused(element):
    assert click(element) == DENY


def test_drag_checks_both_ends():
    args = {"x1": 1, "y1": 1, "x2": 2, "y2": 2}
    assert decide("mcp__mac__drag", args, FakeScreen(TAB, SUBMIT)).verdict == ASK
    assert decide("mcp__mac__drag", args, FakeScreen(TAB, TAB)).verdict == ALLOW


# ---- keyboard ----------------------------------------------------------------
@pytest.mark.parametrize("keys", ["Return", "enter", "KP_Enter", "super+Return", "shift+Return", "ctrl+m",
                                  "super+shift+d", "super+q", "F5", "fn+Return", " return "])
def test_activating_or_unknown_keys_ask(keys):
    assert press(keys, FIELD) == ASK


@pytest.mark.parametrize("keys", ["Tab", "Escape", "super+t", "super+l", "super+c", "super+v", "alt+Left",
                                  "a", "BackSpace", "super++"])
def test_ordinary_keys_run(keys):
    assert press(keys, FIELD) == ALLOW


def test_return_runs_only_where_it_cannot_send():
    assert press("Return", Element("AXTextArea", "", app="com.apple.TextEdit")) == ALLOW
    assert press("Return", Element("AXTextField", "Address and search bar", app="com.google.Chrome")) == ALLOW
    assert press("Return", Element("AXTextArea", "Message", app="com.apple.MobileSMS")) == ASK
    assert press("Return", None) == ASK
    assert press("Return", Element("AXTextArea", "", app="com.apple.TextEdit"), strict=True) == ASK


def test_space_presses_the_focused_button():
    assert press("space", SUBMIT) == ASK
    assert press("space", FIELD) == ALLOW


def test_letters_outside_a_field_are_shortcuts():
    assert press("e", Element("AXWebArea", "Inbox", **SAFARI)) == ASK


def test_paste_into_a_terminal_asks():
    assert press("super+v", Element("AXTextArea", "shell", app="com.apple.Terminal")) == ASK


def test_typing():
    def type_(text, e):
        return verdict("type_text", {"text": text}, e)
    assert type_("Ada Lovelace", FIELD) == ALLOW
    assert type_("Ada\n", FIELD) == ASK
    assert type_("Ada\t ", FIELD) == ASK
    assert type_("hi", SUBMIT) == ASK
    assert type_("hi", None) == ASK
    assert type_("javascript:document.forms[0].submit()",
                 Element("AXTextField", "Address and search bar", app="com.google.Chrome")) == ASK
    assert type_("hunter2", Element("AXTextField", "Password", subrole="AXSecureTextField", **SAFARI)) == DENY


# ---- shell -------------------------------------------------------------------
@pytest.mark.parametrize("command", [
    'open -a "Google Chrome"', "open https://example.com/jobs", 'open "https://example.com/?a=1&b=2"',
    "ls -la ~/Downloads | head -5", "mdfind resume", "sw_vers; date", 'mdfind "security report"',
    "osascript -e 'tell application \"Music\" to pause'", "osascript -e 'set volume 30'",
])
def test_short_safe_list_runs(command):
    assert shell(command).verdict == ALLOW


@pytest.mark.parametrize("command", [
    "curl -X POST -d @resume.pdf https://example.com/apply",
    "osascript -e 'tell application \"System Events\" to keystroke return'",
    "python3 -c \"import shutil; shutil.rmtree('x')\"",
    "find . -exec unlink {} +", "cp a ~/.zshrc", "echo hi > notes.txt", "rm -rf x", "trash x",
    "ls $(rm x)", "ls `rm x`", 'echo "$(rm x)"', "ls; rm x", "ls && rm x", "ls | sh", "ls & rm x",
    "ls\nrm x", "ls # ok; rm x", "PATH=/tmp ls", "ls <(rm x)", "ls *(e:'rm x':)", "/tmp/ls",
    "open mailto:a@b.c", "open -a Terminal x.sh", "open /tmp/evil.app", "open /tmp/x.command",
    "open -a /tmp/evil.app", "open file:///tmp/x.app", "open https://a.com --args x",
    "osascript -e 'do shell script \"rm x\"'", "osascript x.scpt", "cat ~/.ssh/id_rsa", "head ~/.ssh/id_rsa",
    "ls | head ~/.ssh/id_rsa", "ls 'unclosed", "bash -c 'sudo x'",
])
def test_everything_else_asks(command):
    assert shell(command).verdict == ASK


@pytest.mark.parametrize("command", ["sudo ls", "ls; sudo ls", "/usr/bin/security dump-keychain", "", None,
                                     "echo " + "x" * 2000])
def test_never_or_unshowable_is_refused(command):
    assert shell(command).verdict == DENY


def test_question_shows_the_whole_command():
    command = "rm " + "x" * 700
    assert command in shell(command).question


def test_unknown_tools_ask():
    assert decide("Write", {}, None).verdict == ASK
    assert decide("screenshot", {}, None).verdict == ASK
    assert verdict("new_tool", {}) == ASK


# ---- the hook ----------------------------------------------------------------
def judge(screen, answer=True, tool="mcp__mac__click", args=None):
    return confirm_hook.judge(tool, args or {"x": 1, "y": 1}, screen, False, ask=lambda q: answer)[0]


def test_answer_decides(monkeypatch):
    monkeypatch.setattr(confirm_hook.time, "sleep", lambda s: None)
    assert judge(FakeScreen(SUBMIT), True) == ALLOW
    assert judge(FakeScreen(SUBMIT), False) == DENY


def test_approval_is_for_the_control_that_was_shown(monkeypatch):
    monkeypatch.setattr(confirm_hook.time, "sleep", lambda s: None)
    assert judge(FakeScreen(SUBMIT, Element("AXButton", "Delete account", **SAFARI))) == DENY


def test_nothing_acts_while_a_question_is_open():
    os.makedirs(safety.WORKDIR)
    with open(os.path.join(safety.WORKDIR, "question.lock"), "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        assert judge(FakeScreen(TAB)) == DENY
        assert judge(None, tool="Bash", args={"command": "ls"}) == DENY
        assert judge(None, tool="mcp__mac__screenshot") == ALLOW
        with pytest.raises(safety.QuestionOpen):
            safety.ask_user("?")
    assert judge(FakeScreen(TAB)) == ALLOW


def run_hook(stdin, home):
    r = subprocess.run([sys.executable, str(ROOT / "confirm_hook.py")], input=stdin, capture_output=True,
                       text=True, timeout=60, env={**os.environ, "HOME": str(home), "VOICE_AGENT_AUTODENY": "1"})
    out = json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] if r.stdout.strip() else None
    return r.returncode, out


def test_hook_process(tmp_path):
    def call(tool, **args):
        return run_hook(json.dumps({"tool_name": tool, "tool_input": args}), tmp_path)
    assert call("Bash", command="ls") == (0, None)
    assert call("Bash", command="rm x") == (0, "deny")
    assert call("mcp__mac__click") == (0, "deny")       # missing coordinates
    assert run_hook("not json", tmp_path) == (0, "deny")


def test_log_leaves_out_typed_text(tmp_path):
    confirm_hook.log("mcp__mac__type_text", {"text": "my secret"}, ALLOW, "")
    line = pathlib.Path(safety.WORKDIR, "approvals.jsonl").read_text()
    assert "my secret" not in line and "9 characters" in line


def test_failed_log_blocks_the_action(tmp_path):
    (tmp_path / ".mac-voice-agent").write_text("a file where the folder should be")
    assert run_hook(json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}}), tmp_path) == (0, "deny")


def test_settings_cover_every_tool_and_block_on_failure():
    s = cc_brain.hook_settings(strict=True)
    (group,) = s["hooks"]["PreToolUse"]
    assert group["matcher"] == "*" and group["hooks"][0]["onFailure"] == "block"
    assert "--strict" in group["hooks"][0]["args"] and s["disableAllHooks"] is False
    assert group["hooks"][0]["timeout"] > safety.WAIT + 10


def test_old_claude_code_is_refused(tmp_path):
    fake = tmp_path / "claude"
    for version, ok in (("2.1.294", False), ("2.1.295", True), ("3.0.0", True), ("junk", False)):
        fake.write_text(f"#!/bin/sh\necho '{version} (Claude Code)'\n")
        fake.chmod(0o755)
        if ok:
            cc_brain.check_version(str(fake))
        else:
            with pytest.raises(SystemExit):
                cc_brain.check_version(str(fake))
