"""The confirm dialog, and the API backend's list of commands that need it (policy.py is the
Claude Code backend's rules)."""

from __future__ import annotations

import fcntl
import os
import re
import subprocess
import time

RISKY_SHELL = re.compile(
    r"\b(rm|rmdir|sudo|dd|mkfs|diskutil|shutdown|reboot|halt|kill|killall|pkill|chmod|chown|"
    r"launchctl|csrutil|security|git\s+push|git\s+reset|defaults\s+delete|mv|trash)\b"
    r"|curl[^|]*\|\s*(sh|bash|zsh)|>\s*/(?!dev/null)|\bdelete\b|\bsend\b"
)
RISKY_SCRIPT = re.compile(r"\b(delete|send|empty trash|do shell script|shut down|restart|log out)\b", re.I)


WORKDIR = os.path.expanduser("~/.mac-voice-agent")
WAIT = 45  # seconds until no answer counts as Cancel


class QuestionOpen(Exception):
    """Another question is already waiting for the user."""


def _lock(kind: int):
    os.makedirs(WORKDIR, exist_ok=True)
    f = open(os.path.join(WORKDIR, "question.lock"), "a")
    try:
        fcntl.flock(f, kind | fcntl.LOCK_NB)
    except BlockingIOError:
        f.close()
        return None
    return f  # closing it releases the lock


def question_open() -> bool:
    """A dialog is up. Nothing may act meanwhile, or the agent could click Allow itself."""
    f = _lock(fcntl.LOCK_SH)
    if f is None:
        return True
    f.close()
    return False


def ask_user(question: str) -> bool:
    """Native confirm dialog; Cancel is the default and the timeout answer."""
    for _ in range(10):  # question_open() holds the lock for an instant
        if f := _lock(fcntl.LOCK_EX):
            with f:
                return _dialog(question)
        time.sleep(0.05)
    raise QuestionOpen


def _dialog(question: str) -> bool:
    if os.environ.get("VOICE_AGENT_AUTODENY"):  # tests only: answer Cancel without a dialog
        return False
    # Invisible characters could make a command look different from what runs.
    q = "".join(c if c.isprintable() or c == "\n" else "\N{REPLACEMENT CHARACTER}" for c in question)
    if len(q) > 1000:
        q = q[:1000] + " [cut off]"
    # The text is an argument, not part of the script, so nothing in it can change the dialog. The
    # leading "." keeps osascript from reading text that starts with "-" as one of its options.
    script = ("on run argv\n"
              'display dialog (text 2 thru -1 of item 1 of argv) with title "Voice agent" buttons {"Cancel", "Allow"} '
              f'default button "Cancel" cancel button "Cancel" with icon caution giving up after {WAIT}\n'
              "end run")
    parent = os.getppid()
    p = subprocess.Popen(["osascript", "-e", script, "." + q], stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True)
    deadline = time.monotonic() + WAIT + 5
    while p.poll() is None:
        # Claude Code was stopped (interrupt, quit): take the question down with it.
        if os.getppid() != parent or time.monotonic() > deadline:
            p.kill()
            p.wait()
            return False
        time.sleep(0.05)
    out = p.stdout.read()
    return p.returncode == 0 and "button returned:Allow" in out and "gave up:true" not in out


def needs_confirm(command: str) -> bool:
    return bool(RISKY_SHELL.search(command) or ("osascript" in command and RISKY_SCRIPT.search(command)))
