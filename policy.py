"""Which actions run, which need the user's OK, and which are always refused.

decide() is pure: it gets the tool call and a `screen` that can say what is at a point or
in focus, so it can be tested without a Mac. The rule everywhere is that an action must be
recognised as harmless to run by itself. Anything else asks.

This reads names that apps and web pages give their own controls, so a page can lie about
a button. Strict mode asks before every click and activating key, whatever the label says.
"""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass
from urllib.parse import urlsplit

ALLOW, ASK, DENY = "allow", "ask", "deny"
MAX_COMMAND = 800  # the whole command must fit in the dialog, or the user approves blind


@dataclass(frozen=True)
class Element:
    """A control on screen, as macOS Accessibility describes it."""
    role: str = ""
    label: str = ""       # its names, joined with those of the control it sits in
    app: str = ""         # bundle id
    app_name: str = ""
    window: str = ""
    subrole: str = ""

    def describe(self) -> str:
        what = f"“{self.label[:120]}”" if self.label else "something without a name"
        return f"{what} in {self.app_name or 'an unknown app'}"


@dataclass(frozen=True)
class Decision:
    verdict: str
    question: str = ""    # shown to the user when asking
    reason: str = ""      # told to Claude when refused
    target: Element | None = None


OK = Decision(ALLOW)

FREE_TOOLS = {"screenshot", "zoom", "wait", "scroll", "move_mouse", "annotate", "confirm_with_user"}
TEXT_ROLES = {"AXTextField", "AXTextArea", "AXComboBox", "AXSearchField"}

PAYMENT = re.compile(r"\b(pay|pay now|payment|buy|purchase|place (your )?order|order now|check ?out|"
                     r"transfer|donate|subscribe|trade|withdraw)\b", re.I)
RISKY = re.compile(
    r"\b(send|submit|apply|post|publish|tweet|reply|forward|share|invite|delete|remove|erase|trash|"
    r"discard|empty|clear|reset|confirm|accept|agree|allow|approve|authori[sz]e|grant|sign|finish|"
    r"complete|done|continue|proceed|yes|ok|okay|book|reserve|register|enroll|join|unsubscribe|cancel|"
    r"install|uninstall|update|upload|merge|deploy|run|execute|call|dial|log ?out|sign ?out|"
    r"shut ?down|restart|quit|replace|overwrite|move to)\b", re.I)

SECRET_APPS = re.compile(r"^(com\.apple\.(keychainaccess|passwords|securityagent)|"
                         r"com\.(1password|agilebits)\..*|com\.bitwarden\..*|com\.lastpass\..*)$", re.I)
SETTINGS_APP = "com.apple.systempreferences"
SECURITY_PANE = re.compile(r"privacy|security|password|touch id|face id|users|login|account|wallet|"
                           r"sharing|vpn|profiles|device management", re.I)


def decide(tool: str, args: dict, screen, strict: bool = False) -> Decision:
    if tool == "Bash":
        return shell(args.get("command"))
    if not tool.startswith("mcp__mac__"):
        return Decision(ASK, f"Use the tool {tool}?")
    name = tool.removeprefix("mcp__mac__")
    if name in FREE_TOOLS:
        return OK
    if name == "click":
        return _press(screen.at(args["x"], args["y"]), "Click", strict)
    if name == "drag":
        ends = [screen.at(args["x1"], args["y1"]), screen.at(args["x2"], args["y2"])]
        return _worst(_press(e, "Drag", strict) for e in ends)
    if name == "pencil":
        spot = screen.focused()
        return _off_limits(spot) or Decision(
            ASK, f"Draw with the mouse in {(spot and spot.app_name) or 'the front app'}?")
    if name == "type_text":
        return _type(str(args.get("text", "")), screen.focused(), strict)
    if name == "key":
        return _key(str(args.get("keys", "")), screen.focused(), strict)
    return Decision(ASK, f"Use the tool {name}?")


def _worst(decisions) -> Decision:
    return max(decisions, key=lambda d: (ALLOW, ASK, DENY).index(d.verdict))


# ---- mouse and keyboard ------------------------------------------------------
def _off_limits(e: Element | None) -> Decision | None:
    if e is None:
        return None
    if SECRET_APPS.match(e.app):
        return Decision(DENY, reason=f"{e.app_name or e.app} holds passwords. Ask the user to do this step.")
    if e.app == SETTINGS_APP and (not e.window or SECURITY_PANE.search(e.window)):
        return Decision(DENY, reason="Security and account settings are for the user to change. "
                                     "Ask them to do this step.")
    return None


def _press(e: Element | None, verb: str, strict: bool) -> Decision:
    if e is None:
        return Decision(ASK, f"{verb} on something I can't identify?")
    if off := _off_limits(e):
        return off
    is_text = e.role in TEXT_ROLES
    if not is_text and PAYMENT.search(e.label):
        return Decision(DENY, reason=f"{e.describe()} looks like a payment. The user must do that step.")
    question = Decision(ASK, f"{verb} {e.describe()}?", target=e)
    if strict or e.app == SETTINGS_APP:
        return question
    if is_text:
        return OK  # clicking into a field only moves the cursor
    if not e.label or RISKY.search(e.label):
        return question
    return OK


EDITORS = {"com.apple.TextEdit", "com.apple.Notes", "com.apple.iWork.Pages", "com.microsoft.Word"}
TERMINALS = {"com.apple.Terminal", "com.googlecode.iterm2", "dev.warp.Warp-Stable", "com.mitchellh.ghostty",
             "net.kovidgoyal.kitty", "com.microsoft.VSCode"}
ADDRESS_BAR = re.compile(r"address and search|smart search field|search or enter (address|website name)", re.I)
SCRIPT_URL = re.compile(r"^\s*(javascript|data|file|vbscript)\s*:", re.I)


def _type(text: str, e: Element | None, strict: bool) -> Decision:
    if off := _off_limits(e):
        return off
    if e is not None and "secure" in (e.subrole + e.role).lower():
        return Decision(DENY, reason="That is a password field. Ask the user to type it.")
    if e is None or e.role not in TEXT_ROLES:
        where = e.describe() if e else "something I can't identify"
        return Decision(ASK, f"Type “{text[:200]}” into {where}?", target=e)
    if SCRIPT_URL.match(text):
        return Decision(ASK, f"Type “{text[:200]}” into {e.describe()}?", target=e)
    if "\t" in text and e.app not in EDITORS:  # leaves the field, so what follows lands elsewhere
        return Decision(ASK, f"Type text with Tab in it, starting in {e.describe()}?", target=e)
    if "\n" in text or "\r" in text:
        return _activate(e, "Type several lines, which presses Return,", strict)
    return OK


def _activate(e: Element | None, what: str, strict: bool) -> Decision:
    """Return, or a line break in typed text: sends messages, submits forms, runs commands."""
    if e is None:
        return Decision(ASK, f"{what} in something I can't identify?")
    if off := _off_limits(e):
        return off
    if not strict and e.role in TEXT_ROLES:
        if e.role == "AXTextArea" and e.app in EDITORS:
            return OK
        if ADDRESS_BAR.search(e.label):
            return OK
    return Decision(ASK, f"{what} in {e.describe()}?", target=e)


COMMAND = {"super", "cmd", "command", "meta", "win"}
MODIFIERS = COMMAND | {"shift", "alt", "option", "ctrl", "control"}
MOVES = {"tab", "escape", "esc", "up", "down", "left", "right", "home", "end",
         "page_up", "pageup", "prior", "page_down", "pagedown", "next"}
EDITS = {"backspace", "delete"}
RETURNS = {"return", "enter", "kp_enter"}
# With Cmd (and maybe Shift): tabs, windows, copy, undo, find, save, zoom, switch app, Spotlight.
# Paste is separate: in a terminal, pasted text can run.
SAFE_CMD = set("tlcxazfnwrsg0123456789+-=`[]") | {"tab", "space", "left", "right", "up", "down"}


def _key(keys: str, e: Element | None, strict: bool) -> Decision:
    parts = [k.strip().lower() for k in keys.split("+")]
    if len(parts) > 1 and parts[-2:] == ["", ""]:  # "super++"
        parts = [*parts[:-2], "+"]
    *mods, key = parts
    mods = set(mods)
    if off := _off_limits(e):
        return off
    if not mods <= MODIFIERS:
        return Decision(ASK, f"Press {keys}?", target=e)
    if key in RETURNS:
        return _activate(e, f"Press {keys}", strict)
    typing = e is not None and e.role in TEXT_ROLES
    if key in MOVES and not mods - {"shift", "alt", "option"}:
        return OK
    if mods and mods <= COMMAND | {"shift"} and mods & COMMAND and key in SAFE_CMD:
        if "shift" not in mods or key in {"t", "z", "tab", "left", "right", "up", "down", "[", "]"}:
            return OK
    if mods and mods <= COMMAND and key == "v" and typing and e.app not in TERMINALS:
        return OK
    if not mods - {"shift"} and typing and (key in EDITS or key == "space" or len(key) == 1):
        return OK
    if key == "space" and not mods:  # presses the focused button
        return _press(e, "Press Space on", strict)
    where = f" in {e.describe()}" if e else ""
    return Decision(ASK, f"Press {keys}{where}?", target=e)


# ---- shell -------------------------------------------------------------------
NEVER = re.compile(r"(?:^|[;&|(\n])\s*(?:\S*/)?(sudo|su|doas|security|dd|mkfs|diskutil|csrutil|shutdown|reboot|"
                   r"halt|tccutil|spctl|dscl|fdesetup)(?=\s|$)")
LOOKS = {"pwd", "ls", "date", "whoami", "uptime", "sw_vers", "mdfind", "which", "echo", "cal", "df", "du",
         "sleep"}
DOCUMENTS = {".pdf", ".png", ".jpg", ".jpeg", ".gif", ".heic", ".txt", ".md", ".csv", ".doc", ".docx",
             ".xls", ".xlsx", ".ppt", ".pptx", ".pages", ".numbers", ".key", ".mp3", ".m4a", ".mp4", ".mov"}
_APP = r'tell app(?:lication)? "[\w .&+-]+" to '
SAFE_SCRIPTS = [re.compile(p, re.I) for p in (
    _APP + r"activate",
    r"(?:set volume (?:output volume )?\d{1,3}(?:\.\d+)?|set volume (?:with|without) output muted|"
    r"output volume of \(get volume settings\)|get volume settings)",
    r'tell app(?:lication)? "(?:Music|Spotify)" to (?:play|pause|playpause|next track|previous track|stop)',
    r'tell app(?:lication)? "(?:Safari|Google Chrome)" to (?:get|return) (?:URL|title|name) of '
    r"(?:active tab|current tab|document 1|front document)(?: of (?:front window|window 1))?",
)]


def shell(command) -> Decision:
    if not isinstance(command, str) or not command.strip():
        return Decision(DENY, reason="Empty command.")
    if len(command) > MAX_COMMAND:
        return Decision(DENY, reason=f"Commands over {MAX_COMMAND} characters can't be shown to the user in "
                                     "full. Use shorter steps.")
    ask = Decision(ASK, f"Run this command?\n\n{command}")
    if blocked := NEVER.search(command):
        return Decision(DENY, reason=f"{blocked[1]} is off limits. Ask the user to do this step.")
    if re.search(r"[$`{}\\\n\r]", command):  # substitutions, escapes, several lines
        return ask
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = list(lexer)
    except ValueError:
        return ask
    parts, piped = [[]], [False]
    for t in tokens:
        if t in ("|", "&&", "||", ";"):
            parts.append([])
            piped.append(t == "|")
        elif re.fullmatch(r"[();<>|&]+", t):
            return ask
        else:
            parts[-1].append(t)
    return OK if all(_harmless(p, after) for p, after in zip(parts, piped)) else ask


def _harmless(argv: list[str], piped: bool) -> bool:
    if not argv:
        return False
    cmd, args = argv[0], argv[1:]
    if cmd in LOOKS:
        return True
    if cmd in ("head", "tail", "wc"):  # only trimming another command's output, not reading files
        return piped and all(re.fullmatch(r"-?\w+", a) and (a[0] == "-" or a.isdigit()) for a in args)
    if cmd == "osascript":
        return len(args) == 2 and args[0] == "-e" and any(p.fullmatch(args[1].strip()) for p in SAFE_SCRIPTS)
    return cmd == "open" and _harmless_open(args)


def _harmless_open(args: list[str]) -> bool:
    app, targets = None, []
    it = iter(args)
    for a in it:
        if a == "-a":
            app = next(it, "")
            if not app or "/" in app:
                return False
        elif a == "-g":
            continue
        elif a.startswith("-"):
            return False
        else:
            targets.append(a)
    if not targets:
        return app is not None
    return all(_web(t) or (app is None and _document(t)) for t in targets)


def _web(target: str) -> bool:
    try:
        u = urlsplit(target)
    except ValueError:
        return False
    return u.scheme in ("http", "https") and bool(u.hostname) and "@" not in u.netloc


def _document(target: str) -> bool:
    if re.match(r"[a-z][a-z0-9+.-]*:", target, re.I) or any(c in target for c in "*?["):
        return False
    path = os.path.realpath(os.path.expanduser(target))
    ext = os.path.splitext(path)[1].lower()
    if os.path.isdir(path):
        return ext == ""  # a plain folder, not an .app or other bundle
    return ext in DOCUMENTS
