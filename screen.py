"""What is at a point, or in focus, according to macOS Accessibility.

Returns None whenever it can't tell; policy.py then asks the user.
"""

from __future__ import annotations

import geometry
from policy import Element

CONTROLS = {"AXButton", "AXLink", "AXMenuItem", "AXMenuBarItem", "AXMenuButton", "AXPopUpButton",
            "AXCheckBox", "AXRadioButton", "AXTab", "AXCell", "AXRow", "AXDockItem"}
NAMES = ("AXTitle", "AXDescription", "AXHelp", "AXPlaceholderValue")


class Screen:
    def __init__(self) -> None:
        import ApplicationServices as AS
        self.AS = AS
        self.system = AS.AXUIElementCreateSystemWide()
        AS.AXUIElementSetMessagingTimeout(self.system, 2.0)

    def _get(self, el, name: str):
        err, value = self.AS.AXUIElementCopyAttributeValue(el, name, None)
        return value if err == 0 else None

    def _text(self, el, name: str) -> str:
        value = self._get(el, name)
        return value.strip() if isinstance(value, str) else ""

    def at(self, x: float, y: float) -> Element | None:
        """The element at a screenshot pixel."""
        import Quartz
        bounds = Quartz.CGDisplayBounds(Quartz.CGMainDisplayID())
        lx, ly = geometry.to_logical(x, y, bounds.size.width, bounds.size.height)
        err, el = self.AS.AXUIElementCopyElementAtPosition(self.system, lx, ly, None)
        return self._element(el) if err == 0 and el is not None else None

    def focused(self) -> Element | None:
        el = self._get(self.system, "AXFocusedUIElement")
        return self._element(el) if el is not None else None

    def _element(self, el) -> Element | None:
        role = self._text(el, "AXRole")
        if not role:
            return None
        labels, node = [], el
        for _ in range(5):  # the word on a button is often a child of the button
            node_role = self._text(node, "AXRole")
            labels += [self._text(node, n) for n in NAMES]
            if node_role in ("AXStaticText", "AXButton"):
                labels.append(self._text(node, "AXValue"))
            if node_role in CONTROLS:
                role = node_role
                break
            node = self._get(node, "AXParent")
            if node is None or self._text(node, "AXRole") in ("AXWindow", "AXWebArea", "AXApplication", ""):
                break
        window = self._get(el, "AXWindow")
        app, app_name = self._app(el)
        return Element(role=role, subrole=self._text(el, "AXSubrole"),
                       label=" / ".join(dict.fromkeys(s for s in labels if s)),
                       app=app, app_name=app_name,
                       window=self._text(window, "AXTitle") if window is not None else "")

    def _app(self, el) -> tuple[str, str]:
        from AppKit import NSRunningApplication
        err, pid = self.AS.AXUIElementGetPid(el, None)
        app = NSRunningApplication.runningApplicationWithProcessIdentifier_(pid) if err == 0 else None
        return (str(app.bundleIdentifier() or ""), str(app.localizedName() or "")) if app else ("", "")
